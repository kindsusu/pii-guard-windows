"""브라우저 확장 프로그램과 이야기하는 네이티브 연결(native messaging host).

    pii-guard native            ← Chrome·Edge가 실행한다 (표준 입출력, 4바이트 길이 + JSON)
    pii-guard native-install    ← 이 PC 사용자 계정에 연결을 등록한다 (--uninstall 로 해제)

확장 프로그램이 claude.ai에 붙여넣거나 보내거나 올리려는 글·파일을 여기로 넘기면, 이 PC의
탐지 규칙·명부·매핑표로 가명 처리해 돌려준다. 같은 값은 Claude Code 훅과 같은 토큰이 된다.

요청: {"id": 1, "op": "ping" | "diagnose" | "check" | "inspect_reply" | "mask_text" | "restore_text" | "mask_file", ...}
응답: 응답 JSON(ASCII)을 base64로 만든 뒤 조각으로 나눠 보낸다. 브라우저는 네이티브 연결이
      보내는 메시지 하나를 1MB로 제한하기 때문이다. {"id": 1, "seq": 0, "last": true, "piece": "..."}

답변 검사와 복원 기록에는 원문이나 토큰을 남기지 않는다.
"""

from __future__ import annotations

import base64
from collections import Counter
import hashlib
from importlib.metadata import version
import json
import os
import re
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from pii_guard.aliases import AliasBatches, document_batch

HOST_NAME = "pii_guard.native"
PROTOCOL = 195
MAX_MESSAGE_BYTES = 10 * 1024 * 1024  # 5MiB 첨부의 base64 변환 크기 포함
# extension/manifest.json 의 key 로 정해지는 확장 프로그램 ID (압축 풀린 상태로 설치해도 같다)
DEFAULT_EXTENSION_ID = "monogofkccggcmdcldncplihpcenmiim"
# 스토어 서명 키는 개발판과 다르다. 연결 허용과 관리자 강제 설치 정책은 별개다.
CHROME_STORE_ID = "cbgnbnkcajfegcacinppmajoebdfploc"
EDGE_STORE_ID = "feckhiejbgkfnoeikdjeijeoeeganfbh"
DEFAULT_EXTENSION_IDS = (DEFAULT_EXTENSION_ID, CHROME_STORE_ID, EDGE_STORE_ID)
PIECE = 700_000  # 1MB 제한 안쪽
MAX_FILE_BYTES = 5 * 1024 * 1024
_FILE_SITES = frozenset({"chatgpt.com", "claude.ai", "gemini.google.com", "127.0.0.1"})
_DATA_OPS = {"diagnose", "check", "inspect_reply", "mask_file", "mask_text", "restore_text"}
_SAFE_NAME = re.compile(r"[^\w.\- \[\]()가-힣]")
# 확장 프로그램이 스스로 막은 일의 사유 (코드 → 동작, 사유)
NOTE_REASONS = {
    "file-unscannable": ("파일 올리기", "그림·압축·구형 오피스 파일"),
    "file-too-large": ("파일 올리기", "5MB 초과 파일"),
    "raw-upload": ("나가는 요청", "가명 처리 안 된 파일 업로드"),
    "unreadable-request": ("나가는 요청", "검사할 수 없는 요청"),
    "check-failed": ("나가는 요청", "재검사 실패"),
}


# ── 메시지 입출력 ─────────────────────────────────────────────────────
def _read_exact(stream, size: int) -> bytes:
    # Windows 파이프를 버퍼 없이 읽을 때 한 번에 한 프레임이 도착하지 않을 수 있다.
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def _windows_reader(stream):
    """설치 신호는 요청 사이에서만 본다. 이미 처리 중인 검사는 끝까지 응답한다."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
    if kernel.GetFileType(handle) != 3:  # FILE_TYPE_PIPE
        return lambda: read_message(stream)
    kernel.OpenMutexW.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR)
    kernel.OpenMutexW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    available = wintypes.DWORD()

    def read_next():
        while True:
            mutex = kernel.OpenMutexW(0x00100000, False, r"Global\Kindsusu.PiiGuard.Windows.Installing")
            if mutex:
                kernel.CloseHandle(mutex)
                return None
            if ctypes.get_last_error() == 5:  # 다른 계정의 설치 신호가 있는 경우에도 양보
                return None
            if not kernel.PeekNamedPipe(handle, None, 0, None, ctypes.byref(available), None):
                if ctypes.get_last_error() == 109:  # ERROR_BROKEN_PIPE
                    return None
                raise ctypes.WinError(ctypes.get_last_error())
            if available.value:
                # BufferedReader의 선읽기 때문에 다음 프레임이 파이프에서 사라지지 않도록 한다.
                return read_message(getattr(stream, "raw", stream))
            time.sleep(0.1)

    return read_next


def read_message(stream) -> dict | None:
    header = _read_exact(stream, 4)
    if not header:
        return None
    if len(header) != 4:
        raise ValueError("잘린 메시지 헤더")
    (size,) = struct.unpack("<I", header)
    if not 0 < size <= MAX_MESSAGE_BYTES:
        raise ValueError("잘못된 메시지 크기")
    body = _read_exact(stream, size)
    if len(body) != size:
        raise ValueError("잘린 메시지")
    message = json.loads(body.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("잘못된 메시지 형식")
    return message


def write_message(stream, message: dict) -> None:
    body = json.dumps(message, ensure_ascii=True).encode("ascii")
    stream.write(struct.pack("<I", len(body)))
    stream.write(body)
    stream.flush()


def send_response(stream, request_id: Any, response: dict) -> None:
    blob = base64.b64encode(json.dumps(response, ensure_ascii=True).encode("ascii")).decode("ascii")
    pieces = [blob[i : i + PIECE] for i in range(0, len(blob), PIECE)] or [""]
    for seq, piece in enumerate(pieces):
        write_message(stream, {"id": request_id, "seq": seq, "last": seq == len(pieces) - 1, "piece": piece})


# ── 처리 ──────────────────────────────────────────────────────────────
class Host:
    def __init__(self, guard=None, *, desktop=False):
        self._aliases = AliasBatches()
        managed = guard is None
        if managed:
            from pii_guard.hooks import Guard

            guard = Guard()
        self.guard = guard
        self._managed = managed
        self._desktop = desktop
        self._signature = None
        # 파일 내용이나 원본 이름을 저장하지 않는다. 연결이 끊기면 승인도 만료된다.
        self._converted: dict[tuple[str, int, str, str], float] = {}
        self._status = {"roster": "none", "count": 0}

    def refresh(self):
        """사용 중인 브라우저를 닫지 않아도 명부와 설정 변경을 다음 요청에 반영한다."""
        if not self._managed:
            return
        from pii_guard.cli import load_config, load_roster
        from pii_guard.detector import build_analyzer
        from pii_guard.hooks import Guard

        config = load_config(fail_closed=True)

        def stamp(name):
            try:
                stat = Path(name).stat()
                return stat.st_size, stat.st_mtime_ns
            except OSError:
                return None

        signature = (json.dumps(config, sort_keys=True), tuple(map(stamp, config["rosters"])))
        if signature == self._signature and self._status["roster"] in ("ok", "none"):
            return
        status = {}
        roster = load_roster(config, status=status)
        guard = Guard(config=config)
        if status["roster"] != "missing":
            analyzer = build_analyzer(roster, model=config["model"], use_ner=config["use_ner"],
                                      confidential_terms=config.get("confidential_terms", ()))
            guard = Guard(analyzer, config)
        self._converted.clear()
        self._aliases = AliasBatches()
        self.guard, self._signature, self._status = guard, signature, status

    def handle(self, request: dict) -> dict:
        from pii_guard import audit

        op = request.get("op") if isinstance(request, dict) else None
        try:
            if not isinstance(op, str):
                return {"ok": False, "error": "요청 형식이 올바르지 않습니다.", "protocol": PROTOCOL}
            if op == "ping" or op in _DATA_OPS:
                try:
                    self.refresh()
                except Exception:
                    return {"ok": False, "error": "명부 또는 설정을 읽지 못했습니다. 점검을 실행하세요.",
                            "protocol": PROTOCOL}
                if self._status["roster"] == "missing" and op != "ping":
                    return {"ok": False, "error": "등록된 명부를 읽지 못해 중단했습니다.", "protocol": PROTOCOL}
            return {**self._handle(request), "protocol": PROTOCOL}
        finally:
            audit.write("Windows 트레이" if self._desktop else "웹", self.guard.notes)
            self.guard.notes.clear()

    def _handle(self, request: dict) -> dict:
        from pii_guard.hooks import Blocked
        from pii_guard.replies import ReplyBlocked, inspect_reply, restore_reply

        op = request.get("op")
        note = self.guard.note
        try:
            strict = self.guard.config.get("strict_protection", False)
            if op == "ping":
                return {"ok": True, "version": version("pii-guard"), "strict": strict, **self._status}
            if strict and self._status["roster"] == "cached" and op in _DATA_OPS:
                raise Blocked("엄격 보호 중에는 이전 명부를 사용할 수 없습니다.")
            count = request.get("fileCount", 0)
            if op == "check":
                if type(count) is not int or count < 0 or not isinstance(request.get("text"), str):
                    raise Blocked("검사 요청 형식이 올바르지 않습니다.")
                # 기존 스토어 확장은 fileCount만 전송한다. 새 확장의 확인 정보는 전부 검증한다.
                if ("files" in request or "format" in request or (count and "site" in request)):
                    if not self._valid_copies(request, count):
                        raise Blocked("현재 설정으로 검사한 첨부 사본만 사용할 수 있습니다. 파일을 다시 선택하세요.")
            if strict and (op == "mask_file" or (op == "check" and count)):
                raise Blocked("엄격 보호 중에는 웹에 파일을 첨부할 수 없습니다. 필요한 글만 가려서 사용하세요.")
            if op == "diagnose":
                # 사용자 입력을 처리하거나 차단 기록·토큰을 만들지 않는다.
                found = self.guard.find("연락처 010-1234-5678")
                return {"ok": True, "detected": found.get("전화", 0) == 1}
            if op == "check":
                found = self.guard.find(str(request.get("text") or ""))
                if found:
                    note("나가는 요청", "차단", counts=found, reason="개인정보가 남은 요청")
                return {"ok": True, "total": sum(found.values()), "counts": dict(found), "strict": strict}
            if op == "mask_text":
                if not isinstance(request.get("text"), str):
                    raise Blocked("검사할 텍스트가 없습니다.")
                if strict:
                    raw_counts = self.guard.find(request["text"])
                    if raw_counts.get("인증정보") or raw_counts.get("기밀"):
                        raise Blocked("엄격 보호 중에는 인증정보나 기밀이 포함된 원문을 사용할 수 없습니다.")
                masked, found = self.guard.tokenize(str(request.get("text") or ""))
                if found:
                    note("보내기·붙여넣기", "가명 처리", counts=found)
                return {"ok": True, "strict": strict, "text": masked, "total": sum(found.values()), "counts": dict(found)}
            if op == "inspect_reply":
                result = inspect_reply(request.get("text"), self.guard, strict=strict)
                if result["total"] or result["unsafe"] or result["unknown"]:
                    note("답변 검사", "주의", counts=result["counts"], reason="답변에 검토할 내용 있음")
                return result
            if op == "restore_text":
                result = restore_reply(request.get("text"), self.guard, purpose=request.get("purpose"),
                                       approved_tokens=request.get("approvedTokens"), strict=strict)
                note("복사·실명 보기", "실명 복원", counts={"토큰": result["restored"]})
                return result
            if op == "mask_file":
                site = request.get("site")
                if site is not None and site not in _FILE_SITES:
                    raise Blocked("파일을 첨부할 사이트를 확인할 수 없습니다.")
                if request.get("format") is not None:
                    if site is None:
                        raise Blocked("파일을 첨부할 사이트를 확인할 수 없습니다.")
                    if request["format"] == "safe-image-v3":
                        out = self._image_copy(request, strict)
                    else:
                        with document_batch(self._aliases.select(request)):
                            out = self._layout_copy(request)
                else:
                    out = self.mask_file(str(request.get("name") or "file"), str(request.get("data") or ""))
                if site:
                    data = base64.b64decode(out["data"], validate=True)
                    if not 0 < len(data) <= MAX_FILE_BYTES:
                        raise Blocked("가명 사본의 크기가 허용 범위를 벗어났습니다.")
                    key = (site, len(data), hashlib.sha256(data).hexdigest(), out["name"])
                    self._converted[key] = time.monotonic() + 600
                    while len(self._converted) > 128:
                        self._converted.pop(next(iter(self._converted)))
                note("파일 올리기", "가명 사본", target=out["name"])
                return out
            if op == "note":  # 확장 프로그램이 스스로 막은 일. 정해 둔 사유만 받는다(페이지 글은 받지 않음)
                reason = NOTE_REASONS.get(str(request.get("code") or ""))
                if reason:
                    note(reason[0], "차단", reason=reason[1])
                    return {"ok": True}
                return {"ok": False, "error": "알 수 없는 차단 사유입니다."}
            return {"ok": False, "error": "알 수 없는 요청입니다."}
        except ReplyBlocked as exc:
            note("답변 복원" if op == "restore_text" else "답변 검사", "차단", reason=str(exc))
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - 실패하면 확장 프로그램이 막는다(fail-closed)
            if isinstance(exc, Blocked):
                note("파일 올리기" if op == "mask_file" else "요청", "차단", reason=str(exc))
                return {"ok": False, "error": str(exc)}
            note("요청", "오류로 차단", reason=type(exc).__name__)
            return {"ok": False, "error": f"pii-guard 처리 중 오류가 나서 막았습니다({type(exc).__name__})."}

    def _valid_copies(self, request, count):
        items = request.get("files")
        site = request.get("site")
        if (request.get("format") != "safe-copy-v3" or site not in _FILE_SITES
                or not isinstance(items, list) or not 1 <= count <= 16 or len(items) != count):
            return False
        now = time.monotonic()
        for item in items:
            if (not isinstance(item, dict) or type(item.get("size")) is not int or "name" not in item
                    or not isinstance(item.get("sha256"), str)):
                return False
            # 일부 PUT에는 파일명이 없다. 그때도 같은 사이트·크기·해시여야 한다.
            key = (site, item["size"], item["sha256"])
            if not any(k[:3] == key and item["name"] in (k[3], None) and expiry > now
                       for k, expiry in self._converted.items()):
                return False
        return True

    def _image_copy(self, request, strict):
        from pii_guard.hooks import Blocked
        from pii_guard.image_copy import IMAGE_SUFFIXES, redact_image

        name, index = request.get("name"), request.get("index")
        if (not isinstance(name, str) or not 1 <= len(name) <= 255 or "\x00" in name
                or type(index) is not int or not 1 <= index <= 16):
            raise Blocked("이미지 이름이나 첨부 순서를 확인할 수 없습니다.")
        suffix = Path(name).suffix.lower()
        if suffix not in IMAGE_SUFFIXES:
            raise Blocked("지원하는 이미지 파일을 선택하세요.")
        encoded = request.get("data")
        if not isinstance(encoded, str) or not 0 < len(encoded) <= 4 * ((MAX_FILE_BYTES + 2) // 3):
            raise Blocked("내용이 있는 5MB 이하 이미지를 선택하세요.")
        raw = base64.b64decode(encoded, validate=True)
        if not 0 < len(raw) <= MAX_FILE_BYTES:
            raise Blocked("내용이 있는 5MB 이하 이미지를 선택하세요.")
        result = redact_image(self.guard, raw, suffix)
        if not 0 < len(result.data) <= MAX_FILE_BYTES:
            raise Blocked("이미지 사본이 5MB를 넘었습니다. 필요한 영역만 잘라 첨부하세요.")
        if not result.data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise Blocked("검사한 PNG 사본을 확인하지 못했습니다.")
        return {"ok": True, "strict": strict, "format": "safe-image-v3",
                "name": f"이미지-{index}.masked.png", "preview": "", "truncated": False,
                "counts": result.counts, "ocr": True, "data": base64.b64encode(result.data).decode("ascii"),
                "mime": "image/png"}

    def _layout_copy(self, request):
        from pii_guard.hooks import Blocked
        from pii_guard.office_copy import OFFICE_MIME, redact_office
        from pii_guard.pdf_copy import redact_pdf

        name = request.get("name")
        index = request.get("index")
        if not isinstance(name, str) or type(index) is not int or not 1 <= index <= 16:
            raise Blocked("첨부 이름이나 순서를 확인할 수 없습니다.")
        suffix = Path(name).suffix.lower()
        pdf = suffix == ".pdf"
        if (suffix not in OFFICE_MIME and not pdf
                or request["format"] != ("safe-pdf-v3" if pdf else "safe-office-v3")):
            raise Blocked("요청한 파일 형식과 확장자가 일치하지 않습니다.")
        raw = base64.b64decode(request["data"], validate=True)
        if not 0 < len(raw) <= MAX_FILE_BYTES:
            raise Blocked("빈 파일은 제외하고 5MB 이하로 나눠 주세요.")
        with tempfile.TemporaryDirectory(prefix="pii-guard-document-") as folder:
            src = Path(folder) / ("source" + suffix)
            src.write_bytes(raw)
            result = (redact_pdf if pdf else redact_office)(self.guard, src, name)
        out_name = f"문서-{index}.masked{suffix}"
        if self.guard.find(out_name) or not 0 < len(result.data) <= MAX_FILE_BYTES:
            raise Blocked("마스킹 사본의 이름이나 크기를 확인할 수 없습니다.")
        return {"ok": True, "strict": False, "format": request["format"], "name": out_name,
                "preview": result.text[:8000], "truncated": len(result.text) > 8000,
                "counts": result.counts, "ocr": result.ocr, "data": base64.b64encode(result.data).decode("ascii"),
                "mime": "application/pdf" if pdf else OFFICE_MIME[suffix],
                **({"pages": result.pages} if pdf else {})}

    def mask_file(self, name: str, data: str) -> dict:
        """브라우저가 넘긴 파일을 가명 사본으로 바꿔 돌려준다. 원본은 처리 후 지운다."""
        from pii_guard.hooks import Blocked, plan_read

        raw = base64.b64decode(data, validate=True)
        if len(raw) > MAX_FILE_BYTES:
            raise Blocked("파일이 너무 커서(5MB 초과) 가명 처리를 하지 못해 막았습니다. 필요한 부분만 나눠 주십시오.")
        suffix = Path(name).suffix.lower()
        stem = self.guard.tokenize(Path(name).stem or "file")[0]  # 파일 이름 속 개인정보도 토큰으로
        stem = _SAFE_NAME.sub("_", stem)[:120] or "file"
        with tempfile.TemporaryDirectory(prefix="pii-guard-upload-") as folder:
            src = Path(folder) / f"upload{suffix}"
            src.write_bytes(raw)
            view = plan_read(self.guard, src, force=True, stem=stem)
            if view is None:  # 빈 파일 등
                raise Blocked("파일을 읽지 못해 막았습니다.")
            from pii_guard.files import read_text
            from pii_guard.tokens import TOKEN_RE, canonical

            try:
                masked = view.read_bytes()
                preview, _ = read_text(view)
                if not preview.strip():
                    raise Blocked("읽을 수 있는 글이 없어 첨부하지 않았습니다. 스캔 문서는 먼저 OCR로 확인하세요.")
                if self.guard.find(preview) or self.guard.find(view.name):
                    raise Blocked("가명 사본 재검사에서 보호 대상이 남아 있어 첨부하지 않았습니다.")
                counts = Counter(canonical(m)[1:].split("_", 1)[0] for m in TOKEN_RE.finditer(preview))
                out_name = view.name
            finally:
                view.unlink(missing_ok=True)
                try:
                    view.parent.rmdir()
                except OSError:
                    pass
        return {
            "ok": True,
            "name": out_name,
            "preview": preview[:8000],
            "truncated": len(preview) > 8000,
            "counts": dict(counts),
            "data": base64.b64encode(masked).decode("ascii"),
            "mime": "text/markdown" if out_name.endswith(".md") else "text/plain",
        }


def run(stdin=None, stdout=None, *, origin: str | None = None) -> int:
    if stdin is None and sys.platform == "win32":
        read_next = _windows_reader(sys.stdin.buffer)
    else:
        stdin = stdin or sys.stdin.buffer
        read_next = lambda: read_message(stdin)
    stdout = stdout or sys.stdout.buffer
    host = None
    check_updates = origin in {f"chrome-extension://{i}/" for i in DEFAULT_EXTENSION_IDS}
    while True:
        try:
            request = read_next()
        except (ValueError, OSError, RecursionError):
            return 1
        if request is None:
            return 0
        if host is None:
            host = Host()
        reply = host.handle(request)
        send_response(stdout, request.get("id"), reply)
        if check_updates and request.get("op") == "ping" and reply.get("ok"):
            check_updates = False
            try:
                from pii_guard import updates

                updates.start_browser_check()
            except OSError:
                pass  # 업데이트 설정이나 실행 오류가 다음 보호 요청을 끊지 않게 한다.


# ── 등록 ──────────────────────────────────────────────────────────────
_REG_PATHS = (
    r"Software\Google\Chrome\NativeMessagingHosts",
    r"Software\Microsoft\Edge\NativeMessagingHosts",
)


def install_dir() -> Path:
    from pii_guard.tokens import home_dir

    return home_dir().parent / "pii-guard-native"


def launcher_command() -> str:
    """브라우저가 실행할 명령. 묶음(pii-guard.exe)이면 그 파일, 개발 환경이면 지금 Python."""
    if getattr(sys, "frozen", False):
        return f'"{Path(sys.executable).resolve()}" native %*'
    return f'"{Path(sys.executable).resolve()}" -m pii_guard.cli native %*'


def install(extension_ids: list[str], *, uninstall: bool = False) -> Path:
    import winreg

    folder = install_dir()
    manifest = folder / f"{HOST_NAME}.json"
    for sub in _REG_PATHS:
        key = f"{sub}\\{HOST_NAME}"
        if uninstall:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
            except FileNotFoundError:
                pass
            continue
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as handle:
            winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(manifest))
    if uninstall:
        for item in (manifest, folder / "pii-guard-native.bat"):
            item.unlink(missing_ok=True)
        return manifest
    folder.mkdir(parents=True, exist_ok=True)
    bat = folder / "pii-guard-native.bat"
    env = ""
    for name in ("PII_GUARD_HOME", "PII_GUARD_VIEW", "PII_GUARD_KORDOC"):
        if os.environ.get(name):
            env += f'set "{name}={os.environ[name]}"\n'
    # cmd는 배치 파일을 Windows 기본 코드 페이지로 읽는다(한글 경로 대비)
    bat.write_text(f"@echo off\n{env}{launcher_command()}\n", encoding="mbcs")  # 줄바꿈은 \r\n으로 써진다
    manifest.write_text(
        json.dumps(
            {
                "name": HOST_NAME,
                "description": "pii-guard",
                "path": str(bat),
                "type": "stdio",
                "allowed_origins": [f"chrome-extension://{i}/" for i in extension_ids],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    return manifest
