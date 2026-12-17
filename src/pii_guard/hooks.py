"""Claude Code 훅. 개인정보를 PC에서 가명 토큰으로 바꿔 Claude에 보내고, 결과는 PC에서 실명으로 되돌린다.

    pii-guard hook        ← Claude Code가 표준 입력으로 JSON을 넘긴다

이벤트별 동작
- UserPromptSubmit(사용자가 글을 보낼 때): 개인정보가 있으면 보내지 않고 막는다. Claude Code는 훅이
  입력한 글을 고치는 것을 허용하지 않는다. 'pii-guard clip'으로 클립보드 글을 가명으로 바꿔 붙여넣게 안내한다.
- PreToolUse(Claude가 도구를 쓰기 전)
  · 파일 읽기: 개인정보가 든 파일이면 가명 사본을 만들어 그 사본을 읽게 한다(자동 가명).
    한글(hwp·hwpx)·워드·PDF는 kordoc으로 글을 읽어 가명 Markdown 사본을, 엑셀은 가명 표 사본을 만든다.
    토큰이 섞인 경로([이름_ABCDEFGHIJKL_0001]_계약서.txt)는 실제 파일로 찾아 준다.
  · 그림·압축 파일 등 글을 꺼낼 수 없는 파일, 매핑표·명부 폴더는 막는다.
  · 명령 실행: 매핑표를 열거나 복원·인코딩으로 검사를 피하는 명령, 원본 파일을 직접 여는 명령은 막는다
    (같은 파일을 Read로 읽으면 자동 가명 처리된다).
  · 웹 검색 등 밖으로 나가는 도구: 넘기는 값에 개인정보가 있으면 막는다.
- PostToolUse(도구 결과를 Claude가 보기 전): 결과에 남은 개인정보를 매핑표의 가명 토큰으로 바꾼다.
  Claude가 토큰이 든 파일을 쓰면 그 옆에 실명 복원본(*.restored.*)을 만든다.

같은 값은 언제나 같은 토큰이라 Claude가 쓴 결과는 'pii-guard restore'로 그대로 되돌릴 수 있다.
훅 안에서 오류가 나면 통과시키지 않고 막는다(fail-closed). 안내문에는 원래 값을 적지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from pii_guard.documents import DOC_SUFFIXES
from pii_guard.tokens import PREFIX, TOKEN_RE

# 글을 꺼낼 수 없어 가명 처리를 못 하는 형식. 그대로 보내지 않는다.
UNSCANNABLE = {
    ".xls", ".xlsm", ".doc", ".ppt", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
    ".tif", ".tiff", ".heic", ".zip", ".7z", ".egg", ".alz",
}
MAX_SCAN_BYTES = 5 * 1024 * 1024
_RESTORE_WORDS = (
    "cryptunprotectdata", "tokenmap", "roster.cache", "--restore",
    "pii_guard_home", "pii_guard_view", "pii_guard_kordoc", "pii-guard-view",
)
# 매핑표 폴더를 환경변수·~로 가리키거나, 복원하거나, 인코딩해서 검사를 피하려는 명령
_EVASION = re.compile(
    r"(?<![\w-])pii-guard[\\/]|pii-guard(?:\.exe)?[\"']?\s+(?:restore|clip)\b"
    r"|\s-enc(?:odedcommand)?\b|frombase64string|tobase64string|(?<![\w-])base64(?![\w-])(?=\s+-|\s*$|\s*[|;&<>]|\s+[\"']?[\w~$%.:\\/-]*[.\\/][\w.\\/-]*)|certutil"
    r"|(?:\bcd|\bset-location|\bpushd)\s+[\"']?(?:[^\s;&|\"']*[\\/])?pii-guard[\"']?(?=\s|$|[;&|])",
    re.IGNORECASE,
)
# 원본 파일 이름만 넘겨 가명본을 만드는 명령. 출력에는 파일 이름과 건수만 나온다.
# 다른 명령을 이어 붙이거나(; & |) 출력을 돌리는(< > `) 경우는 해당하지 않는다.
_MASK_ONLY = re.compile(
    r"""^\s*(?:&\s*)?["']?(?:[^\s"';&|<>`$]*[\\/])?pii-guard(?:\.exe)?["']?\s+mask(?:\s+[^;&|<>`$\n]+)?(?:\s+2>&1)?\s*$""",
    re.IGNORECASE,
)
_WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
CONTEXT_NOTE = (
    "pii-guard: 개인정보·차량정보는 [이름_ABCDEFGHIJKL_0001]·[전화_ABCDEFGHIJKL_0002] 같은 가명 토큰으로 바뀌어 있음. "
    "토큰은 고치거나 풀어 쓰지 말고 그대로 쓸 것. 사용자 PC에서 실명으로 복원됨."
)


def view_dir() -> Path:
    """자동 가명 사본을 두는 폴더. 매핑표 폴더 밖에 둔다(사본에는 원래 값이 없다)."""
    from pii_guard.tokens import home_dir

    return Path(os.environ.get("PII_GUARD_VIEW") or home_dir().parent / "pii-guard-view")


class Guard:
    """훅 한 번 실행에 쓰는 검사기. 분석기는 필요할 때만 만든다(약 3초)."""

    def __init__(self, analyzer=None, config: dict | None = None):
        self._analyzer = analyzer
        self._config = config
        self.notes: list[dict] = []  # 처리 기록(원래 값 없음). handle()이 끝날 때 쓴다
        self.agent = "claude"  # 훅을 부른 에이전트 (agents.py가 바꾼다)

    def note(self, action: str, result: str, **kwargs) -> None:
        from pii_guard.audit import entry

        self.notes.append(entry(action, result, **kwargs))

    @property
    def config(self) -> dict:
        if self._config is None:
            from pii_guard.cli import load_config

            self._config = load_config(fail_closed=True)
        return self._config

    @property
    def analyzer(self):
        if self._analyzer is None:
            from pii_guard.cli import build

            self._analyzer = build(self.config)
        return self._analyzer

    # ── 탐지 ──
    def find(self, text: str) -> Counter:
        """유형별 건수. 값은 돌려주지 않는다."""
        found: Counter = Counter()
        if not text or not text.strip():
            return found
        from pii_guard.detector import detect
        from pii_guard.files import mask_pasted_table
        from pii_guard.masking import merge_spans, text_chunks
        from pii_guard.tokens import TokenMap

        table = mask_pasted_table(self.analyzer, text, TokenMap())  # 버리는 매핑표: 건수만 본다
        if table is not None:
            text, counts = table
            found.update(counts)
        for _, chunk in text_chunks(text):
            for span in merge_spans(detect(self.analyzer, chunk)):
                found[PREFIX.get(span.entity, "정보")] += 1
        return found

    def tokenize(self, value: Any) -> tuple[Any, Counter]:
        """값(문자열·목록·사전)의 개인정보를 매핑표 토큰으로 바꾼다. 모양은 그대로 둔다."""
        from pii_guard.files import checked_pasted_table, mask_pasted_table
        from pii_guard.masking import mask_text, text_chunks
        from pii_guard.tokens import TokenMap, map_lock

        total: Counter = Counter()
        with map_lock():
            tokens = TokenMap.load()
            before = len(tokens)

            def walk(v: Any) -> Any:
                if isinstance(v, str):
                    if not v.strip():
                        return v
                    table = mask_pasted_table(self.analyzer, v, tokens)
                    if table is not None:  # 탭으로 나뉜 표: 성명·연락처 같은 열·행은 통째로
                        total.update(table[1])
                        v = table[0]
                    out = []
                    for _, chunk in text_chunks(v):
                        masked, stats = mask_text(self.analyzer, chunk, tokens)
                        total.update(stats.replaced)
                        out.append(masked)
                    result = "".join(out)
                    return checked_pasted_table(v, result) if table is not None else result
                if isinstance(v, list):
                    return [walk(x) for x in v]
                if isinstance(v, dict):
                    from pii_guard.files import header_entity

                    result = {}
                    for key, item in v.items():
                        field = header_entity(key)
                        if field == "SECRET" and item is not None and item != "":
                            from pii_guard.tokens import SECRET_REDACTION
                            result[walk(key)] = SECRET_REDACTION
                            total[PREFIX["SECRET"]] += 1
                        elif field == "CONFIDENTIAL" and isinstance(item, str) and item:
                            kind = "SECRET" if self.find(item).get("인증정보") else field
                            result[walk(key)] = tokens.token_for(kind, item)
                            total[PREFIX[kind]] += 1
                        else:
                            result[walk(key)] = walk(item)
                    return result
                return v

            result = walk(value)
            if len(tokens) != before:
                tokens.save()
        return result, total

    def label(self, path: Path) -> str:
        """안내문에 쓸 파일 이름. 이름 속 개인정보는 토큰으로 바꾼다."""
        try:
            return str(self.tokenize(path.name)[0])
        except Exception:  # noqa: BLE001
            return "이 파일"

    # ── 보호 경로 ──
    def protected_paths(self) -> list[str]:
        from pii_guard.tokens import home_dir

        paths = [home_dir(), *map(Path, self.config.get("rosters", []))]
        return [_norm(p) for p in paths]

    def is_protected(self, path: Path) -> bool:
        if path.suffix.lower() == ".pgbackup":
            return True
        target = _norm(path)
        return any(_inside(target, p) for p in self.protected_paths())

    def is_view(self, path: Path) -> bool:
        return _inside(_norm(path), _norm(view_dir()))

    def contains_protected(self, path: Path) -> bool:
        """폴더 검색 대상이 보호 경로를 품고 있는지 (상위 폴더 검색 차단용)."""
        target = _norm(path)
        return any(_inside(p, target) for p in self.protected_paths())

    def mentions_protected(self, text: str) -> bool:
        low = text.lower().replace("/", "\\")
        if any(word in low for word in _RESTORE_WORDS) or _EVASION.search(text):
            return True
        for p in self.protected_paths():
            if p in low or Path(p).name.lower() in low and Path(p).suffix:
                return True
        return False


def _inside(child: str, parent: str) -> bool:
    return child == parent or child.startswith(parent.rstrip("\\/") + os.sep)


def _resolve(raw: str, cwd: Path) -> Path:
    path = Path(raw) if raw else cwd
    return path if path.is_absolute() else cwd / path


def _resolve_tokens(raw: str, cwd: Path) -> Path:
    """Claude가 가명 토큰이 든 경로를 쓰면 실제 파일을 찾는다. 토큰이 경로 구분자를 만들어 내면 막는다."""
    from pii_guard.tokens import TokenMap, canonical

    tokens = TokenMap.load()

    def value(m) -> str:
        entry = tokens.lookup(canonical(m))
        if entry is None:
            return m.group(0)
        real = entry["v"]
        if any(ch in real for ch in "\\/:") or ".." in real:
            raise Blocked("가명 토큰이 경로 구분자를 담고 있어 열 수 없습니다.")
        return real

    return _resolve(TOKEN_RE.sub(value, raw), cwd)


def _norm(path: Path | str) -> str:
    try:
        resolved = Path(path).expanduser().resolve()
    except OSError:
        resolved = Path(path)
    return os.path.normcase(str(resolved)).lower()


def _summary(found: Counter) -> str:
    return ", ".join(f"{kind} {n}건" for kind, n in found.most_common())


def _decode(raw: bytes) -> str | None:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):  # 메모장·PowerShell의 UTF-16
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in raw[:4096]:
        return None
    for encoding in ("utf-8-sig", "cp949"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None


# ── 파일 읽기: 자동 가명 ──────────────────────────────────────────────
class Blocked(Exception):
    """이 파일은 Claude에 보낼 수 없음. 메시지에 원래 값은 없다."""


class _UseMaskedCopy(Blocked):
    """호출한 도구에만 가명 사본 위치를 안내하고 차단 기록에는 위치를 남기지 않는다."""


def _is_restored(path: Path) -> bool:
    return ".restored" in path.name.lower()


def inspect(guard: Guard, path: Path) -> str | None:
    """파일을 그대로 보내도 되는지 본다(만들지 않음). None=그대로, "view"=가명 사본 필요. 안 되면 Blocked."""
    if guard.is_protected(path):
        raise Blocked("매핑표·명부 등 보호 폴더의 파일은 읽을 수 없습니다. 별도 작업 폴더의 문서로 다시 시도하세요.")
    if not path.is_file() or guard.is_view(path):  # 가명 사본 폴더의 파일은 이미 가명 처리된 것
        return None
    if _is_restored(path):
        raise Blocked("실명 복원본은 보낼 수 없습니다. 가명본을 선택해 다시 시도하세요.")
    suffix = path.suffix.lower()
    if suffix in UNSCANNABLE:
        raise Blocked("그림·압축 등 검사할 수 없는 형식은 차단했습니다. 필요한 글만 추출해 가명 처리한 뒤 다시 시도하세요.")
    try:
        size = path.stat().st_size
    except OSError:
        raise Blocked("검사할 파일을 열지 못했습니다. 파일 위치와 읽기 권한을 확인한 뒤 다시 시도하세요.") from None
    if size > MAX_SCAN_BYTES:
        raise Blocked("파일이 너무 커서 가명 처리하지 못했습니다. 필요한 부분만 나눠 다시 시도하세요.")
    if suffix in DOC_SUFFIXES or suffix == ".xlsx":
        return "view"
    try:
        text = _decode(path.read_bytes())
    except OSError:
        raise Blocked("검사할 파일을 열지 못했습니다. 파일 위치와 읽기 권한을 확인한 뒤 다시 시도하세요.") from None
    if text is None:
        raise Blocked("파일을 글로 읽을 수 없어 차단했습니다. 텍스트로 변환한 뒤 다시 시도하세요.")
    from pii_guard.files import has_labeled_table

    if has_labeled_table(text, suffix):  # 성명·연락처 같은 열·행이 있는 표는 칸 단위로 가린 사본을 쓴다
        return "view"
    return "view" if guard.find(text) else None


def plan_read(guard: Guard, path: Path, *, force: bool = False, stem: str | None = None) -> Path | None:
    """파일 읽기 처리. 그대로 읽어도 되면 None, 가명 사본을 읽어야 하면 그 경로. 안 되면 Blocked."""
    need = inspect(guard, path)
    if need is None and not (force and path.is_file()):
        return None
    return _make_view(guard, path, stem)


def _rules_signature(guard: Guard) -> str:
    """명부·규칙이 바뀌면 전에 만든 가명 사본을 다시 쓰지 않도록 사본 위치에 섞는 값."""
    from importlib.metadata import PackageNotFoundError, version

    try:
        parts = [version("pii-guard")]
    except PackageNotFoundError:
        parts = ["dev"]
    for roster in guard.config.get("rosters", []):
        try:
            st = Path(roster).stat()
            parts.append(f"{roster}|{st.st_mtime_ns}|{st.st_size}")
        except OSError:
            parts.append(f"{roster}|missing")
    parts.append(json.dumps(guard.config.get("strict_names", []), ensure_ascii=False))
    parts.append(hashlib.sha256(json.dumps(guard.config.get("confidential_terms", ())).encode()).hexdigest())
    return "\n".join(parts)


def _make_view(guard: Guard, src: Path, stem: str | None = None) -> Path:
    """가명 사본을 만든다. 원본·명부·규칙이 그대로면 전에 만든 사본을 쓴다."""
    from pii_guard.documents import to_markdown
    from pii_guard.files import RESTORABLE, _mask_document, mask_file, read_text, workbook_markdown, write_text
    from pii_guard.masking import mask_text, text_chunks
    from pii_guard.tokens import TokenMap, map_lock

    suffix = src.suffix.lower()
    st = src.stat()
    # 매핑표를 교체하거나 초기화한 경우 이전 가명 사본을 재사용하지 않는다.
    with map_lock():
        current = TokenMap.load()
        if current.needs_upgrade or not len(current):
            current.save()
        scope = current.scope
    key = f"{scope}|{_norm(src)}|{st.st_mtime_ns}|{st.st_size}|{_rules_signature(guard)}"
    folder = view_dir() / hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]
    if stem is None:  # 파일 이름 속 개인정보도 토큰으로
        stem = guard.label(Path(src.stem)) if src.stem else "file"
    if suffix == ".xlsx" or suffix in DOC_SUFFIXES:
        name = f"{stem}{suffix}.masked.md"
    else:
        name = f"{stem}.masked{src.suffix}"
    view = folder / name
    if view.is_file():
        return view
    folder.mkdir(parents=True, exist_ok=True)
    tmp = folder / f".{os.getpid()}.tmp{view.suffix}"
    side = folder / f".{os.getpid()}.masked.xlsx"
    try:
        doc_text = to_markdown(src) if suffix in DOC_SUFFIXES else None  # 오래 걸리니 매핑표 잠금 밖에서
        with map_lock():
            tokens = TokenMap.load()
            if suffix == ".xlsx":
                mask_file(src, side, guard.analyzer, tokens)
                write_text(tmp, workbook_markdown(side), "utf-8")
            elif suffix in DOC_SUFFIXES:
                _mask_document(src, tmp, guard.analyzer, tokens, text=doc_text)
            elif suffix in RESTORABLE:
                mask_file(src, tmp, guard.analyzer, tokens)
            else:  # 소스코드·설정 파일 등 그 밖의 글 파일
                body, encoding = read_text(src)
                out = [mask_text(guard.analyzer, chunk, tokens)[0] for _, chunk in text_chunks(body)]
                write_text(tmp, "".join(out), encoding)
            tokens.save()
        os.replace(tmp, view)  # 다 쓴 뒤에 바꿔 끼워 반쪽 사본을 읽는 일이 없게 한다
    except Blocked:
        raise
    except Exception:  # kordoc 없음·문서 손상 등
        raise Blocked("문서를 가명 처리하지 못했습니다. 문서 상태와 변환 도구를 점검한 뒤 다시 시도하세요.") from None
    finally:
        tmp.unlink(missing_ok=True)
        side.unlink(missing_ok=True)
    return view


# 실행하는 프로그램 자체는 내용을 Claude에 보내지 않으므로 검사하지 않는다.
_PROGRAM_SUFFIXES = {".exe", ".com", ".dll", ".cmd", ".bat", ".msi"}
_MAX_GLOB = 200


def _word_candidates(word: str) -> list[str]:
    """낱말 하나에서 파일 경로일 수 있는 부분. curl의 file=@a.csv, -F@a.csv, --data=@a 등을 푼다."""
    out = [word]
    if "=" in word:
        out.append(word.split("=", 1)[1])
    out += [c[1:] for c in list(out) if c.startswith("@")]
    if word.startswith("-") and "@" in word:
        out.append(word.split("@", 1)[1])
    return [c.strip("\"'`;,()<>|&") for c in out]


def _command_paths(command: str, cwd: Path) -> list[Path]:
    """명령에 적힌 낱말 중 실제로 있는 파일. 와일드카드(*.csv)는 펼쳐서 본다."""
    try:
        words = shlex.split(command, posix=False)
    except ValueError:
        words = command.split()
    paths: list[Path] = []
    for word in words:
        for cand in _word_candidates(word.strip("\"'`;,()<>|&")):
            if not cand or len(cand) > 400 or cand.startswith("-"):
                continue
            base = Path(cand) if Path(cand).is_absolute() else cwd / cand
            try:
                if any(ch in cand for ch in "*?["):
                    matches = [m for m in base.parent.glob(base.name) if m.is_file()]
                    if len(matches) > _MAX_GLOB:
                        raise Blocked("대상 파일이 너무 많아 검사하지 못했습니다. 범위를 좁혀 다시 시도하세요.")
                    paths += matches
                elif base.is_file():
                    paths.append(base)
            except (OSError, ValueError):
                continue
    return [p for p in paths if p.suffix.lower() not in _PROGRAM_SUFFIXES]


# ── 이벤트 처리 ───────────────────────────────────────────────────────
_MENTION = re.compile(r"(?<![\w@.])@(\"[^\"\n]+\"|[^\s\"'`]+)")


def mentioned_files(prompt: str, cwd: Path) -> list[Path]:
    """@경로 멘션 중 실제 파일. Claude Code는 이 파일 내용을 Read 도구 없이 넣으므로 훅이 검사하지 못한다."""
    out = []
    for m in _MENTION.finditer(prompt):
        raw = m.group(1).strip('"').rstrip(".,;:!?)")
        raw = re.sub(r"#L?\d+(?:-\d+)?$", "", raw)  # @파일#L10-20 같은 줄 지정
        if not raw:
            continue
        path = _resolve(raw, cwd)
        try:
            if path.is_file():
                out.append(path)
        except (OSError, ValueError):
            continue
    return out


def on_user_prompt(guard: Guard, event: dict) -> dict | None:
    prompt = event.get("prompt") or ""
    found: Counter = Counter()
    cwd = Path(event.get("cwd") or os.getcwd())
    risky = False
    for path in mentioned_files(prompt, cwd):
        try:
            risky = inspect(guard, path) is not None
        except Blocked:
            risky = True
        if risky:
            break
    if guard.mentions_protected(prompt):
        reason = "pii-guard 매핑표·명부를 다루는 요청을 차단했습니다. 해당 파일과 경로의 언급을 빼고 다시 보내세요."
        audit_reason = "매핑표·명부 언급"
    elif risky:
        reason = (
            "@로 붙인 파일에 보호할 정보가 있거나 파일을 검사할 수 없어 전송을 차단했습니다. "
            "@ 첨부를 제거하세요. 읽을 수 있는 문서는 경로만 적어 읽기를 요청하면 자동으로 가명 처리됩니다. "
            "파일을 읽을 수 없으면 필요한 내용을 가명 처리해 붙여넣고 다시 보내세요."
        )
        audit_reason = "@파일 멘션"
    else:
        found = guard.find(prompt)
        if not found:
            remember_tokens(event, prompt)  # 사용자가 붙여넣은 가명 글의 토큰
            return None
        reason = (
            f"보호할 정보가 감지되어 전송을 차단했습니다({_summary(found)}). "
            "해당 내용을 빼고 다시 보내세요. 내용을 남기려면 글을 복사하고 PC 터미널에서 'pii-guard clip'을 실행한 뒤 "
            "가명 처리된 글을 붙여넣고 다시 보내세요. Windows에서는 ‘가명본 검토 후 복사’로 가린 항목을 확인할 수 있습니다."
        )
        audit_reason = None
    guard.note("입력", "차단", counts=found, reason=audit_reason)
    return {
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True},
    }


def on_pre_tool(guard: Guard, event: dict) -> dict | None:
    tool = event.get("tool_name") or ""
    args = event.get("tool_input") or {}
    cwd = Path(event.get("cwd") or os.getcwd())
    try:
        if tool in {"Read", "NotebookRead"}:
            key = "file_path" if "file_path" in args or "notebook_path" not in args else "notebook_path"
            raw = args.get(key) or ""
            tokened = bool(TOKEN_RE.search(raw))
            if guard.is_protected(_resolve(raw, cwd)):
                raise Blocked("매핑표·명부 등 보호 폴더의 파일은 읽을 수 없습니다. 별도 작업 폴더의 문서로 다시 시도하세요.")
            path = _resolve_tokens(raw, cwd) if tokened else _resolve(raw, cwd)
            # 토큰이 든 경로는 실명 경로를 Claude에 돌려주지 않도록 언제나 가명 사본으로 연다
            view = plan_read(guard, path, force=tokened, stem=Path(raw).stem if tokened else None)
            if view is None:
                return None
            guard.note("파일 읽기", "가명 사본", target=view.name)
            if guard.agent == "codex":  # Codex에는 파일 읽기 도구가 없다(명령으로 읽음). 막고 사본 위치를 알려 준다
                raise _UseMaskedCopy(_use_view(view))
            return _redirect(args, key, view, "개인정보를 가명으로 바꾼 사본을 읽음")
        if tool in _WRITE_TOOLS:
            target = _resolve(args.get("file_path") or args.get("notebook_path") or "", cwd)
            if guard.is_protected(target) or guard.is_view(target):
                raise Blocked("매핑표·명부·가명 사본 폴더는 변경할 수 없습니다. 다른 작업 폴더를 선택하세요.")
            return None
        if tool in {"Grep", "Glob"}:
            target = _resolve(args.get("path") or "", cwd)
            if guard.is_protected(target) or guard.contains_protected(target):
                raise Blocked("pii-guard 매핑표·명부가 들어 있는 폴더는 Claude가 검색할 수 없습니다. 작업 폴더를 따로 두십시오.")
            if found := guard.find(str(args.get("pattern") or "")):
                raise Blocked(f"검색어에 개인정보·차량정보·인증정보·기밀로 보이는 값이 있습니다({_summary(found)}). 가명 토큰으로 검색하십시오.")
            return None  # 검색 결과의 개인정보는 PostToolUse에서 토큰으로 바뀐다
        if tool in {"Bash", "PowerShell"}:
            command = args.get("command") or ""
            checked = command
            if guard.agent != "claude" and not _WRITES_FILES.search(command):
                # Codex·agy는 파일을 명령으로 읽는다. 가명 사본 폴더를 읽는 것은 허용한다
                checked = _strip_view_paths(command)
            if guard.mentions_protected(checked):
                raise Blocked("매핑표·명부를 열거나 복원하는 명령은 차단합니다. 보호 경로와 복원 명령을 제외하고 다시 시도하세요.")
            if found := guard.find(command):
                raise Blocked(f"명령에 보호 대상이 있습니다({_summary(found)}). 값을 빼거나 가명으로 바꿔 다시 시도하세요.")
            if not _MASK_ONLY.match(command):
                for path in _command_paths(command, cwd):
                    if inspect(guard, path) is not None:  # 검사만 한다. 사본은 만들지 않는다
                        if guard.agent != "claude":
                            view = plan_read(guard, path)
                            if view is not None:
                                guard.note("파일 읽기", "가명 사본", target=view.name)
                                raise _UseMaskedCopy(_use_view(view))
                        raise Blocked(
                            "보호 대상이 있을 수 있는 파일은 명령으로 직접 열 수 없습니다. "
                            "Read 도구로 읽으면 자동으로 가명 처리됩니다."
                        )
            return None
        # 웹 검색·웹 읽기·MCP 등 밖으로 나가는 도구: 인자에 개인정보가 있으면 막는다
        text = json.dumps(args, ensure_ascii=False)
        if guard.mentions_protected(text):
            raise Blocked("매핑표·명부를 다루는 도구 호출을 차단했습니다. 보호 경로를 제외하고 다시 시도하세요.")
        if found := guard.find(text):
            raise Blocked(f"도구 입력에 보호 대상이 있습니다({_summary(found)}). 값을 빼거나 가명으로 바꿔 다시 시도하세요.")
        return None
    except Blocked as blocked:
        known_tool = tool if tool in _WRITE_TOOLS | {"Bash", "PowerShell", "Read", "NotebookRead", "Glob", "Grep"} else "기타"
        reason = "가명 사본 사용 안내" if isinstance(blocked, _UseMaskedCopy) else str(blocked)
        guard.note(f"도구 {known_tool}", "차단", reason=reason)
        return _deny(str(blocked))


# ── 대화별 토큰 범위 ─────────────────────────────────────────────────
# 매핑표는 모든 작업이 함께 쓴다. Claude가 번호를 잘못 쓴 토큰이 다른 작업의 실명으로 바뀌지 않게,
# 이 대화에서 Claude가 실제로 본 토큰만 복원본에 되돌린다. 기록에는 토큰만 있고 원래 값은 없다.
def _session_file(event: dict) -> Path | None:
    from pii_guard.tokens import home_dir

    sid = str(event.get("session_id") or "")
    if not sid:
        return None
    return home_dir() / "sessions" / f"{hashlib.sha256(sid.encode('utf-8')).hexdigest()[:24]}.txt"


def remember_tokens(event: dict, value: Any) -> None:
    """Claude에게 간 글(value)에 든 토큰을 이 대화의 범위에 더한다."""
    from pii_guard.tokens import canonical

    path = _session_file(event)
    if path is None or value is None:
        return
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    seen = {canonical(m) for m in TOKEN_RE.finditer(text)}
    if not seen:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("".join(f"{t}\n" for t in sorted(seen)))


def session_tokens(event: dict) -> set[str] | None:
    """이 대화에서 Claude가 본 토큰. 기록이 없으면 None(범위를 알 수 없음)."""
    path = _session_file(event)
    if path is None or not path.is_file():
        return None
    return {line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()}


class _ScopedTokens:
    """정해 둔 토큰만 찾아 주는 매핑표 보기."""

    def __init__(self, tokens, allowed: set[str]):
        self._tokens, self._allowed = tokens, allowed

    def lookup(self, token: str) -> dict | None:
        return self._tokens.lookup(token) if token in self._allowed else None


def on_post_tool(guard: Guard, event: dict) -> dict | None:
    tool = event.get("tool_name") or ""
    notes: list[str] = []
    if tool in _WRITE_TOOLS and not guard.config.get("strict_protection"):
        restored, skipped = _restore_written(event)
        if restored:
            guard.note("파일 쓰기", "실명 복원본", target=guard.label(restored))
            notes.append(f"pii-guard: 사용자가 볼 실명 복원본을 만들었음({guard.label(restored)}). 이 복원본은 열지 말 것.")
        if skipped:
            notes.append(f"pii-guard: 이 대화에서 나온 적 없는 토큰 {skipped}개는 복원하지 않았음. 토큰 번호를 바꾸지 말고 받은 그대로 쓸 것.")
    response = event.get("tool_response")
    updated, found = guard.tokenize(response) if response is not None else (None, Counter())
    if tool not in _WRITE_TOOLS:  # Claude가 쓴 글은 범위에 넣지 않는다(본 적 있는 토큰만)
        remember_tokens(event, updated if found else response)
    if not found and not notes:
        return None
    out: dict = {"hookEventName": "PostToolUse"}
    if found:
        guard.note(f"도구 결과 {tool}", "가명 처리", counts=found)
        out["updatedToolOutput"] = updated
        notes.insert(0, f"{CONTEXT_NOTE} (이번 결과에서 {_summary(found)})")
    out["additionalContext"] = " ".join(notes)
    return {"hookSpecificOutput": out}


def _restore_written(event: dict) -> tuple[Path | None, int]:
    """Claude가 쓴 파일에 가명 토큰이 있으면 옆에 실명 복원본을 만든다. (복원본, 범위 밖이라 둔 토큰 수)"""
    from pii_guard.files import RESTORABLE, read_text, restore_file
    from pii_guard.tokens import TokenMap

    args = event.get("tool_input") or {}
    raw = args.get("file_path") or args.get("notebook_path") or ""
    path = _resolve(raw, Path(event.get("cwd") or os.getcwd()))
    if not path.is_file() or path.suffix.lower() not in RESTORABLE or _is_restored(path):
        return None, 0
    try:
        if path.suffix.lower() != ".xlsx" and not TOKEN_RE.search(read_text(path)[0]):
            return None, 0
    except (OSError, UnicodeDecodeError, ValueError):
        return None, 0
    stem = path.stem.removesuffix(".masked")
    target = path.with_name(f"{stem}.restored{path.suffix}")
    tokens = TokenMap.load()
    allowed = session_tokens(event)
    scoped = tokens if allowed is None else _ScopedTokens(tokens, allowed)
    stats = restore_file(path, target, scoped)
    skipped = sum(1 for t in stats.unknown if tokens.lookup(_canonical_text(t)) is not None)
    if not stats.restored:
        target.unlink(missing_ok=True)
        return None, skipped
    return target, skipped


def _canonical_text(raw: str) -> str:
    from pii_guard.tokens import canonical

    m = TOKEN_RE.fullmatch(raw)
    return canonical(m) if m else raw


_WRITES_FILES = re.compile(r">|\b(?:out-file|set-content|add-content|copy|cp|move|mv|del|rm|remove-item|rename|ren|xcopy|robocopy|tee)\b", re.IGNORECASE)


def _strip_view_paths(command: str) -> str:
    """명령에서 가명 사본 폴더 경로를 지운 글 (보호 경로 검사용)."""
    view = str(view_dir())
    out = command
    for form in {view, view.replace("\\", "/"), view.lower(), view.replace("\\", "/").lower()}:
        out = re.sub(re.escape(form) + r"[\\/]?", "", out, flags=re.IGNORECASE)
    return out


def _use_view(view: Path) -> str:
    return (
        "개인정보가 있어 원본을 읽을 수 없습니다. "
        f"개인정보를 가명 토큰으로 바꾼 사본을 만들어 두었으니 이 파일을 대신 읽으십시오: {view}"
    )


def _redirect(args: dict, key: str, path: Path, reason: str | None) -> dict:
    out: dict = {"hookEventName": "PreToolUse", "updatedInput": {**args, key: str(path)}}
    if reason:  # 권한 판단은 Claude Code에 그대로 맡긴다(허용을 대신 내리지 않음)
        out["additionalContext"] = f"{CONTEXT_NOTE} ({reason})"
    return {"hookSpecificOutput": out}


def _deny(reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": f"[pii-guard 차단] {reason}",
        }
    }


HANDLERS = {"UserPromptSubmit": on_user_prompt, "PreToolUse": on_pre_tool, "PostToolUse": on_post_tool}


def handle(event: dict, guard: Guard | None = None) -> dict | None:
    """훅 이벤트 하나를 처리해 Claude Code에 돌려줄 JSON(없으면 None)을 만든다. 오류 나면 막는다."""
    if not isinstance(event, dict):
        raise ValueError("훅 입력이 JSON 객체가 아님")
    name = event.get("hook_event_name", "")
    handler = HANDLERS.get(name)
    if handler is None:
        return None
    from pii_guard import audit

    guard = guard or Guard()
    try:
        return handler(guard, event)
    except Exception as exc:  # noqa: BLE001 - 어떤 오류든 통과시키지 않는다
        guard.note(name, "오류로 차단", reason=type(exc).__name__)
        from pii_guard.cli import RosterUnavailable

        if isinstance(exc, RosterUnavailable):
            reason = "pii-guard가 등록된 명부를 읽지 못해 차단했습니다. PC에서 명부 위치와 읽기 권한을 확인한 뒤 다시 시도하세요."
        else:
            reason = "pii-guard 검사 중 오류가 발생해 차단했습니다. PC에서 'pii-guard doctor'로 설치와 설정을 점검한 뒤 다시 시도하세요."
        return fail_closed(event, reason)
    finally:
        from pii_guard.agents import AGENTS

        audit.write(AGENTS.get(guard.agent, "Claude Code"), guard.notes)
        guard.notes.clear()


def fail_closed(event: dict, reason: str) -> dict | None:
    """검사를 끝내지 못했을 때 이벤트별로 막는 응답."""
    name = event.get("hook_event_name", "") if isinstance(event, dict) else ""
    if name == "UserPromptSubmit":
        return {"decision": "block", "reason": reason,
                "hookSpecificOutput": {"hookEventName": name, "suppressOriginalPrompt": True}}
    if name == "PreToolUse":
        return _deny(reason)
    if name == "PostToolUse":
        return {"hookSpecificOutput": {"hookEventName": name,
                                       "updatedToolOutput": _blank(event.get("tool_response"))}}
    return None


def _blank(value: Any) -> Any:
    """결과 모양은 두고 글자만 모두 가린다 (검사 오류 때)."""
    if isinstance(value, str):
        return "[pii-guard 검사 오류로 가림]" if value else value
    if isinstance(value, list):
        return [_blank(v) for v in value]
    if isinstance(value, dict):
        return {k: _blank(v) for k, v in value.items()}
    return value


# Claude Code의 훅 제한 시간(settings_snippet의 timeout)이 지나면 그 작업은 막히지 않고 진행된다.
# 그 전에 스스로 막는 응답을 내도록 처리 시간에 상한을 둔다.
HOOK_TIMEOUT = 120
HOOK_DEADLINE = float(os.environ.get("PII_GUARD_HOOK_DEADLINE") or 100)


def _handle_with_deadline(event: dict, deadline: float, agent: str = "claude") -> tuple[dict | None, bool]:
    """(응답, 시간 초과 여부). 시간이 넘으면 처리 중인 작업은 버리고 막는 응답을 돌려준다."""
    import threading

    box: dict = {}

    def work() -> None:
        try:
            if agent == "claude":
                box["result"] = handle(event)
            else:
                from pii_guard import agents

                box["result"] = agents.handle(agent, event)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(deadline)
    if worker.is_alive():
        reason = (
            f"pii-guard 검사가 {int(deadline)}초 안에 끝나지 않아 차단했습니다. "
            "입력이나 파일을 더 작은 분량으로 나눈 뒤 다시 시도하세요."
        )
        if agent == "claude":
            return fail_closed(event, reason), True
        from pii_guard import agents

        return agents.fail_closed(agent, event, reason), True
    if "error" in box:
        raise box["error"]
    return box.get("result"), False


def run(stdin=None, stdout=None, agent: str = "claude") -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    raw = stdin.buffer.read() if hasattr(stdin, "buffer") else stdin.read()
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("훅 입력이 JSON 객체가 아님")
        result, timed_out = _handle_with_deadline(event, HOOK_DEADLINE, agent)
    except Exception:  # noqa: BLE001 - 무슨 이벤트인지도 모르니 차단 신호(종료 코드 2)로 막는다
        print("pii-guard: 훅 입력을 읽지 못해 차단했습니다. 입력 형식과 훅 설정을 확인한 뒤 다시 시도하세요.", file=sys.stderr)
        if agent == "agy":  # agy는 종료 코드로 막지 않는다. 도구 호출이면 거부 응답으로 막는다
            stdout.write(json.dumps({"decision": "deny", "reason": "pii-guard: 훅 입력을 읽지 못해 차단했습니다. 입력 형식과 훅 설정을 확인한 뒤 다시 시도하세요."}, ensure_ascii=False))
            return 0
        return 2
    if timed_out:
        from pii_guard import audit

        try:
            from pii_guard.agents import AGENTS

            name = event.get("hook_event_name") or event.get("hookEventName") or ""
            audit.write(AGENTS.get(agent, "Claude Code"), [audit.entry(name, "시간 초과로 차단")])
        except Exception:  # noqa: BLE001
            pass
    if result is not None:
        data = json.dumps(result, ensure_ascii=False)
        if hasattr(stdout, "buffer"):
            stdout.buffer.write(data.encode("utf-8"))
            stdout.flush()
        else:
            stdout.write(data)
    return 0


def settings_snippet(exe: str) -> dict:
    """Claude Code 설정(settings.json 또는 managed-settings.json)에 넣을 hooks 부분."""
    # onFailure: 훅이 실행되지 못하거나 시간을 넘기면 막는다 (Claude Code 2.1.295 이상. 그 전 버전은 이 칸을 무시)
    hook = [{"type": "command", "command": exe, "args": ["hook"], "timeout": HOOK_TIMEOUT, "onFailure": "block"}]
    return {
        "hooks": {
            "UserPromptSubmit": [{"hooks": hook}],
            "PreToolUse": [{"matcher": "*", "hooks": hook}],
            "PostToolUse": [{"matcher": "*", "hooks": hook}],
        }
    }
