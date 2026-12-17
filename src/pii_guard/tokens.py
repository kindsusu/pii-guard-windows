"""가명 토큰과 매핑표.

원래 값과 토큰의 대응을 PC 한 곳에 모아 둔다. 같은 값은 언제나 같은 토큰이 되므로
파일을 여러 번 나눠 보내도 AI가 같은 사람·같은 번호로 인식하고, 복원할 때
어느 작업의 매핑표인지 고를 필요가 없다.

매핑표는 Windows 계정에 묶인 암호화(DPAPI)로 저장한다. 다른 계정이나 다른 PC에서는
열 수 없다.
"""

from __future__ import annotations

import ctypes
import json
import os
import secrets
import tempfile
import string
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import regex as re

# 키·토큰·비밀번호는 매핑표에 기록하지 않고 이 고정 문구로 바꾼다.
SECRET_REDACTION = "[인증정보 삭제됨]"

PREFIX = {
    "PERSON": "이름",
    "EMP_ID": "사번",
    "KR_RRN": "주민번호",
    "KR_FRN": "외국인번호",
    "KR_PHONE": "전화",
    "EMAIL_ADDRESS": "이메일",
    "KR_ACCOUNT": "계좌",
    "CREDIT_CARD": "카드",
    "KR_CAR_PLATE": "차량번호",
    "KR_VIN": "차대번호",
    "KR_DRIVER_LICENSE": "면허번호",
    "KR_PASSPORT": "여권번호",
    "KR_BRN": "사업자번호",
    "KR_ADDRESS": "주소",
    "KR_CORP": "법인명",
    "KR_BIRTH": "생년월일",
    "KR_HEALTH_INS": "건강보험번호",
    "IP_ADDRESS": "IP주소",
    "DEVICE_ID": "기기번호",
    "STUDENT_ID": "학번",
    "KR_SENSITIVE": "민감정보",
    "SECRET": "인증정보",
    "CONFIDENTIAL": "기밀",
}
DEFAULT_PREFIX = "정보"
_ALL_PREFIXES = sorted({label for entity, label in PREFIX.items() if entity != "SECRET"} | {DEFAULT_PREFIX},
                       key=len, reverse=True)
_P = "|".join(_ALL_PREFIXES)

# 정식 표기는 [이름_ABCDEFGHIJKL_0017]. 괄호나 밑줄 주변 공백이 바뀌어도 읽는다.
# 이전 토큰도 찾아낼 수 있어야 하지만 복원 여부는 매핑표가 판단한다.
_SCOPE_LENGTH = 12
_SCOPE = rf"[A-Z]{{{_SCOPE_LENGTH}}}"
_SCOPE_MARKER = rf"{_SCOPE}\s*_\s*"
_SUFFIX = rf"(?:{_SCOPE_MARKER})?[0-9]{{4,}}"
TOKEN_RE = re.compile(
    rf"\[\s*({_P})\s*_\s*({_SUFFIX})\s*\]"
    # 괄호·식별자가 모두 없으면 이전처럼 밑줄에 공백이 없어야 한다.
    rf"|(?<![\[\w])({_P})(?=_[0-9]|\s*_\s*{_SCOPE_MARKER})\s*_\s*({_SUFFIX})(?![0-9\]])"
)


def home_dir() -> Path:
    """설정과 매핑표를 두는 폴더. AppData가 아니라 사용자 폴더 바로 아래에 둔다."""
    return Path(os.environ.get("PII_GUARD_HOME") or Path.home() / "pii-guard")


class TokenMap:
    """값 ↔ 토큰 대응표."""

    VERSION = 2

    def __init__(self):
        self._scope = "".join(secrets.choice(string.ascii_uppercase) for _ in range(_SCOPE_LENGTH))
        self._forward: dict[str, str] = {}  # "유형\x00값" -> 토큰
        self._reverse: dict[str, dict] = {}  # 토큰 -> {"v": 값, "n": 숫자 칸이었는지}
        self._next: dict[str, int] = {}
        self._legacy: dict[str, dict] = {}
        self._allow_legacy = False
        self._needs_upgrade = False

    @property
    def scope(self) -> str:
        """이 매핑표가 만든 토큰에 붙는 식별자."""
        return self._scope

    @property
    def needs_upgrade(self) -> bool:
        """식별자가 없던 이전 형식으로 디스크에 남아 있는지."""
        return self._needs_upgrade

    def __len__(self) -> int:
        return len(self._reverse) + len(self._legacy)

    def token_for(self, entity: str, value: str, *, numeric: bool = False) -> str:
        if entity == "SECRET":
            return SECRET_REDACTION
        prefix = PREFIX.get(entity, DEFAULT_PREFIX)
        key = f"{prefix}\x00{value}\x00{int(numeric)}"
        token = self._forward.get(key)
        if token is None:
            number = self._next.get(prefix, 1)
            self._next[prefix] = number + 1
            token = f"[{prefix}_{self._scope}_{number:04d}]"
            self._forward[key] = token
            self._reverse[token] = {"v": value, "n": numeric}
        return token

    def lookup(self, token: str) -> dict | None:
        """정식 표기 토큰의 원래 값. 없으면 None."""
        if token in self._reverse:
            return self._reverse[token]
        return self._legacy.get(token) if self._allow_legacy else None

    # ── 저장 ──
    def to_bytes(self) -> bytes:
        payload = {
            "version": self.VERSION,
            "scope": self._scope,
            "forward": self._forward,
            "reverse": self._reverse,
            "next": self._next,
            "legacy": self._legacy,
        }
        return json.dumps(payload, ensure_ascii=False).encode("utf-8")

    @classmethod
    def from_bytes(cls, raw: bytes, *, allow_legacy: bool = False) -> TokenMap:
        payload = json.loads(raw.decode("utf-8"))
        version = payload.get("version")
        if version not in (1, cls.VERSION):
            raise ValueError(f"지원하지 않는 매핑표 버전: {version}")
        tm = cls()
        tm._allow_legacy = allow_legacy
        if version == 1:
            # 예전 토큰은 따로 보관한다. 첫 가명 처리에서 새 항목을 추가하면
            # 호출부의 변경 검사에 걸려 방금 생성한 식별자도 같이 저장된다.
            tm._legacy = payload["reverse"]
            tm._needs_upgrade = True
        else:
            scope = payload["scope"]
            if not isinstance(scope, str) or re.fullmatch(_SCOPE, scope) is None:
                raise ValueError("매핑표 식별자가 올바르지 않음")
            tm._scope = scope
            tm._forward, tm._reverse, tm._next = payload["forward"], payload["reverse"], payload["next"]
            tm._legacy = payload["legacy"]
        return tm

    def save(self, path: Path | None = None, *, recovering: bool = False) -> Path:
        """매핑표를 저장한다. 원본 파일이 없는 순간이 생기지 않도록 복사본을 남긴 뒤 바꿔 끼운다."""
        path = path or default_map_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = _dpapi(self.to_bytes(), protect=True)
        latest, previous, older = backup_paths(path)
        if not recovering and path.exists():
            if previous.is_file():
                _copy_generation(previous, older)
            _copy_generation(path, previous)
        # Keep a current encrypted copy, even when this is the first save.
        _write_atomic(latest, blob)
        _write_atomic(path, blob)
        self._needs_upgrade = False
        return path

    @classmethod
    def load(cls, path: Path | None = None, *, allow_legacy: bool = False) -> TokenMap:
        path = path or default_map_path()
        # Windows에서는 다른 작업이 파일을 바꿔 끼우는 찰나에 읽기가 거부될 수 있어 잠깐 다시 시도한다
        for attempt in range(20):
            if not path.exists():
                if any(p.exists() for p in backup_paths(path)):
                    raise OSError("매핑표가 없습니다. PII Guard에서 매핑표 복구를 실행하세요.")
                return cls()
            try:
                raw = path.read_bytes()
                break
            except PermissionError:
                if attempt == 19:
                    raise
                time.sleep(0.05)
        return cls.from_bytes(_dpapi(raw, protect=False), allow_legacy=allow_legacy)


def backup_paths(path: Path) -> tuple[Path, ...]:
    return tuple(path.with_name(path.name + suffix) for suffix in (".latest", ".bak", ".bak2"))


def _copy_generation(source: Path, target: Path) -> None:
    stamp = source.stat().st_mtime_ns
    _write_atomic(target, source.read_bytes())
    os.utime(target, ns=(stamp, stamp))


def _write_atomic(path: Path, blob: bytes) -> None:
    # All copies are already protected. Never stage plaintext, even on a failed write.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".mapping-", delete=False) as handle:
        tmp = Path(handle.name)
        try:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        except Exception:
            handle.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        for attempt in range(20):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 19:
                    raise
                time.sleep(0.05)
    finally:
        tmp.unlink(missing_ok=True)


def default_map_path() -> Path:
    return home_dir() / "tokenmap.bin"


@contextmanager
def map_lock(path: Path | None = None, *, timeout: float = 60.0):
    """매핑표를 읽고-바꾸고-저장하는 동안 다른 작업이 끼어들지 못하게 잠근다.

    두 작업이 동시에 같은 번호의 토큰을 서로 다른 값에 주면 한쪽은 영영 복원할 수 없다.
    """
    path = path or default_map_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(path.suffix + ".lock")
    with open(lock_path, "a+b") as fh:
        if sys.platform != "win32":  # 매핑표 자체가 Windows 전용이라 잠금도 Windows만 지원
            yield
            return
        import msvcrt

        deadline = time.monotonic() + timeout
        while True:
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise TimeoutError("매핑표를 다른 작업이 쓰고 있음. 잠시 후 다시 실행") from None
                time.sleep(0.1)
        try:
            yield
        finally:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)


def canonical(match) -> str:
    """TOKEN_RE 일치 결과를 정식 표기로 바꾼다."""
    prefix = match.group(1) or match.group(3)
    suffix = match.group(2) or match.group(4)
    return f"[{prefix}_{''.join(suffix.split())}]"


# ── Windows DPAPI ─────────────────────────────────────────────────────
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, *, protect: bool) -> bytes:
    if sys.platform != "win32":
        raise OSError("매핑표 암호화는 Windows에서만 지원한다")
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data, len(data))
    blob_in = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    if protect:
        ok = crypt32.CryptProtectData(
            ctypes.byref(blob_in), "pii-guard", None, None, None, 0, ctypes.byref(blob_out)
        )
    else:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
        )
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))
