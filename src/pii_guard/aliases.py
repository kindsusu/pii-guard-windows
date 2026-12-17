"""문서 배치 안에서만 쓰는 짧은 비교용 표식. 원문이나 복원 키는 사본에 넣지 않는다."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import hmac
import re
import secrets
import string
import time
import unicodedata

_TYPES = {
    "PERSON": "P", "KR_PHONE": "T", "KR_CAR_PLATE": "V", "KR_VIN": "F",
    "EMP_ID": "E", "EMAIL_ADDRESS": "M", "KR_CORP": "C",
}
_ALPHABET = string.ascii_uppercase
_current = ContextVar("document_aliases", default=None)


def identity(entity: str, value: str) -> str:
    """동일성을 확실히 판단할 수 있는 표기 차이만 통일한다."""
    value = unicodedata.normalize("NFC", value.strip())
    if entity == "KR_PHONE":
        compact = re.sub(r"[\s().-]", "", value)
        if re.fullmatch(r"(?:\+82|0)?1[016789][0-9]{7,8}", compact):
            return "0" + compact.removeprefix("+82").removeprefix("0")
        if re.fullmatch(r"0[0-9]{8,10}", compact):
            return compact
    if entity in {"KR_CAR_PLATE", "KR_VIN"}:
        return re.sub(r"[\s-]", "", value).upper()
    return value


def _letters(n: int, width: int) -> str:
    result = ""
    while n or len(result) < width:
        n, digit = divmod(n, len(_ALPHABET))
        result = _ALPHABET[digit] + result
    return result


class LayoutAliases:
    """기존 XML 필드 및 한글 레코드 길이를 유지하고, 비밀값은 항상 단순 삭제한다."""

    def __init__(self):
        self._key = secrets.token_bytes(32)
        self._known: dict[bytes, str] = {}
        self._next: dict[tuple[str, int], int] = {}

    def label(self, entity: str, value: str) -> str | None:
        prefix = _TYPES.get(entity)
        if not prefix or len(value.strip()) < 2:
            return None
        canonical = identity(entity, value)
        if not canonical:
            return None
        digest = hmac.digest(self._key, (entity + "\0" + canonical).encode("utf-8"), hashlib.sha256)
        if digest in self._known:
            code = self._known[digest]
            return code if len(code) <= len(value) else None
        width = 1 if len(canonical) == 2 else 2
        counter = (prefix, width)
        index = self._next.get(counter, 0)
        while True:
            code = prefix + _letters(index, width)
            if len(code) > len(value) or width == 1 and index >= 26:
                return None
            index += 1
            if code.casefold() != canonical.casefold():
                break
        self._next[counter] = index
        self._known[digest] = code
        return code

    def cover(self, entity: str, value: str) -> str:
        label = self.label(entity, value)
        if label:
            return label + "*" * (len(value) - len(label))
        return "".join(ch if ch.isspace() or ch == "-" else "■" if ord(ch) > 127 else "*" for ch in value)


def current_aliases() -> LayoutAliases:
    return _current.get() or LayoutAliases()


@contextmanager
def document_batch(aliases: LayoutAliases):
    token = _current.set(aliases)
    try:
        yield
    finally:
        _current.reset(token)


class AliasBatches:
    """같이 선택한 첨부에만 짧은 표식을 공유한다. 저장하는 키는 매번 다른 키로 만든 HMAC이다."""

    def __init__(self):
        self._active = {}

    def select(self, request: dict) -> LayoutAliases:
        key = request.get("aliasBatch")
        if not isinstance(key, str) or not re.fullmatch("[a-f0-9]{32}", key):
            return LayoutAliases()
        now = time.monotonic()
        self._active = {k: v for k, v in self._active.items() if v[0] > now}
        scope = (request.get("site"), key)
        if scope not in self._active:
            if len(self._active) >= 4:
                self._active.pop(next(iter(self._active)))
            self._active[scope] = (now + 600, LayoutAliases())
        return self._active[scope][1]
