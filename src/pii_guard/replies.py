"""브라우저 답변을 검사하고 승인한 정식 토큰만 복원한다."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from html import unescape
import re
from unicodedata import normalize

from pii_guard.tokens import DEFAULT_PREFIX, PREFIX, TokenMap

MAX_REPLY_CHARS = 64_000
MAX_APPROVED_TOKENS = 2_048
MAX_TOKEN_CHARS = 64
_LABELS = "|".join(sorted(
    {label for entity, label in PREFIX.items() if entity != "SECRET"} | {DEFAULT_PREFIX},
    key=lambda label: (-len(label), label),
))
_SCOPED = re.compile(rf"(?<!\[)\[(?:{_LABELS})_[A-Z]{{12}}_[0-9]{{4,}}\](?!\])")
_TOKEN_MARKER = re.compile(
    rf"(?<!\w)(?:{_LABELS})\s*_"
    r"|\[\s*[^\W\d_]{1,24}\s*_\s*[A-Za-z]{6,24}\s*_\s*[0-9]+\s*\]"
)
_HIDDEN = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff]")
_EMAIL = re.compile(r"(?<![\w.%+/-])[\w.%+-]+@[\w-]+(?:\.[\w-]+)+", re.IGNORECASE)
_UNSAFE = re.compile(
    # 주소, HTML, Markdown 인라인 링크·링크 정의. 전송·렌더링 없이 문자만 검사한다.
    r"(?:(?<![\w+.-])[a-z][a-z0-9+.-]*://|(?<!\w)(?:https?|ftp|file|mailto|tel|javascript|data):|"
    r"(?<!\S)//[^/\s]|(?<![\w@.-])(?:www\.|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w@.-]))|"
    r"<[ \t]*(?:!?--|[!?/]?[ \t]*[a-z][\w:-]*(?=[ \t\r\n/>]))|"
    r"\[[^\[\]\r\n]*\]+\s*\(|(?m:^[ \t]{0,3}\[[^\]\r\n]*\]:))",
    re.IGNORECASE,
)


class ReplyBlocked(ValueError):
    """브라우저에 돌려줄 고정 안내만 담는다."""


@dataclass(frozen=True)
class ReplyInspection:
    counts: Counter
    unsafe: bool
    tokens: int
    unknown: int

    def response(self, *, strict: bool) -> dict:
        return {"ok": True, "total": sum(self.counts.values()), "counts": dict(self.counts),
                "unsafe": self.unsafe, "tokens": self.tokens, "unknown": self.unknown, "strict": strict}


def _has_unsafe_markup(text: str) -> bool:
    comparable = _HIDDEN.sub("", normalize("NFKC", unescape(text)))
    return bool(_UNSAFE.search(_EMAIL.sub(" ", comparable)))


def _valid_reply(text: object) -> str:
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_REPLY_CHARS or not text.strip() or _INVALID.search(text):
        raise ReplyBlocked("답변을 검사할 수 없습니다. 1~64,000자의 일반 텍스트를 선택하세요.")
    return text


def _inspect(text: str, guard, mapping: TokenMap | None) -> ReplyInspection:
    matches = list(_SCOPED.finditer(text))
    # 정식 토큰을 지운 뒤 표기 변형·이전 형식 등 나머지 토큰 표지를 센다.
    remainder = normalize("NFKC", _HIDDEN.sub("", _SCOPED.sub(" ", text)))
    irregular = sum(1 for _ in _TOKEN_MARKER.finditer(remainder))
    if matches and mapping is None:
        mapping = TokenMap.load()
    unknown = sum(1 for match in matches if mapping is None or not mapping.lookup(match[0]))
    return ReplyInspection(guard.find(text), _has_unsafe_markup(text), len(matches) + irregular, unknown + irregular)


def inspect_reply(text: object, guard, *, strict: bool) -> dict:
    return _inspect(_valid_reply(text), guard, None).response(strict=strict)


def _approved_tokens(value: object) -> frozenset[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_APPROVED_TOKENS:
        raise ReplyBlocked("이 탭에서 승인한 토큰 목록을 확인할 수 없습니다.")
    if any(not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS or not _SCOPED.fullmatch(token)
           for token in value):
        raise ReplyBlocked("이 탭에서 승인한 토큰 목록을 확인할 수 없습니다.")
    return frozenset(value)


def restore_reply(text: object, guard, *, purpose: object, approved_tokens: object, strict: bool) -> dict:
    text = _valid_reply(text)
    if purpose not in ("view", "copy"):
        raise ReplyBlocked("복원할 때 실명 보기 또는 복사를 선택하세요.")
    if strict and purpose == "copy":
        raise ReplyBlocked("엄격 보호에서는 브라우저의 실명 복사를 사용할 수 없습니다.")
    approved = _approved_tokens(approved_tokens)
    mapping = TokenMap.load()
    inspection = _inspect(text, guard, mapping)
    if inspection.unsafe or inspection.counts:
        raise ReplyBlocked("보호할 원문이나 링크·마크업이 포함된 답변은 브라우저에서 복원할 수 없습니다.")
    if inspection.tokens == 0 or inspection.unknown:
        raise ReplyBlocked("이 매핑표로 확인할 수 없는 토큰이 있거나 정식 토큰을 찾지 못했습니다.")

    matches = list(_SCOPED.finditer(text))
    if any(match[0] not in approved for match in matches):
        raise ReplyBlocked("이 탭에서 승인하지 않은 토큰이 있어 복원하지 않았습니다.")
    values = [mapping.lookup(match[0])["v"] for match in matches]
    if any(not isinstance(value, str) or not value or _INVALID.search(value) for value in values):
        raise ReplyBlocked("매핑표에서 복원할 값을 확인할 수 없습니다.")
    if len(text) + sum(len(value) - len(match[0]) for value, match in zip(values, matches)) > MAX_REPLY_CHARS:
        raise ReplyBlocked("복원한 결과가 너무 깁니다. 나눠서 선택하세요.")

    values_iter = iter(values)
    restored = _SCOPED.sub(lambda _match: next(values_iter), text)
    # 답변이 안전해도 원래 값 또는 값과 답변의 조합으로 링크·인증정보가 만들어질 수 있다.
    if _has_unsafe_markup(restored) or guard.find(restored).get(PREFIX["SECRET"]):
        raise ReplyBlocked("복원 결과에 링크·마크업 또는 인증정보가 포함되어 있어 중단했습니다.")
    return {"ok": True, "text": restored, "restored": len(matches), "unknown": 0, "strict": strict}
