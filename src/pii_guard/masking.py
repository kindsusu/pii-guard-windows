"""본문 변환(가명화)과 복원."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field

from presidio_analyzer import AnalyzerEngine

from pii_guard.detector import Span, detect
from pii_guard.recognizers import SECRET
from pii_guard.tokens import PREFIX, TOKEN_RE, TokenMap, canonical


@dataclass
class MaskStats:
    """변환 결과 집계. 원래 값은 담지 않는다."""

    replaced: Counter = field(default_factory=Counter)  # 유형 -> 건수
    review: list[str] = field(default_factory=list)  # 사람이 확인할 항목(토큰과 위치만)

    def add(self, other: MaskStats) -> None:
        self.replaced.update(other.replaced)
        self.review.extend(other.review)

    @property
    def total(self) -> int:
        return sum(self.replaced.values())


def merge_spans(spans: list[Span]) -> list[Span]:
    """겹친 구간을 합친다. 인증정보 우선이며 다른 유형끼리는 점수가 높은 쪽을 따른다."""
    merged: list[Span] = []
    for span in sorted(spans, key=lambda s: (s.start, -s.end)):
        if merged and span.start < merged[-1].end:
            last = merged[-1]
            best = max(last, span, key=lambda s: (s.entity == SECRET, s.score, s.end - s.start))
            merged[-1] = Span(last.start, max(last.end, span.end), best.entity, best.score)
        else:
            merged.append(span)
    return merged


def text_chunks(text: str, max_chars: int = 4000) -> list[tuple[int, str]]:
    """본문을 빈 줄 기준 문단으로 나눈다. (시작 줄 번호, 문단) 목록.

    한 줄씩 보면 "고객:\\n박서준"이나 줄바꿈된 주소처럼 줄을 걸친 값을 놓친다.
    문단이 너무 길면 줄 경계에서 자른다. 이어 붙이면 원문과 같다.
    """
    chunks: list[tuple[int, str]] = []
    buf: list[str] = []
    start = size = 0
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        if not buf:
            start = number
        buf.append(line)
        size += len(line)
        if not line.strip() or size >= max_chars:
            chunks.append((start, "".join(buf)))
            buf, size = [], 0
    if buf:
        chunks.append((start, "".join(buf)))
    return chunks


_JSON_SCALAR = re.compile(r"(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)")


def _is_json_scalar(text: str, start: int, end: int, value: str) -> bool:
    """JSON에서 따옴표 없는 스칼라가 토큰으로 바뀌어도 문법을 유지한다."""
    if not _JSON_SCALAR.fullmatch(value):
        return False
    left = start - 1
    while left >= 0 and text[left].isspace():
        left -= 1
    if left < 0 or text[left] != ":":
        return False
    left -= 1
    while left >= 0 and text[left].isspace():
        left -= 1
    right = end
    while right < len(text) and text[right].isspace():
        right += 1
    return left >= 0 and text[left] == '"' and (right == len(text) or text[right] in ",}]")


def mask_text(
    analyzer: AnalyzerEngine, text: str, tokens: TokenMap, *, where: str = ""
) -> tuple[str, MaskStats]:
    """본문의 개인정보를 토큰으로 바꾼다."""
    stats = MaskStats()
    if not text:
        return text, stats
    out, pos = [], 0
    for span in merge_spans(detect(analyzer, text)):
        value = text[span.start : span.end]
        token = tokens.token_for(span.entity, value)
        if span.entity == SECRET and _is_json_scalar(text, span.start, span.end, value):
            token = json.dumps(token, ensure_ascii=False)
        out += [text[pos : span.start], token]
        pos = span.end
        stats.replaced[PREFIX.get(span.entity, "정보")] += 1
        if span.entity == "PERSON" and len(value) == 2:
            stats.review.append(f"{token} {where}: 두 글자 이름으로 판단함. 일반 단어였는지 확인")
    out.append(text[pos:])
    return "".join(out), stats


@dataclass
class RestoreStats:
    restored: int = 0
    unknown: list[str] = field(default_factory=list)  # 매핑표에 없는 토큰


def restore_text(text: str, tokens: TokenMap, stats: RestoreStats | None = None) -> str:
    """토큰을 원래 값으로 되돌린다. 매핑표에 없는 토큰은 그대로 두고 기록한다."""
    stats = stats if stats is not None else RestoreStats()

    def replace(match) -> str:
        entry = tokens.lookup(canonical(match))
        if entry is None:
            stats.unknown.append(match.group(0))
            return match.group(0)
        stats.restored += 1
        return entry["v"]

    return TOKEN_RE.sub(replace, text) if text else text


def single_token_entry(text: str, tokens: TokenMap) -> dict | None:
    """칸 전체가 토큰 하나일 때 그 매핑 항목. 숫자 칸을 숫자로 되돌릴 때 쓴다."""
    match = TOKEN_RE.fullmatch(text.strip()) if isinstance(text, str) else None
    return tokens.lookup(canonical(match)) if match else None
