"""가림 사본에 사용하는 본문 크기와 문자 검사."""
from __future__ import annotations

import re

from pii_guard.hooks import Blocked

MAX_CHARS = 1_000_000
_INVALID = re.compile(r"[\0-\x08\x0b\x0e-\x1f\uFFFD]")


def _check_size(text: str) -> None:
    if len(text) > MAX_CHARS:
        raise Blocked("문서가 깁니다. 필요한 쪽이나 표를 나눠서 다시 선택하세요.")
    if _INVALID.search(text):
        raise Blocked("읽을 수 없는 문자가 있습니다. 텍스트로 다시 저장해 주세요.")
