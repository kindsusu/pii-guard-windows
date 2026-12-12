"""처리 기록. 언제·어디서·무엇을 가명 처리하거나 막았는지 남긴다. 원래 값은 남기지 않는다.

    %USERPROFILE%\\pii-guard\\activity\\2026-12.jsonl   ← 한 줄에 한 건 (매핑표 폴더 안이라 Claude가 읽을 수 없음)

남기는 것: 시각, 사용처(Claude Code·웹·명령), 동작, 결과, 유형별 건수, 가명 처리된 파일 이름, 차단 사유.
남기지 않는 것: 원래 값, 입력한 글·파일 내용. 파일 이름과 사유는 이미 토큰으로 바꾼 것만 넘긴다.
기록을 못 써도 보호 동작은 멈추지 않는다. 끄려면 환경변수 PII_GUARD_AUDIT=0.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterable

FIELDS = ("time", "surface", "action", "result", "counts", "target", "reason")


def log_dir() -> Path:
    from pii_guard.tokens import home_dir

    return home_dir() / "activity"


def enabled() -> bool:
    return os.environ.get("PII_GUARD_AUDIT", "1").strip().lower() not in {"0", "false", "off", "no"}


def entry(action: str, result: str, *, counts: Counter | dict | None = None,
          target: str | None = None, reason: str | None = None) -> dict:
    item: dict = {"action": action, "result": result}
    if counts:
        item["counts"] = {str(k): int(v) for k, v in dict(counts).items() if v}
    if target:
        item["target"] = str(target)[:200]
    if reason:
        item["reason"] = str(reason)[:300]
    return item


def write(surface: str, items: Iterable[dict]) -> None:
    """기록을 덧붙인다. 실패해도 조용히 넘어간다(보호 동작이 우선)."""
    items = list(items)
    if not items or not enabled():
        return
    try:
        now = datetime.now()
        folder = log_dir()
        folder.mkdir(parents=True, exist_ok=True)
        lines = "".join(
            json.dumps({"time": now.isoformat(timespec="seconds"), "surface": surface, **item}, ensure_ascii=False) + "\n"
            for item in items
        )
        with open(folder / f"{now:%Y-%m}.jsonl", "a", encoding="utf-8") as f:
            f.write(lines)
    except Exception:  # noqa: BLE001
        pass


def record(surface: str, action: str, result: str, **kwargs) -> None:
    write(surface, [entry(action, result, **kwargs)])


def read(month: str | None = None) -> list[dict]:
    """기록을 읽는다. month='2026-12'처럼 주면 그 달만, 없으면 전부."""
    folder = log_dir()
    files = [folder / f"{month}.jsonl"] if month else sorted(folder.glob("*.jsonl"))
    out: list[dict] = []
    for path in files:
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out
