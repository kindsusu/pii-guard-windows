"""월별 감사 기록의 SHA-256 연결과 마지막 상태를 검사한다.

체크포인트는 같은 PC의 별도 파일이다. 기록과 체크포인트를 함께 삭제하거나
모두 다시 작성할 수 있는 사람의 변경을 이 방식으로 증명할 수는 없다.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Iterable


MONTH = re.compile(r"(?!0000)[0-9]{4}-(?:0[1-9]|1[0-2])")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_METADATA = "_integrity"
_REQUIRED = {"time", "surface", "action", "result"}
_CHECKPOINT_SUFFIX = ".checkpoint.json"
_LOCK_SECONDS = 2.0


@dataclass(frozen=True)
class Verification:
    checked: int = 0
    legacy: int = 0
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class _State:
    size: int
    digest: str


def validate_month(month: str) -> None:
    if not isinstance(month, str) or not MONTH.fullmatch(month):
        raise ValueError("월은 YYYY-MM 형식으로 입력하세요.")


def months(folder: Path) -> list[str]:
    try:
        entries = list(folder.iterdir())
    except FileNotFoundError:
        return []
    labels = set()
    for path in entries:
        for suffix in (".jsonl", _CHECKPOINT_SUFFIX):
            if path.name.endswith(suffix):
                month = path.name.removesuffix(suffix)
                if MONTH.fullmatch(month):
                    labels.add(month)
    return sorted(labels)


def _parse(raw: bytes) -> dict:
    def unique(pairs: list[tuple[str, object]]) -> dict:
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError
        return obj

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError
    return value


def _row(raw: bytes) -> dict:
    value = _parse(raw)
    if not _REQUIRED.issubset(value):
        raise ValueError
    if any(not isinstance(value[key], str) for key in _REQUIRED):
        raise ValueError
    if any(not isinstance(value.get(key, ""), str) for key in ("target", "reason")):
        raise ValueError
    counts = value.get("counts", {})
    if not isinstance(counts, dict) or any(type(count) is not int or count < 0 for count in counts.values()):
        raise ValueError
    return value


def display_row(raw: bytes) -> dict:
    value = _row(raw)
    value.pop(_METADATA, None)
    return value


def _checkpoint(path: Path) -> _State | None:
    try:
        with path.open("rb") as stream:
            raw = stream.read(1025)
    except FileNotFoundError:
        return None
    try:
        if len(raw) > 1024:
            raise ValueError
        value = _parse(raw)
        if set(value) != {"version", "size", "digest"} or type(value["version"]) is not int or value["version"] != 1:
            raise ValueError
        size, digest = value["size"], value["digest"]
        if type(size) is not int or size <= 0 or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError
    except (ValueError, RecursionError):
        raise _Invalid("체크포인트 형식이 잘못되었습니다.") from None
    return _State(size, digest)


def _save_checkpoint(path: Path, state: _State) -> None:
    # 같은 폴더에서 파일 이름을 바꿔 체크포인트가 절반만 기록되는 일을 막는다.
    stream = tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, prefix=f".{path.name}.", delete=False)
    pending = Path(stream.name)
    try:
        with stream:
            stream.write(_encode({"version": 1, "size": state.size, "digest": state.digest}))
            stream.flush()
            os.fsync(stream.fileno())
        pending.replace(path)
    except OSError:
        pending.unlink(missing_ok=True)
        raise


@contextmanager
def _month_lock(log: Path):
    # 로그와 체크포인트를 함께 읽고 쓸 때 동일한 파일 잠금을 사용한다.
    if os.name == "nt":
        from pii_guard.tokens import map_lock

        with map_lock(log, timeout=_LOCK_SECONDS):
            yield
        return

    import fcntl

    lock = log.with_suffix(".jsonl.lock")
    with lock.open("a+b") as stream:
        deadline = time.monotonic() + _LOCK_SECONDS
        while True:
            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError from None
                time.sleep(0.02)
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


class _Invalid(ValueError):
    """원문 값이나 파일 경로가 없는 오류."""


def _encode(row: dict) -> bytes:
    return (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def _initial(month: str) -> _State:
    return _State(0, sha256(b"pii-guard audit v1\0" + month.encode("ascii")).hexdigest())


def _advance(state: _State, raw: bytes) -> _State:
    digest = sha256(bytes.fromhex(state.digest) + raw).hexdigest()
    return _State(state.size + len(raw), digest)


def _scan(log: Path, checkpoint: Path, *, collect: bool = False) -> tuple[_State, Verification, list[dict]]:
    state = _initial(log.stem)
    legacy = checked = 0
    rows = []
    try:
        saved = _checkpoint(checkpoint)
        try:
            stream = log.open("rb")
        except FileNotFoundError:
            if saved is not None:
                raise _Invalid("체크포인트에 대응하는 기록 파일이 없습니다.") from None
            return state, Verification(), rows

        with stream:
            for line, raw in enumerate(stream, 1):
                try:
                    event = _row(raw)
                except (ValueError, RecursionError):
                    raise _Invalid(f"{line}행 기록 형식이 잘못되었습니다.") from None
                if not raw.endswith(b"\n"):
                    raise _Invalid(f"{line}행 기록이 잘렸습니다.")
                if _METADATA not in event:
                    if checked:
                        raise _Invalid(f"{line}행에 연결 정보가 없습니다.")
                    legacy += 1
                else:
                    if event.pop(_METADATA) != state.digest:
                        raise _Invalid(f"{line}행과 이전 기록이 연결되지 않습니다.")
                    checked += 1
                    if collect:
                        rows.append(event)
                state = _advance(state, raw)

        if saved is None and checked:
            raise _Invalid("체크포인트가 없습니다.")
        if saved is not None and (not checked or saved != state):
            raise _Invalid("마지막 기록이 체크포인트와 다릅니다.")
    except _Invalid as exc:
        return state, Verification(legacy=legacy, issues=(f"{log.stem} {exc}",)), []
    return state, Verification(checked, legacy), rows


def inspect(folder: Path, month: str, *, collect: bool = False) -> tuple[Verification, list[dict]]:
    validate_month(month)
    log = folder / f"{month}.jsonl"
    checkpoint = folder / f"{month}{_CHECKPOINT_SUFFIX}"
    try:
        # 읽기만 할 때 아직 기록 폴더가 없다면 만들지 않는다.
        folder.stat()
    except FileNotFoundError:
        return Verification(), []
    except OSError:
        return Verification(issues=(f"{month} 기록 폴더를 읽을 수 없습니다.",)), []
    try:
        with _month_lock(log):
            _, result, rows = _scan(log, checkpoint, collect=collect)
            return result, rows
    except OSError:
        return Verification(issues=(f"{month} 기록을 열거나 잠글 수 없습니다.",)), []


def append(folder: Path, month: str, events: Iterable[dict]) -> None:
    validate_month(month)
    log = folder / f"{month}.jsonl"
    checkpoint = folder / f"{month}{_CHECKPOINT_SUFFIX}"
    with _month_lock(log):
        state = _checkpoint(checkpoint)
        if state is None:
            state, result, _ = _scan(log, checkpoint)
            if result.issues:
                raise _Invalid(result.issues[0])
        elif log.stat().st_size != state.size:
            raise _Invalid("기록 길이가 체크포인트와 다릅니다.")

        before = state
        lines = []
        for event in events:
            raw = _encode({**event, _METADATA: state.digest})
            lines.append(raw)
            state = _advance(state, raw)
        if not lines:
            return

        with log.open("a+b") as stream:
            try:
                stream.writelines(lines)
                stream.flush()
                os.fsync(stream.fileno())
                _save_checkpoint(checkpoint, state)
            except OSError:
                # 체크포인트 교체 실패 시 이번에 추가한 기록만 되돌린다.
                stream.truncate(before.size)
                stream.flush()
                os.fsync(stream.fileno())
                raise
