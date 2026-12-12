"""큰 텍스트 파일을 인코딩과 줄바꿈을 유지하며 안전하게 처리한다."""

from __future__ import annotations

import codecs
from contextlib import contextmanager
from collections.abc import Callable, Iterable, Iterator
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from typing import BinaryIO

from pii_guard.masking import RestoreStats, restore_text
from pii_guard.tokens import TOKEN_RE, TokenMap

MIN_BYTES = 5 * 1024 * 1024
_BLOCK_BYTES = 64 * 1024
_BOMS = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)
_LINE_END = re.compile(r"\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")


def supported(path: Path) -> bool:
    return path.suffix.lower() in {".txt", ".log"} and path.stat().st_size >= MIN_BYTES


def _decode(reader: BinaryIO, encoding: str) -> Iterator[str]:
    decoder = codecs.getincrementaldecoder(encoding)()
    while data := reader.read(_BLOCK_BYTES):
        if text := decoder.decode(data):
            yield text
    if tail := decoder.decode(b"", final=True):
        yield tail


def _detect_encoding(reader: BinaryIO) -> tuple[str, bytes]:
    """식별 표식이 없으면 파일 끝까지 UTF-8을 검사한 뒤 필요하면 CP949를 확인한다."""
    header = reader.read(3)
    bom, initial = next(((bom, encoding) for bom, encoding in _BOMS if header.startswith(bom)), (b"", "utf-8"))
    candidates = (initial,) if bom else (initial, "cp949")
    for encoding in candidates:
        reader.seek(len(bom))
        try:
            for _ in _decode(reader, encoding):
                pass
        except UnicodeDecodeError:
            continue
        reader.seek(len(bom))
        return encoding, bom
    raise ValueError("텍스트 파일의 인코딩을 읽을 수 없습니다.")


def _lines(parts: Iterable[str]) -> Iterator[str]:
    """str.splitlines(keepends=True)와 같은 줄 경계를 블록을 넘어 이어 간다."""
    pending: list[str] = []
    trailing_cr = ""
    for part in parts:
        text = trailing_cr + part
        trailing_cr = "\r" if text.endswith("\r") else ""
        if trailing_cr:
            text = text[:-1]
        start = 0
        for line_end in _LINE_END.finditer(text):
            stop = line_end.end()
            pending.append(text[start:stop])
            yield "".join(pending)
            pending.clear()
            start = stop
        if start < len(text):
            pending.append(text[start:])
    if trailing_cr:
        pending.append(trailing_cr)
    if pending:
        yield "".join(pending)


def _chunks(parts: Iterable[str], max_chars: int = 4000) -> Iterator[tuple[int, str]]:
    """텍스트 가명 처리의 문단 단위와 줄 번호를 유지한다."""
    lines: list[str] = []
    start = size = 0
    for number, line in enumerate(_lines(parts), 1):
        if not lines:
            start = number
        lines.append(line)
        size += len(line)
        if not line.strip() or size >= max_chars:
            yield start, "".join(lines)
            lines.clear()
            size = 0
    if lines:
        yield start, "".join(lines)


def _restore(parts: Iterable[str], tokens: TokenMap, stats: RestoreStats) -> Iterator[str]:
    """블록 끝에 걸린 토큰과 다음 블록에서 쓰는 한 글자의 경계 문맥을 보관한다."""
    context = pending = ""
    for part in parts:
        text = context + pending + part
        begin = len(context)
        stop = len(text)
        for match in TOKEN_RE.finditer(text, pos=begin, partial=True):
            if match.partial or match.end() == stop:
                stop = match.start()
                break
            yield text[begin:match.start()]
            # 실제 앞뒤 문맥을 비교해 찾은 토큰만 넘긴다.
            yield restore_text(match.group(), tokens, stats)
            begin = match.end()
        yield text[begin:stop]
        context = text[stop - 1:stop] if stop else ""
        pending = text[stop:]
    if pending:
        # 앞 글자가 어절 경계인지 판정할 때만 쓰고 다시 출력하지 않는다.
        text = context + pending
        begin = len(context)
        for match in TOKEN_RE.finditer(text, pos=begin):
            yield text[begin:match.start()]
            yield restore_text(match.group(), tokens, stats)
            begin = match.end()
        yield text[begin:]


@contextmanager
def _atomic_output(dst: Path) -> Iterator[BinaryIO]:
    """입력과 출력이 모두 닫힌 뒤 최종 파일을 바꾼다."""
    temp = NamedTemporaryFile(mode="wb", prefix=".pii-guard-", suffix=".tmp", dir=dst.parent, delete=False)
    path = Path(temp.name)
    try:
        with temp:
            yield temp
        os.replace(path, dst)
    finally:
        path.unlink(missing_ok=True)


def _transform(src: Path, dst: Path, fn: Callable[[Iterable[str]], Iterable[str]]) -> None:
    with _atomic_output(dst) as writer, src.open("rb") as reader:
        encoding, bom = _detect_encoding(reader)
        writer.write(bom)
        try:
            for part in fn(_decode(reader, encoding)):
                if part:
                    writer.write(part.encode(encoding))
        except UnicodeError:
            raise ValueError("텍스트 파일의 인코딩을 처리하지 못했습니다.") from None


def mask_stream(src: Path, dst: Path, mask_chunk: Callable[[str, str], str]) -> None:
    _transform(src, dst, lambda parts: (mask_chunk(chunk, f"{number}행~") for number, chunk in _chunks(parts)))


def restore_stream(src: Path, dst: Path, tokens: TokenMap) -> RestoreStats:
    stats = RestoreStats()
    _transform(src, dst, lambda parts: _restore(parts, tokens, stats))
    return stats
