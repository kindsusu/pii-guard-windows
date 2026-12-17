"""Create HWP 5 copies by replacing text in document records at its original offsets."""

from __future__ import annotations

import base64
from collections import Counter
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time
import zlib

from pii_guard import documents, files, ocr
from pii_guard.aliases import current_aliases
from pii_guard.detector import Span, detect
from pii_guard.hooks import Blocked, MAX_SCAN_BYTES
from pii_guard.masking import merge_spans
from pii_guard.recognizers import CONFIDENTIAL, SECRET
from pii_guard.tokens import PREFIX, TokenMap

_MAX_EXPANDED = 24 * 1024 * 1024
_HWP_ERROR = "한글 문서 구조를 확인할 수 없습니다. 잠금·수정 이력·삽입 개체가 없는 한글 문서를 선택하세요."
_SECRET_ERROR = "한글 문서에 인증정보 또는 기밀 정보가 있습니다. 해당 부분을 제거해 주세요."
_DROP = frozenset(("prvtext", "prvimage", "\x05hwpsummaryinformation", "rhwplinesegtags"))
_DOCINFO_TAGS = frozenset(range(16, 27)) | {30, 31, 32}
_BODY_TAGS = (frozenset(range(66, 70)) | {71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83,
                                                  85, 86})
_CONTROLS = frozenset(("secd", "cold", "tbl ", "head", "foot", "fn  ", "en  ", "gso ",
                       "pgnp", "nwno", "atno", "pgct", "pghd"))
_EXTENDED = frozenset((1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23))
_BIN = re.compile(r"BinData/BIN([\da-f]{4,8})\.(png|jpe?g|bmp|gif|tiff?)", re.I)
_VISIBLE = re.compile(r"[가-힣A-Za-z0-9][가-힣A-Za-z0-9 @+./_:\-]{2,}")


def _tool(operation: str, data: bytes, deadline: float) -> bytes:
    standard = ocr._local_command()
    if standard is None:
        raise Blocked("PC에서 한글 첨부 도구를 찾지 못했습니다. 프로그램 설치 상태를 확인하세요.")
    node, worker = standard
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"NODE_OPTIONS", "NODE_PATH"}}
    result = subprocess.run(
        [node, str(Path(worker).with_name("hwp_copy.cjs")), operation], capture_output=True,
        input=data, timeout=min(25, max(.1, deadline-time.monotonic())), env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode or not 0 < len(result.stdout) <= 8 * 1024 * 1024:
        raise Blocked(_HWP_ERROR)
    return result.stdout


def _read(raw, deadline):
    return {name: base64.b64decode(encoded, validate=True)
            for name, encoded in json.loads(_tool("read", raw, deadline))}


def _expand(data, compressed, remaining):
    if not compressed:
        out = data
    else:
        decoder = zlib.decompressobj(-15)
        out = decoder.decompress(data, remaining + 1)
        if not decoder.eof or decoder.unconsumed_tail:
            raise Blocked(_HWP_ERROR)
        if decoder.unused_data and decoder.unused_data != struct.pack("<II", zlib.crc32(out), len(out)):
            raise Blocked(_HWP_ERROR)
    if len(out) > remaining:
        raise Blocked("한글 문서를 압축 해제한 크기가 너무 큽니다. 필요한 부분만 나눠 주세요.")
    return out


def _pack(data, original, compressed):
    if not compressed:
        return data
    decoder = zlib.decompressobj(-15)
    decoder.decompress(original, _MAX_EXPANDED + 1)
    new = zlib.compress(data, 6, wbits=-15)
    if decoder.unused_data:
        new += struct.pack("<II", zlib.crc32(data), len(data))
    return new


def _records(data, allowed):
    offset = 0
    while offset < len(data):
        word, = struct.unpack_from("<I", data, offset)
        tag, size = word & 1023, word >> 20
        offset += 4
        if size == 4095:
            size, = struct.unpack_from("<I", data, offset)
            offset += 4
        if tag not in allowed or offset + size > len(data):
            raise Blocked(_HWP_ERROR)
        yield tag, offset, offset + size
        offset += size


def _paragraph(record):
    """Map Unicode indexes to the original UTF-16 code units, including surrogate pairs."""
    text = []
    positions = []
    offset = 0
    while offset < len(record):
        start = offset
        code, = struct.unpack_from("<H", record, offset)
        offset += 2
        if code in _EXTENDED:
            ending, = struct.unpack_from("<H", record, start + 14)
            if ending != code:
                raise Blocked(_HWP_ERROR)
            if code in {3, 4, 5, 6, 7, 8, 19, 20}:
                raise Blocked(_HWP_ERROR)
            offset = start + 16
            char = " " if code == 9 else ""
        elif code < 32:
            char = {10: "\n", 13: "\n", 24: "-", 30: " ", 31: " "}.get(code, "")
        else:
            if 0xD800 <= code <= 0xDBFF:
                offset += 2
            char = record[start:offset].decode("utf-16-le")
        if char:
            text.append(char)
            positions.append((start, offset) if code >= 32 else ())
    return "".join(text), positions


class _Terms(TokenMap):
    def __init__(self):
        super().__init__()
        self.values = {}

    def token_for(self, entity, value, *, numeric=False):
        compact = "".join(value.split())
        if compact:
            self.values[compact] = entity
        return super().token_for(entity, value, numeric=numeric)


def _render_text(raw, deadline):
    if deadline <= time.monotonic():
        raise Blocked(_HWP_ERROR)
    with tempfile.TemporaryDirectory(prefix="pii-guard-hwp-") as folder:
        loc = Path(folder) / "document.hwp"
        loc.write_bytes(raw)
        return documents.hwp_layout_text(loc)


def _scan_auxiliary(guard, record, strict):
    # Record fields may hold font/style names and shape descriptions.
    # Refuse sensitive auxiliary data whose byte positions are unavailable.
    for alignment in (0, 1):
        probe = record[alignment:alignment+(len(record)-alignment)//2*2].decode("utf-16-le", "replace")
        for match in _VISIBLE.finditer(probe):
            hits = guard.find(match[0])
            if hits:
                if strict and (hits["인증정보"] or hits["기밀"]):
                    raise Blocked(_SECRET_ERROR)
                raise Blocked("한글 문서의 설정이나 개체 설명에 보호 항목이 있습니다. 해당 부분을 확인하세요.")


def _redact_paragraph(guard, body, lo, hi, terms, missing, counts, strict, aliases):
    text, positions = _paragraph(body[lo:hi])
    if not text.strip():
        return
    hits = detect(guard.analyzer, text)
    indices = [i for i, ch in enumerate(text) if not ch.isspace()]
    compact = "".join(text[i] for i in indices)
    for value, entity in terms.items():
        for match in re.finditer(re.escape(value), compact):
            missing.discard(value)
            hits.append(Span(indices[match.start()], indices[match.end()-1]+1, entity, 1.0))
    if strict and any(hit.entity in {SECRET, CONFIDENTIAL} for hit in hits):
        raise Blocked(_SECRET_ERROR)
    for span in merge_spans(hits):
        counts[PREFIX.get(span.entity, "정보")] += 1
        value = text[span.start:span.end]
        offsets = positions[span.start:span.end]
        if all(bounds and bounds[1]-bounds[0] == 2 for bounds in offsets):
            replacement = aliases.cover(span.entity, value)
        else:
            # Preserve control codes and UTF-16 record lengths when the layout cannot hold the alias.
            replacement = "".join("*" if char.isascii() else "■" for char in value)
        for char, bounds in zip(replacement, offsets):
            if bounds:
                start, end = bounds
                body[lo+start:lo+end] = char.encode("utf-16-le") * ((end-start)//2)


def _mask(raw, guard, deadline):
    streams = _read(raw, deadline)
    header = streams["FileHeader"]
    if (len(header) != 256 or not header.startswith(b"HWP Document File\0") or header[35] != 5
            or int.from_bytes(header[36:40], "little") & ~1
            or any(header[40:])):
        raise Blocked(_HWP_ERROR)
    compressed = bool(header[36] & 1)
    sections = sorted((p for p in streams if p.startswith("BodyText/Section")),
                      key=lambda name: int(name.split("Section")[1]))
    if not sections or len(sections) > 100 or sections != [f"BodyText/Section{i}" for i in range(len(sections))]:
        raise Blocked(_HWP_ERROR)
    strict = guard.config.get("strict_protection", False)
    terms = _Terms()
    aliases = current_aliases()
    before = _render_text(raw, deadline)
    if len(before) > 1_000_000:
        raise Blocked("한글 문서가 너무 큽니다. 필요한 부분만 나눠 주세요.")
    report = files.FileReport("HWP")
    files.mask_markdown(before, files._Masker(guard.analyzer, terms, report))
    if len(terms.values) > 1000:
        raise Blocked("한글 문서가 너무 큽니다. 필요한 부분만 나눠 주세요.")
    if strict and any(kind in {SECRET, CONFIDENTIAL} for kind in terms.values.values()):
        raise Blocked(_SECRET_ERROR)
    missing = set(terms.values)
    counts = Counter()
    out = {"FileHeader": header}
    left = _MAX_EXPANDED
    doc_info = _expand(streams["DocInfo"], compressed, left)
    left -= len(doc_info)
    images = {}
    for tag, lo, hi in _records(doc_info, _DOCINFO_TAGS):
        rec = doc_info[lo:hi]
        if tag == 18:
            flags, storage, size = struct.unpack_from("<HHH", rec)
            ext = rec[6:].decode("utf-16-le")
            if (flags & 15 != 1 or len(ext) != size or storage in images
                    or (flags >> 4 & 3) == 3):
                raise Blocked(_HWP_ERROR)
            mode = flags >> 4 & 3
            images[storage] = ext.lower(), mode == 1 or mode == 0 and compressed
        elif tag == 32 and any(rec):
            raise Blocked(_HWP_ERROR)
        elif tag in {19, 23, 24, 26}:
            _scan_auxiliary(guard, rec, strict)
    out["DocInfo"] = _pack(doc_info, streams["DocInfo"], compressed)
    for name in sections:
        if time.monotonic() >= deadline:
            raise Blocked(_HWP_ERROR)
        original = streams[name]
        content = bytearray(_expand(original, compressed, left))
        left -= len(content)
        for tag, lo, hi in _records(content, _BODY_TAGS):
            if tag == 67:
                _redact_paragraph(guard, content, lo, hi, terms.values, missing, counts, strict, aliases)
            else:
                if tag == 71 and content[lo:lo+4][::-1].decode("ascii") not in _CONTROLS:
                    raise Blocked(_HWP_ERROR)
                if tag in {71, 72, 76, 85, 86}:
                    _scan_auxiliary(guard, content[lo:hi], strict)
        out[name] = _pack(content, original, compressed)
    review = False
    for name, data in streams.items():
        if name in out or name.lower() in _DROP:
            continue
        match = _BIN.fullmatch(name)
        if not match:
            raise Blocked(_HWP_ERROR)
        ext = match[2].lower()
        expected, zipped = images.pop(int(match[1], 16))
        if ext != expected:
            raise Blocked(_HWP_ERROR)
        from pii_guard.office_copy import mask_image
        binary = _expand(data, zipped, left)
        left -= len(binary)
        masked = mask_image(binary, "." + ext, guard, counts, deadline)
        out[name] = _pack(masked, data, zipped)
        review = True
    if images or missing:
        raise Blocked("한글 문서에서 보호할 글자의 위치 또는 삽입 그림을 확인하지 못했습니다.")
    payload = json.dumps([(p, base64.b64encode(data).decode("ascii")) for p, data in out.items()]).encode()
    copy = _tool("write", payload, deadline)
    if len(copy) > MAX_SCAN_BYTES or _read(copy, deadline) != out:
        raise Blocked(_HWP_ERROR)
    preview = _render_text(copy, deadline)
    preview = re.sub(r"(?:\\\*)+|■+", "[가림]", preview)
    if guard.find(preview) or any(term in "".join(preview.split()) for term in terms.values):
        raise Blocked("마스킹한 한글 문서의 재검사에 실패했습니다. 해당 부분을 확인하세요.")
    return copy, preview, counts, review


def mask_hwp(raw: bytes, guard, deadline: float) -> tuple[bytes, str, Counter, bool]:
    if not 0 < len(raw) <= MAX_SCAN_BYTES:
        raise Blocked("한글 문서는 파일당 5MB 이하로 선택하세요.")
    try:
        return _mask(raw, guard, deadline)
    except Blocked:
        raise
    except (ValueError, OSError, KeyError, struct.error, subprocess.SubprocessError, RuntimeError, zlib.error):
        raise Blocked(_HWP_ERROR) from None
