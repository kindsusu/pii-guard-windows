"""Build a new, editable document package locally. Never automate an Office application."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath
import posixpath
import re
import time
from urllib.parse import unquote
import zipfile

from lxml import etree as ET
from PIL import Image, ImageDraw, ImageOps

from pii_guard import files, pdf_copy
from pii_guard.aliases import LayoutAliases, current_aliases
from pii_guard.hooks import Blocked, MAX_SCAN_BYTES
from pii_guard.safe_document import _check_size
from pii_guard.tokens import PREFIX

OFFICE_MIME = {
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".hwpx": "application/hwp+zip",
    ".hwp": "application/x-hwp",
}
_MAIN = {".docx": "word/document.xml", ".pptx": "ppt/presentation.xml", ".xlsx": "xl/workbook.xml"}
_IMAGE = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".bmp": "BMP",
          ".tif": "TIFF", ".tiff": "TIFF", ".gif": "GIF"}
_INVALID = "문서 구조나 파일 형식을 확인할 수 없습니다. 원래 프로그램에서 새 파일로 저장하세요."
_UNSAFE = "암호·매크로·외부 연결 또는 검사할 수 없는 삽입 개체가 있습니다. 해당 항목을 제거한 사본을 선택하세요."
_LIMIT = "문서가 너무 큽니다. 필요한 시트나 쪽을 나눠서 첨부하세요."
_SECRET = "인증정보 또는 기밀 정보가 포함된 문서는 첨부할 수 없습니다."
_RESIDUAL = "마스킹 사본에 보호할 항목이 남았습니다. 해당 부분을 확인하세요."
_XML = {".xml", ".rels", ".hpf", ".rdf", ".vml"}
_DROP = ("docprops/", "customxml/", "preview/", "ppt/printersettings/", "xl/printersettings/",
         "word/printersettings/")
_FORBIDDEN = re.compile(r"(?:vbaproject|activex|_xmlsignatures|macrosheet|customui|oleobject|"
                        r"pivotcache|externallinks|connections\.xml|querytables|afchunk|/scripts/)", re.I)


@dataclass(frozen=True)
class OfficeCopy:
    data: bytes
    text: str
    counts: dict[str, int]
    ocr: bool


def mask_image(data: bytes, suffix: str, guard, counts: Counter, deadline: float) -> bytes:
    """Retain dimensions and alpha, remove metadata and overwrite detected pixels."""
    with Image.open(BytesIO(data)) as src:
        if (src.format != _IMAGE.get(suffix) or getattr(src, "n_frames", 1) != 1
                or src.width * src.height > 16_000_000):
            raise Blocked(_UNSAFE)
        alpha = "A" in src.getbands() or "transparency" in src.info
        image = ImageOps.exif_transpose(src).convert("RGBA" if alpha else "RGB")
        image.info.clear()
        scan = image
        if alpha:
            # Discard RGB hidden underneath fully transparent pixels too.
            channel = image.getchannel("A")
            image.paste((0, 0, 0, 0), mask=channel.point(lambda a: 0 if a else 255))
            scan = Image.new("RGB", image.size, "white")
            scan.paste(image, mask=channel)
        text, boxes = pdf_copy._ocr_text(scan, (0, 0, *image.size), {}, deadline)
        hits = pdf_copy._spans(guard, text, {}, set(), guard.config.get("strict_protection"), from_image=True)
        pdf_copy._cover(ImageDraw.Draw(image), image, boxes, hits, counts)
        out = BytesIO()
        image.save(out, format=src.format, **({"quality": 95} if src.format == "JPEG" else {}))
        return out.getvalue()


def _parse(raw):
    parser = ET.XMLParser(load_dtd=False, resolve_entities=False, no_network=True,
                          remove_comments=True, remove_pis=True)
    root = ET.fromstring(raw, parser)
    if root.getroottree().docinfo.doctype:
        raise Blocked(_UNSAFE)
    return root


def _xml(root):
    return ET.tostring(root, encoding="UTF-8", xml_declaration=True, standalone=True)


def _tag(node):
    return ET.QName(node).localname


def _unpack(raw, suffix, budget):
    parts, seen = {}, set()
    with zipfile.ZipFile(BytesIO(raw)) as z:
        for info in z.infolist():
            name = info.filename
            budget[0] -= info.file_size
            budget[1] -= 1
            if min(budget) < 0:
                raise Blocked(_LIMIT)
            if (info.flag_bits & 1 or (info.external_attr >> 16) & 0o170000 == 0o120000
                    or "\\" in name or ":" in name or name.startswith("/") or name != info.orig_filename
                    or name.casefold() in seen or name.rstrip("/") != posixpath.normpath(name)
                    or ".." in name.split("/") or len(name) > 255):
                raise Blocked(_INVALID)
            seen.add(name.casefold())
            if info.is_dir() or name.lower().startswith(_DROP):
                continue
            if _FORBIDDEN.search(name):
                raise Blocked(_UNSAFE)
            parts[name] = z.read(info)
    if suffix == ".hwpx":
        if (parts.get("mimetype") != b"application/hwp+zip" or
                not {"Contents/content.hpf", "Contents/header.xml", "Contents/section0.xml",
                     "META-INF/container.xml"} <= parts.keys()):
            raise Blocked(_INVALID)
    else:
        main = _MAIN[suffix]
        # Never relabel DOCM or an arbitrary ZIP as a document.
        types = _parse(parts["[Content_Types].xml"])
        expected = OFFICE_MIME[suffix] + ".main+xml"
        if main not in parts or "_rels/.rels" not in parts or not any(
                n.get("PartName") == "/" + main and n.get("ContentType") == expected for n in types):
            raise Blocked(_INVALID)
    return parts


def _relationships(parts):
    """Drop package metadata, external navigation and their source references as a unit."""
    removed = defaultdict(set)
    for name in list(parts):
        if not name.endswith(".rels"):
            continue
        root = _parse(parts[name])
        source = name.replace("_rels/", "")[:-5]
        for node in list(root):
            target = unquote(node.attrib["Target"])
            kind = node.attrib["Type"].split("/")[-1]
            path = posixpath.normpath(posixpath.join(posixpath.dirname(source), target)).lstrip("/")
            external = node.get("TargetMode") == "External" or ":" in target or target.startswith("//")
            if kind in {"hyperlink", "attachedTemplate"} or path.lower().startswith(_DROP):
                removed[source].add(node.attrib["Id"])
                root.remove(node)
            elif external or path not in parts or "\\" in target:
                raise Blocked(_UNSAFE)
        parts[name] = _xml(root)
    return removed


def _discard(node):
    if node.getparent() is None:
        raise Blocked(_INVALID)
    node.getparent().remove(node)


def _clean_xml(root, name, parts, removed):
    for node in list(root.iter()):
        tag = _tag(node)
        if name == "[Content_Types].xml":
            if tag == "Override" and unquote(node.get("PartName", "")).lstrip("/") not in parts:
                _discard(node)
            elif re.search("macroEnabled|vbaProject|activeX|oleObject", node.get("ContentType", ""), re.I):
                raise Blocked(_UNSAFE)
            continue
        if tag in {"altChunk", "oleObj", "OLEObject", "encrypted-data", "encryption-data",
                   "script", "objectEmbed", "webExtension", "dataBinding", "ddeLink", "externalLink"}:
            raise Blocked(_UNSAFE)
        if tag in {"author", "creator", "lastModifiedBy", "company", "manager", "userName"}:
            node.text = "Guard"
        if tag in {"del", "moveFrom",
                   "delText", "delInstrText", "attachedTemplate", "docVars", "absPath"}:
            _discard(node)
            continue
        # Excel regenerates its chart caches from the cells on open. Word and
        # PowerPoint render the cached series directly, so redact those in place.
        if name.startswith("xl/") and tag in {"strCache", "numCache", "multiLvlStrCache"}:
            _discard(node)
            continue
        if name == "Contents/content.hpf" and tag == "metadata":
            node.clear()
        if name.startswith("META-INF/") or name == "Contents/content.hpf":
            if any("preview/" in value.lower() for value in node.attrib.values()):
                _discard(node)
                continue
            if tag == "item" and node.get("href") not in parts:
                raise Blocked(_UNSAFE)
        if tag == "fieldBegin" and (node.get("type") or "").upper() in {"HYPERLINK", "LINK", "OLE"}:
            raise Blocked(_UNSAFE)
        if tag == "instrText" and re.search(r"\b(?:HYPERLINK|INCLUDEPICTURE|INCLUDETEXT|DDEAUTO|DDE|LINK)\b",
                                            node.text or "", re.I):
            raise Blocked(_UNSAFE)
        for attr, value in list(node.attrib.items()):
            key = ET.QName(attr).localname
            if key in {"author", "initials", "userId", "userName", "lastModifiedBy", "providerId",
                       "creator", "originalFileName"} or (
                    tag in {"person", "cmAuthor"} and key in {"name", "displayName"}):
                node.set(attr, "Guard")
            elif key in {"id", "link", "embed"} and value in removed and "relationships" in attr:
                if tag in {"hlinkClick", "hlinkHover", "printerSettings"} or (
                        tag == "hyperlink" and name.startswith("xl/")):
                    _discard(node)
                    break
                del node.attrib[attr]
            elif key in {"href", "src", "target", "url"} and re.match(r"(?:\w+:|//|\\\\)", value, re.I):
                raise Blocked(_UNSAFE)


def _ancestor(node, label):
    return next((p for p in node.iterancestors() if _tag(p) == label), None)


class LayoutMask:
    """Keep the original run boundaries even for identifiers split across styles."""

    def __init__(self, aliases: LayoutAliases):
        self.aliases = aliases

    def token_for(self, entity, value, *, numeric=False):
        return self.aliases.cover(entity, value)


def _mask_value(value, guard, counts, aliases):
    if not value or not value.strip():
        return value
    hits = pdf_copy._spans(guard, value, {}, set(), guard.config.get("strict_protection"))
    if not hits:
        return value
    chars = list(value)
    for hit in hits:
        counts[PREFIX.get(hit.entity, "정보")] += 1
        chars[hit.start:hit.end] = aliases.cover(hit.entity, value[hit.start:hit.end])
    return "".join(chars)


def _read(fields):
    return "".join(getattr(node, field) or "" for node, field in fields)


def _replace(fields, value):
    pos = 0
    for node, field in fields:
        old = getattr(node, field) or ""
        setattr(node, field, value[pos:pos + len(old)])
        pos += len(old)
    if pos != len(value):
        raise Blocked(_INVALID)


def _tables(root, cells, guard, counts, aliases):
    report = files.FileReport("Office")
    masker = files._Masker(guard.analyzer, LayoutMask(aliases), report)
    strict = guard.config.get("strict_protection")
    for table in root.iter("{*}tbl"):
        grid = [[cells[c] for c in r if _tag(c) == "tc"] for r in table if _tag(r) == "tr"]
        if not grid:
            continue
        rows = [[_read(fields) for fields in row] for row in grid]
        if strict:
            # Check before applying table headings, which can relabel a cell's entire value.
            for row in rows:
                for value in row:
                    if value.strip():
                        pdf_copy._spans(guard, value, {}, set(), strict)
        for row, masked in zip(grid, masker.rows(rows), strict=True):
            for fields, value in zip(row, masked, strict=True):
                if fields and _read(fields) != value:
                    _replace(fields, value)
    counts.update(report.stats.replaced)
    if strict and (counts["기밀"] or counts["인증정보"]):
        raise Blocked(_SECRET)


def _mask_xml(root, name, guard, counts, aliases):
    groups, cells = defaultdict(list), defaultdict(list)
    # Cell values and formula caches have their own typed spreadsheet pass.
    sheet = name.startswith(("xl/worksheets/", "xl/tables/")) or name in {
        "xl/workbook.xml", "xl/sharedStrings.xml", "xl/calcChain.xml"}
    for node in root.iter():
        tag = _tag(node)
        for key, value in list(node.attrib.items()):
            attr = ET.QName(key).localname
            if attr in {"descr", "title", "tooltip", "alt", "subject", "description", "caption",
                        "label", "comment", "hint", "placeholder", "tag", "authorName", "instr",
                        "formatCode", "prompt", "error", "display", "address", "location", "alias"} or (
                    attr == "name" and not sheet) or (attr == "val" and tag in {"alias", "tag", "name"}):
                node.set(key, _mask_value(value, guard, counts, aliases))
        if sheet:
            continue
        if tag in {"f", "formula"} and node.text and guard.find(node.text):
            raise Blocked(_UNSAFE)
        # HWPX also stores text following control elements in the XML tail.
        if tag in {"t", "instrText", "text", "v", "equation", "scriptText"} or (
                node.text and node.text.strip() and tag not in {"f", "formula"}):
            if node.text:
                paragraph = _ancestor(node, "p")
                group = paragraph if paragraph is not None else node
                if tag == "instrText":
                    group = node
                groups[group].append((node, "text"))
                cell = _ancestor(node, "tc")
                if cell is not None:
                    cells[cell].append((node, "text"))
        if node.tail and node.tail.strip():
            parent = node.getparent()
            if parent is None or _tag(parent) != "t":
                raise Blocked(_INVALID)
            paragraph = _ancestor(node, "p")
            groups[paragraph if paragraph is not None else parent].append((node, "tail"))
            cell = _ancestor(node, "tc")
            if cell is not None:
                cells[cell].append((node, "tail"))
    if cells:
        _tables(root, cells, guard, counts, aliases)
    preview = []
    last_row = None
    for fields in groups.values():
        value = _read(fields)
        masked = _mask_value(value, guard, counts, aliases)
        if masked != value:
            if any(_tag(n) == "v" and (_ancestor(n, "numCache") is not None or
                                      _ancestor(n, "numLit") is not None) for n, _ in fields):
                # A string mask cannot be stored as a numeric chart point.
                # Do not turn a redacted value into a real zero.
                for node, _ in fields:
                    point = _ancestor(node, "pt")
                    if point is None:
                        raise Blocked(_INVALID)
                    _discard(point)
                continue
            _replace(fields, masked)
        if masked.strip():
            # A following column heading is not the value of a vertical label.
            row = _ancestor(fields[0][0], "tr")
            if row is not None and row is last_row:
                preview[-1] += " | " + masked
            else:
                preview.append(masked)
            last_row = row
    return "\n".join(preview)


def _package(guard, raw, suffix, deadline, budget, aliases, nested=False):
    parts = _unpack(raw, suffix, budget)
    counts, snippets, review = Counter(), [], False
    if suffix == ".xlsx":
        from pii_guard.xlsx_copy import mask_workbook
        snippets.append(mask_workbook(parts, guard, counts, aliases=aliases))
    removed = _relationships(parts)
    for name, data in list(parts.items()):
        if time.monotonic() > deadline:
            raise Blocked(_LIMIT)
        if guard.find(unquote(name)):
            raise Blocked(_UNSAFE)
        if name == "mimetype" or name.endswith(".rels"):
            continue
        # The HWPX writer can mark byte-based alpha values. Only this exact
        # format flag is safe to carry over alongside the redacted images.
        if suffix == ".hwpx" and name == "META-INF/rhwp-byte-alpha" and data == b"1":
            continue
        ext = PurePosixPath(name).suffix.lower()
        if ext in _IMAGE and name.startswith(("word/media/", "xl/media/", "ppt/media/", "BinData/")):
            parts[name] = mask_image(data, ext, guard, counts, deadline)
            review = True
        elif ext == ".xlsx" and not nested and name.startswith(("word/embeddings/", "ppt/embeddings/")):
            book = _package(guard, data, ext, deadline, budget, aliases, nested=True)
            parts[name] = book.data
            counts.update(book.counts)
            review |= book.ocr
        elif ext in _XML:
            root = _parse(data)
            _clean_xml(root, name, parts, removed[name])
            if name != "[Content_Types].xml":
                masked = _mask_xml(root, name, guard, counts, aliases)
                if masked:
                    snippets.append(masked)
            parts[name] = _xml(root)
        else:
            raise Blocked(_UNSAFE)
    text = "\n\n".join(snippets)
    _check_size(text)
    if guard.find(text):
        raise Blocked(_RESIDUAL)
    result = BytesIO()
    with zipfile.ZipFile(result, "w") as z:
        if suffix == ".hwpx":
            z.writestr("mimetype", parts.pop("mimetype"))
        for name, data in parts.items():
            z.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
    if result.tell() > MAX_SCAN_BYTES:
        raise Blocked(_LIMIT)
    return OfficeCopy(result.getvalue(), text, dict(counts), review)


def redact_office(guard, path: Path, name: str) -> OfficeCopy:
    suffix = path.suffix.lower()
    if (suffix not in OFFICE_MIME or Path(name).suffix.lower() != suffix or path.is_symlink()
            or guard.is_protected(path) or ".restored" in name.lower()
            or not 0 < path.stat().st_size <= MAX_SCAN_BYTES):
        raise Blocked(_INVALID)
    if guard.config.get("strict_protection"):
        found = guard.find(name)
        if found["기밀"] or found["인증정보"]:
            raise Blocked(_SECRET)
    deadline = time.monotonic() + 335
    try:
        if suffix == ".hwp":
            from pii_guard.hwp_copy import mask_hwp
            data, text, counts, review = mask_hwp(path.read_bytes(), guard, deadline)
            return OfficeCopy(data, text, dict(counts), review)
        return _package(guard, path.read_bytes(), suffix, deadline, [48 * 1024 * 1024, 4096], current_aliases())
    except Blocked:
        raise
    except Exception:
        raise Blocked(_INVALID) from None
