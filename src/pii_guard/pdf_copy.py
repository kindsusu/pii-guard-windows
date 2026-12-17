"""웹 첨부용 PDF. 원본 객체를 가져오지 않고 가린 픽셀과 검사한 검색용 글만 쓴다."""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import math
from pathlib import Path
import re
import time
import zlib

from PIL import Image, ImageChops, ImageDraw, ImageFont
import pypdfium2 as pdf
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfgen.canvas import Canvas

from pii_guard import documents, files, ocr
from pii_guard.aliases import current_aliases
from pii_guard.detector import Span, detect
from pii_guard.hooks import Blocked, Guard, MAX_SCAN_BYTES
from pii_guard.masking import merge_spans
from pii_guard.recognizers import CONFIDENTIAL, KR_PHONE, SECRET
from pii_guard.safe_document import MAX_CHARS, _check_size
from pii_guard.tokens import PREFIX, TokenMap

Box = tuple[int, int, int, int]
_FONT = "HYSMyeongJo-Medium"
_SPLIT = "PDF 사본이 너무 큽니다. 필요한 쪽으로 나누어 첨부하세요."
_POSITION = "PDF에서 보호할 글자의 위치를 확인할 수 없습니다. 해당 쪽을 확인하세요."
_SECRET = "PDF에 인증정보 또는 기밀 정보가 있습니다. 해당 부분을 제거해 주세요."
_OCR_MOBILE = re.compile(
    r"(?<!\d)([0Oo][1Il|][016789Oo])[ \t]*[-.][ \t]*"
    r"([\d/OoIl|SsBZ]{3,4})[ \t]*[-.][ \t]*([\d/OoIl|SsBZ]{4})(?!\d)"
)


@dataclass(frozen=True)
class PdfCopy:
    data: bytes
    pages: int
    text: str
    counts: dict[str, int]
    ocr: bool


class _LayoutTerms(TokenMap):
    """표의 머리글·작성자 등 별도 레이아웃 검사로 찾은 값. PC 매핑표에는 저장하지 않는다."""

    def __init__(self):
        super().__init__()
        self.terms = {}

    def token_for(self, entity, value, *, numeric=False):
        key = "".join(value.split())
        if key:
            self.terms[key] = entity
        return super().token_for(entity, value, numeric=numeric)


def _table_terms(guard, path, strict):
    text = documents.pdf_table_text(path)
    _check_size(text)
    tokens = _LayoutTerms()
    report = files.FileReport("PDF")
    files.mask_markdown(text, files._Masker(guard.analyzer, tokens, report))
    if strict and any(entity in {SECRET, CONFIDENTIAL} for entity in tokens.terms.values()):
        raise Blocked(_SECRET)
    if len(tokens.terms) > 5000:
        raise Blocked(_SPLIT)
    return tokens.terms


def _rectangle(position, bounds):
    x0, y0, x1, y1 = bounds
    a, b = position.to_bitmap(x0, y0)
    c, d = position.to_bitmap(x1, y1)
    return min(a, c), min(b, d), max(a, c), max(b, d)


def _native_text(page, position):
    chars, boxes = [], []
    with closing(page.get_textpage()) as tp:
        if tp.count_chars() > 100_000:
            raise Blocked(_SPLIT)
        for i in range(tp.count_chars()):
            char = chr(pdf.raw.FPDFText_GetUnicode(tp, i))
            # PDFium의 CRLF를 유지한다. 두 줄을 한 칸 공백으로 축약하면 표지 제목 끝과
            # 다음 줄의 '주식회사'가 한 법인명으로 인식되어 제목까지 지워질 수 있다.
            chars.append(char)
            boxes.append(None if char.isspace() else _rectangle(position, tp.get_charbox(i)))
    return "".join(chars), boxes


def _image_regions(page, position, image, has_text):
    """스캔, 중첩 폼 안의 그림, 좌표 변환이 모호한 그림은 합성된 페이지 전체로 읽는다."""
    entire = (0, 0, *image.size)
    if not has_text:
        return [entire]
    regions = []
    for obj in page.get_objects():
        if obj.type == pdf.raw.FPDF_PAGEOBJ_FORM:
            return [entire]
        if obj.type != pdf.raw.FPDF_PAGEOBJ_IMAGE:
            continue
        left, top, right, bottom = _rectangle(position, obj.get_bounds())
        if len(regions) >= 6 or (right-left)*(bottom-top) > image.width*image.height/3:
            return [entire]
        left, top = max(0, left-4), max(0, top-4)
        right, bottom = min(image.width, right+4), min(image.height, bottom+4)
        if left < right and top < bottom:
            regions.append((left, top, right, bottom))
    return regions


def _ocr_text(image, region, cache, deadline):
    crop = image.crop(region)
    key = crop.size, sha256(crop.tobytes()).digest()
    if key not in cache:
        remaining = deadline - time.monotonic()
        if remaining < 1:
            raise Blocked(_SPLIT)
        if len(cache) >= 32:
            cache.clear()
        cache[key] = ocr.recognize_words(crop, timeout=min(ocr.TIMEOUT_SECONDS, remaining))
    words, boxes = [], []
    x, y = region[:2]
    for line in cache[key]:
        for i, (word, (l, t, r, b)) in enumerate(line):
            if i:
                words.append(" ")
                boxes.append(None)
            words.append(word)
            boxes.extend([(x+l, y+t, x+r, y+b)] * len(word))
        words.append("\n")
        boxes.append(None)
    return "".join(words), boxes


def _spans(guard, text, terms, missing, strict, *, from_image=False):
    _check_size(text)
    hits = detect(guard.analyzer, text) if text.strip() else []
    if from_image:
        # OCR에서 7을 / 등으로 읽는 경우. 실제 숫자를 추측하거나 다른 입력의 규칙을 바꾸지 않는다.
        for match in _OCR_MOBILE.finditer(text):
            if sum(not char.isdigit() for char in "".join(match.groups())) == 1:
                hits.append(Span(match.start(), match.end(), KR_PHONE, 0.75))
    if terms:
        # 한글 글꼴과 표 추출기가 넣은 공백·줄바꿈의 차이를 원본 좌표에 대응시킨다.
        indices = [i for i, char in enumerate(text) if not char.isspace()]
        compact = "".join(text[i] for i in indices)
        for value, entity in terms.items():
            start = compact.find(value)
            while start >= 0:
                missing.discard(value)
                hits.append(Span(indices[start], indices[start + len(value) - 1] + 1, entity, 1.0))
                start = compact.find(value, start + len(value))
    if strict and any(hit.entity in {SECRET, CONFIDENTIAL} for hit in hits):
        raise Blocked(_SECRET)
    return merge_spans(hits)


def _cover(draw, image, boxes, hits, counts, *, candidates=None):
    covered = set()
    for hit in hits:
        group = list(dict.fromkeys(box for box in boxes[hit.start:hit.end] if box))
        if not group:
            raise Blocked(_POSITION)
        counts[PREFIX.get(hit.entity, "정보")] += 1
        joined = list(_join_boxes(group))
        for l, t, r, b in joined:
            if l >= r or t >= b or r <= 0 or b <= 0 or l >= image.width or t >= image.height:
                raise Blocked(_POSITION)
            # OCR은 단어 단위, 내장 글자는 글리프 단위. 안티앨리어싱 가장자리도 덮는다.
            rect = (l-2, t-2, r+2, b+2)
            draw.rectangle(rect, fill="black")
            covered.add(rect)
            if candidates is not None and len(joined) == 1:
                candidates.append((hit, group, rect))
    return covered


def _join_boxes(boxes):
    """같은 줄의 인접 글자를 한 덩어리로 가려 글자 폭·형태가 남지 않게 한다."""
    x, y, right, bottom = boxes[0]
    for l, t, r, b in boxes[1:]:
        if max(y, t) < min(bottom, b) and -2 <= l-x and l-right <= max(bottom-y, b-t):
            x, y, right, bottom = min(x, l), min(y, t), max(right, r), max(bottom, b)
        else:
            yield x, y, right, bottom
            x, y, right, bottom = l, t, r, b
    yield x, y, right, bottom


def _visible_ink(page, scale, image):
    """가려져 있던 원문을 검색용으로 살리지 않도록 글자를 뺀 렌더링과 대조한다.

    메모리에 열린 쪽만 변경한다. 이 작업 뒤에는 해당 쪽을 다시 사용하거나 저장하지 않는다.
    """
    for obj in page.get_objects(filter=[pdf.raw.FPDF_PAGEOBJ_TEXT]):
        if not pdf.raw.FPDFPageObj_SetIsActive(obj, False):
            raise Blocked(_POSITION)
    with closing(page.render(scale=scale, draw_annots=False)) as bitmap:
        background = bitmap.to_pil().convert("RGB")
        return ImageChops.difference(image, background).convert("L")


def _intersects(first, second):
    l, t, r, b = first
    x0, y0, x1, y1 = second
    return l < x1 and t < y1 and r > x0 and b > y0


def _draw_aliases(image, ink, text, candidates, covered, ocr_covered, aliases):
    labels = {}
    font = ImageFont.load_default()
    occurrences = Counter(rect for _, _, rect in candidates)
    for hit, glyphs, rect in candidates:
        l, t, r, b = rect
        if (l < 0 or t < 0 or r >= image.width or b >= image.height
                or occurrences[rect] > 1
                or any(_intersects(rect, other) for other in ocr_covered)
                or any(other != rect and _intersects(rect, other) for other in covered)
                or any(not ink.crop(glyph).getbbox() for glyph in glyphs)):
            continue
        label = aliases.label(hit.entity, text[hit.start:hit.end])
        if not label:
            continue
        x0, y0, x1, y1 = font.getbbox(label)
        width, height = x1-x0, y1-y0
        magnification = min(3, (r-l-6)/width, (b-t-6)/height)
        if magnification < 1 or (b-t) < 16:
            continue
        stencil = Image.new("L", (width, height))
        ImageDraw.Draw(stencil).text((-x0, -y0), label, font=font, fill=255)
        width, height = int(width*magnification), int(height*magnification)
        stencil = stencil.resize((width, height), Image.Resampling.LANCZOS)
        x, y = (l+r-width)//2, (t+b-height)//2
        image.paste((255, 255, 255), (x, y, x+width, y+height), stencil)
        start = next(i for i in range(hit.start, hit.end) if not text[i].isspace())
        labels[start] = (label, (x, y, x+width, y+height))
    return labels


def _safe_lines(text, boxes, covered, size, ink, labels):
    """가려진 단어·중복 문자·쪽 밖 문자 모두 검색 레이어에서 제외한다."""
    words = []
    for match in re.finditer(r"\S+", text):
        start, end = match.span()
        if words and "\n" in text[words[-1][0]:start]:
            yield words
            words = []
        safe, group = [], []
        for i in range(start, end):
            if i in labels:
                if safe:
                    ls, ts, rs, bs = zip(*group)
                    words.append((i, "".join(safe), (min(ls), min(ts), max(rs), max(bs))))
                    safe, group = [], []
                words.append((end, *labels[i]))
            l, t, r, b = boxes[i]
            if (l >= r or t >= b or l < 0 or t < 0 or r > size[0] or b > size[1] or
                    (ink is not None and not ink.crop((l, t, r, b)).getbbox()) or
                    any(_intersects(boxes[i], rect) for rect in covered)):
                continue
            safe.append(text[i])
            group.append(boxes[i])
        if safe:
            ls, ts, rs, bs = zip(*group)
            words.append((end, "".join(safe), (min(ls), min(ts), max(rs), max(bs))))
    if words:
        yield words


def _search_layer(canvas, lines, page_size, image_size):
    # 원본 PDF 글꼴, 콘텐츠 스트림, 메타데이터, 링크 및 첨부 객체를 복제하지 않는다.
    sx, sy = (p / i for p, i in zip(page_size, image_size))
    for line in lines:
        for _, word, (l, t, r, b) in line:
            height = max(1, (b-t)*sy)
            width = pdfmetrics.stringWidth(word, _FONT, height)
            if width <= 0:
                continue
            run = canvas.beginText(l*sx, page_size[1]-b*sy)
            run.setTextRenderMode(3)
            run.setFont(_FONT, height)
            run.setHorizScale(100*(r-l)*sx/width)
            run.textOut(word)
            canvas.drawText(run)


def _write_page(canvas, size, image, lines, budget):
    canvas.setPageSize(size)
    dimensions = image.size
    length = len(zlib.compress(image.tobytes(), level=3))
    if length > budget:
        # 사진이 있는 문서는 이미 지운 픽셀만 압축한다. 원본 JPEG 스트림은 재사용하지 않는다.
        data = BytesIO()
        image.save(data, "JPEG", quality=91, subsampling=0, optimize=True)
        if data.tell() < length:
            length = data.tell()
            data.seek(0)
            image = data
    canvas.drawImage(ImageReader(image), 0, 0, width=size[0], height=size[1])
    _search_layer(canvas, lines, size, dimensions)
    canvas.showPage()
    return length


def _verify(guard, data, sizes):
    if len(data) > MAX_SCAN_BYTES:
        raise Blocked(_SPLIT)
    with pdf.PdfDocument(data) as doc:
        if len(doc) != len(sizes):
            raise Blocked(_POSITION)
        for i, expected in enumerate(sizes):
            with closing(doc[i]) as page, closing(page.get_textpage()) as tp:
                if (any(abs(a-b) > .02 for a, b in zip(page.get_size(), expected))
                        or guard.find(tp.get_text_bounded())):
                    raise Blocked("가린 PDF의 재검사에 실패했습니다. 해당 문서를 확인하세요.")


def _build(guard, doc, path, strict):
    if not 1 <= len(doc) <= ocr.MAX_PAGES:
        raise Blocked(_SPLIT)
    if pdf.raw.FPDF_GetSecurityHandlerRevision(doc) != -1 or doc.get_formtype() or pdf.raw.FPDF_GetSignatureCount(doc):
        raise Blocked("잠금·전자서명·입력 양식이 있는 PDF는 변환할 수 없습니다. 공유용 일반 PDF를 선택하세요.")
    deadline = time.monotonic() + 340
    terms = _table_terms(guard, path, strict)
    missing = set(terms)
    aliases = current_aliases()
    cache, counts = {}, Counter()
    sizes, previews = [], []
    total = estimated = 0
    review = False
    buffer = BytesIO()
    pdfmetrics.registerFont(UnicodeCIDFont(_FONT))
    canvas = Canvas(buffer, invariant=1, pageCompression=1, lang="ko")
    for number in range(len(doc)):
        if time.monotonic() >= deadline:
            raise Blocked(_SPLIT)
        with closing(doc[number]) as page:
            # 주석에 포함된 필기나 기존 가림 상자를 빼고 그리면 그 밑의 내용이 노출될 수 있다.
            for index in range(pdf.raw.FPDFPage_GetAnnotCount(page)):
                annot = pdf.raw.FPDFPage_GetAnnot(page, index)
                if not annot:
                    raise Blocked(_POSITION)
                try:
                    if pdf.raw.FPDFAnnot_GetSubtype(annot) != pdf.raw.FPDF_ANNOT_LINK:
                        raise Blocked("주석·필기가 있는 PDF입니다. 표시 내용을 적용한 공유용 PDF를 선택하세요.")
                finally:
                    pdf.raw.FPDFPage_CloseAnnot(annot)
            size = page.get_size()
            if not all(math.isfinite(v) and 1 <= v <= 14400 for v in size):
                raise Blocked(_SPLIT)
            sizes.append(size)
            scale = min(3, 2800 / max(size))
            with closing(page.render(scale=scale, draw_annots=False)) as bitmap:
                position = bitmap.get_posconv(page)
                image = bitmap.to_pil().convert("RGB")
                text, boxes = _native_text(page, position)
                has_text = any(c.isalnum() for c in text)
                regions = _image_regions(page, position, image, has_text)
                hidden = any(pdf.raw.FPDFTextObj_GetTextRenderMode(obj) in (3, 7)
                             for obj in page.get_objects(filter=[pdf.raw.FPDF_PAGEOBJ_TEXT]))
            layers = [(text, boxes)]
            if hidden:
                regions = [(0, 0, *image.size)]
            ink = _visible_ink(page, scale, image) if has_text and not hidden else None
            review |= bool(regions)
            layers.extend(_ocr_text(image, area, cache, deadline) for area in regions)
            if not has_text and not any(layer[0].strip() for layer in layers[1:]):
                # 비어 있는 사이 쪽은 크기와 순서만 보존한다. 글을 못 읽은 스캔은 자동 첨부 금지.
                if image.getextrema() != ((255, 255),)*3:
                    raise Blocked("스캔 PDF의 글자를 읽지 못했습니다. 선명한 원본을 선택하세요.")
            draw = ImageDraw.Draw(image)
            covered, ocr_covered, candidates = set(), set(), []
            for layer_index, (value, coords) in enumerate(layers):
                total += len(value)
                if total > MAX_CHARS:
                    raise Blocked(_SPLIT)
                hits = _spans(guard, value, terms, missing, strict, from_image=layer_index > 0)
                if layer_index:
                    ocr_covered.update(_cover(draw, image, coords, hits, counts))
                else:
                    covered.update(_cover(draw, image, coords, hits, counts, candidates=candidates))
            covered.update(ocr_covered)
            labels = (_draw_aliases(image, ink, text, candidates, covered, ocr_covered, aliases)
                      if ink is not None else {})
            # 네이티브와 OCR이 겹치는 페이지에서는 같은 본문을 두 번 쓰지 않는다.
            selected = layers[1:] if hidden or not has_text else layers[:1]
            lines = [line for value, coords in selected
                     for line in _safe_lines(value, coords, covered, image.size, ink, labels)]
            preview = "\n".join(" ".join(word for _, word, _ in line) for line in lines)
            if guard.find(preview):
                raise Blocked("PDF 사본의 글자 검사에 실패했습니다. 해당 쪽을 확인하세요.")
            previews.append(preview)
            estimated += _write_page(canvas, size, image, lines, MAX_SCAN_BYTES * .75 / len(doc))
            if estimated > MAX_SCAN_BYTES*1.5:
                raise Blocked(_SPLIT)
    if missing:
        raise Blocked(_POSITION)
    if not any(p.strip() for p in previews) and not counts:
        raise Blocked("PDF에서 읽을 수 있는 내용을 찾지 못했습니다.")
    canvas.save()
    data = buffer.getvalue()
    _verify(guard, data, sizes)
    return PdfCopy(data, len(doc), "\n\n".join(previews), dict(counts), review)


def redact_pdf(guard: Guard, path: Path, name: str) -> PdfCopy:
    """파일과 보호 설정을 검사한다. 실패 시 원본이나 TXT로 자동 대체하지 않는다."""
    if (path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_SCAN_BYTES
            or guard.is_protected(path) or ".restored" in name.lower()):
        raise Blocked("이 파일은 PDF로 첨부할 수 없습니다. 크기와 파일 종류를 확인하세요.")
    strict = guard.config.get("strict_protection", False)
    if strict and ({"인증정보", "기밀"} & guard.find(name).keys()):
        raise Blocked(_SECRET)
    try:
        with pdf.PdfDocument(path) as doc:
            return _build(guard, doc, path, strict)
    except Blocked:
        raise
    except ocr.OcrError:
        raise Blocked("PDF 이미지의 한국어 OCR에 실패했습니다. 스캔 상태와 PC 설치를 확인하세요.") from None
    except Exception:
        raise Blocked("PDF를 처리할 수 없습니다. 암호 잠금·손상 여부와 PC 설치를 확인하세요.") from None
