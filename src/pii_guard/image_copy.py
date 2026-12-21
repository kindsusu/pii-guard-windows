"""정지 이미지의 픽셀 좌표에 직접 가림을 적용한다. OCR 원문은 반환하지 않는다."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from io import BytesIO

from PIL import Image, ImageDraw, ImageOps

from pii_guard import ocr, pdf_copy
from pii_guard.hooks import Blocked, Guard, MAX_SCAN_BYTES
from pii_guard.tokens import PREFIX

_FORMATS = {
    ".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".bmp": "BMP",
    ".tif": "TIFF", ".tiff": "TIFF", ".gif": "GIF", ".webp": "WEBP",
}
IMAGE_SUFFIXES = frozenset(_FORMATS)
_LIMIT = 4096


@dataclass(frozen=True)
class ImageCopy:
    data: bytes
    counts: dict[str, int]


def _pixels(data, suffix):
    if not 0 < len(data) <= MAX_SCAN_BYTES or suffix not in IMAGE_SUFFIXES:
        raise Blocked("지원하는 5MB 이하 정지 이미지를 선택하세요.")
    try:
        with Image.open(BytesIO(data), formats=[_FORMATS[suffix]]) as src:
            if max(src.size) > _LIMIT or min(src.size) < 1:
                raise Blocked("이미지의 가로와 세로가 각각 4096픽셀 이하여야 합니다. 필요한 영역만 잘라 주세요.")
            if getattr(src, "n_frames", 1) != 1 or getattr(src, "is_animated", False):
                raise Blocked("여러 장이 있는 이미지입니다. 필요한 장을 정지 이미지로 저장해 주세요.")
            # 방향은 픽셀에 반영한다. EXIF·주석·썸네일·파일 뒤에 붙은 데이터는 복사하지 않는다.
            with ImageOps.exif_transpose(src) as oriented:
                result = oriented.convert("RGBA")
            result.info.clear()
            # 투명 영역의 숨은 색상 데이터도 전송하지 않는다.
            alpha = result.getchannel("A")
            if alpha.getextrema()[0] == 255:
                return result.convert("RGB")
            result.paste((0, 0, 0, 0), mask=alpha.point([255] + [0] * 255))
            return result
    except Blocked:
        raise
    except Exception:
        raise Blocked("이미지 형식과 확장자를 확인하세요. 손상된 파일은 첨부할 수 없습니다.") from None


def _layers(image):
    if image.mode == "RGB":
        yield image
        return
    for color in ("white", "black"):
        with Image.new("RGB", image.size, color) as layer:
            layer.paste(image, mask=image.getchannel("A"))
            yield layer


def _locate(guard, layer):
    text, boxes = [], []
    for line in ocr.recognize_symbols(layer):
        for i, (word, bounds, chars) in enumerate(line):
            if i:
                text.append(" ")
                boxes.append(None)
            text.append(word)
            boxes.extend(chars if chars is not None else [bounds] * len(word))
        text.append("\n")
        boxes.append(None)
    try:
        hits = pdf_copy._spans(guard, "".join(text), {}, set(),
                               guard.config.get("strict_protection", False), from_image=True)
    except Blocked as exc:
        if str(exc) == pdf_copy._SECRET:
            raise Blocked("이미지에 인증정보 또는 기밀이 있습니다. 해당 부분을 제거해 주세요.") from None
        raise
    for hit in hits:
        group = list(dict.fromkeys(b for b in boxes[hit.start:hit.end] if b))
        if not group:
            raise Blocked("이미지에서 가릴 위치를 확인할 수 없습니다.")
        yield PREFIX.get(hit.entity, "정보"), tuple(pdf_copy._join_boxes(group))


def _encode(image, original):
    # 원본과 픽셀이 같을 때도 원본 파일 해시로 업로드가 승인되지 않도록 한다.
    for level in (8, 1):
        with BytesIO() as out:
            image.save(out, format="PNG", compress_level=level)
            data = out.getvalue()
        if data != original:
            if len(data) > MAX_SCAN_BYTES:
                raise Blocked("이미지 사본이 5MB를 넘었습니다. 필요한 영역만 잘라 첨부하세요.")
            return data
    raise Blocked("독립된 이미지 사본을 만들 수 없습니다.")


def redact_image(guard: Guard, data: bytes, suffix: str) -> ImageCopy:
    with _pixels(data, suffix) as image:
        # 투명 배경의 흰 글자와 검은 글자를 모두 검사한 뒤 같은 사본에 불투명하게 덮는다.
        try:
            findings = {item for layer in _layers(image) for item in _locate(guard, layer)}
        except ocr.OcrError as exc:
            raise Blocked(str(exc)) from None
        draw = ImageDraw.Draw(image)
        counts = Counter()
        for label, regions in findings:
            counts[label] += 1
            for left, top, right, bottom in regions:
                # OCR의 우측·하단 끝은 배타적이다. 안티앨리어싱을 위해 사방 2픽셀만 더 덮는다.
                draw.rectangle((left-2, top-2, right+1, bottom+1), fill="black")
        return ImageCopy(_encode(image, data), dict(counts))
