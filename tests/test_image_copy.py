"""단독 이미지의 픽셀 보존, 글자 단위 가림과 실패 경계."""
from io import BytesIO
from types import SimpleNamespace

import pytest
from PIL import Image, ImageOps, PngImagePlugin

from pii_guard import build_analyzer, ocr
from pii_guard.hooks import Blocked
from pii_guard.image_copy import redact_image


@pytest.fixture
def guard():
    return SimpleNamespace(analyzer=build_analyzer(confidential_terms=["SYNTHETIC-CONFIDENTIAL"]),
                           config={"strict_protection": True})


def encode(image, fmt="PNG", **kwargs):
    out = BytesIO()
    image.save(out, format=fmt, **kwargs)
    return out.getvalue()


@pytest.mark.parametrize("suffix, fmt", [
    (".jpg", "JPEG"), (".jpeg", "JPEG"), (".png", "PNG"), (".gif", "GIF"),
    (".webp", "WEBP"), (".bmp", "BMP"), (".tif", "TIFF"), (".tiff", "TIFF"),
])
def test_preserve_error_dialog(guard, monkeypatch, suffix, fmt):
    image = Image.new("RGB", (555, 146), "white")
    image.paste("orange", (7, 11, 50, 22))
    data = encode(image, fmt)
    monkeypatch.setattr(ocr, "recognize_symbols", lambda im: [
        [(r"Windows PowerShell 5.1.lnk", (20, 15, 400, 40), None)],
        [("파일을 찾을 수 없습니다. 다시 시도하십시오.", (20, 46, 400, 60), None)],
    ])
    out = redact_image(guard, data, suffix)
    assert out.counts == {} and data != out.data
    with Image.open(BytesIO(data)) as src, Image.open(BytesIO(out.data)) as result:
        assert result.format == "PNG" and result.size == src.size
        assert result.convert("RGBA").tobytes() == src.convert("RGBA").tobytes()


def test_partial_word_keeps_labels_and_strips_metadata(guard, monkeypatch):
    word = "TEL:010-2345-6789!"
    glyphs = [(5+i*9, 5, 14+i*9, 23) for i in range(len(word))]
    monkeypatch.setattr(ocr, "recognize_symbols", lambda im: [[(word, (5, 5, 167, 23), glyphs)]])
    image = Image.new("RGB", (200, 42), "white")
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "hidden metadata")
    data = encode(image, pnginfo=info) + b"trailing payload"
    out = redact_image(guard, data, ".png")
    assert out.counts == {"전화": 1}
    assert b"trailing payload" not in out.data and b"hidden metadata" not in out.data
    with Image.open(BytesIO(out.data)) as result:
        assert result.info == {}
        assert result.getpixel((35, 11)) == result.getpixel((163, 11)) == (255, 255, 255)
        assert result.crop((41, 5, 158, 23)).getextrema() == ((0, 0),) * 3


def test_transparent_images_cover_both_backgrounds(guard, monkeypatch):
    original = Image.new("RGBA", (200, 80), (155, 45, 14, 0))
    original.putpixel((190, 65), (1, 2, 3, 99))
    backgrounds = []

    def locate(im):
        backgrounds.append(im.getpixel((0, 0)))
        return [[("010-2345-6789", (8, 10, 122, 34), None)]]

    monkeypatch.setattr(ocr, "recognize_symbols", locate)
    out = redact_image(guard, encode(original), ".png")
    assert backgrounds == [(255, 255, 255), (0, 0, 0)]
    assert out.counts == {"전화": 1}
    with Image.open(BytesIO(out.data)) as result:
        assert result.getpixel((20, 20)) == (0, 0, 0, 255)
        assert result.getpixel((1, 1)) == (0, 0, 0, 0)
        assert result.getpixel((190, 65)) == (1, 2, 3, 99)


def test_empty_ocr_with_exif_rotation(guard, monkeypatch):
    original = Image.new("RGB", (15, 30), "white")
    original.paste("blue", (1, 1, 4, 6))
    exif = Image.Exif()
    exif[274], exif[315] = 6, "test author"
    data = encode(original, "JPEG", exif=exif)
    monkeypatch.setattr(ocr, "recognize_symbols", lambda im: [])
    out = redact_image(guard, data, ".jpg")
    with Image.open(BytesIO(data)) as src, Image.open(BytesIO(out.data)) as result:
        assert result.size == (30, 15) and not result.getexif()
        assert result.tobytes() == ImageOps.exif_transpose(src).tobytes()


def test_reject_invalid_or_multi_frame_inputs(guard, monkeypatch):
    monkeypatch.setattr(ocr, "recognize_symbols", lambda im: pytest.fail("unexpected OCR"))
    frame = Image.new("RGB", (30, 30), "white")
    animated = encode(frame, "GIF", save_all=True, append_images=[Image.new("RGB", (30, 30), "black")])
    for data, suffix in [(animated, ".gif"), (encode(frame), ".jpg"), (b"", ".png"), (b"x", ".png"),
                         (encode(Image.new("RGB", (4097, 1))), ".png"), (encode(frame), ".svg")]:
        with pytest.raises(Blocked):
            redact_image(guard, data, suffix)


def test_ocr_failure_and_strict_confidential_not_released(guard, monkeypatch):
    data = encode(Image.new("RGB", (200, 30), "white"))

    def failed(image):
        raise ocr.OcrError("OCR 실패")

    monkeypatch.setattr(ocr, "recognize_symbols", failed)
    with pytest.raises(Blocked, match="OCR"):
        redact_image(guard, data, ".png")
    monkeypatch.setattr(ocr, "recognize_symbols", lambda im: [
        [("SYNTHETIC-CONFIDENTIAL", (0, 0, 180, 22), None)],
    ])
    with pytest.raises(Blocked, match="기밀"):
        redact_image(guard, data, ".png")


def test_symbol_bounds_require_exact_correspondence():
    for invalid in [[], [[1, 1, 3, 4]], [[1, 1, 3, 4], [1, 4, 11, 6]],
                    [[1, 1, 3, 4], [True, 1, 3, 4]]]:
        with pytest.raises(ValueError):
            ocr._word_layout([[["AB", [1, 1, 9, 9], invalid]]], 20, 20, symbols=True)
