"""Use synthetic pixels to verify the image protocol without invoking OCR."""

import base64
import hashlib
from io import BytesIO
from types import SimpleNamespace

import pytest
from PIL import Image

from pii_guard import build_analyzer, image_copy, native
from pii_guard.hooks import Blocked, Guard


def _png(color):
    with Image.new("RGB", (4, 4), color) as image, BytesIO() as stream:
        image.save(stream, "PNG")
        return stream.getvalue()


@pytest.fixture
def images(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path))
    tick = SimpleNamespace(monotonic=lambda: 50)
    monkeypatch.setattr(native, "time", tick)
    host = native.Host(Guard(build_analyzer(), {"rosters": [], "strict_names": []}))
    raw, masked = _png("white"), _png("black")

    def redact(guard, data, suffix):
        assert guard is host.guard and data == raw and suffix == ".png"
        return SimpleNamespace(data=masked, counts={"전화": 1})

    monkeypatch.setattr(image_copy, "redact_image", redact)
    request = dict(op="mask_file", format="safe-image-v3", site="chatgpt.com", index=2,
                   name="sample.png", data=base64.b64encode(raw).decode())
    return host, request, raw, masked, tick


def test_safe_image_returns_only_png_data_and_anonymous_name(images):
    host, request, _, masked, _ = images
    result = host.handle(request)
    assert result.pop("protocol") == native.PROTOCOL
    assert result == dict(ok=True, format="safe-image-v3", name="이미지-2.masked.png",
                          strict=False, ocr=True, truncated=False, counts={"전화": 1},
                          mime="image/png", preview="", data=base64.b64encode(masked).decode())


def test_image_copy_fingerprint_matches_only_checked_bytes(images):
    host, request, original, masked, tick = images
    out = host.handle(request)
    proof = {"name": out["name"], "size": len(masked), "sha256": hashlib.sha256(masked).hexdigest()}
    check = dict(op="check", text="", fileCount=1, files=[proof], site=request["site"],
                 format='safe-copy-v3')
    assert host.handle(check)["ok"]
    assert host.handle({**check, "files": [{**proof, "name": None}]})["ok"]
    for changes in (
        {"site": "gemini.google.com"}, {"site": None}, {"format": "other"}, {"files": []}, {"fileCount": 0},
        {"files": [{**proof, "name": request["name"]}]},
        {"files": [{**proof, "size": len(original), "sha256": hashlib.sha256(original).hexdigest()}]},
        {"files": [{**proof, "sha256": hashlib.sha256(masked[:-1] + b"X").hexdigest()}]},
    ):
        assert not host.handle({**check, **changes})["ok"]
    assert not native.Host(host.guard).handle(check)["ok"]
    tick.monotonic = lambda: 651
    assert not host.handle(check)["ok"]


def test_invalid_image_requests_and_engine_failures_are_not_approved(images, monkeypatch):
    host, request, _, _, _ = images
    for changes in (
        {"site": None}, {"site": "example.invalid"}, {"index": True}, {"index": 17},
        {"name": "report.docx"}, {"name": "x" * 256 + ".png"}, {"data": ""},
        {"data": "!!!"}, {"data": base64.b64encode(bytes(native.MAX_FILE_BYTES + 1)).decode()},
    ):
        assert not host.handle({**request, **changes})["ok"]
    assert not host._converted

    def fail(*args):
        raise Blocked("이미지를 검사할 수 없습니다.")

    monkeypatch.setattr(image_copy, "redact_image", fail)
    assert not host.handle(request)["ok"]
    monkeypatch.setattr(image_copy, "redact_image", lambda *args: SimpleNamespace(data=b"TEXT", counts={}))
    assert not host.handle(request)["ok"]
    assert not host._converted


def test_detected_pixels_are_masked_in_the_approved_copy(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path))
    guard = Guard(build_analyzer(), {"rosters": [], "strict_names": []})
    host = native.Host(guard)
    with Image.new("RGB", (160, 70), "white") as image, BytesIO() as stream:
        image.save(stream, "PNG")
        source = stream.getvalue()
    monkeypatch.setattr(image_copy.ocr, "recognize_symbols", lambda _image: [
        [("연락처", (10, 15, 36, 26), None), ("010-1234-5678", (44, 15, 136, 26), None)],
    ])
    result = host.handle(dict(op="mask_file", site="chatgpt.com", name="screenshot.png",
                              format="safe-image-v3", index=1, data=base64.b64encode(source).decode()))
    assert result["ok"] and result["counts"] == {"전화": 1} and result["preview"] == ""
    data = base64.b64decode(result["data"], validate=True)
    with Image.open(BytesIO(data)) as copy:
        assert copy.format == "PNG" and copy.size == (160, 70)
        assert copy.getpixel((80, 20)) == (0, 0, 0) and copy.getpixel((20, 20)) == (255, 255, 255)
    check = dict(op="check", text="", fileCount=1, site="chatgpt.com", format='safe-copy-v3')
    for candidate, expected in ((data, True), (source, False), (data + b"X", False)):
        item = dict(name=result["name"], size=len(candidate), sha256=hashlib.sha256(candidate).hexdigest())
        assert host.handle({**check, "files": [item]})["ok"] is expected


def test_image_respects_protection_policy(images):
    host, request, _, _, _ = images
    host.guard.config["strict_protection"] = True
    assert not host.handle(request)["ok"]
    assert not host._converted
