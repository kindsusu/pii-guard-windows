"""로컬 OCR의 문자 처리와 실패 경로. 모든 시험 문서는 합성 데이터다."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from pii_guard import ocr


@pytest.fixture
def source(tmp_path, monkeypatch):
    path = tmp_path / "시험 문서.pdf"
    path.write_bytes(b"synthetic file")
    monkeypatch.setattr(ocr, "_windows_powershell", lambda: Path("windows/powershell.exe"))
    return path


def test_extract_uses_fixed_command_and_decodes_utf8(source, monkeypatch):
    def fake_run(command, **kwargs):
        assert command[-2] == "-Command"
        assert str(source) not in " ".join(command)
        assert kwargs["env"]["PII_GUARD_OCR_INPUT"] == str(source.resolve())
        assert kwargs["env"]["PII_GUARD_OCR_LANGUAGE"] == "ko-KR"
        assert kwargs["env"]["PII_GUARD_OCR_FORMAT"] == "pdf"
        assert "shell" not in kwargs
        assert kwargs["capture_output"] is True
        assert kwargs["timeout"] == ocr.TIMEOUT_SECONDS
        return subprocess.CompletedProcess(command, 0, "합성 시험\n".encode(), b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert ocr.extract(source) == "합성 시험"


@pytest.mark.parametrize(
    "status, expected",
    [
        (20, "Windows OCR 언어팩(en-US)"),
        (21, "Windows 내장 OCR"),
        (22, "원본을 수동으로"),
        (23, "글자를 읽지 못한 페이지"),
        (24, "100페이지"),
        (99, "원본을 수동으로"),
    ],
)
def test_extraction_error_keeps_source_data_out_of_message(source, monkeypatch, status, expected):
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, status, b"synthetic-raw-output", b"synthetic-file-name")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(ocr.OcrError, match=re.escape(expected)) as error:
        ocr.extract(source, "en")
    assert "synthetic-" not in str(error.value)


def test_ocr_never_returns_silently_for_empty_page(source, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], 0, b"  ", b""))
    with pytest.raises(ocr.OcrError, match="수동으로 확인"):
        ocr.extract(source)


def test_timeout_keeps_output_out_of_exception(source, monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("OCR", 300, output=b"synthetic-raw-output")

    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(ocr.OcrError, match="시간 제한") as error:
        ocr.extract(source)
    assert error.value.__suppress_context__


def test_ocr_rejects_unsupported_input(source):
    with pytest.raises(ocr.OcrError, match="언어는"):
        ocr.extract(source, "fr")
    with pytest.raises(ocr.OcrError, match="이미지와 PDF"):
        ocr.extract(source.with_suffix(".exe"))
    with pytest.raises(ocr.OcrError, match="파일을 읽을 수 없습니다"):
        ocr.extract(source.with_name("실종 파일.pdf"))


pytestmark_winocr = pytest.mark.skipif(sys.platform != "win32", reason="실제 OCR은 Windows에서 실행")


def _image_with_phone(phone):
    from PIL import Image, ImageDraw, ImageFont

    font = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Fonts" / "arial.ttf"
    image = Image.new("RGB", (1600, 360), "white")
    ImageDraw.Draw(image).text((70, 108), f"PHONE  {phone}", fill="black", font=ImageFont.truetype(str(font), 106))
    return image


@pytestmark_winocr
@pytest.mark.parametrize("suffix", [".png", ".jpg", ".bmp"])
def test_windows_ocr_reads_an_image(tmp_path, suffix):
    path = tmp_path / f"시험 전화번호{suffix}"
    _image_with_phone("010-2345-6789").save(path)
    assert "01023456789" in re.sub(r"\D", "", ocr.extract(path, language="en"))


@pytestmark_winocr
@pytest.mark.parametrize("suffix", [".pdf", ".tiff"])
def test_windows_ocr_reads_every_page_or_frame(tmp_path, suffix):
    path = tmp_path / f"두 페이지{suffix}"
    first = _image_with_phone("010-2345-6789")
    second = _image_with_phone("010-7654-3210")
    first.save(path, save_all=True, append_images=[second])
    pages = ocr.extract(path, language="en").split("\n\n")
    assert len(pages) == 2
    assert "01023456789" in re.sub(r"\D", "", pages[0])
    assert "01076543210" in re.sub(r"\D", "", pages[1])


@pytest.mark.parametrize("native_status", [20, 21])
def test_korean_uses_installed_local_fallback(source, monkeypatch, native_status):
    monkeypatch.delenv("PII_GUARD_OCR_ENGINE", raising=False)
    monkeypatch.setattr(
        subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], native_status, b"missing"),
    )
    node = ["bundled-node", "ocr_local.cjs"]
    monkeypatch.setattr(ocr, "_local_command", lambda: node)

    def recognize(renderer, worker, env, timeout):
        assert worker == node and renderer[0] == str(ocr._windows_powershell())
        assert env["PII_GUARD_OCR_LANGUAGE"] == "ko-KR"
        assert 0 < timeout <= ocr.TIMEOUT_SECONDS
        return subprocess.CompletedProcess(worker, 0, "반납 안내".encode())

    monkeypatch.setattr(ocr, "_recognize_local", recognize)
    assert ocr.extract(source) == "반납 안내"


def test_korean_prefers_windows_ocr(source, monkeypatch):
    monkeypatch.delenv("PII_GUARD_OCR_ENGINE", raising=False)
    monkeypatch.setattr(
        subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], 0, "반납 안내".encode()),
    )
    monkeypatch.setattr(ocr, "_local_command", lambda: pytest.fail("Windows OCR worked"))
    assert ocr.extract(source) == "반납 안내"


def test_forced_korean_fallback_still_fails_on_blank_page(source, monkeypatch):
    monkeypatch.setenv("PII_GUARD_OCR_ENGINE", "local")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("Forced local mode"))
    monkeypatch.setattr(ocr, "_local_command", lambda: ["bundled-node", "ocr_local.cjs"])
    monkeypatch.setattr(
        ocr, "_recognize_local", lambda *args: subprocess.CompletedProcess([], 23, b"synthetic-raw-output"),
    )
    with pytest.raises(ocr.OcrError, match="글자를 읽지 못한 페이지") as error:
        ocr.extract(source)
    assert "synthetic-" not in str(error.value)


def test_local_pipeline_propagates_renderer_failure():
    renderer = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'fixture'); sys.exit(24)"]
    node = [sys.executable, "-c", "import sys; print(sys.stdin.buffer.read().decode())"]
    result = ocr._recognize_local(renderer, node, os.environ.copy(), 10)
    assert result.returncode == 24


def test_local_pipeline_closes_renderer_when_worker_refuses_input():
    renderer = [sys.executable, "-c", "import time; time.sleep(30)"]
    node = [sys.executable, "-c", "import sys; sys.exit(23)"]
    result = ocr._recognize_local(renderer, node, os.environ.copy(), 10)
    assert result.returncode == 23 and not result.stdout
