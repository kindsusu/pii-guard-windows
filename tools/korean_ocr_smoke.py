"""Exercise Korean offline OCR with generated text and the installed Windows EXE."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont


def _korean_font() -> ImageFont.FreeTypeFont:
    windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    path = Path(os.environ.get("PII_GUARD_SMOKE_KOREAN_FONT") or windows / "Fonts" / "malgun.ttf")
    if not path.is_file():
        raise RuntimeError("Korean OCR fixture needs Malgun Gothic or PII_GUARD_SMOKE_KOREAN_FONT.")
    return ImageFont.truetype(str(path), 88)


def _page(label: str, phone: str, font: ImageFont.FreeTypeFont) -> Image.Image:
    image = Image.new("RGB", (1500, 440), "white")
    draw = ImageDraw.Draw(image)
    draw.text((60, 54), label, fill="black", font=font)
    draw.text((60, 235), phone, fill="black", font=font)
    return image


def _check(exe: Path, source: Path, expected: list[tuple[str, str]], env: dict[str, str]) -> None:
    result = subprocess.run(
        [exe, "ocr", source, "--language", "ko"], env=env, capture_output=True, timeout=90, check=False,
    )
    if result.returncode:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Korean OCR failed for {source.suffix}: {message}")
    stem = f"{source.name}.ocr.masked"
    masked = (source.parent / f"{stem}.md").read_text(encoding="utf-8")
    report = (source.parent / f"{stem}.report.md").read_text(encoding="utf-8")
    compact = re.sub(r"\s+", "", masked)
    if masked.count("[전화_") != len(expected):
        raise RuntimeError(f"Korean OCR phone token count mismatch in {source.suffix}.")
    for label, phone in expected:
        digits = re.sub(r"\D", "", phone)
        if re.sub(r"\s+", "", label) not in compact:
            raise RuntimeError(f"Korean OCR did not recognize the synthetic Hangul label in {source.suffix}.")
        if digits in re.sub(r"\D", "", masked) or digits in re.sub(r"\D", "", report):
            raise RuntimeError(f"Korean OCR output retained the synthetic phone in {source.suffix}.")
    print(f"Korean offline OCR recognized and masked {len(expected)} page(s) from {source.suffix}.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    default_dir = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "pii-guard"
    parser.add_argument("--exe", type=Path, default=default_dir / "pii-guard.exe")
    args = parser.parse_args()
    if sys.platform != "win32" or not args.exe.is_file():
        parser.error("Run on Windows with a built PII Guard EXE.")
    font = _korean_font()
    cases = [("반납 안내", "010-1122-3344"), ("연락처 확인", "010-3344-5566")]
    with tempfile.TemporaryDirectory(prefix="pii-guard-korean-ocr-") as directory:
        root = Path(directory)
        env = {
            **os.environ,
            "PII_GUARD_HOME": str(root / "test-data"),
            "PII_GUARD_MACHINE_CONFIG": str(root / "test-machine.json"),
            "PII_GUARD_OCR_ENGINE": "local",
            "PII_GUARD_AUDIT": "0",
        }
        for suffix in (".png", ".pdf", ".tiff"):
            # Pillow retains PDF encoder settings on appended images. Render fresh pages per format.
            first, second = [_page(*case, font) for case in cases]
            source = root / f"한글 시험{suffix}"
            if suffix == ".png":
                first.save(source)
                _check(args.exe, source, cases[:1], env)
            else:
                first.save(source, save_all=True, append_images=[second])
                _check(args.exe, source, cases, env)


if __name__ == "__main__":
    main()
