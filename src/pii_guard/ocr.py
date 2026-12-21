"""Windows 내장 OCR과 한국어 오프라인 OCR. 원본 이미지는 메모리에서 처리한다."""

from __future__ import annotations

import io
import json
import math
import os
import shutil
import struct
import subprocess
import time
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PIL.Image import Image

IMAGE_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp"})
SUPPORTED_SUFFIXES = IMAGE_SUFFIXES | {".pdf"}
LANGUAGES = {"ko": "ko-KR", "en": "en-US"}
MAX_PAGES = 100
TIMEOUT_SECONDS = 300
_MAX_RASTER_BYTES = 40 * 1024 * 1024
_MAX_RASTER_DIMENSION = 4096
_MAX_WORD_OUTPUT = 2 * 1024 * 1024
_MAX_WORDS = 10_000
_MAX_WORD_LENGTH = 512

# 배포 EXE와 소스 설치 모두 같은 코드를 쓰도록 고정된 명령으로 포함한다.
# 문서 경로와 언어는 환경으로 넘긴다. 문서의 내용은 명령이나 임시 파일에 들어가지 않는다.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $storageFile = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
    $fileAccess = [Windows.Storage.FileAccessMode, Windows.Storage, ContentType=WindowsRuntime]
    $randomStream = [Windows.Storage.Streams.IRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]
    $memoryStream = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]
    $bitmapDecoder = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $bitmapFrame = [Windows.Graphics.Imaging.BitmapFrame, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $bitmapEncoder = [Windows.Graphics.Imaging.BitmapEncoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $softwareBitmap = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $bitmapTransform = [Windows.Graphics.Imaging.BitmapTransform, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $pixelFormat = [Windows.Graphics.Imaging.BitmapPixelFormat, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $alphaMode = [Windows.Graphics.Imaging.BitmapAlphaMode, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $exifMode = [Windows.Graphics.Imaging.ExifOrientationMode, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $colorMode = [Windows.Graphics.Imaging.ColorManagementMode, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $pdfDocument = [Windows.Data.Pdf.PdfDocument, Windows.Data.Pdf, ContentType=WindowsRuntime]
    $pdfRenderOptions = [Windows.Data.Pdf.PdfPageRenderOptions, Windows.Data.Pdf, ContentType=WindowsRuntime]

    $methods = [System.WindowsRuntimeSystemExtensions].GetMethods() |
        Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 }
    $asOperation = $methods |
        Where-Object { $_.IsGenericMethodDefinition -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } |
        Select-Object -First 1
    $asAction = $methods |
        Where-Object { -not $_.IsGenericMethod -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' } |
        Select-Object -First 1
    if ($null -eq $asOperation -or $null -eq $asAction) { exit 21 }

    $rasterOnly = $env:PII_GUARD_OCR_RASTER -eq '1'
    if ($rasterOnly) {
        $binaryOutput = [Console]::OpenStandardOutput()
        $maxDimension = 2800
    } else {
        $ocrEngine = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
        $ocrResult = [Windows.Media.Ocr.OcrResult, Windows.Foundation, ContentType=WindowsRuntime]
        $languageType = [Windows.Globalization.Language, Windows.Globalization, ContentType=WindowsRuntime]
        $language = $languageType::new($env:PII_GUARD_OCR_LANGUAGE)
        $engine = $ocrEngine::TryCreateFromLanguage($language)
        if ($null -eq $engine) { exit 20 }
        $maxDimension = [int]$ocrEngine::MaxImageDimension
    }
    $maxPages = [int]$env:PII_GUARD_OCR_MAX_PAGES
} catch { exit 21 }

function Wait-OcrOperation($operation, [Type] $resultType) {
    $task = $asOperation.MakeGenericMethod($resultType).Invoke($null, @($operation))
    $task.Wait()
    # PowerShell must return the WinRT object rather than enumerate a projected collection.
    return ,$task.Result
}

function Write-OcrRaster($bitmap) {
    $encoded = $memoryStream::new()
    try {
        $encoder = Wait-OcrOperation ($bitmapEncoder::CreateAsync($bitmapEncoder::PngEncoderId, $encoded)) $bitmapEncoder
        $encoder.SetSoftwareBitmap($bitmap)
        $task = $asAction.Invoke($null, @($encoder.FlushAsync()))
        $task.Wait()
        $header = [BitConverter]::GetBytes([uint32]$encoded.Size)
        $binaryOutput.Write($header, 0, $header.Length)
        $source = [System.IO.WindowsRuntimeStreamExtensions]::AsStreamForRead($encoded.GetInputStreamAt(0))
        try { $source.CopyTo($binaryOutput) } finally { $source.Dispose() }
    } finally { $encoded.Dispose() }
}

function Get-OcrFrameText($frame) {
    if ($frame.PixelWidth -eq 0 -or $frame.PixelHeight -eq 0) { exit 22 }
    $transform = $bitmapTransform::new()
    $longer = [Math]::Max($frame.PixelWidth, $frame.PixelHeight)
    if ($longer -gt $maxDimension) {
        $scale = $maxDimension / [double]$longer
        $transform.ScaledWidth = [uint32][Math]::Max(1, [Math]::Floor($frame.PixelWidth * $scale))
        $transform.ScaledHeight = [uint32][Math]::Max(1, [Math]::Floor($frame.PixelHeight * $scale))
    }
    $read = $frame.GetSoftwareBitmapAsync(
        $pixelFormat::Bgra8, $alphaMode::Ignore, $transform, $exifMode::RespectExifOrientation, $colorMode::DoNotColorManage
    )
    $bitmap = Wait-OcrOperation $read $softwareBitmap
    try {
        if ($rasterOnly) {
            Write-OcrRaster $bitmap
            return
        }
        $result = Wait-OcrOperation ($engine.RecognizeAsync($bitmap)) $ocrResult
        $lines = foreach ($line in $result.Lines) { $line.Text }
        return [string]($lines -join "`n")
    } finally { $bitmap.Dispose() }
}

try {
    $file = Wait-OcrOperation ($storageFile::GetFileFromPathAsync($env:PII_GUARD_OCR_INPUT)) $storageFile
    $pages = [System.Collections.Generic.List[string]]::new()
    $stream = Wait-OcrOperation ($file.OpenAsync($fileAccess::Read)) $randomStream
    try {
        if ($env:PII_GUARD_OCR_FORMAT -eq 'pdf') {
            $pdf = Wait-OcrOperation ($pdfDocument::LoadFromStreamAsync($stream)) $pdfDocument
            if ($pdf.PageCount -gt $maxPages) { exit 24 }
            if ($pdf.PageCount -eq 0) { exit 23 }
            for ($index = 0; $index -lt $pdf.PageCount; $index++) {
                $page = $pdf.GetPage([uint32]$index)
                try {
                    $options = $pdfRenderOptions::new()
                    $width, $height = [double]$page.Size.Width, [double]$page.Size.Height
                    if ($width -le 0 -or $height -le 0) { exit 22 }
                    $longer = [Math]::Max($width, $height)
                    $scale = [Math]::Min($maxDimension, 2800) / $longer
                    $options.DestinationWidth = [uint32][Math]::Max(1, [Math]::Floor($width * $scale))
                    $options.DestinationHeight = [uint32][Math]::Max(1, [Math]::Floor($height * $scale))
                    $image = $memoryStream::new()
                    try {
                        $render = $page.RenderToStreamAsync($image, $options)
                        $task = $asAction.Invoke($null, @($render))
                        $task.Wait()
                        $image.Seek(0)
                        $decoder = Wait-OcrOperation ($bitmapDecoder::CreateAsync($image)) $bitmapDecoder
                        $pageText = Get-OcrFrameText $decoder
                        if (-not $rasterOnly) {
                            if ([string]::IsNullOrWhiteSpace($pageText)) { exit 23 }
                            $pages.Add($pageText)
                        }
                    } finally { $image.Dispose() }
                } finally { $page.Dispose() }
            }
        } else {
            $decoder = Wait-OcrOperation ($bitmapDecoder::CreateAsync($stream)) $bitmapDecoder
            if ($decoder.FrameCount -gt $maxPages) { exit 24 }
            if ($decoder.FrameCount -eq 0) { exit 23 }
            for ($index = 0; $index -lt $decoder.FrameCount; $index++) {
                $frame = Wait-OcrOperation ($decoder.GetFrameAsync([uint32]$index)) $bitmapFrame
                $frameText = Get-OcrFrameText $frame
                if (-not $rasterOnly) {
                    if ([string]::IsNullOrWhiteSpace($frameText)) { exit 23 }
                    $pages.Add($frameText)
                }
            }
        }
    } finally { $stream.Dispose() }

    if ($rasterOnly) {
        $completed = [BitConverter]::GetBytes([uint32]0)
        $binaryOutput.Write($completed, 0, $completed.Length)
        $binaryOutput.Flush()
        exit 0
    }
    if ($pages.Count -eq 0) { exit 23 }
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    [Console]::Out.Write([string]::Join("`n`n", $pages))
} catch {
    # WinRT errors may include the original file path. Python receives only the status.
    exit 22
}
"""


class OcrError(RuntimeError):
    """문서 경로나 인식 문구를 노출하지 않는 OCR 오류."""


def _windows_powershell() -> Path:
    if sys.platform != "win32":
        raise OcrError("OCR은 Windows 내장 OCR 기능이 있는 PC에서 지원합니다.")
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    return root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def _local_command() -> list[str] | None:
    if getattr(sys, "frozen", False):
        root = Path(sys.executable).resolve().parent / "kordoc"
        node = root / "node.exe"
    else:
        root = Path(__file__).resolve().parents[2] / "tools" / "kordoc"
        node_path = shutil.which("node")
        if not node_path:
            return None
        node = Path(node_path)
    script = root / "ocr_local.cjs"
    data = root / "node_modules" / "@tesseract.js-data" / "kor" / "4.0.0_best_int" / "kor.traineddata.gz"
    if node.is_file() and script.is_file() and data.is_file():
        return [str(node), str(script)]
    return None


def recognize_words(
    image: Image, *, timeout: float = TIMEOUT_SECONDS,
) -> list[list[tuple[str, tuple[int, int, int, int]]]]:
    """한 장의 이미지를 한국어 오프라인 OCR로 읽고 각 단어의 픽셀 범위를 반환한다."""
    return _read_layout(image, timeout, symbols=False)


def recognize_symbols(image: Image, *, timeout: float = TIMEOUT_SECONDS):
    """단어와 좌표, 그리고 정확히 대응하는 글자별 좌표가 있으면 함께 반환한다."""
    return _read_layout(image, timeout, symbols=True)


def _read_layout(image: Image, timeout: float, *, symbols: bool):
    width, height = image.size
    if not (0 < width <= _MAX_RASTER_DIMENSION and 0 < height <= _MAX_RASTER_DIMENSION):
        raise OcrError("OCR 이미지의 크기가 허용 범위를 벗어났습니다.")
    if not (math.isfinite(timeout) and 0 < timeout <= TIMEOUT_SECONDS):
        raise OcrError("OCR 시간 제한이 허용 범위를 벗어났습니다.")
    command = _local_command()
    if not command:
        raise OcrError("한국어 오프라인 OCR을 시작하지 못했습니다. 프로그램을 다시 설치하십시오.")
    try:
        with io.BytesIO() as buffer:
            pixels = image.convert("RGB")
            try:
                pixels.info.clear()
                pixels.save(buffer, format="PNG")
            finally:
                pixels.close()
            frame = buffer.getvalue()
        if not 0 < len(frame) <= _MAX_RASTER_BYTES:
            raise OcrError("OCR 이미지의 용량이 허용 범위를 벗어났습니다.")
        run = subprocess.run(
            [*command, "--symbols" if symbols else "--words"], input=struct.pack("<I", len(frame)) + frame + b"\0" * 4,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={key: value for key, value in os.environ.items()
                 if key.upper() not in {"NODE_OPTIONS", "NODE_PATH", "PII_GUARD_OCR_INPUT"}},
            timeout=timeout, check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        raise OcrError("OCR 시간 제한을 넘었습니다. 문서를 나누거나 원본을 수동으로 확인하십시오.") from None
    except (OSError, ValueError):
        raise OcrError("한국어 오프라인 OCR을 시작하지 못했습니다.") from None
    if run.returncode == 25:
        raise OcrError("한국어 오프라인 OCR을 시작하지 못했습니다. 프로그램을 다시 설치하십시오.")
    if run.returncode or not 0 < len(run.stdout) <= _MAX_WORD_OUTPUT:
        raise OcrError("OCR 좌표를 확인하지 못했습니다. 파일이나 스캔 상태를 확인하십시오.")
    try:
        return _word_layout(json.loads(run.stdout.decode("utf-8")), width, height, symbols=symbols)
    except (UnicodeError, ValueError, RecursionError):
        raise OcrError("OCR 좌표를 확인하지 못했습니다. 파일이나 스캔 상태를 확인하십시오.") from None


def _word_layout(data, width: int, height: int, *, symbols=False):
    if not isinstance(data, list) or len(data) > _MAX_WORDS:
        raise ValueError
    result = []
    count = 0
    for line in data:
        if not isinstance(line, list) or not line:
            raise ValueError
        count += len(line)
        if count > _MAX_WORDS:
            raise ValueError
        words = []
        for item in line:
            if not isinstance(item, list) or len(item) != (3 if symbols else 2):
                raise ValueError
            word, box = item[:2]
            if (not isinstance(word, str) or not 0 < len(word) <= _MAX_WORD_LENGTH or not word.strip()
                    or not word.isprintable() or "\ufffd" in word):
                raise ValueError
            if not isinstance(box, list) or len(box) != 4 or any(type(coord) is not int for coord in box):
                raise ValueError
            x0, y0, x1, y1 = box
            if not (0 <= x0 < x1 <= width and 0 <= y0 < y1 <= height):
                raise ValueError
            if not symbols:
                words.append((word, tuple(box)))
                continue
            chars = item[2]
            if chars is not None:
                if not isinstance(chars, list) or len(chars) != len(word):
                    raise ValueError
                for rect in chars:
                    if (not isinstance(rect, list) or len(rect) != 4
                            or any(type(c) is not int for c in rect)
                            or not x0 <= rect[0] < rect[2] <= x1 or not y0 <= rect[1] < rect[3] <= y1):
                        raise ValueError
                chars = [tuple(rect) for rect in chars]
            words.append((word, tuple(box), chars))
        result.append(words)
    return result


def _recognize_local(
    powershell: list[str], node: list[str], env: dict[str, str], timeout: float,
) -> subprocess.CompletedProcess[bytes]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    node_env = {key: value for key, value in env.items()
                if key.upper() not in {"NODE_OPTIONS", "NODE_PATH", "PII_GUARD_OCR_INPUT"}}
    deadline = time.monotonic() + timeout
    # PNG 한 장씩 읽어 파이프로 전달한다. PDF 페이지·TIFF 프레임도 디스크에 쓰지 않는다.
    with subprocess.Popen(
        powershell, env={**env, "PII_GUARD_OCR_RASTER": "1"}, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=flags,
    ) as raster:
        try:
            assert raster.stdout is not None
            with subprocess.Popen(
                node, env=node_env, stdin=raster.stdout, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, creationflags=flags,
            ) as worker:
                raster.stdout.close()
                try:
                    output, _ = worker.communicate(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.communicate()
                    raise
            if worker.returncode in (23, 25):
                # 작업자가 빈 페이지 또는 OCR 초기화 실패로 먼저 종료하면 렌더러의 파이프도 닫힌다.
                return subprocess.CompletedProcess(node, worker.returncode, output)
            rendered = raster.wait(timeout=max(0, deadline - time.monotonic()))
            return subprocess.CompletedProcess(node, rendered or worker.returncode, output)
        finally:
            if raster.poll() is None:
                raster.kill()


def extract(path: Path, language: str = "ko") -> str:
    """이미지의 모든 프레임이나 PDF의 모든 페이지를 OCR로 읽는다.

    결과에는 개인정보가 들어갈 수 있으므로 호출자가 가명 처리와 검토를 거친 뒤 내보낸다.
    Windows 한국어 OCR을 사용할 수 없으면 묶음에 포함된 한국어 모델로 인식한다.
    일부 페이지를 읽지 못하면 OcrError를 낸다.
    """
    if language not in LANGUAGES:
        raise OcrError("OCR 언어는 ko(한국어) 또는 en(영어)으로 지정하십시오.")
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_SUFFIXES:
        raise OcrError("OCR은 PNG·JPEG·TIFF·BMP 이미지와 PDF를 읽을 수 있습니다.")
    powershell = _windows_powershell()
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            raise OcrError("OCR할 파일을 읽을 수 없습니다.")
    except (OSError, ValueError):
        raise OcrError("OCR할 파일을 읽을 수 없습니다.") from None

    language_tag = LANGUAGES[language]
    env = {
        **os.environ,
        "PII_GUARD_OCR_INPUT": str(resolved),
        "PII_GUARD_OCR_LANGUAGE": language_tag,
        "PII_GUARD_OCR_FORMAT": "pdf" if suffix == ".pdf" else "image",
        "PII_GUARD_OCR_MAX_PAGES": str(MAX_PAGES),
    }
    command = [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT]
    env["PII_GUARD_OCR_RASTER"] = "0"
    started = time.monotonic()
    try:
        if language == "ko" and os.environ.get("PII_GUARD_OCR_ENGINE") == "local":
            run = subprocess.CompletedProcess(command, 20, b"")
        else:
            run = subprocess.run(
                command, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                timeout=TIMEOUT_SECONDS, check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        if language == "ko" and run.returncode in (20, 21):
            local = _local_command()
            if local:
                run = _recognize_local(command, local, env, max(0, TIMEOUT_SECONDS - (time.monotonic() - started)))
    except subprocess.TimeoutExpired:
        raise OcrError("OCR 시간 제한을 넘었습니다. 문서를 나누거나 원본을 수동으로 확인하십시오.") from None
    except (OSError, ValueError):
        raise OcrError("Windows PowerShell에서 OCR을 시작할 수 없습니다.") from None

    if run.returncode == 20:
        raise OcrError(f"Windows OCR 언어팩({language_tag})이 없습니다. Windows 설정에서 OCR 언어 기능을 설치하십시오.")
    if run.returncode == 21:
        raise OcrError("Windows 내장 OCR을 시작할 수 없습니다. Windows의 OCR 기능을 확인하십시오.")
    if run.returncode == 25:
        raise OcrError("한국어 오프라인 OCR을 시작하지 못했습니다. 프로그램을 다시 설치하십시오.")
    if run.returncode == 23:
        raise OcrError("글자를 읽지 못한 페이지가 있습니다. 원본을 수동으로 확인하십시오.")
    if run.returncode == 24:
        raise OcrError(f"OCR은 최대 {MAX_PAGES}페이지까지 처리합니다. 문서를 나눠 주십시오.")
    if run.returncode:
        raise OcrError("OCR로 문서를 읽지 못했습니다. 파일 형식·잠금 상태를 확인하거나 원본을 수동으로 확인하십시오.")

    try:
        content = run.stdout.decode("utf-8-sig").strip()
    except UnicodeError:
        raise OcrError("OCR 결과를 읽을 수 없습니다. 원본을 수동으로 확인하십시오.") from None
    if not content:
        raise OcrError("OCR에서 글자를 읽지 못했습니다. 원본을 수동으로 확인하십시오.")
    return content
