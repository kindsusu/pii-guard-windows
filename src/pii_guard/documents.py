"""한글(HWP·HWPX)·워드·PDF·파워포인트를 글(Markdown)로 읽는다. kordoc을 PC 안에서 실행한다.

kordoc: https://github.com/chrisryugj/kordoc (MIT)
- KORDOC_OFFLINE=1 로 실행해 외부 통신을 모두 막는다
- npx 처럼 인터넷에서 내려받아 실행하는 방식은 쓰지 않는다. 설치된 것만 쓴다

찾는 순서: 환경변수 PII_GUARD_KORDOC(cli.js 경로) → 배포 묶음의 kordoc 폴더 → 저장소의 tools/kordoc → PATH의 kordoc
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# kordoc으로 읽어서 가명본(Markdown)을 만드는 형식
DOC_SUFFIXES = {".hwp", ".hwpx", ".docx", ".pdf", ".pptx", ".odt"}
TIMEOUT_SECONDS = 90  # Claude Code 훅 제한 시간(120초)보다 짧게


class KordocMissing(RuntimeError):
    """kordoc이 설치되어 있지 않음."""


class DocumentUnreadable(RuntimeError):
    """읽을 수 있는 PDF 본문을 확인하지 못했다."""


_IMAGE_PLACEHOLDER = re.compile(r"""!\[[^\]\n]*\]\((?:\\.|[^)\n])*\)""")
_HTML_IMAGE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)

_CLI = Path("node_modules") / "kordoc" / "dist" / "cli.js"
_LAYOUT_ARGS = ("--plain", "--no-images", "--ocr-mode", "off", "--table-format", "gfm", "--silent")


def _bundle_dir() -> Path | None:
    """배포 묶음(pii-guard.exe 옆의 kordoc 폴더). 묶음으로 실행할 때만 있다."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "kordoc"
    return None


def _candidates() -> list[Path]:
    """kordoc 설치 폴더 후보 (node_modules 가 들어 있는 폴더)."""
    found = []
    configured = os.environ.get("PII_GUARD_KORDOC")
    if configured:  # cli.js 경로를 직접 준 경우
        found.append(Path(configured))
    bundle = _bundle_dir()
    if bundle:
        found.append(bundle / _CLI)
    found.append(Path(__file__).resolve().parents[2] / "tools" / "kordoc" / _CLI)
    return found


def kordoc_command() -> list[str]:
    """kordoc을 실행할 명령. 없으면 KordocMissing.

    node.exe는 kordoc 폴더 안의 것(배포 묶음)을 먼저 쓰고, 없으면 PC에 설치된 Node.js를 쓴다.
    """
    for script in _candidates():
        if not script.is_file():
            continue
        root = script.parents[3] if len(script.parents) > 3 else script.parent
        bundled_node = root / "node.exe"
        node = str(bundled_node) if bundled_node.is_file() else shutil.which("node")
        if not node:
            raise KordocMissing("Node.js가 없어 kordoc을 실행할 수 없음")
        return [node, str(script)]
    installed = shutil.which("kordoc")
    if installed:
        return [installed]
    raise KordocMissing("kordoc이 설치되어 있지 않음 (tools/kordoc 에서 npm install)")


def _env() -> dict:
    env = dict(os.environ)
    env["KORDOC_OFFLINE"] = "1"  # 외부 통신 차단
    env.setdefault("NO_COLOR", "1")
    return env


def _run(args: list[str]) -> bytes:
    result = subprocess.run(
        [*kordoc_command(), *args],
        env=_env(),
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    if result.returncode != 0:
        # 오류 문구에 문서 내용이 섞일 수 있어 그대로 옮기지 않는다
        raise RuntimeError(f"kordoc 실행 실패 (종료 코드 {result.returncode})")
    return result.stdout


def to_markdown(path: Path) -> str:
    """문서를 Markdown 글로 읽는다. 원문이 담긴 임시 파일을 남기지 않도록 화면 출력으로 받는다."""
    return _run([str(Path(path).resolve())]).decode("utf-8", errors="replace")


def pdf_table_text(path: Path) -> str:
    """좌표 기반 PDF 검사의 보조 입력. 스캔 쪽은 별도 좌표 OCR로 검사한다."""
    result = _run([*_LAYOUT_ARGS, "--format", "json", str(path)])
    try:
        data = json.loads(result)
        if data["success"] is not True or data["fileType"] != "pdf" or not isinstance(data["markdown"], str):
            raise ValueError
    except (KeyError, ValueError, TypeError, AttributeError):
        raise DocumentUnreadable("PDF의 본문 추출 결과를 확인하지 못했습니다. 원본을 확인해 주세요.") from None
    return _without_images(data["markdown"])


def hwp_layout_text(path: Path) -> str:
    """표의 원래 행과 열을 사용해 HWP 본문을 검사한다."""
    text = _run([*_LAYOUT_ARGS, str(path)]).decode("utf-8", errors="strict")
    return _without_images(text)


def _without_images(text: str) -> str:
    return _HTML_IMAGE.sub("", _IMAGE_PLACEHOLDER.sub("", text)).strip()


def markdown_to_hwpx(markdown_file: Path, hwpx_file: Path) -> None:
    """Markdown을 한글(HWPX) 문서로 만든다. 복원한 결과를 한글로 받을 때 쓴다."""
    _run(["generate", str(Path(markdown_file).resolve()), "-o", str(Path(hwpx_file).resolve())])
