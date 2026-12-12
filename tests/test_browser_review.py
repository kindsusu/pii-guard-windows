"""가명 처리 검토와 실명 복사의 브라우저 메시지 흐름을 Node에서 시험한다."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_browser_review_and_restore_workflow():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node 없음")
    result = subprocess.run(
        [node, str(ROOT / "tests/js/content_harness.mjs"), str(ROOT / "extension/content.js")],
        capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
