"""브라우저 서비스 워커의 네이티브 메시지 연결을 합성 응답으로 시험한다."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_background_native_messaging():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node 없음")
    result = subprocess.run(
        [node, str(ROOT / "tests/js/background_harness.mjs"), str(ROOT / "extension/background.js")],
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
