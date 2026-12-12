"""영문 Windows처럼 출력 기본값이 CP1252여도 한글 안내와 경고를 출력한다."""

import os
import subprocess
import sys


def test_redirected_cli_output_is_utf8(tmp_path):
    config = tmp_path / "설정.json"
    config.write_text("{", encoding="utf-8")  # 공용 설정 경고도 한글로 출력
    result = subprocess.run(
        [sys.executable, "-m", "pii_guard.cli", "config"],
        env={
            **os.environ,
            "PYTHONUTF8": "0",
            "PYTHONIOENCODING": "cp1252",
            "PII_GUARD_HOME": str(tmp_path / "사용자"),
            "PII_GUARD_MACHINE_CONFIG": str(config),
        },
        capture_output=True, check=True, timeout=60,
    )
    assert "설정 파일" in result.stdout.decode("utf-8")
    assert "사용자" in result.stdout.decode("utf-8")
    assert "경고: PC 공용 설정" in result.stderr.decode("utf-8")
