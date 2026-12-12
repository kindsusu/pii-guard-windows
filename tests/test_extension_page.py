"""확장 프로그램 2차 방어(page.js)가 claude.ai·ChatGPT·Gemini 요청 본문에서 글을 꺼내 검사하는지 Node로 확인한다."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def results():
    node = shutil.which("node")
    if not node:
        pytest.skip("node 없음")
    out = subprocess.run(
        [node, str(ROOT / "tests" / "js" / "page_harness.mjs"), str(ROOT / "extension" / "page.js")],
        capture_output=True, timeout=60, check=True,
    )
    return json.loads(out.stdout.decode("utf-8"))


def test_gemini_form_body_is_decoded_and_blocked(results):
    r = results["gemini_form"]
    assert "홍길동 010-1234-5678" in r["checked"]  # % 인코딩과 JSON 속 JSON을 풀어서 봄
    assert not r["sent"] and r["blocked"]


def test_gemini_clean_request_passes(results):
    r = results["gemini_clean"]
    assert "안녕하세요" in r["checked"] and r["sent"]


def test_chatgpt_conversation_is_checked(results):
    r = results["chatgpt_json"]
    assert "900101-1234567" in r["checked"] and not r["sent"]


def test_chatgpt_raw_upload_blocked_masked_allowed(results):
    assert results["chatgpt_raw_upload"]["blocked"] == ["raw-upload"]
    assert results["chatgpt_masked_upload"]["sent"]


def test_unrelated_site_not_checked(results):
    assert results["other_site_ignored"]["sent"] and not results["other_site_ignored"]["checked"]
