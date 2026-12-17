"""확장 프로그램의 요청 검사와 승인한 첨부 확인을 Node에서 검사한다."""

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
    assert "홍길동 010-1234-5678" in r["checked"]
    assert not r["sent"] and r["blocked"]


def test_gemini_clean_request_passes(results):
    r = results["gemini_clean"]
    assert "안녕하세요" in r["checked"] and r["sent"]


def test_chatgpt_conversation_is_checked(results):
    r = results["chatgpt_json"]
    assert "900101-1234567" in r["checked"] and not r["sent"]
    assert r["blocked"] == ["sensitive"]


@pytest.mark.parametrize("case", [
    "chatgpt_raw_upload", "chatgpt_changed_file", "chatgpt_changed_name", "chatgpt_no_approval",
])
def test_unapproved_attachments_blocked(results, case):
    assert results[case]["blocked"] == ["raw-upload"]
    assert not results[case]["sent"]


@pytest.mark.parametrize("case", [
    "chatgpt_masked_upload", "chatgpt_blob_without_name", "chatgpt_request_blob", "chatgpt_request_multipart",
])
def test_approved_attachments_checked_by_hash(results, case):
    r = results[case]
    assert r["sent"] and not r["blocked"]
    assert len(r["files"]) == 1
    assert r["files"][0]["sha256"] == "31f04768f7d5ab2a9c5506b6eb8262aa92b6926d7b9a57319559cbc4b8ada0b3"


@pytest.mark.parametrize("case", ["chatgpt_strict_upload", "native_check_failed", "native_check_invalid"])
def test_attachment_or_text_send_fails_closed_on_host_rejection(results, case):
    assert not results[case]["sent"]
    assert results[case]["blocked"] == ["check-failed"]


@pytest.mark.parametrize("case", ["uninspectable_upload", "unreadable_request"])
def test_uninspectable_attachment_blocked(results, case):
    assert not results[case]["sent"]
    assert results[case]["blocked"] == ["unreadable-request"]


@pytest.mark.parametrize(("case", "term"), [
    ("json_fields", "password=123456"),
    ("json_sensitive_key", "010-1234-5678"),
    ("form_fields", "password=samplevalue"),
])
def test_json_and_form_keys_are_part_of_the_security_check(results, case, term):
    assert not results[case]["sent"]
    assert term in results[case]["checked"]


@pytest.mark.parametrize("case", ["form_mutation", "xhr_form_mutation"])
def test_only_checked_form_snapshot_can_be_uploaded(results, case):
    assert results[case]["sent"]
    assert results[case]["body"] == ["attachment"]


def test_numeric_json_uses_exact_representation(results):
    assert results["json_large_integer"]["sent"]
    assert "serial=1234567890123456789" in results["json_large_integer"]["checked"]


def test_aborted_xhr_cannot_upload_after_check(results):
    assert not results["xhr_abort"]["sent"]
    assert not results["xhr_abort"]["blocked"]
    assert results["xhr_abort"]["repeatedSend"] == "InvalidStateError"


@pytest.mark.parametrize("case", [
    "fetch_preaborted", "fetch_unreadable_aborted", "fetch_aborted_during_check",
])
def test_aborted_fetch_keeps_site_reason_without_sending_or_reporting(results, case):
    r = results[case]
    assert r["preservedReason"]
    assert not r["sent"] and not r["blocked"]
    assert bool(r["checked"]) == (case == "fetch_aborted_during_check")


def test_unrelated_site_not_checked(results):
    assert results["other_site_ignored"]["sent"] and not results["other_site_ignored"]["checked"]


@pytest.mark.parametrize("transport", ["fetch", "xhr"])
def test_auth_works_without_inspection_while_conversation_requires_login(results, transport):
    for name in ("auth", "modal"):
        result = results[f"{name}_{transport}"]
        assert result["sent"] and "password=samplevalue" in result["body"]
        assert not result["checked"] and not result["blocked"]
    assert results[f"auth_location_{transport}"].endswith("?next=%2F%3Futm_content%3D180000000000")
    for name in ("guest", "guest_upload"):
        result = results[f"{name}_{transport}"]
        assert not result["sent"] and not result["checked"] and result["blocked"] == ["login-required"]
    result = results[f"logout_{transport}"]
    assert result["checked"] == "synthetic message"
    assert not result["sent"] and result["blocked"] == ["login-required"]


@pytest.mark.parametrize("transport", ["fetch", "xhr"])
def test_background_detection_blocks_without_chat_warning(results, transport):
    result = results[f"background_{transport}"]
    assert not result["sent"] and result["blocked"] == ["sensitive-background"]


def test_login_session_identical_in_chrome_worlds():
    extension = ROOT / "extension"
    scripts = json.loads((extension / "manifest.json").read_text(encoding="utf-8"))["content_scripts"]
    main, isolated = scripts
    assert main["world"] == "MAIN" and main["js"] == ["session.js", "page.js"]
    assert isolated["js"] == ["session-isolated.js", "content.js"]
    assert (extension / "session.js").read_bytes() == (extension / "session-isolated.js").read_bytes()
