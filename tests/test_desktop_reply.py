"""답변 검사는 클립보드를 읽고 정해진 상태와 수량만 보여 준다."""
import pytest

from pii_guard import desktop, native


@pytest.fixture
def reply(monkeypatch):
    original = "시험 응답에 포함된 가짜 고객 정보"
    snapshots = [(20, original), (20, original)]
    response = {
        "ok": True, "protocol": 195, "total": 2, "counts": {"전화": 2},
        "unsafe": True, "tokens": 3, "unknown": 1, "strict": False,
    }
    requests = []

    def handle(self, request):
        requests.append(request)
        return response

    def reject(*args, **kwargs):
        pytest.fail("답변 검사 중 클립보드 쓰기 또는 데스크톱 원문 기록이 호출됨")

    monkeypatch.setattr(desktop.clipboard, "snapshot_text", lambda: snapshots.pop(0))
    monkeypatch.setattr(desktop.clipboard, "set_text", reject)
    monkeypatch.setattr(desktop.clipboard, "replace_text", reject)
    monkeypatch.setattr(desktop.audit, "record", reject)
    monkeypatch.setattr(native.Host, "handle", handle)
    return original, snapshots, response, requests


def test_check_displays_counts_without_reply(reply):
    original, snapshots, response, requests = reply
    response["counts"] = {original: 2}
    response["text"] = original
    message = desktop._inspect_clipboard_reply()
    assert requests == [{"op": "inspect_reply", "text": original}]
    assert not snapshots
    assert "보호 대상 2건" in message and "토큰 3건" in message
    assert "미등록·구형 등 1건" in message and "링크·마크업 주의" in message
    assert original not in message


def test_zero_findings_and_full_size_reply(reply):
    _, snapshots, response, requests = reply
    text = "가" * 64_000
    snapshots[:] = [(20, text), (20, text)]
    response.update(total=0, counts={}, unsafe=False, tokens=0, unknown=0)
    message = desktop._inspect_clipboard_reply()
    assert requests[0]["text"] == text
    assert "보호 대상 0건" in message and "링크·마크업 감지 없음" in message
    assert "직접 확인" in message


@pytest.mark.parametrize(("text", "message"), [
    (" \n\t ", "검사할 답변이 없습니다"),
    ("가" * 64_001, "64,000자 이하"),
])
def test_invalid_clipboard_skips_host(reply, text, message):
    _, snapshots, _, requests = reply
    snapshots[:] = [(20, text)]
    assert message in desktop._inspect_clipboard_reply()
    assert not requests


@pytest.mark.parametrize("new_text", [None, "다른 글을 복사함"])
def test_clipboard_change_discards_result(reply, new_text):
    original, snapshots, _, requests = reply
    snapshots[1] = (21, original if new_text is None else new_text)
    assert "다시 검사하세요" in desktop._inspect_clipboard_reply()
    assert len(requests) == 1


@pytest.mark.parametrize("overrides", [
    {"ok": False, "error": "숨길 진단 원문"},
    {"ok": 1},
    {"protocol": 190},
    {"protocol": 195.0},
    {"counts": {"전화": 3}},
    {"counts": {"전화": True}},
    {"total": True},
    {"total": -1},
    {"total": 32_000, "counts": {"전화": 32_000}},
    {"tokens": 0},
    {"tokens": None},
    {"unknown": 4},
    {"unsafe": "false"},
    {"strict": 1},
])
def test_bad_response_has_fixed_safe_message(reply, overrides):
    original, _, response, _ = reply
    response.update(overrides)
    message = desktop._inspect_clipboard_reply()
    assert message == desktop._REPLY_UNAVAILABLE
    assert original not in message and "숨길 진단 원문" not in message


@pytest.mark.parametrize("failure", ["clipboard", "inspection"])
def test_reports_errors_without_showing_internal_details(reply, monkeypatch, failure):
    def raise_error(*args):
        raise OSError("숨길 진단 원문")

    if failure == "clipboard":
        monkeypatch.setattr(desktop.clipboard, "snapshot_text", raise_error)
    else:
        monkeypatch.setattr(native.Host, "handle", raise_error)
    assert desktop._inspect_clipboard_reply() == desktop._REPLY_UNAVAILABLE
