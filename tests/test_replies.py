"""브라우저에서 합성 답변을 검사하고 승인한 토큰의 복원 정책을 확인한다."""
import io
import json
import struct
import sys

import pytest

from pii_guard import cli, protection, tokens
from pii_guard.hooks import Guard
from pii_guard.native import MAX_MESSAGE_BYTES, PROTOCOL, Host, read_message, write_message


@pytest.fixture()
def profile(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "profile"))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "common.json"))
    if sys.platform != "win32":
        def fake(data, *, protect):
            return data[::-1]
        for module in (protection, tokens, cli):
            monkeypatch.setattr(module, "_dpapi", fake)
    return tmp_path


@pytest.fixture()
def sample(profile):
    mapping = tokens.TokenMap()
    known = mapping.token_for("PERSON", "가상도담")
    another = mapping.token_for("PERSON", "가상라온")
    email = mapping.token_for("EMAIL_ADDRESS", "fixture.person+demo@example.invalid")
    mapping.save()
    return Host(), mapping, known, another, email


def reply(host, text, approved, purpose="view"):
    return host.handle({"op": "restore_text", "text": text, "purpose": purpose, "approvedTokens": approved})


def assert_blocked(result, *originals):
    assert result["ok"] is False and result["protocol"] == PROTOCOL
    assert isinstance(result["error"], str) and "text" not in result
    assert all(original not in json.dumps(result, ensure_ascii=False) for original in originals)


def test_desktop_warning_uses_separate_activity_source(profile):
    from pii_guard import audit, activity
    text = "연락처 010-0000-0000"
    response = Host(desktop=True).handle({"op": "inspect_reply", "text": text})
    assert response["total"] == 1
    rows = audit.read()
    assert len(rows) == 1 and rows[0]["surface"] == "Windows 트레이"
    assert "010-0000" not in str(rows)
    assert activity.monthly_report().results["주의"] == 1


def test_reply_inspection_returns_counts_only(sample):
    host, _, token, _, _ = sample
    expected = {"ok": True, "protocol": PROTOCOL, "total": 0, "counts": {}, "unsafe": False,
                "tokens": 2, "unknown": 0, "strict": False}
    assert host.handle({"op": "inspect_reply", "text": f"{token}에게 {token} 확인"}) == expected
    result = host.handle({"op": "inspect_reply", "text": f"{token} / 연락처 010-0000-0001"})
    assert result == {**expected, "total": 1, "counts": {"전화": 1}, "tokens": 1}


@pytest.mark.parametrize("text", (
    "https://example.invalid/path", "www.example.invalid", "example.invalid/path",
    "[본문](/test)", "[본문]: /test", "![본문](/test)", "<a href='/test'>본문</a>",
    "&lt;strong&gt;본문&lt;/strong&gt;", "h\u200bttps://example.invalid", "javascript:fixture",
))
def test_reply_reports_untrusted_links_and_markup(sample, text):
    host, _, token, _, _ = sample
    result = host.handle({"op": "inspect_reply", "text": f"{token}\n{text}"})
    assert result["ok"] and result["unsafe"] and result["tokens"] == 1
    assert_blocked(reply(host, f"{token}\n{text}", [token]), token, text, "가상도담")
    assert_blocked(reply(host, f"{token}(/relative)", [token]), token, "가상도담")


def test_restore_requires_all_tokens_approved_and_current(sample):
    host, _, token, another, email = sample
    foreign = tokens.TokenMap().token_for("PERSON", "가상솜별")
    text = f"{token} / {another}"
    assert_blocked(reply(host, text, [token]), token, another, "가상도담")
    result = reply(host, text, [token, another])
    assert result == {"ok": True, "protocol": PROTOCOL, "text": "가상도담 / 가상라온", "restored": 2,
                      "unknown": 0, "strict": False}
    assert reply(host, f"담당자 {email}", [email])["text"] == "담당자 fixture.person+demo@example.invalid"
    assert_blocked(reply(host, f"{token} / {foreign}", [token, foreign]), token, "가상도담")
    assert_blocked(reply(host, f"{token} / 연락처 010-0000-0001", [token]), "010-0000-0001")
    assert_blocked(reply(host, "일반 답변", [token]), token)


def test_tokens_with_old_or_wrong_format_are_counted_and_ineligible(sample):
    host, mapping, valid, _, _ = sample
    for wrong in ("[이름_0001]", f"이름_{mapping.scope}_0001", f"[이름 _ {mapping.scope}_0001]",
                  f"[이름_{mapping.scope.lower()}_0001]", f"[{valid}]", f"［이름_{mapping.scope}_0001］",
                  "[이름_ABCDEFGHIJKL_0009]", f"[고객명_{mapping.scope}_0001]"):
        text = f"{valid} {wrong}"
        result = host.handle({"op": "inspect_reply", "text": text})
        assert result["tokens"] == 2 and result["unknown"] == 1
        assert_blocked(reply(host, text, [valid]), valid, wrong)


@pytest.mark.parametrize("text", ("", "  ", "가" * 64001, None, [1], "\u0000원문", "\udfff"))
def test_replies_reject_invalid_input(sample, text):
    host, _, token, _, _ = sample
    assert_blocked(host.handle({"op": "inspect_reply", "text": text}))
    assert_blocked(reply(host, text, [token]))


def test_restore_rejects_bad_approval_contract_and_strict_copy(sample):
    host, _, token, _, _ = sample
    for approval in (None, token, [], [token, 9], [token] * 2049, ["[이름_0001]"]):
        assert_blocked(reply(host, token, approval), token)
    for purpose in (None, {}, ["view"], "print"):
        assert_blocked(reply(host, token, [token], purpose), token)
    copied = reply(host, token, [token], "copy")
    assert copied["ok"] and copied["text"] == "가상도담"
    protection.update(strict=True)
    assert_blocked(reply(host, token, [token], "copy"), token)
    assert reply(host, token, [token], "view")["strict"]
    assert host.handle({"op": "check", "text": ""})["strict"]


def test_restore_validates_result_after_replacement(sample):
    host, mapping, token, _, _ = sample
    for content in ("https://example.invalid/test", "<b>가상</b>", "API_KEY=exampleFixtureValue",
                    "가" * 64001):
        unsafe = mapping.token_for("CONFIDENTIAL", content)
        mapping.save()
        text = f"{unsafe} / {token}"
        result = host.handle({"op": "inspect_reply", "text": text})
        assert result["ok"] and not result["unsafe"] and not result["total"]
        assert_blocked(reply(host, text, [token, unsafe]), "가상도담", unsafe)
    value = "example.invalid"
    made = mapping.token_for("CONFIDENTIAL", value)
    mapping.save()
    assert_blocked(reply(host, f"[안내]({made})", [made]), value)


def test_live_damaged_configuration_and_mapping_block_every_reply(sample, profile):
    host, _, token, _, _ = sample
    assert reply(host, token, [token])["ok"]
    path = profile / "common.json"
    for broken in ("{", '["성명"]', '{"rosters":"자료"}', '{"strict_names":[false]}'):
        path.write_text(broken, encoding="utf-8")
        assert_blocked(host.handle({"op": "inspect_reply", "text": token}), token)
        assert_blocked(reply(host, token, [token]), token)
        assert_blocked(host.handle({"op": "check", "text": "일반 안내"}))
    path.write_text("{}", encoding="utf-8")
    assert reply(host, token, [token])["ok"]
    protection.update(strict=True)
    protection._path().write_bytes(b"invalid")
    assert_blocked(reply(host, token, [token]), token)
    protection._path().unlink()
    tokens.default_map_path().write_bytes(b"invalid")
    assert_blocked(host.handle({"op": "inspect_reply", "text": token}), token)
    assert_blocked(reply(host, token, [token]), token)


def test_reply_audit_only_contains_counts_and_fixed_reason(sample):
    host, _, token, _, _ = sample
    assert reply(host, token, [token])["ok"]
    assert_blocked(reply(host, f"{token} 010-0000-0001", [token]), token)
    assert host.handle({"op": "inspect_reply", "text": f"{token} https://example.invalid/path"})["unsafe"]
    logs = "\n".join(log.read_text(encoding="utf-8") for log in (tokens.home_dir() / "activity").glob("*.jsonl"))
    assert "답변 검사" in logs and "답변 복원" in logs and "실명 복원" in logs
    assert all(secret not in logs for secret in (token, "가상도담", "010-0000-0001", "example.invalid"))


def test_native_message_rejects_invalid_frame_and_unknown_request(sample):
    host, _, _, _, _ = sample
    for message in ([], None, {"op": []}, {"op": "missing"}, {"op": "note"}):
        assert_blocked(host.handle(message))
    for frame in (struct.pack("<I", MAX_MESSAGE_BYTES + 1), struct.pack("<I", 0), struct.pack("<I", 8) + b"{}"):
        with pytest.raises(ValueError):
            read_message(io.BytesIO(frame))
    stream = io.BytesIO()
    write_message(stream, {"op": "ping"})
    stream.seek(0)
    assert read_message(stream) == {"op": "ping"}
