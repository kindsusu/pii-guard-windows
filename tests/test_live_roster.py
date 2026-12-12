"""Use generated names and an isolated test profile only."""

import base64
import json

import pytest

from pii_guard import cli
from pii_guard.native import Host
from pii_guard.tokens import TokenMap


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "profile"))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "machine.json"))
    return tmp_path


def test_native_reloads_on_roster_change(home):
    host = Host()
    ping = {"op": "ping"}
    assert host.handle(ping)["roster"] == "none"
    roster = home / "시험.csv"
    cli.save_config({"rosters": [str(roster)]})
    assert host.handle(ping)["roster"] == "missing"
    request = {"op": "check", "text": "가나다 접수"}
    assert not host.handle(request)["ok"]
    roster.write_text("성명\n하마차\n", encoding="utf-8")
    assert host.handle(ping)["roster"] == "ok"
    assert host.handle(request)["total"] == 0
    roster.write_text("성명\n하마차\n가나다\n", encoding="utf-8")
    assert host.handle(request)["total"] == 1
    roster.unlink()
    assert host.handle(ping)["roster"] == "cached"
    assert host.handle(request)["total"] == 1
    assert "가나다" not in json.dumps(host.handle(ping), ensure_ascii=False)


def test_native_sends_only_masked_preview(home):
    phone = "010-1234-5678"
    data = (phone + "\n" + "문서 " * 3000).encode("cp949")
    result = Host().handle({"op": "mask_file", "name": "확인.txt", "data": base64.b64encode(data).decode()})
    assert result["ok"] and result["truncated"]
    assert len(result["preview"]) == 8000 and phone not in result["preview"]
    assert result["counts"]["전화"] == 1
    assert result["preview"] == base64.b64decode(result["data"]).decode("cp949")[:8000]


def test_foreign_clipboard_stays_unchanged(home, monkeypatch):
    from pii_guard import clipboard

    foreign = TokenMap().token_for("PERSON", "가나다")
    monkeypatch.setattr(clipboard, "get_text", lambda: foreign)
    monkeypatch.setattr(clipboard, "set_text", lambda _: pytest.fail("foreign clipboard changed"))
    assert cli.main(["clip", "--restore"]) == 1
