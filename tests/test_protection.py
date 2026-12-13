"""합성 자료만 사용해 공개판 보호 설정과 명령·웹 연동을 확인한다."""
import json
import sys
import pytest

from pii_guard import cli, protection, tokens
from pii_guard.native import Host


@pytest.fixture
def profile(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "profile"))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "common.json"))
    if sys.platform != "win32":
        # 실제 암호화와 계정별 저장은 Windows CI에서 검증한다.
        def fake(data, *, protect):
            return data[::-1]
        for module in protection, tokens, cli:
            monkeypatch.setattr(module, "_dpapi", fake)
    return tmp_path


def test_live_settings_and_no_cleartext(profile, capsys):
    host = Host()
    plain = "신규 가상별빛 프로젝트"
    assert host.handle({"op": "check", "text": plain})["total"] == 0
    source = profile / "terms.txt"
    source.write_text("가상별빛\n가상별빛\n", encoding="utf-8-sig")
    assert cli.main(["config", "--strict-protection", "on", "--terms-file", str(source)]) == 0
    assert "가상별빛" not in capsys.readouterr().out
    assert "가상별빛".encode() not in protection._path().read_bytes()
    assert protection.read() == (True, ("가상별빛",))
    assert host.handle({"op": "ping"})["strict"] is True
    for request in [
        {"op": "mask_file", "name": "doc.txt", "data": "aGk="},
        {"op": "check", "text": "", "fileCount": 1},
        {"op": "mask_text", "text": plain},
        {"op": "mask_text", "text": "비밀번호: example_fixture"},
        {"op": "check", "text": "text", "fileCount": -1},
    ]:
        result = host.handle(request)
        assert not result["ok"] and "가상별빛" not in str(result)
    assert host.handle({"op": "check", "text": plain})["counts"] == {"기밀": 1}
    assert host.handle({"op": "mask_text", "text": "일반 안내"})["strict"] is True
    assert cli.main(["config", "--strict-protection", "off"]) == 0
    result = host.handle({"op": "mask_text", "text": plain})
    assert result["ok"] and "[기밀_" in result["text"] and "가상별빛" not in result["text"]
    assert host.handle({"op": "check", "text": result["text"]})["total"] == 0
    for log in (tokens.home_dir() / "activity").glob("*jsonl"):
        assert "가상별빛" not in log.read_text(encoding="utf-8")
    protection.update(terms_text="")
    assert host.handle({"op": "check", "text": plain})["total"] == 0


def test_damaged_or_changed_settings(profile):
    protection.update(strict=True)
    for text in ("가", "A" * 101, "\n".join(str(i) for i in range(100, 601))):
        with pytest.raises(ValueError):
            protection.update(terms_text=text)
    with pytest.raises(ValueError):
        protection.update(expected=(False, ()), strict=False)
    assert protection.read() == (True, ())
    protection._path().write_bytes(b"invalid")
    assert not Host().handle({"op": "check", "text": "일반 안내"})["ok"]


def test_strict_refuses_stale_roster(profile):
    roster = profile / "names.csv"
    roster.write_text("성명\n가나별\n", encoding="utf-8")
    cli.save_config({"rosters": [str(roster)]})
    protection.update(strict=True)
    host = Host()
    assert host.handle({"op": "ping"})["roster"] == "ok"
    roster.unlink()
    assert not host.handle({"op": "check", "text": "일반 안내"})["ok"]
    with pytest.raises(cli.RosterUnavailable):
        cli.build(cli.load_config())


def test_structured_secret_not_saved(profile):
    value = "test-only-value"
    host = Host()
    body, counts = host.guard.tokenize({"password": value, "메모": "테스트"})
    assert body["password"] == "[인증정보 삭제됨]" and counts["인증정보"] == 1
    assert value not in json.dumps(body)
    assert not tokens.default_map_path().exists()
