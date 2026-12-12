"""처리 기록. 언제·어디서·무엇을 했는지 남고, 원래 값은 남지 않아야 한다. 가짜 데이터만 쓴다."""

import base64
import json

import pytest

from pii_guard import Roster, audit, build_analyzer
from pii_guard.cli import main
from pii_guard.hooks import Guard, handle
from pii_guard.native import Host

SECRETS = ("홍길동", "010-1234-5678", "12하 3456", "박서준", "010-2222-3333")


@pytest.fixture()
def guard(tmp_path, monkeypatch):
    home = tmp_path / "pii-home"
    home.mkdir()
    monkeypatch.setenv("PII_GUARD_HOME", str(home))
    monkeypatch.setenv("PII_GUARD_VIEW", str(tmp_path / "view"))
    monkeypatch.delenv("PII_GUARD_AUDIT", raising=False)
    analyzer = build_analyzer(Roster.from_lists(["홍길동", "박서준"], ["E2019034"]))
    return Guard(analyzer, {"rosters": [], "strict_names": []})


def log_text() -> str:
    return "".join(p.read_text(encoding="utf-8") for p in audit.log_dir().glob("*.jsonl"))


def no_values(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text


def test_claude_code_events_are_recorded_without_values(guard, tmp_path):
    handle({"hook_event_name": "UserPromptSubmit", "prompt": "홍길동 고객 010-1234-5678, 12하 3456 반납"}, guard)

    work = tmp_path / "work"
    work.mkdir()
    memo = work / "박서준_메모.txt"
    memo.write_text("고객 박서준님 010-2222-3333\n", encoding="utf-8")
    handle({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": str(memo)}, "cwd": str(work)}, guard)
    handle({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": f"type {memo.name}"}, "cwd": str(work)}, guard)
    handle({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "dir"},
            "tool_response": {"stdout": "담당 홍길동 010-1234-5678"}, "cwd": str(work)}, guard)

    rows = audit.read()
    assert [(r["surface"], r["action"], r["result"]) for r in rows] == [
        ("Claude Code", "입력", "차단"),
        ("Claude Code", "파일 읽기", "가명 사본"),
        ("Claude Code", "도구 Bash", "차단"),
        ("Claude Code", "도구 결과 Bash", "가명 처리"),
    ]
    assert rows[0]["counts"] == {"이름": 1, "전화": 1, "차량번호": 1}
    assert rows[1]["target"].endswith(".masked.txt")
    assert all(r["time"] for r in rows)
    no_values(log_text())


def test_web_events_are_recorded_without_values(guard):
    host = Host(guard)
    host.handle({"op": "mask_text", "text": "고객 박서준님 010-2222-3333"})
    host.handle({"op": "check", "text": "홍길동 010-1234-5678"})
    host.handle({"op": "mask_file", "name": "홍길동_메모.txt",
                 "data": base64.b64encode("고객 홍길동님 010-1234-5678".encode()).decode()})
    host.handle({"op": "mask_file", "name": "사진.png", "data": base64.b64encode(b"\x89PNG").decode()})
    host.handle({"op": "note", "code": "file-too-large"})
    host.handle({"op": "note", "code": "홍길동 010-1234-5678"})  # 정해 두지 않은 사유는 남기지 않는다
    host.handle({"op": "ping"})  # 아무 일 없는 요청은 남기지 않는다

    rows = audit.read()
    assert [(r["surface"], r["action"], r["result"]) for r in rows] == [
        ("웹", "보내기·붙여넣기", "가명 처리"),
        ("웹", "나가는 요청", "차단"),
        ("웹", "파일 올리기", "가명 사본"),
        ("웹", "파일 올리기", "차단"),
        ("웹", "파일 올리기", "차단"),
    ]
    assert rows[-1]["reason"] == "5MB 초과 파일"
    no_values(log_text())


def test_audit_can_be_turned_off(guard, monkeypatch):
    monkeypatch.setenv("PII_GUARD_AUDIT", "0")
    handle({"hook_event_name": "UserPromptSubmit", "prompt": "홍길동 010-1234-5678"}, guard)
    assert audit.read() == []


def test_log_command(guard, tmp_path, capsys):
    Host(guard).handle({"op": "mask_text", "text": "고객 박서준님 010-2222-3333"})
    assert main(["log", "--summary"]) == 0
    out = capsys.readouterr().out
    assert "웹 · 가명 처리: 1건" in out
    csv_path = tmp_path / "기록.csv"
    assert main(["log", "--csv", str(csv_path)]) == 0
    text = csv_path.read_text(encoding="utf-8-sig")
    assert "보내기·붙여넣기" in text
    no_values(text)
    assert json.loads((audit.log_dir() / next(audit.log_dir().glob("*.jsonl")).name).read_text(encoding="utf-8").splitlines()[0])
