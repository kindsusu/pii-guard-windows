"""Codex·Antigravity CLI(agy) 훅 연결 시험. 전부 지어낸 값이다."""

import io
import json
import re
from pathlib import Path

import pytest

from pii_guard import Roster, agents, build_analyzer
from pii_guard.hooks import Guard, run


@pytest.fixture()
def guard(tmp_path, monkeypatch):
    home = tmp_path / "pii-home"
    home.mkdir()
    monkeypatch.setenv("PII_GUARD_HOME", str(home))
    analyzer = build_analyzer(Roster.from_lists(["홍길동"], ["E2019034"]))
    return Guard(analyzer, {"rosters": [], "strict_names": []})


@pytest.fixture()
def work(tmp_path):
    folder = tmp_path / "work"
    folder.mkdir()
    (folder / "고객.csv").write_text("성명,연락처\n홍길동,010-1234-5678\n", encoding="utf-8")
    (folder / "메모.txt").write_text("회의 메모: 다음 주 일정 확인\n", encoding="utf-8")
    return folder


def text_of(result) -> str:
    return json.dumps(result, ensure_ascii=False)


def view_path(message: str) -> Path:
    return Path(re.search(r"대신 읽으십시오: (.+)$", message).group(1).strip())


# ── Codex ──
def codex(tool=None, event="PreToolUse", **extra):
    e = {"hook_event_name": event, "session_id": "s1", "turn_id": "t1", "model": "x", "permission_mode": "default"}
    if tool:
        e["tool_name"] = tool
    e.update(extra)
    return e


def test_codex_prompt_with_pii_is_blocked(guard):
    r = agents.handle("codex", codex(event="UserPromptSubmit", prompt="고객 홍길동님 010-1234-5678 안내", cwd="."), guard)
    assert r["decision"] == "block" and "010-1234-5678" not in text_of(r)
    assert set(r) == {"decision", "reason"}  # Codex가 모르는 칸은 넣지 않는다
    assert "Claude" not in r["reason"]


def test_codex_clean_prompt_passes(guard):
    assert agents.handle("codex", codex(event="UserPromptSubmit", prompt="코드 리뷰해 줘", cwd="."), guard) is None


def test_codex_shell_read_of_pii_file_points_to_masked_copy(guard, work):
    r = agents.handle("codex", codex("Bash", cwd=str(work), tool_input={"command": "Get-Content 고객.csv"}), guard)
    spec = r["hookSpecificOutput"]
    assert spec["permissionDecision"] == "deny"
    view = view_path(spec["permissionDecisionReason"])
    body = view.read_text(encoding="utf-8")
    assert "010-1234-5678" not in body and "홍길동" not in body and "[이름_" in body
    # 알려 준 사본을 명령으로 읽는 것은 허용
    again = agents.handle("codex", codex("Bash", cwd=str(work), tool_input={"command": f'Get-Content "{view}"'}), guard)
    assert again is None


def test_codex_clean_file_and_plain_commands_pass(guard, work):
    assert agents.handle("codex", codex("Bash", cwd=str(work), tool_input={"command": "Get-Content 메모.txt"}), guard) is None
    assert agents.handle("codex", codex("Bash", cwd=str(work), tool_input={"command": "git status"}), guard) is None


def test_codex_tool_output_with_pii_is_replaced(guard, work):
    r = agents.handle("codex", codex("Bash", event="PostToolUse", cwd=str(work), tool_input={"command": "x"},
                                     tool_response="고객 홍길동 010-1234-5678"), guard)
    assert r["decision"] == "block"
    assert "010-1234-5678" not in r["reason"] and "[전화_" in r["reason"]


def test_codex_apply_patch_into_protected_folder_is_denied(guard, tmp_path):
    home = tmp_path / "pii-home"
    patch = f"*** Begin Patch\n*** Add File: {home / 'x.txt'}\n+hi\n*** End Patch\n"
    r = agents.handle("codex", codex("apply_patch", cwd=str(tmp_path), tool_input={"command": patch}), guard)
    assert r["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_codex_apply_patch_with_tokens_makes_restored_copy(guard, work):
    from pii_guard.tokens import TOKEN_RE, TokenMap

    masked = agents.handle("codex", codex("Bash", event="PostToolUse", cwd=str(work), tool_input={"command": "x"},
                                          tool_response="고객 홍길동 010-1234-5678"), guard)["reason"]
    token = next(
        match.group(0) for match in TOKEN_RE.finditer(masked.split("도구 결과]", 1)[1])
        if match.group(1) == "전화"
    )
    out = work / "안내문.txt"
    out.write_text(f"연락처 {token}\n", encoding="utf-8")
    patch = f"*** Begin Patch\n*** Add File: 안내문.txt\n+연락처 {token}\n*** End Patch\n"
    r = agents.handle("codex", codex("apply_patch", event="PostToolUse", cwd=str(work), tool_input={"command": patch},
                                     tool_response="Success"), guard)
    restored = work / "안내문.restored.txt"
    assert restored.read_text(encoding="utf-8").strip() == "연락처 010-1234-5678"
    assert "010-1234-5678" not in text_of(r)
    assert TokenMap.load()


# ── agy ──
def agy(event, **extra):
    e = {"hookEventName": event, "conversationId": "c1", "workspacePaths": [], "modelName": "m"}
    e.update(extra)
    return e


def test_agy_first_invocation_with_pii_terminates(guard, work):
    r = agents.handle("agy", agy("PreInvocation", invocationNum=0, cwd=str(work), lastUserInput="홍길동님 010-1234-5678 확인"), guard)
    assert r["terminationBehavior"] == "terminate"
    assert set(r) == {"injectSteps", "terminationBehavior"}
    assert "010-1234-5678" not in text_of(r) and "Claude" not in text_of(r)


def test_agy_later_invocations_and_clean_prompt_pass(guard, work):
    assert agents.handle("agy", agy("PreInvocation", invocationNum=2, cwd=str(work), lastUserInput="홍길동님 010-1234-5678"), guard) == {}
    assert agents.handle("agy", agy("PreInvocation", invocationNum=0, cwd=str(work), lastUserInput="테스트 돌려 줘"), guard) == {}


def test_agy_view_file_of_pii_reads_masked_copy(guard, work):
    call = {"id": "1", "name": "view_file", "args": {"AbsolutePath": str(work / "고객.csv")}}
    r = agents.handle("agy", agy("PreToolUse", cwd=str(work), toolCall=call), guard)
    assert r["decision"] == "allow" and set(r) == {"decision", "overwrite"}  # agy는 거부 사유를 모델에 넘기지 않아 경로를 바꾼다
    view = Path(r["overwrite"]["AbsolutePath"])
    assert "010-1234-5678" not in view.read_text(encoding="utf-8")
    again = agents.handle("agy", agy("PreToolUse", cwd=str(work), toolCall={"id": "2", "name": "view_file", "args": {"AbsolutePath": str(view)}}), guard)
    assert again == {"decision": "ask"}  # 작업 폴더 밖 파일은 사용자의 평소 승인 절차에 맡긴다


def test_agy_clean_tool_calls_keep_normal_approval(guard, work):
    inside = agents.handle("agy", agy("PreToolUse", cwd=str(work), workspacePaths=[str(work)],
                                      toolCall={"id": "1", "name": "read_file", "args": {"Path": str(work / "메모.txt")}}), guard)
    assert inside == {"decision": "allow"}
    cmd = agents.handle("agy", agy("PreToolUse", cwd=str(work), workspacePaths=[str(work)],
                                   toolCall={"id": "2", "name": "run_command", "args": {"CommandLine": "git status"}}), guard)
    assert cmd == {"decision": "ask"}


@pytest.mark.parametrize("tool, key", [("read_file", "Path"), ("some_new_reader", "Target")])
def test_agy_other_file_tools_read_masked_copy(guard, work, tool, key):
    call = {"id": "1", "name": tool, "args": {key: str(work / "고객.csv")}}
    r = agents.handle("agy", agy("PreToolUse", cwd=str(work), toolCall=call), guard)
    assert "010-1234-5678" not in Path(r["overwrite"][key]).read_text(encoding="utf-8")


def test_agy_run_command_reading_pii_is_denied(guard, work):
    call = {"id": "1", "name": "run_command", "args": {"CommandLine": "type 고객.csv", "Cwd": str(work)}}
    r = agents.handle("agy", agy("PreToolUse", toolCall=call), guard)
    assert r["decision"] == "deny"


def test_agy_tool_result_is_overwritten(guard, work):
    call = {"id": "1", "name": "read_url_content", "args": {"Url": "https://example.com"}}
    r = agents.handle("agy", agy("PostToolUse", cwd=str(work), toolCall=call, result="담당 홍길동 010-1234-5678"), guard)
    assert set(r) == {"overwriteResult"} and "010-1234-5678" not in r["overwriteResult"]
    clean = agents.handle("agy", agy("PostToolUse", cwd=str(work), toolCall=call, result="날씨 맑음"), guard)
    assert clean == {}


def test_agy_web_search_with_pii_is_denied(guard, work):
    call = {"id": "1", "name": "search_web", "args": {"query": "홍길동 010-1234-5678"}}
    assert agents.handle("agy", agy("PreToolUse", cwd=str(work), toolCall=call), guard)["decision"] == "deny"


def test_fail_closed_shapes():
    assert agents.fail_closed("agy", agy("PostToolUse", toolCall={"name": "x", "args": {}}, result="a"), "오류")["overwriteResult"]
    assert agents.fail_closed("agy", agy("PreToolUse", toolCall={"name": "x", "args": {}}), "오류")["decision"] == "deny"
    assert agents.fail_closed("codex", codex("Bash", tool_input={}), "오류")["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert agents.fail_closed("codex", codex(event="UserPromptSubmit", prompt="x"), "오류")["decision"] == "block"


def test_agy_unreadable_input_still_denies():
    out = io.StringIO()
    assert run(io.StringIO("not json"), out, agent="agy") == 0
    assert json.loads(out.getvalue())["decision"] == "deny"


# ── 설치 ──
def test_install_keeps_other_hooks(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    path = agents.codex_hooks_path()
    path.parent.mkdir(parents=True)
    other = {"type": "command", "command": "other.exe"}
    path.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [other]}]}}), encoding="utf-8")
    agents.install_codex("C:/pg/pii-guard.exe")
    agents.install_codex("C:/pg/pii-guard.exe")  # 두 번 넣어도 하나만
    data = json.loads(path.read_text(encoding="utf-8"))
    cmds = [h["command"] for g in data["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert cmds.count("other.exe") == 1 and sum("--agent codex" in c for c in cmds) == 1
    agents.install_codex("C:/pg/pii-guard.exe", remove=True)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert [h["command"] for g in data["hooks"]["PreToolUse"] for h in g["hooks"]] == ["other.exe"]
    assert "UserPromptSubmit" not in data["hooks"]

    agy_path = agents.install_agy("C:/pg/pii-guard.exe")
    data = json.loads(agy_path.read_text(encoding="utf-8"))
    assert data["pii-guard"]["enabled"] and "--agent agy" in data["pii-guard"]["PreInvocation"][0]["command"]
    agents.install_agy("C:/pg/pii-guard.exe", remove=True)
    assert "pii-guard" not in json.loads(agy_path.read_text(encoding="utf-8"))
