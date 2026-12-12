"""Claude Code 밖의 코딩 에이전트(Codex, Antigravity CLI) 훅 연결.

    pii-guard hook --agent codex    ← Codex가 표준 입력으로 JSON을 넘긴다
    pii-guard hook --agent agy      ← Antigravity CLI(agy)가 표준 입력으로 JSON을 넘긴다

검사 규칙은 Claude Code 훅(hooks.py)과 같다. 여기서는 각 에이전트의 입력 모양을 hooks.py의 이벤트로
바꾸고, 그 결과를 각 에이전트가 알아듣는 응답으로 바꾼다.

에이전트별로 할 수 있는 것이 다르다 (2026. 12. 11. 기준, Codex 0.174.0·agy 1.5.29)
- Codex: 사용자 글은 막기만 할 수 있다(고쳐 쓰기 불가). 파일은 명령(Bash)으로 읽으므로, 개인정보가 든 파일을
  여는 명령은 막고 가명 사본의 위치를 알려 준다. 도구 결과를 바꾸는 칸이 없어, 결과에 개인정보가 있으면
  결과를 막고 가명으로 바꾼 결과를 사유로 넘긴다(Codex는 사유를 도구 결과 대신 넣는다).
  훅은 처음 한 번 Codex 화면의 /hooks에서 사용자가 승인해야 동작한다.
- agy: 사용자 글을 보내는 훅이 따로 없어 첫 모델 호출 직전(PreInvocation)에 막는다. 도구 결과는
  overwriteResult로 가명 결과로 바꾼다. 훅이 실패하면 agy가 통과시키므로(fail-open) 오류 때도 막는 응답을 낸다.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

AGENTS = {"claude": "Claude Code", "codex": "Codex", "agy": "Antigravity"}

# ── Codex ──────────────────────────────────────────────────────────────
_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.MULTILINE)


def _patch_paths(patch: str) -> list[str]:
    return [(a or b).strip() for a, b in _PATCH_FILE.findall(patch or "")]


def codex_event(event: dict) -> list[dict]:
    """Codex 이벤트 → hooks.py 이벤트(여러 개일 수 있음). apply_patch는 파일마다 Write로 본다."""
    if event.get("tool_name") != "apply_patch":
        return [event]
    patch = (event.get("tool_input") or {}).get("command") or ""
    paths = _patch_paths(patch) or [""]
    return [{**event, "tool_name": "Write", "tool_input": {"file_path": p, "content": patch}} for p in paths]


def codex_reply(name: str, result: dict | None) -> dict | None:
    """hooks.py 응답 → Codex 응답. Codex가 모르는 칸은 넣지 않는다(모르는 칸이 있으면 훅이 무시될 수 있음)."""
    if not result:
        return None
    if name == "UserPromptSubmit":
        if result.get("decision") == "block":
            return {"decision": "block", "reason": _for("codex", result.get("reason", ""))}
        return None
    spec = result.get("hookSpecificOutput") or {}
    if name == "PreToolUse":
        if spec.get("permissionDecision") == "deny":
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": _for("codex", spec.get("permissionDecisionReason", ""))}}
        if spec.get("additionalContext"):
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": spec["additionalContext"]}}
        return None
    if name == "PostToolUse":
        note = _for("codex", spec.get("additionalContext") or "")
        if "updatedToolOutput" in spec:
            body = spec["updatedToolOutput"]
            text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
            return {"decision": "block", "reason": f"{note}\n[pii-guard가 가명으로 바꾼 도구 결과]\n{text}".strip()}
        if note:
            return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": note}}
    return None


def merge_codex(name: str, replies: list[dict | None]) -> dict | None:
    """apply_patch를 파일별로 본 결과를 하나로. 하나라도 막으면 막는다."""
    replies = [r for r in replies if r]
    if len(replies) <= 1:
        return replies[0] if replies else None
    for r in replies:
        if (r.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny" or r.get("decision") == "block":
            return r
    notes = [(r.get("hookSpecificOutput") or {}).get("additionalContext", "") for r in replies]
    notes = [n for n in notes if n]
    if notes:
        return {"hookSpecificOutput": {"hookEventName": name, "additionalContext": " ".join(notes)}}
    return None


# ── Antigravity CLI (agy) ───────────────────────────────────────────────
_AGY_SHELL = {"run_command", "shell_exec", "send_command_input"}
_AGY_READ = {"read_file", "read_many_files", "view_file", "view_file_outline", "view_content_chunk", "read_notebook"}
_AGY_SEARCH = {"grep_search", "find", "list_directory", "find_by_name"}
_AGY_WRITE = {"write_to_file", "replace_file_content", "multi_replace_file_content", "code_action", "file_change"}
_PATH_KEY = re.compile(r"(path|file|dir|uri)", re.IGNORECASE)


def _agy_path(args: dict) -> tuple[str | None, str]:
    """도구 인자 중 파일 경로로 보이는 칸 (이름, 값)."""
    for key in ("AbsolutePath", "TargetFile", "FilePath", "File", "Path", "path", "file_path", "SearchPath", "DirectoryPath"):
        if isinstance(args.get(key), str) and args[key]:
            return key, args[key]
    for key, value in args.items():
        if isinstance(value, str) and value and _PATH_KEY.search(key):
            return key, value
    return None, ""


def _agy_file_arg(args: dict, cwd: str) -> tuple[str | None, str]:
    """실제 파일을 가리키는 인자 (이름, 절대 경로). 이름이 경로처럼 보이는 칸을 먼저 본다."""
    key, raw = _agy_path(args)
    candidates = ([(key, raw)] if key else []) + [(k, v) for k, v in args.items() if isinstance(v, str) and k != key]
    for k, v in candidates:
        if not v or len(v) > 1000 or "\n" in v:
            continue
        try:
            target = Path(v) if Path(v).is_absolute() else Path(cwd) / v
            if target.is_file():
                return k, str(target)
        except (OSError, ValueError):
            continue
    return None, ""


def agy_event(event: dict) -> dict | None:
    """agy 이벤트 → hooks.py 이벤트. 처리하지 않는 이벤트는 None."""
    name = event.get("hookEventName") or event.get("hook_event_name") or ""
    paths = event.get("workspacePaths") or []
    base = {
        "session_id": event.get("conversationId") or event.get("session_id") or "",
        "cwd": event.get("cwd") or (paths[0] if paths else os.getcwd()),
    }
    if name in ("PreInvocation", "UserPromptSubmit"):
        if name == "PreInvocation" and int(event.get("invocationNum") or 0) != 0:
            return None  # 같은 질문의 두 번째 이후 호출: 사용자 글은 이미 봤다
        return {**base, "hook_event_name": "UserPromptSubmit", "prompt": event.get("lastUserInput") or event.get("prompt") or ""}
    call = event.get("toolCall") or {}
    tool = str(call.get("name") or "")
    args = call.get("args") or {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"value": args}
    if tool in _AGY_SHELL:
        mapped, tool_input = "Bash", {"command": args.get("CommandLine") or args.get("Input") or args.get("command") or ""}
        if args.get("Cwd"):
            base["cwd"] = args["Cwd"]
    elif tool in _AGY_READ:
        key, found = _agy_file_arg(args, base["cwd"])
        mapped, tool_input = "Read", {"file_path": found or _agy_path(args)[1]}
        base["agy_key"] = key or _agy_path(args)[0]
    elif tool in _AGY_SEARCH:
        mapped, tool_input = "Grep", {"path": _agy_path(args)[1], "pattern": args.get("Query") or args.get("Pattern") or ""}
    elif tool in _AGY_WRITE:
        mapped, tool_input = "Write", {"file_path": _agy_path(args)[1], "content": ""}
    else:
        # 모르는 도구라도 인자가 실제 파일을 가리키면 파일 읽기로 본다(이름이 바뀌어도 원본이 그대로 나가지 않게)
        key, found = _agy_file_arg(args, base["cwd"])
        if key:
            mapped, tool_input = "Read", {"file_path": found}
            base["agy_key"] = key
        else:
            mapped, tool_input = tool, args
    out = {**base, "tool_name": mapped, "tool_input": tool_input, "agy_tool": tool, "agy_args": args,
           "agy_workspaces": [str(p) for p in paths]}
    if name == "PreToolUse":
        return {**out, "hook_event_name": "PreToolUse"}
    if name == "PostToolUse":
        result = event.get("result")
        if result is None and event.get("error"):
            result = event.get("error")
        return {**out, "hook_event_name": "PostToolUse", "tool_response": result}
    return None


def _inside_any(path: str, folders: list[str]) -> bool:
    try:
        target = Path(path).resolve()
        return any(target.is_relative_to(Path(f).resolve()) for f in folders if f)
    except (OSError, ValueError):
        return False


def _agy_pass(event: dict) -> dict:
    """막을 이유가 없을 때의 응답. agy는 PreToolUse에 decision이 없으면 거부하므로 꼭 넣는다.
    작업 폴더 안의 파일 읽기만 바로 허용하고, 나머지는 사용자의 평소 승인 절차(ask)에 맡긴다."""
    if event.get("hook_event_name") != "PreToolUse":
        return {}
    path = (event.get("tool_input") or {}).get("file_path") or ""
    if event.get("tool_name") == "Read" and path and _inside_any(path, event.get("agy_workspaces") or [event.get("cwd", "")]):
        return {"decision": "allow"}
    return {"decision": "ask"}


def agy_reply(event: dict, result: dict | None) -> dict:
    """hooks.py 응답 → agy 응답. agy는 모르는 칸이 있으면 응답 전체를 버리므로 정해진 칸만 쓴다."""
    name = event.get("hook_event_name")
    if not result:
        return _agy_pass(event)
    if name == "UserPromptSubmit":
        if result.get("decision") != "block":
            return {}
        reason = _for("agy", result.get("reason", ""))
        return {"injectSteps": [{"errorMessage": {"userMessage": reason}}], "terminationBehavior": "terminate"}
    spec = result.get("hookSpecificOutput") or {}
    if name == "PreToolUse":
        if spec.get("permissionDecision") == "deny":
            return {"decision": "deny", "reason": _for("agy", spec.get("permissionDecisionReason", ""))}
        updated = spec.get("updatedInput") or {}
        if updated.get("file_path"):
            # agy는 거부 사유를 모델에 넘기지 않는다. 파일 읽기는 경로를 가명 사본으로 바꿔 읽게 한다
            key = event.get("agy_key")
            if key:  # 가명 사본 읽기는 바로 허용한다(원래 읽으려던 파일의 가린 사본)
                return {"decision": "allow", "overwrite": {key: updated["file_path"]}}
            return {"decision": "deny", "reason": "pii-guard: 개인정보가 든 파일이라 읽지 못하게 막았습니다."}
        return _agy_pass(event)
    if name == "PostToolUse" and "updatedToolOutput" in spec:
        body = spec["updatedToolOutput"]
        text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
        note = _for("agy", spec.get("additionalContext") or "")
        return {"overwriteResult": f"{text}\n\n({note})" if note else text}
    return {}


def _for(agent: str, text: str) -> str:
    """안내문의 'Claude'를 그 에이전트 이름으로, Claude 전용 안내(Read 도구)를 바꾼다."""
    if agent == "claude" or not text:
        return text
    label = AGENTS[agent]
    return text.replace("Claude Code", label).replace("Claude", label)


# ── 실행 ───────────────────────────────────────────────────────────────
def handle(agent: str, raw_event: Any, guard=None) -> dict | None:
    """에이전트 이벤트 하나를 처리해 그 에이전트에 돌려줄 응답을 만든다."""
    from pii_guard import hooks

    if not isinstance(raw_event, dict):
        raise ValueError("훅 입력이 JSON 객체가 아님")
    guard = guard or hooks.Guard()
    guard.agent = agent
    if agent == "codex":
        name = raw_event.get("hook_event_name", "")
        replies = [hooks.handle(e, guard) for e in codex_event(raw_event)]
        return codex_reply(name, merge_codex(name, replies))
    if agent == "agy":
        event = agy_event(raw_event)
        if event is None:
            return {}
        return agy_reply(event, hooks.handle(event, guard))
    return hooks.handle(raw_event, guard)


def fail_closed(agent: str, raw_event: Any, reason: str) -> dict | None:
    """검사를 끝내지 못했을 때(시간 초과 등) 에이전트 형식으로 막는 응답."""
    from pii_guard import hooks

    if agent == "codex":
        name = raw_event.get("hook_event_name", "") if isinstance(raw_event, dict) else ""
        if name == "PostToolUse":
            return {"decision": "block", "reason": reason}
        return codex_reply(name, hooks.fail_closed(raw_event, reason))
    if agent == "agy":
        event = agy_event(raw_event) if isinstance(raw_event, dict) else None
        if event is None:
            return {}
        if event["hook_event_name"] == "PostToolUse":
            return {"overwriteResult": f"[{reason}]"}
        return agy_reply(event, hooks.fail_closed(event, reason))
    return hooks.fail_closed(raw_event, reason)


# ── 설치 ───────────────────────────────────────────────────────────────
HOOK_TIMEOUT = 120


def codex_hooks_path() -> Path:
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "hooks.json"


def agy_hooks_path() -> Path:
    return Path.home() / ".gemini" / "config" / "hooks.json"


def _short_path(path: str) -> str:
    """띄어쓰기가 있는 경로를 Windows 짧은 경로(8.3)로. 따옴표 없이 어느 셸에서도 같은 뜻이 되게 한다."""
    if " " not in path or os.name != "nt":
        return path
    import ctypes

    buf = ctypes.create_unicode_buffer(1024)
    n = ctypes.windll.kernel32.GetShortPathNameW(path, buf, len(buf))
    return buf.value if 0 < n < len(buf) and " " not in buf.value else path


def _command(exe: str, agent: str) -> str:
    # Codex 문서는 Windows에서 어떤 셸로 실행하는지 밝히지 않는다(cmd·PowerShell·직접 실행).
    # 따옴표가 셸마다 다르게 해석되므로 따옴표 없이 쓴다
    short = _short_path(exe)
    return f"{short} hook --agent {agent}" if " " not in short else f'"{short}" hook --agent {agent}'


def codex_snippet(exe: str) -> dict:
    hook = [{"type": "command", "command": _command(exe, "codex"), "timeout": HOOK_TIMEOUT, "statusMessage": "pii-guard 개인정보 검사"}]
    return {
        "UserPromptSubmit": [{"hooks": hook}],
        "PreToolUse": [{"matcher": "*", "hooks": hook}],
        "PostToolUse": [{"matcher": "*", "hooks": hook}],
    }


def agy_snippet(exe: str) -> dict:
    hook = {"type": "command", "command": _command(exe, "agy"), "timeout": HOOK_TIMEOUT}
    return {
        "enabled": True,
        "PreInvocation": [hook],
        "PreToolUse": [{"matcher": "*", "hooks": [hook]}],
        "PostToolUse": [{"matcher": "*", "hooks": [hook]}],
    }


def _ours(hook: Any) -> bool:
    return isinstance(hook, dict) and "--agent" in str(hook.get("command", "")) and "pii-guard" in str(hook.get("command", "")).lower()


def _load(path: Path) -> dict:
    from pii_guard.setup import SettingsError

    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
    except ValueError as exc:
        raise SettingsError(f"{path} 를 읽지 못했습니다(JSON 오류). 고친 뒤 다시 실행하십시오.") from exc
    if not isinstance(data, dict):
        raise SettingsError(f"{path} 의 내용이 JSON 객체가 아닙니다.")
    return data


def _save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def install_codex(exe: str, *, remove: bool = False) -> Path:
    """~/.codex/hooks.json 에 pii-guard 훅을 넣거나 뺀다. 다른 훅은 그대로 둔다."""
    path = codex_hooks_path()
    data = _load(path)
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    for event in list(hooks):
        groups = []
        for group in hooks[event] if isinstance(hooks[event], list) else []:
            if isinstance(group, dict):
                kept = [h for h in group.get("hooks", []) if not _ours(h)]
                if kept:
                    groups.append({**group, "hooks": kept})
        if groups:
            hooks[event] = groups
        else:
            del hooks[event]
    if not remove:
        for event, groups in codex_snippet(exe).items():
            hooks.setdefault(event, []).extend(groups)
    data["hooks"] = hooks
    if not hooks:
        data.pop("hooks")
    _save(path, data)
    return path


def install_agy(exe: str, *, remove: bool = False) -> Path:
    """~/.gemini/config/hooks.json 에 'pii-guard' 항목을 넣거나 뺀다. 다른 항목은 그대로 둔다."""
    path = agy_hooks_path()
    data = _load(path)
    data.pop("pii-guard", None)
    if not remove:
        data["pii-guard"] = agy_snippet(exe)
    _save(path, data)
    return path
