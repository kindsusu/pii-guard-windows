"""자가 진단. 설치가 제대로 되어 동작하는지 한 번에 점검한다.

    pii-guard 점검   (또는 pii-guard doctor, 묶음의 점검.cmd)

설정 파일만 보지 않고, 실제로 훅과 브라우저 연결을 가짜 개인정보로 한 번씩 돌려 본다.
점검 중에는 처리 기록을 남기지 않고 매핑표도 건드리지 않는다. 명부 이름 같은 값은 출력하지 않는다.
"""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
from datetime import datetime
from pathlib import Path

FAKE = "연락처 010-1234-5678 반납 안내"  # 가짜 전화번호. 실제 값은 쓰지 않는다
OK, FIX, NOTE = "정상", "고칠 것", "참고"
TIMEOUT = 120


class Result:
    def __init__(self, status: str, title: str, detail: str = "", fix: str = ""):
        self.status, self.title, self.detail, self.fix = status, title, detail, fix

    def __repr__(self) -> str:  # 시험 실패 때 보기 좋게
        return f"Result({self.status!r}, {self.title!r}, {self.detail!r}, {self.fix!r})"


def _env() -> dict:
    env = dict(os.environ)
    env["PII_GUARD_AUDIT"] = "0"  # 점검은 처리 기록에 남기지 않는다
    return env


# ── Claude Code 훅 ───────────────────────────────────────────────────
def _hook_commands(path: Path) -> list[list[str] | str]:
    settings = json.loads(path.read_text(encoding="utf-8-sig"))
    found = []
    for groups in settings.get("hooks", {}).get("UserPromptSubmit", []) or []:
        for hook in groups.get("hooks", []):
            command = str(hook.get("command", ""))
            if "pii-guard" in command.lower() or "pii_guard" in command.lower() or "pii_guard" in " ".join(hook.get("args", [])):
                found.append([command, *hook["args"]] if hook.get("args") else command)
    return found


def check_hook() -> list[Result]:
    from pii_guard.setup import managed_settings_path

    path = managed_settings_path()
    if not path.is_file():
        return [Result(FIX, "Claude Code 훅 설정", f"{path} 없음", "설치.cmd를 관리자 권한으로 다시 실행하십시오")]
    try:
        commands = _hook_commands(path)
    except (OSError, ValueError) as exc:
        return [Result(FIX, "Claude Code 훅 설정", f"설정 파일을 읽지 못함 ({type(exc).__name__})", "설치.cmd를 다시 실행하십시오")]
    if not commands:
        return [Result(FIX, "Claude Code 훅 설정", "pii-guard 훅이 없음", "설치.cmd를 다시 실행하십시오")]
    command = commands[0]
    exe = command[0] if isinstance(command, list) else command
    results = [Result(OK, "Claude Code 훅 설정", str(path))]
    if isinstance(command, list) and not Path(exe).is_file():
        return results + [Result(FIX, "Claude Code 훅 동작", f"프로그램이 없음: {exe}", "설치.cmd를 다시 실행하십시오")]
    event = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": FAKE}, ensure_ascii=False).encode("utf-8")
    try:
        run = subprocess.run(command, input=event, capture_output=True, timeout=TIMEOUT, env=_env(),
                             shell=isinstance(command, str))
        decision = json.loads(run.stdout.decode("utf-8") or "{}").get("decision")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return results + [Result(FIX, "Claude Code 훅 동작", f"실행 실패 ({type(exc).__name__})", "백신이 막았는지 IT 담당과 확인하십시오")]
    if decision == "block":
        return results + [Result(OK, "Claude Code 훅 동작", "가짜 전화번호가 든 입력을 막음")]
    return results + [Result(FIX, "Claude Code 훅 동작", "가짜 전화번호가 든 입력을 막지 않음", "관리자에게 문의하십시오")]


# ── Codex·Antigravity 훅 ─────────────────────────────────────────────
_AGENT_EXE = {"codex": "codex", "agy": "agy"}


def _which(name: str) -> str | None:
    import shutil

    return shutil.which(name)


def _agent_hooks(agent: str) -> tuple[Path, list[dict], bool]:
    """(설정 파일, 우리 훅 목록, 켜져 있는지). 파일을 읽지 못하면 ValueError."""
    from pii_guard import agents

    path = agents.codex_hooks_path() if agent == "codex" else agents.agy_hooks_path()
    if not path.is_file():
        return path, [], False
    data = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
    if not isinstance(data, dict):
        raise ValueError("JSON 객체가 아님")
    found: list[dict] = []
    if agent == "codex":
        for groups in (data.get("hooks") or {}).values():
            for group in groups if isinstance(groups, list) else []:
                found += [h for h in (group.get("hooks") or []) if agents._ours(h)] if isinstance(group, dict) else []
        return path, found, bool(found)
    entry = data.get("pii-guard")
    if not isinstance(entry, dict):
        return path, [], False
    for key, value in entry.items():
        for item in value if isinstance(value, list) else []:
            if isinstance(item, dict):
                found += [item] if agents._ours(item) else [h for h in item.get("hooks") or [] if agents._ours(h)]
    return path, found, entry.get("enabled", True) is not False


def _agent_blocks(agent: str, command: str) -> bool:
    """훅 명령을 가짜 전화번호가 든 입력으로 한 번 돌려, 그 에이전트 형식으로 막는지 본다."""
    if agent == "codex":
        event = {"hook_event_name": "UserPromptSubmit", "session_id": "doctor", "cwd": str(Path.home()), "prompt": FAKE}
    else:
        event = {"hookEventName": "PreInvocation", "conversationId": "doctor", "cwd": str(Path.home()),
                 "invocationNum": 0, "lastUserInput": FAKE}
    run = subprocess.run(command, input=json.dumps(event, ensure_ascii=False).encode("utf-8"), capture_output=True,
                         timeout=TIMEOUT, env=_env(), shell=True)
    reply = json.loads(run.stdout.decode("utf-8") or "{}")
    if agent == "codex":
        return reply.get("decision") == "block"
    return reply.get("terminationBehavior") == "terminate"


def codex_trust(codex: str, timeout: float = 40) -> dict[str, str] | None:
    """Codex에 직접 물어 pii-guard 훅의 승인 상태를 {이벤트: trusted|untrusted|...}로. 알 수 없으면 None."""
    import threading

    from pii_guard import agents

    try:
        proc = subprocess.Popen([codex, "app-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
    except OSError:
        return None
    result: dict = {}

    def talk() -> None:
        try:
            for msg in ({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"clientInfo": {"name": "pii-guard-doctor", "version": "1"}}},
                        {"jsonrpc": "2.0", "method": "initialized"},
                        {"jsonrpc": "2.0", "id": 2, "method": "hooks/list", "params": {"cwds": [str(Path.home())]}}):
                proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            proc.stdin.flush()
            for line in proc.stdout:
                data = json.loads(line)
                if data.get("id") == 2:
                    result.update(data)
                    return
        except (OSError, ValueError):
            return

    worker = threading.Thread(target=talk, daemon=True)
    worker.start()
    worker.join(timeout)
    proc.kill()
    states: dict[str, str] = {}
    for scope in (result.get("result") or {}).get("data") or []:
        for hook in scope.get("hooks") or []:
            if agents._ours(hook):
                states[str(hook.get("eventName"))] = str(hook.get("trustStatus"))
    return states or None


def check_agents() -> list[Result]:
    results: list[Result] = []
    for agent in ("codex", "agy"):
        from pii_guard.agents import AGENTS

        label = AGENTS[agent]
        install = f"pii-guard hook --agent {agent} --install"
        exe = _which(_AGENT_EXE[agent])
        try:
            path, hooks, enabled = _agent_hooks(agent)
        except (OSError, ValueError) as exc:
            results.append(Result(FIX, f"{label} 훅", f"설정 파일을 읽지 못함 ({type(exc).__name__})", f"파일을 고친 뒤 {install}"))
            continue
        if not hooks:
            if exe:
                results.append(Result(FIX, f"{label} 훅", f"{label}가 설치돼 있으나 pii-guard 훅이 없음", f"명령 창에서 {install}"))
            else:
                results.append(Result(NOTE, f"{label} 훅", f"{label}가 설치돼 있지 않음(점검 생략)"))
            continue
        if not enabled:
            results.append(Result(FIX, f"{label} 훅", f"{path} 에서 꺼져 있음", f"명령 창에서 {install}"))
            continue
        results.append(Result(OK if exe else NOTE, f"{label} 훅", str(path) if exe else f"{path} (훅은 있으나 {label}는 설치돼 있지 않음)"))
        command = str(hooks[0].get("command", ""))
        try:
            blocks = _agent_blocks(agent, command)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            results.append(Result(FIX, f"{label} 훅 동작", f"실행 실패 ({type(exc).__name__})", f"pii-guard를 옮겼다면 {install}"))
            continue
        results.append(Result(OK, f"{label} 훅 동작", "가짜 전화번호가 든 입력을 막음") if blocks
                       else Result(FIX, f"{label} 훅 동작", "가짜 전화번호가 든 입력을 막지 않음", f"{install} 후 다시 점검"))
        if agent == "codex" and exe:
            states = codex_trust(exe)
            if states is None:
                results.append(Result(NOTE, "Codex 훅 승인", "승인 상태를 확인하지 못함", "Codex에서 /hooks 로 pii-guard 훅이 승인돼 있는지 보십시오"))
            elif all(v == "trusted" for v in states.values()):
                results.append(Result(OK, "Codex 훅 승인", f"{len(states)}개 모두 승인됨"))
            else:
                waiting = sum(v != "trusted" for v in states.values())
                results.append(Result(FIX, "Codex 훅 승인", f"{len(states)}개 중 {waiting}개 승인 안 됨(그동안 동작하지 않음)",
                                      "Codex를 열고 /hooks 에서 pii-guard 훅을 모두 승인(trust)하십시오"))
    return results


# ── 브라우저 연결 ─────────────────────────────────────────────────────
def _registered_manifest(sub: str) -> tuple[Path | None, str]:
    import winreg

    from pii_guard.native import HOST_NAME

    for hive, label in ((winreg.HKEY_LOCAL_MACHINE, "PC 전체"), (winreg.HKEY_CURRENT_USER, "이 계정")):
        try:
            with winreg.OpenKey(hive, f"{sub}\\{HOST_NAME}") as handle:
                return Path(winreg.QueryValue(handle, "")), label
        except OSError:
            continue
    return None, ""


def _ping(launcher: Path) -> int:
    """브라우저처럼 연결 프로그램을 띄워 가짜 글을 검사시킨다. 찾은 개인정보 건수를 돌려준다."""
    body = json.dumps({"id": 1, "op": "check", "text": FAKE}, ensure_ascii=True).encode("ascii")
    request = struct.pack("<I", len(body)) + body
    run = subprocess.run([str(launcher), "chrome-extension://doctor/"], input=request, capture_output=True,
                         timeout=TIMEOUT, env=_env())
    out, pos, blob = run.stdout, 0, ""
    while pos + 4 <= len(out):
        (size,) = struct.unpack("<I", out[pos : pos + 4])
        message = json.loads(out[pos + 4 : pos + 4 + size])
        pos += 4 + size
        blob += message.get("piece", "")
        if message.get("last"):
            break
    response = json.loads(base64.b64decode(blob)) if blob else {}
    if not response.get("ok"):
        raise RuntimeError(response.get("error") or "응답 없음")
    return int(response.get("total", 0))


def check_browser() -> tuple[list[Result], set[str]]:
    from pii_guard import setup

    results: list[Result] = []
    ids: set[str] = set()
    tested: dict[str, Result] = {}
    for browser, sub in zip(("Chrome", "Edge"), setup._NATIVE_KEYS):
        title = f"브라우저 연결 ({browser})"
        manifest, scope = _registered_manifest(sub)
        if manifest is None:
            results.append(Result(FIX, title, "등록 안 됨", "설치.cmd를 다시 실행하십시오"))
            continue
        try:
            info = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            results.append(Result(FIX, title, f"연결 정보 파일이 없거나 깨짐: {manifest}", "설치.cmd를 다시 실행하십시오"))
            continue
        ids |= {o.removeprefix("chrome-extension://").rstrip("/") for o in info.get("allowed_origins", [])}
        launcher = Path(info.get("path", ""))
        if not launcher.is_file():
            results.append(Result(FIX, title, f"연결 프로그램이 없음: {launcher}", "설치.cmd를 다시 실행하십시오"))
            continue
        key = str(launcher).lower()
        if key not in tested:  # Chrome·Edge가 같은 프로그램이면 한 번만 돌린다
            try:
                found = _ping(launcher)
                tested[key] = Result(OK, title, f"{scope} 등록, 가짜 전화번호 {found}건 찾음") if found else \
                    Result(FIX, title, "연결은 되지만 가짜 전화번호를 찾지 못함", "관리자에게 문의하십시오")
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
                tested[key] = Result(FIX, title, f"연결 프로그램 실행 실패 ({type(exc).__name__})", "백신이 막았는지 IT 담당과 확인하십시오")
        first = tested[key]
        results.append(Result(first.status, title, first.detail, first.fix))
    return results, ids


def check_extension_policy(ids: set[str]) -> list[Result]:
    import winreg

    from pii_guard import setup

    results = []
    for browser in ("chrome", "edge"):
        listed: list[str] = []
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                with winreg.OpenKey(hive, setup._FORCE_KEYS[browser]) as handle:
                    i = 0
                    while True:
                        try:
                            listed.append(str(winreg.EnumValue(handle, i)[1]).split(";", 1)[0])
                        except OSError:
                            break
                        i += 1
            except OSError:
                continue
        name = "Chrome" if browser == "chrome" else "Edge"
        if ids & set(listed):
            results.append(Result(OK, f"확장 프로그램 자동 설치 ({name})", "정책 등록됨. 브라우저 확장 프로그램 화면에서 설치됐는지 확인하십시오"))
        else:
            results.append(Result(NOTE, f"확장 프로그램 자동 설치 ({name})", "정책 없음. 확장 프로그램을 직접 불러왔는지 확인하십시오"))
    return results


# ── 명부·폴더·기록 ────────────────────────────────────────────────────
def check_roster() -> list[Result]:
    from pii_guard.cli import load_config, load_roster

    config = load_config()
    if not config["rosters"]:
        return [Result(NOTE, "명부", "등록된 명부 없음. 이름은 '고객'·'님' 같은 단서가 있을 때만 찾음",
                       "설정.json의 '명부'에 위치를 적고 다시 설치하십시오")]
    missing = [r for r in config["rosters"] if not Path(r).is_file()]
    roster = load_roster(config)
    if missing:
        return [Result(FIX, "명부", f"{len(config['rosters'])}개 중 {len(missing)}개를 열 수 없음: {', '.join(missing)}",
                       "공유 폴더 경로와 접근 권한을 IT 담당과 확인하십시오")]
    return [Result(OK, "명부", f"{len(config['rosters'])}개, 이름 {len(roster.names)}개·사번 {len(roster.emp_ids)}개")]


def check_home() -> list[Result]:
    from pii_guard import audit
    from pii_guard.tokens import home_dir

    results = []
    home = home_dir()
    try:
        home.mkdir(parents=True, exist_ok=True)
        probe = home / f".doctor-{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
        results.append(Result(OK, "매핑표 폴더", str(home)))
    except OSError as exc:
        results.append(Result(FIX, "매핑표 폴더", f"쓸 수 없음 ({type(exc).__name__}): {home}", "IT 담당과 폴더 권한을 확인하십시오"))
    if not audit.enabled():
        results.append(Result(NOTE, "처리 기록", "꺼져 있음 (PII_GUARD_AUDIT=0)"))
    else:
        check = audit.verify(datetime.now().strftime("%Y-%m"))
        if check.issues:
            results.append(Result(FIX, "처리 기록", check.issues[0], "기록과 체크포인트를 보존하고 담당자에게 문의하세요."))
        else:
            results.append(Result(OK, "처리 기록", f"이번 달 검증 {check.checked}건 · 이전 형식 {check.legacy}건은 검증 제외"))
    return results


# ── 실행 ─────────────────────────────────────────────────────────────
def run_checks() -> list[Result]:
    results: list[Result] = []
    exe = Path(sys.executable)
    results.append(Result(OK, "프로그램", str(exe if getattr(sys, "frozen", False) else Path(__file__).parent)))
    results += check_hook()
    results += check_agents()
    browser, ids = check_browser()
    results += browser
    results += check_extension_policy(ids)
    results += check_roster()
    results += check_home()
    return results


def _width(text: str) -> int:
    """화면 폭. 한글은 두 칸."""
    import unicodedata

    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _width(text))


def main() -> int:
    print(f"pii-guard 자가 진단 ({datetime.now():%Y-%m-%d %H:%M})  ※ 가짜 전화번호로만 시험하며 기록을 남기지 않습니다")
    print("훅과 브라우저 연결을 실제로 돌려 보느라 1분쯤 걸릴 수 있습니다.\n")
    results = run_checks()
    width = max(_width(r.title) for r in results)
    for r in results:
        status = _pad(f"[{r.status}]", 10)
        print(f"{status} {_pad(r.title, width)}  {r.detail}")
        if r.fix and r.status != OK:
            print(f"{' ' * 11}→ {r.fix}")
    fixes = sum(r.status == FIX for r in results)
    print()
    if fixes:
        print(f"결과: 고칠 것 {fixes}건. 위 안내대로 고친 뒤 다시 점검하십시오. 해결되지 않으면 이 화면을 관리자에게 보내 주십시오.")
    else:
        print("결과: 모두 정상. claude.ai 오른쪽 아래에 'pii-guard 보호 중'이 보이는지도 확인하십시오.")
    return 1 if fixes else 0
