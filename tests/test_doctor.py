"""자가 진단. 관리자 권한 없이 시험하려고 경로와 레지스트리 위치를 시험용으로 바꾼다. 가짜 데이터만 쓴다."""

import json
import sys
import winreg

import pytest

from pii_guard import agents, audit, doctor, setup

TEST_KEY = r"Software\pii-guard-doctor-test"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PII_GUARD_VIEW", str(tmp_path / "view"))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "ProgramData" / "config.json"))
    monkeypatch.delenv("PII_GUARD_AUDIT", raising=False)
    managed = tmp_path / "ClaudeCode" / "managed-settings.json"
    managed.parent.mkdir()
    monkeypatch.setenv("PII_GUARD_MANAGED_SETTINGS", str(managed))
    monkeypatch.setattr(setup, "_NATIVE_KEYS", (TEST_KEY + r"\Chrome\NativeMessagingHosts", TEST_KEY + r"\Edge\NativeMessagingHosts"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    monkeypatch.setattr(agents, "agy_hooks_path", lambda: tmp_path / "gemini" / "hooks.json")
    monkeypatch.setattr(doctor, "_which", lambda name: None)  # 이 PC의 실제 Codex·agy는 건드리지 않는다
    monkeypatch.setattr(setup, "_FORCE_KEYS", {"chrome": TEST_KEY + r"\Chrome\Forcelist", "edge": TEST_KEY + r"\Edge\Forcelist"})
    yield tmp_path
    _delete_tree(TEST_KEY)


def _delete_tree(path):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as h:
            subs = []
            while True:
                try:
                    subs.append(winreg.EnumKey(h, len(subs)))
                except OSError:
                    break
    except FileNotFoundError:
        return
    for sub in subs:
        _delete_tree(f"{path}\\{sub}")
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)


def _install(tmp_path):
    """시험용 설치: 훅은 이 파이썬으로, 브라우저 연결은 이 파이썬을 띄우는 bat으로."""
    hook = {"type": "command", "command": sys.executable, "args": ["-m", "pii_guard.cli", "hook"]}
    (tmp_path / "ClaudeCode" / "managed-settings.json").write_text(
        json.dumps({"hooks": {"UserPromptSubmit": [{"hooks": [hook]}]}}), encoding="utf-8")
    bat = tmp_path / "native.bat"
    bat.write_text(f'@echo off\n"{sys.executable}" -m pii_guard.cli native %*\n', encoding="mbcs")
    manifest = tmp_path / "host.json"
    manifest.write_text(json.dumps({"path": str(bat), "allowed_origins": ["chrome-extension://" + "a" * 32 + "/"]}), encoding="utf-8")
    for sub in setup._NATIVE_KEYS:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, sub + r"\pii_guard.native") as h:
            winreg.SetValueEx(h, "", 0, winreg.REG_SZ, str(manifest))
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, setup._FORCE_KEYS["chrome"]) as h:
        winreg.SetValueEx(h, "1", 0, winreg.REG_SZ, "a" * 32 + ";" + setup.CHROME_UPDATE)


def _by_title(results):
    return {r.title: r for r in results}


def test_all_ok_after_install(env):
    _install(env)
    results = _by_title(doctor.run_checks())
    for title in ("Claude Code 훅 설정", "Claude Code 훅 동작", "브라우저 연결 (Chrome)", "브라우저 연결 (Edge)",
                  "확장 프로그램 자동 설치 (Chrome)", "매핑표 폴더", "처리 기록"):
        assert results[title].status == doctor.OK, results[title]
    assert results["확장 프로그램 자동 설치 (Edge)"].status == doctor.NOTE
    assert results["명부"].status == doctor.NOTE
    assert audit.read() == []  # 점검은 기록을 남기지 않는다
    assert not (env / "home" / "tokenmap.bin").exists()  # 매핑표도 만들지 않는다


def test_reports_what_to_fix(env, capsys):
    (env / "ProgramData").mkdir()
    (env / "ProgramData" / "config.json").write_text(json.dumps({"rosters": [str(env / "없는명부.xlsx")]}), encoding="utf-8")
    results = _by_title(doctor.run_checks())
    assert results["Claude Code 훅 설정"].status == doctor.FIX
    assert results["브라우저 연결 (Chrome)"].status == doctor.FIX
    assert results["명부"].status == doctor.FIX
    assert doctor.main() == 1
    out = capsys.readouterr().out
    assert "고칠 것" in out and "설치.cmd" in out


def _hook_exe(tmp_path):
    """시험용 훅 명령: 이 파이썬으로 pii-guard 를 띄우는 bat (명령 문자열에 'pii-guard'와 '--agent'가 들어가야 우리 훅으로 본다)."""
    bat = tmp_path / "pii-guard.bat"
    bat.write_text(f'@echo off\n"{sys.executable}" -m pii_guard.cli %*\n', encoding="mbcs")
    return str(bat)


def test_agents_not_installed_is_only_a_note(env):
    results = _by_title(doctor.check_agents())
    assert results["Codex 훅"].status == doctor.NOTE
    assert results["Antigravity 훅"].status == doctor.NOTE
    assert "Codex 훅 동작" not in results


def test_agent_installed_without_hook_must_be_fixed(env, monkeypatch):
    monkeypatch.setattr(doctor, "_which", lambda name: "C:/fake/" + name + ".exe")
    results = _by_title(doctor.check_agents())
    assert results["Codex 훅"].status == doctor.FIX and "--agent codex --install" in results["Codex 훅"].fix
    assert results["Antigravity 훅"].status == doctor.FIX


def test_agent_hooks_run_and_codex_trust(env, monkeypatch):
    exe = _hook_exe(env)
    agents.install_codex(exe)
    agents.install_agy(exe)
    monkeypatch.setattr(doctor, "_which", lambda name: "C:/fake/" + name + ".exe")
    monkeypatch.setattr(doctor, "codex_trust", lambda codex: {"userPromptSubmit": "trusted", "preToolUse": "untrusted"})
    results = _by_title(doctor.check_agents())
    assert results["Codex 훅"].status == doctor.OK
    assert results["Codex 훅 동작"].status == doctor.OK, results["Codex 훅 동작"]
    assert results["Antigravity 훅 동작"].status == doctor.OK, results["Antigravity 훅 동작"]
    assert results["Codex 훅 승인"].status == doctor.FIX and "/hooks" in results["Codex 훅 승인"].fix
    monkeypatch.setattr(doctor, "codex_trust", lambda codex: {"userPromptSubmit": "trusted"})
    assert _by_title(doctor.check_agents())["Codex 훅 승인"].status == doctor.OK
    assert audit.read() == []


def test_agy_hook_turned_off_must_be_fixed(env, monkeypatch):
    path = agents.install_agy(_hook_exe(env))
    data = json.loads(path.read_text(encoding="utf-8"))
    data["pii-guard"]["enabled"] = False
    path.write_text(json.dumps(data), encoding="utf-8")
    assert _by_title(doctor.check_agents())["Antigravity 훅"].status == doctor.FIX
