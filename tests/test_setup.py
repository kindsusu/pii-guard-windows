"""설치·제거. 관리자 권한 없이 시험하려고 경로와 레지스트리 위치를 시험용으로 바꾼다."""

import json
from pathlib import Path
import winreg

import pytest

from pii_guard import setup
from pii_guard.cli import load_config

TEST_KEY = r"Software\pii-guard-test"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "pii-guard.exe").write_bytes(b"MZ")
    (bundle / "설정.json").write_text(json.dumps({
        "명부": r"\\server\share\명부.xlsx",
        "chrome_확장_ID": "a" * 32,
        "edge_확장_ID": "b" * 32,
    }, ensure_ascii=False), encoding="utf-8")
    managed = tmp_path / "ClaudeCode" / "managed-settings.json"
    managed.parent.mkdir()
    # 관리자가 이미 넣어 둔 설정·훅은 그대로 남아야 한다
    managed.write_text(json.dumps({
        "permissions": {"deny": ["WebFetch"]},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool.exe"}]}]},
    }), encoding="utf-8")
    monkeypatch.setattr(setup, "bundle_dir", lambda: bundle)
    monkeypatch.setenv("PII_GUARD_INSTALL_DIR", str(tmp_path / "Program Files" / "pii-guard"))
    monkeypatch.setenv("PII_GUARD_MANAGED_SETTINGS", str(managed))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "ProgramData" / "pii-guard" / "config.json"))
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PII_GUARD_SETUP_SCOPE", "user")
    monkeypatch.setattr(setup, "_NATIVE_KEYS", (TEST_KEY + r"\Chrome\NativeMessagingHosts", TEST_KEY + r"\Edge\NativeMessagingHosts"))
    monkeypatch.setattr(setup, "_FORCE_KEYS", {"chrome": TEST_KEY + r"\Chrome\Forcelist", "edge": TEST_KEY + r"\Edge\Forcelist"})
    # 관리자가 넣어 둔 다른 강제 설치 항목
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, TEST_KEY + r"\Chrome\Forcelist") as h:
        winreg.SetValueEx(h, "1", 0, winreg.REG_SZ, "c" * 32 + ";" + setup.CHROME_UPDATE)
    yield tmp_path
    _delete_tree(winreg.HKEY_CURRENT_USER, TEST_KEY)


def _delete_tree(root, path):
    try:
        with winreg.OpenKey(root, path) as h:
            subs = []
            i = 0
            while True:
                try:
                    subs.append(winreg.EnumKey(h, i))
                except OSError:
                    break
                i += 1
    except FileNotFoundError:
        return
    for sub in subs:
        _delete_tree(root, f"{path}\\{sub}")
    winreg.DeleteKey(root, path)


def _values(path):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as h:
        out = {}
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(h, i)
            except OSError:
                return out
            out[name] = value
            i += 1


def test_install_and_uninstall(env):
    assert setup.install() == 0
    target = env / "Program Files" / "pii-guard"
    assert (target / "pii-guard.exe").is_file()

    managed = json.loads((env / "ClaudeCode" / "managed-settings.json").read_text(encoding="utf-8"))
    assert managed["permissions"] == {"deny": ["WebFetch"]}
    commands = [h["command"] for g in managed["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert "other-tool.exe" in commands and str(target / "pii-guard.exe") in commands
    assert len(list((env / "ClaudeCode").glob("managed-settings.backup-*.json"))) == 1

    manifest = json.loads((target / "native" / "pii_guard.native.json").read_text(encoding="utf-8"))
    assert f"chrome-extension://{'a' * 32}/" in manifest["allowed_origins"]
    assert f"chrome-extension://{'b' * 32}/" in manifest["allowed_origins"]
    assert _values(TEST_KEY + r"\Chrome\NativeMessagingHosts\pii_guard.native")[""].endswith("pii_guard.native.json")

    assert load_config()["rosters"] == [r"\\server\share\명부.xlsx"]
    chrome = _values(TEST_KEY + r"\Chrome\Forcelist")
    assert chrome["1"].startswith("c" * 32) and chrome["2"] == "a" * 32 + ";" + setup.CHROME_UPDATE
    assert _values(TEST_KEY + r"\Edge\Forcelist")["1"] == "b" * 32 + ";" + setup.EDGE_UPDATE

    # 다시 설치해도 훅·정책이 겹치지 않는다
    assert setup.install() == 0
    managed = json.loads((env / "ClaudeCode" / "managed-settings.json").read_text(encoding="utf-8"))
    assert sum("pii-guard" in h["command"] for g in managed["hooks"]["PreToolUse"] for h in g["hooks"]) == 1
    assert len(_values(TEST_KEY + r"\Chrome\Forcelist")) == 2

    assert setup.uninstall() == 0
    managed = json.loads((env / "ClaudeCode" / "managed-settings.json").read_text(encoding="utf-8"))
    assert managed == {"permissions": {"deny": ["WebFetch"]},
                       "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool.exe"}]}]}}
    assert _values(TEST_KEY + r"\Chrome\Forcelist") == {"1": "c" * 32 + ";" + setup.CHROME_UPDATE}
    assert _values(TEST_KEY + r"\Edge\Forcelist") == {}
    with pytest.raises(FileNotFoundError):
        _values(TEST_KEY + r"\Chrome\NativeMessagingHosts\pii_guard.native")
    assert load_config()["rosters"] == []


def test_store_registration_on_upgrade_without_forcing_policy(env):
    bundle = env / "bundle"
    settings = bundle / setup.SETTINGS_NAME
    previous = json.dumps({"명부": "", "chrome_확장_ID": "", "edge_확장_ID": ""})
    settings.write_text(previous, encoding="utf-8")
    assert setup.install() == 0
    assert (setup.target_dir() / setup.SETTINGS_NAME).read_text(encoding="utf-8") == previous
    for sub in setup._NATIVE_KEYS:
        file = _values(sub + "\\" + setup.HOST_NAME)[""]
        origins = json.loads(Path(file).read_text(encoding="utf-8"))["allowed_origins"]
        assert sorted(origins) == sorted([
            "chrome-extension://monogofkccggcmdcldncplihpcenmiim/",
            "chrome-extension://cbgnbnkcajfegcacinppmajoebdfploc/",
            "chrome-extension://feckhiejbgkfnoeikdjeijeoeeganfbh/",
        ])
    assert _values(TEST_KEY + r"\Chrome\Forcelist") == {"1": "c" * 32 + ";" + setup.CHROME_UPDATE}
    assert setup.uninstall() == 0


def test_uninstall_removes_file_when_only_ours(env):
    managed = env / "ClaudeCode" / "managed-settings.json"
    managed.unlink()
    setup.install()
    assert managed.is_file()
    setup.uninstall()
    assert not managed.exists()


def test_bad_settings_file_stops_install(env, capsys):
    (env / "bundle" / "설정.json").write_text(r'{"명부": "\\server\share\명부.xlsx"}', encoding="utf-8")  # \s는 JSON에서 틀림
    assert setup.install() == 1
    assert "두 번" in capsys.readouterr().err
    assert not (env / "Program Files" / "pii-guard").exists()


def test_merge_keeps_other_hooks_and_sets_mention_env():
    exe = r"C:\Program Files\pii-guard\pii-guard.exe"
    current = {"hooks": {"PreToolUse": [
        {"matcher": "*", "hooks": [
            {"type": "command", "command": exe, "args": ["hook"]},
            {"type": "command", "command": r"C:\tools\my-pii-guard-logger.exe"},  # 이름만 비슷한 남의 훅
        ]},
    ]}}
    merged = setup.merge_hooks(current, exe)
    commands = [h["command"] for g in merged["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert r"C:\tools\my-pii-guard-logger.exe" in commands
    assert commands.count(exe) == 1
    assert merged["env"][setup.FILE_MENTIONS_ENV] == "1"
    ours = [h for g in merged["hooks"]["PreToolUse"] for h in g["hooks"] if h["command"] == exe][0]
    assert ours["onFailure"] == "block"
    removed = setup.remove_hooks(merged, exe)
    commands = [h["command"] for g in removed["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert commands == [r"C:\tools\my-pii-guard-logger.exe"]
    assert "env" not in removed


def test_broken_managed_settings_stops_install_and_uninstall(env):
    managed = env / "ClaudeCode" / "managed-settings.json"
    managed.write_text("{ 이건 JSON이 아님", encoding="utf-8")
    assert setup.install() == 1
    assert managed.read_text(encoding="utf-8") == "{ 이건 JSON이 아님"  # 건드리지 않음
    assert setup.uninstall() == 1


def test_copy_bundle_keeps_old_version_when_swap_fails(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("new", encoding="utf-8")
    dst = tmp_path / "dst"
    dst.mkdir()
    (dst / "a.txt").write_text("old", encoding="utf-8")
    real_rename = type(dst).rename

    def fail_on_dst(self, target):
        if self == dst:
            raise PermissionError("in use")
        return real_rename(self, target)

    monkeypatch.setattr(type(dst), "rename", fail_on_dst)
    with pytest.raises(PermissionError):
        setup.copy_bundle(src, dst)
    assert (dst / "a.txt").read_text(encoding="utf-8") == "old"
    monkeypatch.undo()
    setup.copy_bundle(src, dst)
    assert (dst / "a.txt").read_text(encoding="utf-8") == "new"
    assert not dst.with_name("dst.old").exists() and not dst.with_name("dst.new").exists()
