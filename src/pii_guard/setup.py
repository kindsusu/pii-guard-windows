"""PC 설치·제거. 묶음 폴더의 '설치.cmd'·'제거.cmd'가 관리자 권한으로 실행한다.

    pii-guard setup              → 설치 (묶음 폴더의 설정.json을 읽음)
    pii-guard setup --uninstall  → 제거

설치가 하는 일
1. 묶음 폴더를 C:\\Program Files\\pii-guard 로 복사
2. Claude Code 관리형 설정(managed-settings.json)에 pii-guard 훅을 넣음. 원래 있던 설정은 그대로 두고 백업
3. 브라우저(Chrome·Edge)와 pii-guard의 연결을 PC 전체에 등록 (계정마다 할 필요 없음)
4. 설정.json에 명부 위치가 있으면 PC 공용 설정에 넣음 (계정마다 명부를 등록할 필요 없음)
5. 설정.json에 스토어 확장 프로그램 ID가 있으면 Chrome·Edge 정책으로 자동 설치

제거는 위에서 넣은 것만 뺀다. 매핑표·처리 기록(사용자 폴더)은 지우지 않는다(이미 만든 가명본을 복원할 수 있어야 함).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path

from pii_guard.native import DEFAULT_EXTENSION_IDS, HOST_NAME

CHROME_UPDATE = "https://clients2.google.com/service/update2/crx"
EDGE_UPDATE = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
_NATIVE_KEYS = (r"SOFTWARE\Google\Chrome\NativeMessagingHosts", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts")
_FORCE_KEYS = {"chrome": r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
               "edge": r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"}
SETTINGS_NAME = "설정.json"


# ── 경로 (시험할 때 환경변수로 바꿀 수 있다) ─────────────────────────
def target_dir() -> Path:
    return Path(os.environ.get("PII_GUARD_INSTALL_DIR") or Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "pii-guard")


def managed_settings_path() -> Path:
    return Path(os.environ.get("PII_GUARD_MANAGED_SETTINGS") or r"C:\Program Files\ClaudeCode\managed-settings.json")


def _hive():
    import winreg

    # 시험용: PII_GUARD_SETUP_SCOPE=user 면 HKCU (관리자 권한 없이 확인)
    return winreg.HKEY_CURRENT_USER if os.environ.get("PII_GUARD_SETUP_SCOPE") == "user" else winreg.HKEY_LOCAL_MACHINE


def bundle_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2] / "dist" / "pii-guard"


def read_settings(folder: Path) -> dict:
    path = folder / SETTINGS_NAME
    settings = {"명부": [], "chrome_확장_ID": "", "edge_확장_ID": ""}
    if path.is_file():
        settings.update(json.loads(path.read_text(encoding="utf-8-sig")))
    if isinstance(settings["명부"], str):
        settings["명부"] = [settings["명부"]] if settings["명부"] else []
    return settings


# ── 1. 파일 복사 ─────────────────────────────────────────────────────
def copy_bundle(src: Path, dst: Path) -> None:
    """새 버전을 옆 폴더에 다 복사한 뒤 바꿔 끼운다. 도중에 실패해도 지난 버전은 그대로 남는다."""
    if src.resolve() == dst.resolve():
        return
    staging = dst.with_name(dst.name + ".new")
    old = dst.with_name(dst.name + ".old")
    for leftover in (staging, old):
        if leftover.exists():
            shutil.rmtree(leftover)
    shutil.copytree(src, staging)
    if dst.exists():
        dst.rename(old)  # 실행 중인 파일이 있으면 여기서 PermissionError → 지난 버전 유지
    try:
        staging.rename(dst)
    except OSError:
        if old.exists() and not dst.exists():
            old.rename(dst)
        raise
    shutil.rmtree(old, ignore_errors=True)


# ── 2. Claude Code 관리형 설정 ───────────────────────────────────────
FILE_MENTIONS_ENV = "CLAUDE_CODE_DISABLE_FILE_MENTIONS"


def _is_ours(hook: dict, exe: str) -> bool:
    """우리가 넣은 훅인지. 경로가 같거나, 실행 파일 이름이 pii-guard(.exe)이고 인자가 hook인 것만."""
    command = str(hook.get("command", "")).strip().strip('"')
    if os.path.normcase(command) == os.path.normcase(exe):
        return True
    name = os.path.basename(command.replace("/", "\\")).lower()
    return name in {"pii-guard.exe", "pii-guard"} and hook.get("args") == ["hook"]


def merge_hooks(settings: dict, exe: str) -> dict:
    from pii_guard.hooks import settings_snippet

    settings = json.loads(json.dumps(settings))  # 사본
    hooks = settings.setdefault("hooks", {})
    for event, groups in settings_snippet(exe)["hooks"].items():
        mine = hooks.setdefault(event, [])
        # 전에 넣은 pii-guard 훅은 빼고 새로 넣는다(경로가 바뀌었을 수 있음)
        mine[:] = [_without_ours(g, exe) for g in mine]
        mine[:] = [g for g in mine if g.get("hooks")]
        mine.extend(groups)
    # @파일 멘션은 훅을 거치지 않고 내용이 들어간다. 꺼서 파일을 도구로 읽게 한다 (Claude Code 2.1.299 이상).
    settings.setdefault("env", {})[FILE_MENTIONS_ENV] = "1"
    return settings


def _without_ours(group: dict, exe: str) -> dict:
    """묶음 안에서 우리 훅만 뺀다. 같은 묶음의 다른 훅은 남긴다."""
    group = dict(group)
    group["hooks"] = [h for h in group.get("hooks", []) if not _is_ours(h, exe)]
    return group


def remove_hooks(settings: dict, exe: str) -> dict:
    settings = json.loads(json.dumps(settings))
    hooks = settings.get("hooks", {})
    for event in list(hooks):
        hooks[event] = [g for g in (_without_ours(g, exe) for g in hooks[event]) if g.get("hooks")]
        if not hooks[event]:
            del hooks[event]
    if not hooks:
        settings.pop("hooks", None)
    env = settings.get("env")
    if isinstance(env, dict) and env.get(FILE_MENTIONS_ENV) == "1":
        del env[FILE_MENTIONS_ENV]
        if not env:
            del settings["env"]
    return settings


class SettingsError(Exception):
    """관리형 설정 파일을 안전하게 고칠 수 없음."""


def write_managed(exe: str, *, uninstall: bool = False) -> Path:
    path = managed_settings_path()
    try:
        current = json.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else {}
    except (ValueError, OSError) as exc:
        raise SettingsError(f"{path}을(를) 읽지 못함({type(exc).__name__}). 파일을 고친 뒤 다시 실행하십시오.") from None
    if not isinstance(current, dict):
        raise SettingsError(f"{path}의 내용이 설정 형식(JSON 객체)이 아님. 파일을 고친 뒤 다시 실행하십시오.")
    if path.is_file():
        backup = path.with_name(f"{path.stem}.backup-{datetime.now():%Y%m%d-%H%M%S}.json")
        shutil.copy2(path, backup)
    updated = remove_hooks(current, exe) if uninstall else merge_hooks(current, exe)
    if uninstall and not updated:
        path.unlink(missing_ok=True)
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(updated, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)  # 반쯤 쓴 설정 파일이 남지 않게 다 쓴 뒤 바꿔 끼운다
    return path


# ── 3. 브라우저 연결 ─────────────────────────────────────────────────
def register_native(install: Path, extension_ids: list[str], *, uninstall: bool = False) -> None:
    import winreg

    folder = install / "native"
    manifest = folder / f"{HOST_NAME}.json"
    for sub in _NATIVE_KEYS:
        key = f"{sub}\\{HOST_NAME}"
        if uninstall:
            try:
                winreg.DeleteKey(_hive(), key)
            except FileNotFoundError:
                pass
            continue
        with winreg.CreateKey(_hive(), key) as handle:
            winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(manifest))
    if uninstall:
        return
    folder.mkdir(parents=True, exist_ok=True)
    bat = folder / "pii-guard-native.bat"
    bat.write_text(f'@echo off\n"{install / "pii-guard.exe"}" native %*\n', encoding="mbcs")
    manifest.write_text(json.dumps({
        "name": HOST_NAME,
        "description": "pii-guard",
        "path": str(bat),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{i}/" for i in dict.fromkeys(extension_ids) if i],
    }, ensure_ascii=False, indent=2), encoding="utf-8")


# ── 4. PC 공용 설정 (명부) ───────────────────────────────────────────
def write_machine_config(rosters: list[str], *, uninstall: bool = False) -> Path:
    from pii_guard.cli import machine_config_path

    path = machine_config_path()
    if uninstall:
        path.unlink(missing_ok=True)
        try:
            path.parent.rmdir()
        except OSError:
            pass
        return path
    if not rosters:
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"rosters": rosters}, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


# ── 5. 확장 프로그램 자동 설치 정책 ──────────────────────────────────
def force_install(browser: str, extension_id: str, *, uninstall: bool = False) -> bool:
    """Chrome·Edge 강제 설치 목록에 넣거나 뺀다. 다른 항목(관리자가 넣은 것)은 건드리지 않는다."""
    import winreg

    if not extension_id:
        return False
    update = CHROME_UPDATE if browser == "chrome" else EDGE_UPDATE
    entry = f"{extension_id};{update}"
    with winreg.CreateKey(_hive(), _FORCE_KEYS[browser]) as handle:
        values = {}
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(handle, i)
            except OSError:
                break
            values[name] = value
            i += 1
        ours = [n for n, v in values.items() if str(v).split(";", 1)[0] == extension_id]
        if uninstall:
            for name in ours:
                winreg.DeleteValue(handle, name)
            return bool(ours)
        if ours:
            winreg.SetValueEx(handle, ours[0], 0, winreg.REG_SZ, entry)
            return True
        n = 1
        while str(n) in values:
            n += 1
        winreg.SetValueEx(handle, str(n), 0, winreg.REG_SZ, entry)
        return True


# ── 실행 ─────────────────────────────────────────────────────────────
def install() -> int:
    src = bundle_dir()
    try:
        settings = read_settings(src)
    except ValueError as exc:
        print(f"{SETTINGS_NAME}을 읽지 못함: {exc}", file=sys.stderr)
        print("경로의 \\는 \\\\로 두 번 써야 합니다. 고친 뒤 다시 실행하십시오.", file=sys.stderr)
        return 1
    dst = target_dir()
    exe = str(dst / "pii-guard.exe")
    print(f"1/5 프로그램 복사: {dst}")
    try:
        copy_bundle(src, dst)
    except PermissionError:
        print("  복사하지 못함: Claude Code·Chrome·Edge를 모두 닫고 다시 실행하십시오.", file=sys.stderr)
        return 1
    try:
        print(f"2/5 Claude Code 훅 설정: {write_managed(exe)}")
    except SettingsError as exc:
        print(f"  훅 설정 실패: {exc}", file=sys.stderr)
        return 1
    ids = [*DEFAULT_EXTENSION_IDS, settings["chrome_확장_ID"], settings["edge_확장_ID"]]
    register_native(dst, ids)
    if getattr(sys, "frozen", False):
        from pii_guard.shell import register
        register(_hive(), exe)
    print("3/5 브라우저 연결 등록 (Chrome·Edge, 이 PC 모든 사용자)")
    rosters = [r for r in settings["명부"] if r]
    write_machine_config(rosters)
    print(f"4/5 공용 명부 {len(rosters)}개 등록" if rosters else "4/5 공용 명부 없음 (설정.json의 '명부'에 위치를 적으면 자동 등록)")
    done = [b for b in ("chrome", "edge") if force_install(b, settings[f"{b}_확장_ID"])]
    if done:
        print(f"5/5 확장 프로그램 자동 설치 정책 등록: {', '.join(done)} (브라우저를 다시 열면 설치됨)")
    else:
        print("5/5 Chrome·Edge 스토어 연결 허용. 자동 설치 정책 없음. 브라우저에서 직접 설치하세요.")
    print("설치 완료. Claude Code와 브라우저를 다시 시작하십시오.")
    return 0


def uninstall() -> int:
    src = bundle_dir()
    try:
        settings = read_settings(src)
    except ValueError:
        settings = {"chrome_확장_ID": "", "edge_확장_ID": ""}
    dst = target_dir()
    exe = str(dst / "pii-guard.exe")
    try:
        write_managed(exe, uninstall=True)
    except SettingsError as exc:
        # 훅을 못 뺀 채 프로그램을 지우면 없는 파일을 가리키는 훅이 남는다. 여기서 멈춘다.
        print(f"제거 중단: {exc}", file=sys.stderr)
        return 1
    print("1/4 Claude Code 훅 설정에서 pii-guard를 뺌")
    register_native(dst, [], uninstall=True)
    if getattr(sys, "frozen", False):
        from pii_guard.shell import register
        register(_hive(), exe, uninstall=True)
    print("2/4 브라우저 연결 해제")
    write_machine_config([], uninstall=True)
    print("3/4 공용 명부 설정 삭제")
    for b in ("chrome", "edge"):
        force_install(b, settings[f"{b}_확장_ID"], uninstall=True)
    print("4/4 확장 프로그램 자동 설치 정책 해제")
    print(f"프로그램 폴더({dst})는 제거.cmd가 마지막에 지웁니다. 사용자 폴더의 매핑표·처리 기록은 남겨 둡니다.")
    return 0
