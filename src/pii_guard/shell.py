"""탐색기의 파일·폴더 메뉴. 배포용 프로그램에서만 등록한다."""

from pathlib import Path

MENU_KEYS = (r"Software\Classes\*\shell", r"Software\Classes\Directory\shell")
ACTIONS = {"mask": "PII Guard로 가명 처리", "restore": "PII Guard로 복원"}


def register(hive, exe, *, uninstall=False):
    import winreg

    for parent in MENU_KEYS:
        for mode, title in ACTIONS.items():
            key = parent + "\\PIIGuard." + mode
            if uninstall:
                for suffix in ("\\command", ""):
                    try:
                        winreg.DeleteKey(hive, key + suffix)
                    except FileNotFoundError:
                        pass
                continue
            with winreg.CreateKey(hive, key) as handle:
                winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, title)
                winreg.SetValueEx(handle, "Icon", 0, winreg.REG_SZ, exe)
            with winreg.CreateKey(hive, key + "\\command") as handle:
                winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, f'"{exe}" explorer {mode} "%1"')


def execute(mode, filename):
    from tkinter import messagebox
    from pii_guard.cli import main

    path = Path(filename)
    out = path.parent / ("가명본" if mode == "mask" else "실명 복원본")
    if mode == "restore" and not messagebox.askyesno("PII Guard", "실명이 들어 있는 복원본을 만드시겠습니까?"):
        return 0
    try:
        result = main([mode, str(path), "--out", str(out)])
    except Exception:
        result = 1
    if result:
        messagebox.showwarning("PII Guard", "처리하지 못한 항목이 있습니다. 파일 형식과 매핑표를 확인하세요.")
    else:
        messagebox.showinfo("PII Guard", f"저장 위치\n{out}\n공유하기 전에 내용을 확인하세요.")
    return result
