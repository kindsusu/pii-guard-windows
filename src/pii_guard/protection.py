"""사용자별 보호 설정. 명시한 기밀어는 Windows 계정에 묶어 저장한다."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile

from pii_guard.tokens import _dpapi, home_dir, map_lock


def parse_terms(text: str) -> tuple[str, ...]:
    terms = tuple(dict.fromkeys(line.strip() for line in text.splitlines() if line.strip()))
    if len(terms) > 500 or any(not 2 <= len(term) <= 100 or "\0" in term for term in terms):
        raise ValueError("기밀어는 한 줄에 2~100자씩 500개까지 지정하세요.")
    return terms


def _path() -> Path:
    return home_dir() / "protection.bin"


def read() -> tuple[bool, tuple[str, ...]]:
    try:
        raw = _path().read_bytes()
    except FileNotFoundError:
        return False, ()
    try:
        data = json.loads(_dpapi(raw, protect=False).decode("utf-8"))
        strict, terms = data["strict"], data["terms"]
        if type(strict) is not bool or not isinstance(terms, list) or not all(isinstance(t, str) for t in terms):
            raise ValueError
        parsed = parse_terms("\n".join(terms))
        if tuple(terms) != parsed:
            raise ValueError
        return strict, parsed
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise ValueError("보호 설정을 읽지 못했습니다. 원래 Windows 계정과 설정 파일을 확인하세요.") from exc


def update(*, strict=None, terms_text=None, expected=None) -> None:
    path = _path()
    with map_lock(path, timeout=3):
        current = read()
        if expected is not None and current != expected:
            raise ValueError("보호 설정이 바뀌었습니다. 창을 다시 열어 주세요.")
        flag = current[0] if strict is None else strict
        if type(flag) is not bool:
            raise ValueError("엄격 보호 설정을 확인하세요.")
        terms = current[1] if terms_text is None else parse_terms(terms_text)
        payload = json.dumps({"strict": flag, "terms": terms}, ensure_ascii=False).encode("utf-8")
        blob = _dpapi(payload, protect=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(blob)
        try:
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def show_settings(app):
    from tkinter import BooleanVar, StringVar, Text, Toplevel, ttk

    try:
        current = read()
    except (OSError, ValueError):
        app.notice("보호 설정을 읽지 못했습니다. Windows 계정과 설정 파일을 확인하세요.")
        return
    win = Toplevel(app.root)
    win.title("보호 설정 · PII Guard")
    win.transient(app.root)
    pane = ttk.Frame(win, padding=18)
    pane.pack(fill="both", expand=True)
    strict = BooleanVar(win, current[0])
    ttk.Checkbutton(pane, text="엄격 보호", variable=strict).pack(anchor="w")
    ttk.Label(pane, wraplength=490, text="지원 웹에서 첨부와 인증정보·기밀 원문을 차단하고, 글을 보내기 전에 항상 확인합니다. "
              "등록된 명부를 읽지 못하면 이전 명부로 계속하지 않습니다.").pack(anchor="w", pady=(4, 14))
    ttk.Label(pane, text="기밀어 · 한 줄에 하나씩, 2~100자, 최대 500개").pack(anchor="w")
    field = Text(pane, width=58, height=9, wrap="none", undo=False)
    field.pack(fill="both", expand=True, pady=5)
    field.insert("1.0", "\n".join(current[1]))
    ttk.Label(pane, text="프로젝트명 등을 입력하세요. 비밀번호와 API 키는 등록하지 마세요.").pack(anchor="w")
    status = StringVar(win)
    ttk.Label(pane, textvariable=status, foreground="#a12727").pack(anchor="w", pady=4)

    def save():
        try:
            update(strict=strict.get(), terms_text=field.get("1.0", "end-1c"), expected=current)
        except ValueError as exc:
            status.set(str(exc))
            return
        except Exception:
            status.set("저장하지 못했습니다. 이전 설정이 유지됩니다.")
            return
        win.destroy()
        app.notice("보호 설정을 저장했습니다. 사용 중인 AI 대화 탭을 새로 고치세요.")
        app.refresh_status()

    ttk.Button(pane, text="저장", command=save).pack(side="right")
    ttk.Button(pane, text="취소", command=win.destroy).pack(side="right", padx=6)
    win.bind("<Escape>", lambda _event: win.destroy())
    win.grab_set()
