"""Windows 알림 영역, 전역 단축키와 로컬 검토 창."""

from __future__ import annotations

import ctypes
import os
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from pathlib import Path
from queue import Empty, SimpleQueue
import sys
from threading import Event, Thread

from pii_guard import audit, clipboard
from pii_guard.files import read_text
from pii_guard.hooks import Guard
from pii_guard.masking import RestoreStats, restore_text
from pii_guard.tokens import TOKEN_RE, TokenMap, home_dir, map_lock


_HOTKEYS = {1: (ord("M"), "mask"), 2: (ord("R"), "restore")}
_WM_HOTKEY = 0x0312
_MODIFIERS = 0x4003  # MOD_NOREPEAT | MOD_CONTROL | MOD_ALT
_REVIEW_LIMIT = 512 * 1024
_REPLY_UNAVAILABLE = "답변을 검사하지 못했습니다. 보호 설정과 클립보드를 확인하고 다시 시도하세요."
_OUTPUT = {"mask": "가명본", "restore": "실명 복원본", "ocr": "가명본"}
_ROSTER_STATE = {
    "ok": "명부 읽음",
    "cached": "명부 연결 끊김 · 마지막에 읽은 명부 사용",
    "missing": "명부를 읽지 못함 · 가명 처리 중단",
    "none": "명부 미등록 · 이름 탐지 제한",
}


class Hotkeys:
    """RegisterHotKey와 메시지 큐를 Tk와 분리한 스레드에서 관리한다."""

    def __init__(self, dispatch):
        self.dispatch = dispatch
        self.ready = Event()
        self.stop = Event()
        self.registered: set[int] = set()
        self.thread = Thread(target=self._run, name="pii-guard-hotkeys", daemon=True)

    def _run(self):
        active = set()
        user32 = ctypes.windll.user32
        try:
            user32.RegisterHotKey.argtypes = (wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT)
            user32.UnregisterHotKey.argtypes = (wintypes.HWND, ctypes.c_int)
            user32.PeekMessageW.argtypes = (
                ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.UINT,
            )
            msg = wintypes.MSG()
            user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 0)  # 이 스레드의 메시지 큐 생성
            for identifier, (key, _) in _HOTKEYS.items():
                if user32.RegisterHotKey(None, identifier, _MODIFIERS, key):
                    active.add(identifier)
            self.registered = active.copy()
            self.ready.set()
            while not self.stop.wait(0.04):
                while user32.PeekMessageW(ctypes.byref(msg), None, _WM_HOTKEY, _WM_HOTKEY, 1):
                    identifier = int(msg.wParam)
                    if identifier in active:
                        self.dispatch(_HOTKEYS[identifier][1])
        finally:
            for identifier in active:
                user32.UnregisterHotKey(None, identifier)
            self.ready.set()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=1)


def _masked_selection(text: str, start: int, end: int) -> str:
    if not 0 <= start < end <= len(text) or not text[start:end].strip():
        raise ValueError("먼저 가릴 글을 선택하세요.")
    if any(start < item.end() and end > item.start() for item in TOKEN_RE.finditer(text)):
        raise ValueError("이미 바꾼 토큰은 선택에서 빼세요.")
    with map_lock():
        tokens = TokenMap.load()
        token = tokens.token_for("PERSON", text[start:end])
        tokens.save()
    return text[:start] + token + text[end:]


def _clipboard_action(mode: str) -> str:
    text = clipboard.get_text()
    if not text.strip():
        return "클립보드에 글이 없습니다."
    if mode == "restore":
        stats = RestoreStats()
        result = restore_text(text, TokenMap.load(), stats)
        if stats.unknown:
            return "이 PC에서 복원할 수 없는 토큰이 있어 클립보드를 유지했습니다."
        count = stats.restored
        label = "실명 복원"
        counts = {"토큰": count}
    else:
        result, counts = Guard().tokenize(text)
        count = sum(counts.values())
        label = "가명 처리"
    if not count:
        return "바꿀 항목이 없습니다."
    if clipboard.get_text() != text:
        return "작업 중 클립보드가 바뀌어 결과를 복사하지 않았습니다."
    clipboard.set_text(result)
    audit.record("Windows 트레이", "클립보드", label, counts=counts)
    return f"클립보드 {label} {count}건"


def _inspect_clipboard_reply() -> str:
    from pii_guard.native import Host, PROTOCOL
    from pii_guard.replies import MAX_REPLY_CHARS

    try:
        snapshot = clipboard.snapshot_text()
        text = snapshot[1]
        if not text.strip():
            return "검사할 답변이 없습니다. 답변을 복사한 뒤 다시 시도하세요."
        if len(text) > MAX_REPLY_CHARS:
            return f"{MAX_REPLY_CHARS:,}자 이하의 답변을 복사해 다시 검사하세요."
        result = Host(desktop=True).handle({"op": "inspect_reply", "text": text})
        if clipboard.snapshot_text() != snapshot:
            return "검사 중 클립보드가 바뀌었습니다. 다시 검사하세요."
    except Exception:
        return _REPLY_UNAVAILABLE

    if (not isinstance(result, dict) or result.get("ok") is not True
            or type(result.get("protocol")) is not int or result["protocol"] != PROTOCOL):
        return _REPLY_UNAVAILABLE
    total, tokens, unknown = (result.get(key) for key in ("total", "tokens", "unknown"))
    unsafe = result.get("unsafe")
    counts = result.get("counts")
    if (any(type(n) is not int or not 0 <= n <= len(text) for n in (total, tokens, unknown))
            or unknown > tokens or type(unsafe) is not bool or type(result.get("strict")) is not bool
            or not isinstance(counts, dict) or any(type(n) is not int or n < 0 for n in counts.values())
            or sum(counts.values()) != total):
        return _REPLY_UNAVAILABLE

    link_status = "주의" if unsafe else "감지 없음"
    return (f"답변 검사 · 보호 대상 {total}건 · 토큰 {tokens}건(미등록·구형 등 {unknown}건)"
            f" · 링크·마크업 {link_status}\n사용하기 전에 내용을 직접 확인하세요.")


def _read_review(path: Path) -> str:
    if path.stat().st_size > _REVIEW_LIMIT:
        raise ValueError("검토 창은 512KB 이하의 텍스트 파일을 열 수 있습니다.")
    text, _ = read_text(path)
    if "\0" in text:
        raise ValueError("텍스트나 Markdown 파일을 선택하세요.")
    return text


class RowCheckWindow:
    def __init__(self, root):
        from tkinter import Listbox, Toplevel, ttk
        from tkinter.scrolledtext import ScrolledText

        from pii_guard.row_check import FORMATS, MAX_INPUT_CHARS, MAX_ROWS

        self.window = window = Toplevel(root)
        window.title("행 대조")
        window.minsize(700, 580)
        window.geometry("860x690")
        self.tables = ()
        self.common_columns = ()
        self.inputs = []
        self.formats = []
        frame = ttk.Frame(window, padding=14)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=(
            "제목 행을 포함한 원본과 AI 결과를 직접 붙여넣으세요. "
            "가명본과 원본을 비교하려면 두 표에 값이 같은 고유 키가 있어야 합니다."
        ), wraplength=645).pack(anchor="w")
        ttk.Label(frame, text=(
            f"표마다 {MAX_ROWS:,}행·{MAX_INPUT_CHARS:,}자 이하 · 이 창에서만 처리하며 내용을 저장하거나 전송하지 않습니다."
        ), wraplength=645).pack(anchor="w", pady=(3, 7))

        panels = ttk.Frame(frame)
        panels.pack(fill="both", expand=True)
        panels.rowconfigure(0, weight=1)
        for index, title in enumerate(("원본", "AI 결과")):
            panel = ttk.LabelFrame(panels, text=title, padding=5)
            panel.grid(row=0, column=index, sticky="nsew", padx=3)
            panels.columnconfigure(index, weight=1, uniform="row-check-input")
            selector = ttk.Combobox(panel, values=("자동 감지", *FORMATS), state="readonly", width=14)
            selector.current(0)
            selector.pack(anchor="w", pady=(0, 4))
            selector.bind("<<ComboboxSelected>>", self._reset_columns)
            field = ScrolledText(panel, height=7, width=30, wrap="char", undo=False, exportselection=False)
            field.pack(fill="both", expand=True)
            field.bind("<<Modified>>", self._input_changed)
            self.inputs.append(field)
            self.formats.append(selector)

        controls = ttk.Frame(frame)
        controls.pack(fill="x", pady=8)
        ttk.Button(controls, text="열 확인", command=self.read_columns).grid(row=0, column=0, sticky="w")
        ttk.Label(controls, text="고유 키 열").grid(row=1, column=0, sticky="w", padx=(0, 8))
        self.key = ttk.Combobox(controls, state="disabled", width=19)
        self.key.grid(row=1, column=1, sticky="ew", padx=(0, 14), pady=(4, 0))
        self.key.bind("<<ComboboxSelected>>", self._key_changed)
        ttk.Label(controls, text="고정 열 (여러 개 선택 가능)").grid(row=0, column=2, sticky="w")
        fixed_frame = ttk.Frame(controls)
        fixed_frame.grid(row=1, column=2, sticky="ew", padx=(0, 14))
        scroll = ttk.Scrollbar(fixed_frame, orient="vertical")
        scroll.pack(side="right", fill="y")
        self.fixed = Listbox(fixed_frame, height=3, width=28, selectmode="multiple",
                             exportselection=False, yscrollcommand=scroll.set)
        scroll.configure(command=self.fixed.yview)
        self.fixed.pack(side="left", fill="x", expand=True)
        self.fixed.bind("<<ListboxSelect>>", self._selection_changed)
        self.compare = ttk.Button(controls, text="대조", command=self.compare_rows, state="disabled")
        self.compare.grid(row=1, column=3, padx=(0, 8))
        ttk.Button(controls, text="닫기", command=window.destroy).grid(row=1, column=4)

        ttk.Label(frame, text="대조 결과").pack(anchor="w")
        self.result = ScrolledText(frame, height=7, width=60, wrap="word", undo=False, exportselection=False)
        self.result.pack(fill="both", expand=True)
        self._show("두 표를 붙여넣은 뒤 열 확인을 누르세요.")
        self.inputs[0].focus_set()

    def _show(self, message):
        self.result.configure(state="normal")
        self.result.delete("1.0", "end")
        self.result.insert("1.0", message)
        self.result.configure(state="disabled")

    def _reset_columns(self, _event=None):
        self.tables = ()
        self.common_columns = ()
        self.key.set("")
        self.key.configure(state="disabled", values=())
        self.fixed.delete(0, "end")
        self.compare.configure(state="disabled")
        self._show("두 표를 붙여넣은 뒤 열 확인을 누르세요.")

    def _input_changed(self, event):
        if event.widget.edit_modified():
            event.widget.edit_modified(False)
            self._reset_columns()

    def read_columns(self):
        from pii_guard.row_check import MAX_INPUT_CHARS, parse_table

        self._reset_columns()
        tables = []
        for role, field, selector in zip(("원본", "AI 결과"), self.inputs, self.formats):
            field.edit_modified(False)
            length = (field.count("1.0", "end-1c", "chars") or (0,))[0]
            if length > MAX_INPUT_CHARS:
                self._show(f"{role} · 판단 불가 · {MAX_INPUT_CHARS:,}자 이하를 붙여넣으세요.")
                return
            try:
                table_format = selector.get()
                tables.append(parse_table(field.get("1.0", "end-1c"),
                                          None if table_format == "자동 감지" else table_format))
            except ValueError as error:
                self._show(f"{role} · {error}")
                return
        original, result = tables
        self.common_columns = tuple(header for header in original.headers if header in result.headers)
        if len(self.common_columns) < 2:
            self._show("판단 불가 · 두 표에 같은 제목의 키 열과 고정 열이 필요합니다.")
            return
        self.tables = tuple(tables)
        self.key.configure(state="readonly", values=self.common_columns)
        self._show("두 표에 값이 같은 고유 키 열과 바뀌면 안 되는 고정 열을 선택하세요.")

    def _key_changed(self, _event=None):
        existing = {self.fixed.get(index) for index in self.fixed.curselection()}
        key = self.key.get()
        self.fixed.delete(0, "end")
        for column in self.common_columns:
            if column == key:
                continue
            self.fixed.insert("end", column)
            if column in existing:
                self.fixed.selection_set("end")
        self._selection_changed()

    def _selection_changed(self, _event=None):
        ready = self.key.get() and self.fixed.curselection()
        self.compare.configure(state="normal" if ready else "disabled")
        self._show("선택한 열을 확인하고 대조를 누르세요." if ready else "대조할 고정 열을 선택하세요.")

    def compare_rows(self):
        from pii_guard.row_check import compare_tables, format_report

        if any(field.edit_modified() for field in self.inputs):
            self._reset_columns()
            return
        fixed = tuple(self.fixed.get(index) for index in self.fixed.curselection())
        if self.tables and self.key.get() and fixed:
            report = compare_tables(*self.tables, self.key.get(), fixed)
            self._show(format_report(report))


class Desktop:
    def __init__(self, root, *, output_root=None):
        from tkinter import BooleanVar, StringVar, filedialog, ttk
        from pii_guard import updates

        self.root = root
        self.dialog = filedialog
        self.ttk = ttk
        self.callbacks = SimpleQueue()
        self.worker = ThreadPoolExecutor(1, thread_name_prefix="pii-guard-desktop")
        self.updater = ThreadPoolExecutor(1, thread_name_prefix="pii-guard-update")
        self.hotkeys = Hotkeys(lambda mode: self.queue(self.clip, mode))
        self.icon = None
        self.tray_thread = None
        self.tray_failed = False
        self.closing = False
        self.update_busy = False
        self.busy = False
        self.status_busy = False
        self.result = StringVar(root, "파일 또는 클립보드 작업을 선택하세요.")
        self.roster = StringVar(root, "명부 확인 중")
        self.shortcut_status = StringVar(root, "단축키 확인 중")
        self.output_dir = StringVar(root, str(output_root or home_dir().parent / "pii-guard-output"))
        self.auto_update = BooleanVar(root, updates.enabled())
        self.review_window = None
        self.row_check_window = None
        self.recovery_window = None
        self.activity_window = None

        root.title("PII Guard")
        root.minsize(680, 470)
        root.protocol("WM_DELETE_WINDOW", self.hide)
        frame = ttk.Frame(root, padding=22)
        frame.pack(expand=True, fill="both")
        ttk.Label(frame, text="PII Guard", font=("Segoe UI", 20, "bold")).pack(anchor="w")
        ttk.Label(frame, textvariable=self.roster).pack(anchor="w", pady=(5, 0))
        ttk.Label(frame, textvariable=self.shortcut_status).pack(anchor="w")
        ttk.Label(frame, textvariable=self.result, wraplength=620).pack(anchor="w", fill="x", pady=(10, 12))

        output = ttk.Frame(frame)
        output.pack(fill="x", pady=(0, 9))
        ttk.Label(output, text="결과 위치").pack(side="left", padx=(0, 8))
        ttk.Entry(output, textvariable=self.output_dir, state="readonly").pack(side="left", expand=True, fill="x")
        ttk.Button(output, text="변경", command=self.choose_output).pack(side="left", padx=(6, 0))
        ttk.Button(output, text="열기", command=self.open_output).pack(side="left", padx=(6, 0))

        files = ttk.LabelFrame(frame, text="로컬 파일 처리", padding=8)
        files.pack(fill="x", pady=(0, 9))
        self.actions = []
        for label, handler in (
            ("파일 가명 처리", lambda: self.choose_input("mask")),
            ("폴더 가명 처리", lambda: self.choose_input("mask", True)),
            ("파일 복원", lambda: self.choose_input("restore")),
            ("폴더 복원", lambda: self.choose_input("restore", True)),
            ("OCR 가명 처리", lambda: self.choose_input("ocr")),
            ("원본과 가명본 비교", self.review),
            ("매핑표 백업·복구", self.show_recovery),
        ):
            button = ttk.Button(files, text=label, command=handler)
            index = len(self.actions)
            button.grid(row=index // 3, column=index % 3, sticky="ew", padx=4, pady=3)
            files.columnconfigure(index % 3, weight=1, uniform="files")
            self.actions.append(button)

        quick = ttk.LabelFrame(frame, text="클립보드와 기록", padding=8)
        quick.pack(fill="x", pady=(0, 9))
        for index, (label, handler) in enumerate((
            ("가명본 검토 후 복사", self.preview_clip),
            ("클립보드 복원", lambda: self.clip("restore")),
            ("답변 검사", self.inspect_reply),
            ("행 대조", self.check_rows),
            ("월별 처리 현황", self.show_activity),
        )):
            button = ttk.Button(quick, text=label, command=handler)
            button.grid(row=index // 3, column=index % 3, sticky="ew", padx=4, pady=3)
            quick.columnconfigure(index % 3, weight=1, uniform="quick")
            self.actions.append(button)

        from pii_guard.protection import show_settings

        controls = ttk.Frame(frame)
        controls.pack(fill="x")
        ttk.Button(controls, text="명부 상태 새로고침", command=self.refresh_status).pack(side="left")
        ttk.Button(controls, text="보호 설정", command=lambda: show_settings(self)).pack(side="left", padx=(6, 0))
        self.update_check = ttk.Button(controls, text="업데이트 확인", command=self.update_now)
        self.update_check.pack(side="left", padx=6)
        self.update_toggle = ttk.Checkbutton(controls, text="자동 업데이트", command=self.toggle_updates,
                                             variable=self.auto_update)
        self.update_toggle.pack(side="left", padx=4)
        ttk.Button(controls, text="종료", command=self.quit).pack(side="right")

    def queue(self, fn, *args):
        self.callbacks.put((fn, args))

    def drain(self):
        while not self.closing:
            try:
                callback, args = self.callbacks.get_nowait()
            except Empty:
                break
            callback(*args)
        if not self.closing:
            self.root.after(75, self.drain)

    def hide(self):
        if self.tray_failed:
            self.quit()
        else:
            self.root.withdraw()

    def show(self):
        self.root.deiconify()
        self.root.lift()
        self.refresh_status()

    def notice(self, text, *, tray=False):
        if not text:
            return
        self.result.set(text)
        if tray and self.icon and self.icon.HAS_NOTIFICATION:
            try:
                self.icon.notify(text, "PII Guard")
            except OSError:
                pass

    def set_busy(self, busy):
        self.busy = busy
        for item in self.actions:
            item.configure(state="disabled" if busy else "normal")

    def submit(self, job, done=None, *, tray=False):
        if self.busy:
            self.notice("현재 작업이 끝난 뒤 다시 시도하세요.", tray=tray)
            return
        self.set_busy(True)
        self.notice("처리 중")

        def work():
            try:
                value = job()
            except Exception:
                self.queue(lambda: self.notice("작업을 마치지 못했습니다. 파일과 설정을 확인하세요.", tray=tray))
            else:
                if done:
                    self.queue(done, value)
                else:
                    self.queue(lambda: self.notice(value, tray=tray))
            finally:
                self.queue(self.set_busy, False)

        self.worker.submit(work)

    def refresh_status(self):
        if self.status_busy:
            return
        self.status_busy = True

        def work():
            from pii_guard.cli import load_config, load_roster

            result = {}
            try:
                config = load_config()
                load_roster(config, status=result)
                message = _ROSTER_STATE[result["roster"]]
                if config.get("strict_protection"):
                    if result["roster"] == "cached":
                        message = "명부 연결 끊김 · 처리 중단"
                    message = "엄격 보호 · " + message
                message += f" · 기밀어 {len(config.get('confidential_terms', ()))}개"
            except Exception:
                message = "명부 또는 설정을 읽지 못했습니다."
            self.queue(self.roster.set, message)
            self.queue(setattr, self, "status_busy", False)

        self.worker.submit(work)

    def periodic_status(self):
        if self.root.state() != "withdrawn":
            self.refresh_status()
        self.root.after(60_000, self.periodic_status)

    def choose_output(self):
        path = self.dialog.askdirectory(parent=self.root, title="결과를 둘 폴더")
        if path:
            self.output_dir.set(path)

    def open_output(self):
        path = Path(self.output_dir.get())
        try:
            path.mkdir(parents=True, exist_ok=True)
            os.startfile(path)
        except OSError:
            self.notice("결과 폴더를 열지 못했습니다.")

    def choose_input(self, mode, folder=False):
        if mode == "ocr":
            picked = self.dialog.askopenfilename(
                parent=self.root, title="이미지 또는 스캔 PDF",
                filetypes=[("이미지 및 PDF", "*.png *.jpg *.jpeg *.bmp *.tif *.tiff *.pdf")],
            )
            paths = [picked] if picked else []
        elif folder:
            picked = self.dialog.askdirectory(parent=self.root, title="처리할 폴더")
            paths = [picked] if picked else []
        else:
            paths = self.dialog.askopenfilenames(parent=self.root, title="처리할 파일")
        if not paths:
            return
        output = Path(self.output_dir.get()) / _OUTPUT[mode]

        if mode == "ocr":
            from tkinter import messagebox

            ko = messagebox.askyesnocancel("PII Guard OCR", "한국어 문서인가요?\n예 = 한국어, 아니요 = 영어. 한국어는 내장 인식기도 사용할 수 있습니다. 영어는 Windows 영어 OCR이 필요합니다.")
            if ko is None:
                return
            paths.extend(["--language", "ko" if ko else "en"])

        def job():
            from pii_guard.cli import main

            output.mkdir(parents=True, exist_ok=True)
            code = main([mode, *paths, "--out", str(output)])
            if code and mode == "ocr":
                return "인식하지 못했습니다. OCR 구성 요소, 빈 페이지, 100쪽 제한을 확인하세요."
            if code:
                return "일부 항목을 처리하지 못했습니다. 결과 폴더와 원본 파일 형식을 확인하세요."
            if mode == "ocr":
                return "가명 Markdown을 저장했습니다. 누락과 OCR 인식 오류를 확인하세요."
            return f"{_OUTPUT[mode]} 폴더에 저장했습니다. 사용하기 전에 내용을 확인하세요."

        self.submit(job)

    def clip(self, mode):
        self.submit(lambda: _clipboard_action(mode), tray=True)

    def inspect_reply(self):
        self.submit(_inspect_clipboard_reply, tray=True)

    def show_recovery(self):
        from pii_guard.recovery_ui import show_recovery

        if self.recovery_window and self.recovery_window.winfo_exists():
            self.recovery_window.lift()
            self.recovery_window.focus_set()
            return
        self.recovery_window = show_recovery(self.root)

    def check_rows(self):
        if self.root.state() == "withdrawn":
            self.show()
        if self.row_check_window and self.row_check_window.window.winfo_exists():
            self.row_check_window.window.lift()
            self.row_check_window.window.focus_set()
            return
        self.row_check_window = RowCheckWindow(self.root)
        self.row_check_window.window.bind(
            "<Destroy>", lambda event: self._close_row_check(event.widget), add="+",
        )

    def _close_row_check(self, widget):
        if self.row_check_window and widget is self.row_check_window.window:
            self.row_check_window = None

    def preview_clip(self):
        from pii_guard.clip_review import open_review

        if self.root.state() == "withdrawn":
            self.show()
        open_review(self)

    def show_activity(self):
        from pii_guard.activity import ActivityWindow

        if self.root.state() == "withdrawn":
            self.show()
        if self.activity_window and self.activity_window.window.winfo_exists():
            self.activity_window.window.deiconify()
            self.activity_window.window.lift()
            return
        self.activity_window = ActivityWindow(self)

    def review(self):
        from tkinter import Text, Toplevel

        if self.review_window and self.review_window.winfo_exists():
            self.review_window.lift()
            return
        options = {"parent": self.root, "filetypes": [("텍스트", "*.txt *.md *.csv *.tsv *.log *.json"), ("모든 파일", "*")]}
        original = self.dialog.askopenfilename(title="비교할 원본 텍스트", **options)
        if not original:
            return
        masked = self.dialog.askopenfilename(title="비교할 가명본 텍스트", **options)
        if not masked:
            return
        masked_path = Path(masked)
        try:
            original_text, draft = _read_review(Path(original)), _read_review(masked_path)
        except (OSError, ValueError):
            self.notice("512KB 이하의 원본과 가명본 텍스트를 선택하세요.")
            return
        win = self.review_window = Toplevel(self.root)
        win.title("원본과 가명본 비교")
        win.minsize(800, 480)
        win.columnconfigure((0, 1), weight=1, uniform="preview")
        win.rowconfigure(1, weight=1)
        widgets = []
        for column, (label, value) in enumerate((("원본 · 이 창에서만 확인", original_text), ("가명본", draft))):
            self.ttk.Label(win, text=label).grid(row=0, column=column, sticky="w", padx=12, pady=10)
            pane = self.ttk.Frame(win)
            pane.grid(row=1, column=column, sticky="nsew", padx=10)
            box = Text(pane, width=44, height=18, wrap="word", exportselection=False)
            scroll = self.ttk.Scrollbar(pane, command=box.yview)
            box.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            box.pack(side="left", fill="both", expand=True)
            box.insert("1.0", value)
            box.configure(state="disabled")
            if column == 0:
                box.bind("<<Copy>>", lambda event: "break")
            widgets.append(box)
        editor = widgets[1]
        feedback = self.ttk.Label(win, text="가명본에 남아 있는 이름을 선택해 추가로 가릴 수 있습니다.")
        feedback.grid(row=2, column=0, columnspan=2, sticky="w", padx=12, pady=(8, 0))

        def replace_selected():
            from tkinter import TclError

            try:
                start = len(editor.get("1.0", "sel.first"))
                end = len(editor.get("1.0", "sel.last"))
            except TclError:
                feedback.configure(text="가명본에서 가릴 글을 선택하세요.")
                return
            draft = editor.get("1.0", "end-1c")

            def job():
                try:
                    return _masked_selection(draft, start, end), "선택한 글을 가명으로 바꿨습니다."
                except ValueError as exc:
                    return None, str(exc)
                except (OSError, TimeoutError):
                    return None, "매핑표를 저장하지 못했습니다."

            def finish(result):
                if not win.winfo_exists():
                    return
                updated, message = result
                if updated is not None:
                    editor.configure(state="normal")
                    editor.delete("1.0", "end")
                    editor.insert("1.0", updated)
                    editor.configure(state="disabled")
                feedback.configure(text=message)

            self.submit(job, finish)

        def save_draft():
            if self.busy:
                feedback.configure(text="현재 작업이 끝난 뒤 다시 시도하세요.")
                return
            path = self.dialog.asksaveasfilename(
                parent=win, title="검토한 가명본 저장",
                initialdir=self.output_dir.get(), initialfile=f"{masked_path.stem}.reviewed{masked_path.suffix}",
                defaultextension=masked_path.suffix,
            )
            if not path:
                return
            try:
                with open(path, "x", encoding="utf-8", newline="") as stream:
                    stream.write(editor.get("1.0", "end-1c"))
            except OSError:
                feedback.configure(text="새 파일 이름과 쓰기 권한을 확인하세요.")
                return
            feedback.configure(text="검토한 가명본을 저장했습니다.")

        def copy_draft():
            if self.busy:
                feedback.configure(text="현재 작업이 끝난 뒤 다시 시도하세요.")
                return
            try:
                clipboard.set_text(editor.get("1.0", "end-1c"))
            except OSError:
                feedback.configure(text="클립보드에 쓰지 못했습니다.")
                return
            feedback.configure(text="검토한 가명본을 복사했습니다.")

        buttons = self.ttk.Frame(win, padding=10)
        buttons.grid(row=3, column=0, columnspan=2, sticky="ew")
        self.ttk.Button(buttons, text="선택한 이름 가리기", command=replace_selected).pack(side="left", padx=4)
        self.ttk.Button(buttons, text="가명본 복사", command=copy_draft).pack(side="left", padx=4)
        self.ttk.Button(buttons, text="새 가명본 저장", command=save_draft).pack(side="left", padx=4)
        self.ttk.Button(buttons, text="닫기", command=win.destroy).pack(side="right", padx=4)

    def toggle_updates(self):
        from pii_guard import updates

        previous = not self.auto_update.get()
        try:
            updates.set_enabled(self.auto_update.get())
        except OSError:
            self.auto_update.set(previous)
            self.notice("자동 업데이트 설정을 저장하지 못했습니다.")

    def update_now(self, automatic=False):
        from pii_guard import updates

        if self.update_busy:
            return
        self.update_busy = True
        self.update_check.configure(state="disabled")
        if not automatic:
            self.notice("최신 버전 확인 중")

        def work():
            try:
                check = updates.automatic if automatic else updates.interactive
                message = check()
            except updates.UpdateLaunched:
                self.queue(self.quit, True)
            except Exception:
                if not automatic:
                    self.queue(self.notice, "업데이트를 확인하거나 적용하지 못했습니다.")
            else:
                if message:
                    self.queue(lambda: self.notice(message, tray=automatic))
            finally:
                self.queue(self.finish_update)

        self.updater.submit(work)

    def finish_update(self):
        self.update_busy = False
        if not self.closing:
            self.update_check.configure(state="normal")

    def daily_update(self):
        self.update_now(automatic=True)
        self.root.after(24 * 60 * 60 * 1000, self.daily_update)

    def make_tray(self):
        from PIL import Image, ImageDraw
        import pystray

        image = Image.new("RGBA", (64, 64), (32, 42, 57, 255))
        draw = ImageDraw.Draw(image)
        draw.line([(16, 33), (27, 43), (48, 21)], fill=(119, 233, 183, 255), width=7)

        def item(name, callback, *args, default=False):
            return pystray.MenuItem(name, lambda icon, item: self.queue(callback, *args), default=default)

        return pystray.Icon("pii-guard", image, "PII Guard", pystray.Menu(
            item("PII Guard 창 열기", self.show, default=True),
            item("가명본 검토 후 복사", self.preview_clip),
            item("답변 검사", self.inspect_reply),
            item("행 대조", self.check_rows),
            item("월별 처리 현황", self.show_activity),
            item("클립보드 가명 처리 · Ctrl+Alt+M", self.clip, "mask"),
            item("클립보드 실명 복원 · Ctrl+Alt+R", self.clip, "restore"),
            pystray.Menu.SEPARATOR,
            item("업데이트 확인", self.update_now),
            item("종료", self.quit),
        ))

    def start(self):
        self.hotkeys.thread.start()
        self.icon = self.make_tray()
        self.tray_thread = Thread(target=self.run_tray, name="pii-guard-tray", daemon=True)
        self.tray_thread.start()
        self.refresh_status()
        self.root.after(75, self.drain)
        self.root.after(500, self.check_shortcuts)
        self.root.after(2500, self.daily_update)
        self.root.after(60_000, self.periodic_status)

    def run_tray(self):
        try:
            self.icon.run()
        except Exception:
            self.queue(setattr, self, "tray_failed", True)
            self.queue(self.notice, "알림 영역 아이콘을 열지 못했습니다. 창에서 기능을 사용할 수 있습니다.")
            self.queue(self.show)

    def check_shortcuts(self):
        if not self.hotkeys.ready.is_set():
            self.root.after(200, self.check_shortcuts)
            return
        labels = {1: "Ctrl+Alt+M", 2: "Ctrl+Alt+R"}
        missing = ", ".join(label for key, label in labels.items() if key not in self.hotkeys.registered)
        self.shortcut_status.set(f"등록할 수 없는 단축키 {missing}" if missing else "단축키 Ctrl+Alt+M · Ctrl+Alt+R")

    def quit(self, updating=False):
        if self.closing:
            return
        if not updating and (self.busy or self.update_busy):
            self.notice("진행 중인 작업을 마친 뒤 종료하세요.", tray=True)
            return
        self.closing = True
        if self.hotkeys.thread.ident is not None:
            self.hotkeys.close()
        if self.icon and self.tray_thread:
            try:
                self.icon.stop()
            except OSError:
                pass
        self.worker.shutdown(wait=False, cancel_futures=True)
        self.updater.shutdown(wait=False, cancel_futures=True)
        self.root.destroy()


def main(*, hidden: bool = False) -> int:
    if sys.platform != "win32":
        print("트레이 앱은 Windows에서 실행할 수 있습니다.", file=sys.stderr)
        return 1
    import tkinter as tk

    root = tk.Tk()
    if hidden:
        root.withdraw()
    app = Desktop(root)
    try:
        app.start()
        root.mainloop()
    finally:
        app.quit(updating=True)
    return 0


def self_test() -> int:
    """Windows CI에서 실제 Tk·트레이 메뉴·단축키 등록과 해제를 검사한다."""
    if sys.platform != "win32":
        return 1
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    app = Desktop(root)
    try:
        root.update_idletasks()
        assert root.title() == "PII Guard"
        if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted":
            import time
            from pii_guard import clip_review
            from pii_guard.activity import ActivityWindow

            clip_review.self_test(app)
            print("Verified Windows clipboard preview, cancellation, selection, stale approval and restoration.")
            audit.record("웹", "합성 시험", "가명 처리", counts={"차량번호": 1})
            panel = ActivityWindow(app)
            deadline = time.monotonic() + 15
            while app.busy and time.monotonic() < deadline:
                root.update()
                time.sleep(0.02)
            assert panel.report and panel.report.exportable and panel.report.categories["차량번호"] == 1
            assert panel.table.get_children() and not panel.save_button.instate(["disabled"])
            panel.month.set("invalid")
            assert panel.report is None and panel.save_button.instate(["disabled"])
            panel.window.destroy()
            print("Verified monthly activity window and export controls.")

            reply_button = next(button for button in app.actions if button.cget("text") == "답변 검사")
            phone = "010-7234-8910"
            text = f"연락처 {phone}\nhttps://example.invalid/"
            original = clipboard.snapshot_text()
            owner = root.winfo_id()
            try:
                assert clipboard.replace_text(original, text, owner=owner, prepare=lambda: None)
                expected = clipboard.snapshot_text()
                reply_button.invoke()
                deadline = time.monotonic() + 15
                while app.busy and time.monotonic() < deadline:
                    root.update()
                    time.sleep(0.02)
                report = app.result.get()
                assert not app.busy and "보호 대상 1건" in report and "링크·마크업 주의" in report
                assert phone not in report and "example.invalid" not in report
                assert clipboard.snapshot_text() == expected
            finally:
                assert clipboard.replace_text(clipboard.snapshot_text(), original[1], owner=owner, prepare=lambda: None)
            print("Verified Windows reply inspection without modifying the clipboard.")

            row_button = next(button for button in app.actions if button.cget("text") == "행 대조")
            row_button.invoke()
            row_panel = app.row_check_window
            row_panel.inputs[0].insert("1.0", "ID,고정\nA,1\nB,2")
            row_panel.inputs[1].insert("1.0", "고정,ID\n2,B\n1,A")
            root.update()
            row_panel.read_columns()
            row_panel.key.current(0)
            row_panel._key_changed()
            row_panel.fixed.selection_set(0)
            row_panel._selection_changed()
            row_panel.compare.invoke()
            assert "고유 키로 대조한 행 2건" in row_panel.result.get("1.0", "end")
            row_panel.inputs[1].insert("end", "\n3,C")
            root.update()
            assert row_panel.compare.instate(["disabled"])
            row_panel.window.destroy()
            assert app.row_check_window is None
            print("Verified read-only row comparison and stale input invalidation.")
        icon = app.make_tray()
        assert "답변 검사" in {menu_item.text for menu_item in icon.menu}
        app.hotkeys.thread.start()
        if not app.hotkeys.ready.wait(3) or not app.hotkeys.registered:
            print("CI 세션에서 Ctrl+Alt 단축키를 등록할 수 없습니다.", file=sys.stderr)
            return 1
        registered = app.hotkeys.registered
        app.hotkeys.close()
        probe = Hotkeys(lambda mode: None)
        probe.thread.start()
        try:
            return 0 if probe.ready.wait(3) and registered <= probe.registered else 1
        finally:
            probe.close()
    finally:
        app.quit(updating=True)
