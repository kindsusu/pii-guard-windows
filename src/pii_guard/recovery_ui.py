"""Local backup and recovery controls for the desktop window."""

from datetime import datetime
from pathlib import Path
from tkinter import StringVar, Toplevel, filedialog, messagebox, simpledialog, ttk

from pii_guard import recovery

_TITLE = "가명 매핑표 복구"
_FILE_TYPES = [("암호화된 가명 매핑표", "*.pgbackup")]
_PASSWORD_MINIMUM = 12
_SLOTS = {"latest": "최신", "bak": "이전", "bak2": "이전2"}


class _PasswordDialog(simpledialog.Dialog):
    def __init__(self, parent, *, confirm=False):
        self.confirm = confirm
        super().__init__(parent, title="암호 파일 비밀번호")

    def body(self, frame):
        self.password = self._field(frame, 0, "비밀번호")
        self.repeated = self._field(frame, 1, "비밀번호 확인") if self.confirm else None
        self.error = StringVar(frame, "비밀번호는 12자 이상 입력하세요.")
        ttk.Label(frame, textvariable=self.error, wraplength=300).grid(
            row=2, column=0, columnspan=2, sticky="w", pady=(5, 0))
        return self.password

    @staticmethod
    def _field(frame, row, label):
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, 8), pady=3)
        entry = ttk.Entry(frame, show="*", exportselection=False, width=24)
        entry.grid(row=row, column=1, sticky="ew", pady=3)
        entry.bind("<<Copy>>", lambda event: "break")
        entry.bind("<<Cut>>", lambda event: "break")
        return entry

    def buttonbox(self):
        buttons = ttk.Frame(self, padding=(8, 2, 8, 8))
        buttons.pack()
        ttk.Button(buttons, text="확인", command=self.ok).pack(side="left", padx=4)
        ttk.Button(buttons, text="취소", command=self.cancel).pack(side="left", padx=4)
        self.bind("<Return>", self.ok)
        self.bind("<Escape>", self.cancel)

    def validate(self):
        value = self.password.get()
        if len(value) < _PASSWORD_MINIMUM:
            self.error.set("비밀번호는 12자 이상 입력하세요.")
            self.password.focus_set()
            return False
        if self.repeated is not None and self.repeated.get() != value:
            self.error.set("비밀번호 확인이 일치하지 않습니다.")
            self.repeated.focus_set()
            return False
        return True

    def apply(self):
        self.result = self.password.get()
        self.password.delete(0, "end")
        if self.repeated is not None:
            self.repeated.delete(0, "end")


class _RecoveryWindow:
    def __init__(self, parent):
        window = self.window = Toplevel(parent)
        window.title(_TITLE)
        window.transient(parent)
        window.minsize(340, 290)
        window.bind("<Escape>", lambda event: window.destroy())

        frame = ttk.Frame(window, padding=12)
        frame.pack(expand=True, fill="both")
        instructions = ttk.Label(
            frame,
            text="PC에 저장한 가명 매핑표만 복구할 수 있습니다. "
                 "검은 가림·별표·문서 표식과 인증정보는 복원되지 않습니다.",
            wraplength=370,
            justify="left",
        )
        instructions.pack(anchor="w", fill="x", pady=(0, 8))

        local = ttk.LabelFrame(frame, text="이 PC의 자동 백업", padding=8)
        local.pack(expand=True, fill="both", pady=(0, 8))
        self.table = ttk.Treeview(local, columns=("slot", "time", "count"),
                                  show="headings", selectmode="browse", height=3)
        for col, title, width, anchor in (
            ("slot", "백업", 60, "w"), ("time", "저장 시각", 150, "w"), ("count", "레코드 수", 80, "e")
        ):
            self.table.heading(col, text=title)
            self.table.column(col, width=width, minwidth=width-10, anchor=anchor)
        self.table.pack(fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", self._selection_changed)

        local_buttons = ttk.Frame(local)
        local_buttons.pack(fill="x", pady=(6, 0))
        ttk.Button(local_buttons, text="새로 고침", command=self._refresh).pack(side="left")
        self.restore_button = ttk.Button(local_buttons, text="선택한 백업 복구", command=self._restore)
        self.restore_button.pack(side="right")

        transfer = ttk.LabelFrame(frame, text="다른 PC로 매핑표 이동", padding=8)
        transfer.pack(fill="x")
        ttk.Button(transfer, text="암호 파일 내보내기", command=self._export).pack(side="left")
        ttk.Button(transfer, text="암호 파일 가져오기", command=self._import).pack(side="left", padx=(6, 0))

        self.status = StringVar(window)
        status = ttk.Label(frame, textvariable=self.status, wraplength=370, justify="left")
        status.pack(anchor="w", fill="x", pady=(8, 0))
        frame.bind("<Configure>", lambda event: self._wrap_text(event.width, (instructions, status)))
        self._refresh()

    @staticmethod
    def _wrap_text(width, labels):
        for label in labels:
            label.configure(wraplength=max(250, width-24))

    def _selection_changed(self, _event=None):
        self.restore_button.state(["!disabled"] if self.table.selection() else ["disabled"])

    def _call(self, operation, *args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except recovery.RecoveryError as error:
            message = str(error)
        except Exception:
            message = "가명 매핑표 작업을 완료하지 못했습니다. 잠시 후 다시 시도하세요."
        messagebox.showerror(_TITLE, message, parent=self.window)
        return None

    def _refresh(self):
        rows = self._call(recovery.list_backups)
        self.table.delete(*self.table.get_children())
        self._selection_changed()
        if rows is None:
            self.status.set("자동 백업 목록을 확인할 수 없습니다.")
            return
        for key, timestamp, count in rows:
            saved = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
            slot = key.split(":", 1)[0]
            self.table.insert("", "end", iid=key, values=(_SLOTS[slot], saved, f"{count:,}개"))
        self.status.set("복구할 자동 백업을 선택하세요." if rows else "저장된 자동 백업이 없습니다.")

    def _restore(self):
        selected = self.table.selection()
        if not selected or not messagebox.askyesno(
            _TITLE, "선택한 자동 백업을 현재 PC의 가명 매핑표에 병합할까요?",
            parent=self.window, default="no",
        ):
            return
        self._complete(self._call(recovery.recover, selected[0]), "복구를 완료했습니다.")

    def _export(self):
        selected = self._call(
            filedialog.asksaveasfilename,
            parent=self.window, title="새 암호 파일 저장", filetypes=_FILE_TYPES,
            defaultextension=".pgbackup", confirmoverwrite=False,
        )
        self._transfer(
            selected, recovery.export_backup, "암호 파일을 저장했습니다.",
            "이 PC의 가명 매핑표를 새 암호 파일로 저장할까요? 기존 파일은 덮어쓰지 않습니다.",
            confirm_password=True,
        )

    def _import(self):
        selected = self._call(
            filedialog.askopenfilename,
            parent=self.window, title="암호 파일 선택", filetypes=_FILE_TYPES,
        )
        self._transfer(
            selected, recovery.import_backup, "가져오기를 완료했습니다.",
            "선택한 암호 파일의 가명 매핑표를 현재 PC의 매핑표에 병합할까요?",
        )

    def _transfer(self, selected, operation, success, prompt, *, confirm_password=False):
        if not selected:
            return
        path = Path(selected)
        if path.suffix.casefold() != ".pgbackup":
            messagebox.showerror(_TITLE, ".pgbackup 암호 파일을 선택하세요.", parent=self.window)
            return
        if not messagebox.askyesno(_TITLE, prompt, parent=self.window, default="no"):
            return
        dialog = _PasswordDialog(self.window, confirm=confirm_password)
        password = dialog.result
        dialog.result = None
        if password is not None:
            self._complete(self._call(operation, path, password), success)

    def _complete(self, count, message):
        if count is not None:
            self._refresh()
            self.status.set(f"{message} 처리한 레코드 {count:,}개")


def show_recovery(parent):
    """Open the recovery window and return its Tk toplevel."""
    return _RecoveryWindow(parent).window
