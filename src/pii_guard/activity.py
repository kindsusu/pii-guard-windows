"""한 PC의 월별 활동 통계. 원본 로그의 자유 입력 문자열은 보고서로 옮기지 않는다."""

from __future__ import annotations

from collections import Counter
import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pii_guard import audit
from pii_guard.audit_integrity import validate_month
from pii_guard.tokens import DEFAULT_PREFIX, PREFIX

_SURFACES = {"웹", "명령", "Windows 트레이", "Claude Code", "Codex", "Antigravity"}
_RESULTS = {
    "가명 처리": "가명 처리", "가명본": "가명 처리", "가명 사본": "가명 처리",
    "차단": "차단", "오류로 차단": "차단", "시간 초과로 차단": "차단",
    "실명 복원": "복원", "실명 복원본": "복원", "주의": "주의",
}
_TYPES = {*PREFIX.values(), DEFAULT_PREFIX}


def month_key(value: str | None = None) -> str:
    if value is None:
        return datetime.now().strftime("%Y-%m")
    validate_month(value)
    return value


@dataclass(frozen=True)
class MonthlyReport:
    month: str
    checked: int
    legacy: int
    issues: tuple[str, ...]
    results: Counter
    sources: Counter
    categories: Counter

    @property
    def exportable(self) -> bool:
        return bool(self.checked) and not self.issues

    @property
    def status(self) -> str:
        if self.issues:
            return f"기록 검증 실패 · {self.issues[0]} · 집계와 저장을 중단했습니다."
        if not self.checked and not self.legacy:
            return "이 달에는 처리 기록이 없습니다."
        return f"검증한 기록 {self.checked:,}건 · 이전 형식 {self.legacy:,}건은 집계에서 제외"

    def breakdown(self):
        for group, counts in (("처리 결과", self.results), ("사용처", self.sources), ("가린 항목", self.categories)):
            for label, number in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])):
                yield group, label, number

    def save(self, path: Path) -> None:
        if not self.exportable:
            raise ValueError("검증된 기록이 있어야 집계를 저장할 수 있습니다.")
        if path.suffix.lower() != ".csv":
            raise ValueError("CSV 파일 이름을 지정하세요.")
        with path.open("x", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(("연월", "구분", "항목", "건수"))
            writer.writerow((self.month, "기록 검증", "검증한 기록", self.checked))
            writer.writerow((self.month, "기록 검증", "이전 형식 제외", self.legacy))
            for group, label, number in self.breakdown():
                writer.writerow((self.month, group, label, number))


def monthly_report(month: str | None = None) -> MonthlyReport:
    key = month_key(month)
    integrity, rows = audit.verified_rows(key)
    results, sources, categories = Counter(), Counter(), Counter()
    if not integrity.issues:
        for row in rows:
            result = _RESULTS.get(row.get("result"), "기타")
            results[result] += 1
            surface = row.get("surface")
            sources[surface if surface in _SURFACES else "기타"] += 1
            if result != "가명 처리":
                continue
            for kind, count in (row.get("counts") or {}).items():
                if type(count) is int and count > 0:
                    categories[kind if kind in _TYPES else "기타"] += count
    return MonthlyReport(key, integrity.checked, integrity.legacy, integrity.issues, results, sources, categories)


class ActivityWindow:
    """요청한 달의 로컬 집계만 표시한다. 개별 기록·원문은 GUI에 넘기지 않는다."""

    def __init__(self, app):
        from tkinter import StringVar, Toplevel, ttk

        self.app = app
        self.report = None
        win = self.window = Toplevel(app.root)
        win.title("월별 처리 현황 · PII Guard")
        win.minsize(620, 480)
        panel = ttk.Frame(win, padding=20)
        panel.pack(fill="both", expand=True)
        top = ttk.Frame(panel)
        top.pack(fill="x")
        ttk.Label(top, text="월별 처리 현황", font=("Malgun Gothic", 15, "bold")).pack(side="left")
        self.month = StringVar(win, month_key())
        self.reload_button = ttk.Button(top, text="조회", command=self.refresh)
        self.reload_button.pack(side="right")
        field = ttk.Entry(top, width=10, textvariable=self.month)
        field.pack(side="right", padx=6)
        field.bind("<Return>", lambda _: self.refresh())
        ttk.Label(top, text="연월 (YYYY-MM)").pack(side="right")
        self.status = StringVar(win)
        ttk.Label(panel, textvariable=self.status, wraplength=560).pack(anchor="w", pady=(10, 6))
        self.totals = StringVar(win)
        ttk.Label(panel, textvariable=self.totals, font=("Malgun Gothic", 11, "bold")).pack(anchor="w", pady=(0, 10))
        body = ttk.Frame(panel)
        body.pack(fill="both", expand=True)
        table = self.table = ttk.Treeview(body, columns=("group", "label", "number"), show="headings", height=10)
        for column, label, width, anchor in (("group", "구분", 140, "w"), ("label", "항목", 210, "w"),
                                               ("number", "건수", 100, "e")):
            table.heading(column, text=label, anchor=anchor)
            table.column(column, width=width, anchor=anchor)
        slider = ttk.Scrollbar(body, command=table.yview)
        table.configure(yscrollcommand=slider.set)
        slider.pack(side="right", fill="y")
        table.pack(side="left", fill="both", expand=True)
        ttk.Label(panel, wraplength=560, text="처리 결과와 사용처는 작업 건수입니다. 가린 항목은 유형별 수량을 기록한 작업만 셉니다. "
                  "CSV에는 월과 집계만 저장하며 파일명과 원문은 넣지 않습니다.").pack(anchor="w", pady=10)
        self.save_button = ttk.Button(panel, text="집계 CSV 저장", command=self.export, state="disabled")
        self.save_button.pack(side="right")
        ttk.Button(panel, text="닫기", command=win.destroy).pack(side="left")
        self.month.trace_add("write", self.invalidate)
        self.refresh()

    def invalidate(self, *_):
        self.report = None
        self.status.set("연월을 확인하고 조회하세요.")
        self.totals.set("")
        self.save_button.configure(state="disabled")
        self.table.delete(*self.table.get_children())

    def refresh(self):
        self.invalidate()
        try:
            month = month_key(self.month.get())
        except ValueError as exc:
            self.status.set(str(exc))
            return
        if self.app.busy:
            self.status.set("진행 중인 작업이 끝나면 조회하세요.")
            return
        self.status.set("기록 검증 중…")

        def display(report):
            self.app.notice(f"{month} 처리 기록을 조회했습니다." if report else "처리 기록을 읽지 못했습니다.")
            if not self.window.winfo_exists() or self.month.get() != month:
                return
            if report is None:
                self.status.set("기록을 읽지 못했습니다. 다시 조회하세요.")
                return
            self.report = report
            self.status.set(("" if audit.enabled() else "현재 기록 꺼짐 · ") + report.status)
            if report.exportable:
                self.totals.set("     ".join(f"{label}  {report.results[label]:,}건" for label in ("가명 처리", "차단", "복원")))
                for group, label, number in report.breakdown():
                    self.table.insert("", "end", values=(group, label, f"{number:,}"))
                self.save_button.configure(state="normal")

        def read():
            try:
                return monthly_report(month)
            except (OSError, ValueError, TimeoutError):
                return None

        self.app.submit(read, display)

    def export(self):
        report = self.report
        if not report or not report.exportable:
            return
        path = self.app.dialog.asksaveasfilename(parent=self.window, title="월별 처리 집계 저장",
                                                initialfile=f"PII-Guard-{report.month}.csv",
                                                defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                                confirmoverwrite=False)
        if not path:
            return
        try:
            report.save(Path(path))
        except FileExistsError:
            self.status.set("같은 이름의 파일이 있습니다. 새 이름을 지정하세요.")
        except (ValueError, OSError):
            self.status.set("집계를 저장하지 못했습니다. 파일 이름과 폴더 권한을 확인하세요.")
        else:
            self.status.set("월별 집계 CSV를 저장했습니다.")
