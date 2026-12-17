"""승인 전에 클립보드 가명본을 확인하고 추가로 가릴 수 있는 Windows 창."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass

from pii_guard import audit, clipboard
from pii_guard.files import checked_pasted_table, mask_pasted_table
from pii_guard.masking import mask_text, text_chunks
from pii_guard.tokens import PREFIX, TOKEN_RE, TokenMap, default_map_path, map_lock

_LIMIT = 512 * 1024
_TYPES = {PREFIX[kind]: kind for kind in ("PERSON", "KR_CAR_PLATE", "KR_VIN", "KR_SENSITIVE")}


class ReviewError(Exception):
    """화면에 그대로 표시할 수 있는 안내."""


@dataclass(repr=False)
class Preview:
    source: tuple[int, str]
    text: str
    counts: Counter
    tokens: TokenMap
    token_count: int
    map_revision: bytes | None
    rules_revision: bytes

    def cover(self, start: int, end: int, kind: str) -> None:
        if not 0 <= start < end <= len(self.text) or not self.text[start:end].strip():
            raise ReviewError("먼저 미리보기에서 추가로 가릴 글을 선택하세요.")
        if any(start < match.end() and match.start() < end for match in TOKEN_RE.finditer(self.text)):
            raise ReviewError("이미 가린 토큰을 선택에서 빼세요.")
        token = self.tokens.token_for(_TYPES[kind], self.text[start:end])
        self.text = self.text[:start] + token + self.text[end:]
        self.counts[kind] += 1


def _map_revision() -> bytes | None:
    try:
        with default_map_path().open("rb") as source:
            return hashlib.file_digest(source, "sha256").digest()
    except FileNotFoundError:
        return None


def _rules():
    from pii_guard.cli import load_config, load_roster

    settings = load_config()
    status = {}
    roster = load_roster(settings, require=True, status=status)
    if status["roster"] == "cached":
        raise ReviewError("명부를 새로 읽지 못했습니다. 연결을 확인하고 다시 검토하세요.")
    # 명부 원문을 검토 상태에 따로 보관하지 않는다.
    payload = json.dumps(
        [settings["rosters"], settings["model"], settings["use_ner"],
         settings.get("confidential_terms"), settings.get("strict_protection"),
         sorted(roster.names), sorted(roster.emp_ids), sorted(roster.strict_names)],
        sort_keys=True, ensure_ascii=False,
    )
    revision = hashlib.sha256(payload.encode()).digest()
    return roster, settings, revision


def prepare() -> Preview:
    from pii_guard.detector import build_analyzer

    source = clipboard.snapshot_text()
    if not source[1].strip():
        raise ReviewError("클립보드에 글이 없습니다.")
    if len(source[1]) > _LIMIT:
        raise ReviewError("클립보드 글이 너무 깁니다. 나눠 복사하거나 파일 가명 처리를 사용하세요.")
    roster, settings, revision = _rules()
    analyzer = build_analyzer(roster, model=settings["model"], use_ner=settings["use_ner"],
                              confidential_terms=settings.get("confidential_terms", ()))
    with map_lock():
        map_revision = _map_revision()
        tokens = TokenMap.load()
    token_count = len(tokens)

    # Guard와 같은 순서로 붙여넣은 표를 처리한 뒤 나머지 문장을 검사한다.
    table = mask_pasted_table(analyzer, source[1], tokens)
    text, counts = table or (source[1], Counter())
    parts = []
    for _, chunk in text_chunks(text):
        masked, stats = mask_text(analyzer, chunk, tokens)
        parts.append(masked)
        counts.update(stats.replaced)
    result = "".join(parts)
    if table is not None:
        result = checked_pasted_table(text, result)
    return Preview(source, result, counts, tokens, token_count, map_revision, revision)


def approve(preview: Preview, owner: int) -> str:
    if not preview.counts:
        raise ReviewError("바뀐 항목이 없습니다. 가릴 글을 선택하거나 창을 닫으세요.")
    _, _, revision = _rules()
    if revision != preview.rules_revision:
        raise ReviewError("확인하는 동안 명부나 설정이 바뀌었습니다. 미리보기를 다시 여세요.")

    def save():
        if preview.tokens.needs_upgrade or len(preview.tokens) != preview.token_count:
            preview.tokens.save()

    with map_lock():
        if _map_revision() != preview.map_revision:
            raise ReviewError("확인하는 동안 복원표가 바뀌었습니다. 미리보기를 다시 여세요.")
        if not clipboard.replace_text(preview.source, preview.text, owner=owner, prepare=save):
            raise ReviewError("확인하는 동안 클립보드가 바뀌었습니다. 미리보기를 다시 여세요.")

    audit.record("Windows 트레이", "클립보드 검토", "가명 처리", counts=preview.counts)
    return f"검토한 가명본 {sum(preview.counts.values())}건을 클립보드에 복사했습니다."


def _attempt(job, default_error):
    try:
        return job(), ""
    except ReviewError as exc:
        return None, str(exc)
    except Exception as exc:  # 오류에 원본 경로나 값이 들어 있을 수 있다.
        if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted":
            import traceback
            print("Review failure:", type(exc).__name__, [(frame.name, frame.lineno) for frame in traceback.extract_tb(exc.__traceback__)])
        return None, default_error


def open_review(app) -> None:
    window = getattr(app, "clip_review_window", None)
    if window is not None and window.winfo_exists():
        window.lift()
        window.focus_set()
        return

    def done(result):
        preview, error = result
        if error:
            app.notice(error)
            return
        _show_review(app, preview)
        app.notice("미리보기에서 가명 처리 결과를 확인하세요.")

    app.submit(lambda: _attempt(prepare, "클립보드나 명부를 읽지 못했습니다. 설정을 확인하고 다시 검토하세요."), done)


def _show_review(app, preview: Preview):
    from tkinter import StringVar, TclError, Text, Toplevel

    ttk = app.ttk
    window = app.clip_review_window = Toplevel(app.root)
    window.title("클립보드 가명 미리보기")
    window.minsize(660, 360)
    body = ttk.Frame(window, name="body", padding=16)
    body.pack(fill="both", expand=True)
    summary = StringVar(window)
    feedback = StringVar(window, "남은 개인정보를 확인한 뒤 가명본을 복사하세요.")
    ttk.Label(body, textvariable=summary, wraplength=625).pack(anchor="w", pady=(0, 8))

    pane = ttk.Frame(body, name="pane")
    pane.pack(fill="both", expand=True)
    box = Text(pane, name="preview", height=12, wrap="word", exportselection=False, undo=False)
    scrollbar = ttk.Scrollbar(pane, command=box.yview)
    box.configure(yscrollcommand=scrollbar.set)
    box.tag_configure("token", background="#dbeafe", foreground="#163d72")
    scrollbar.pack(side="right", fill="y")
    box.pack(side="left", fill="both", expand=True)
    for sequence in ("<<Copy>>", "<<Cut>>", "<<Paste>>", "<<PasteSelection>>", "<Control-c>",
                     "<Control-C>", "<Control-Insert>", "<Control-x>", "<Control-X>", "<Shift-Delete>"):
        box.bind(sequence, lambda _: "break")

    ttk.Label(body, textvariable=feedback, wraplength=625).pack(anchor="w", pady=(8, 4))
    controls = ttk.Frame(body, name="controls")
    controls.pack(fill="x")
    kind = StringVar(window, next(iter(_TYPES)))
    picker = ttk.Combobox(controls, name="kind", state="readonly", textvariable=kind, values=tuple(_TYPES), width=10)
    picker.pack(side="left")
    submitting = False

    def render():
        summary.set(" · ".join(f"{label} {n}건" for label, n in preview.counts.most_common())
                    or "자동으로 찾은 항목이 없습니다.")
        confirm.configure(state="normal" if preview.counts else "disabled")
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", preview.text)
        position = "1.0"
        for match in TOKEN_RE.finditer(preview.text):
            token = match.group()
            found = box.search(token, position, "end", exact=True)
            if found:
                position = box.index(f"{found}+{len(token)} chars")
                box.tag_add("token", found, position)
        box.configure(state="disabled")

    def cover():
        try:
            start = len(box.get("1.0", "sel.first"))
            end = len(box.get("1.0", "sel.last"))
            preview.cover(start, end, kind.get())
        except TclError:
            feedback.set("미리보기에서 추가로 가릴 글을 선택하세요.")
        except ReviewError as exc:
            feedback.set(str(exc))
        else:
            render()
            feedback.set("선택한 글을 추가로 가렸습니다. 나머지 내용을 확인하세요.")

    def close():
        if not submitting:
            window.destroy()
            app.clip_review_window = None

    def copy():
        nonlocal submitting
        if submitting or app.busy:
            feedback.set("현재 작업이 끝난 뒤 다시 시도하세요.")
            return
        submitting = True
        # 검토 창은 승인 직후 닫힌다. 클립보드 소유자는 계속 살아 있는 앱 창으로 둔다.
        owner = app.root.winfo_id()
        for control in (confirm, cancel, manual, picker):
            control.configure(state="disabled")
        feedback.set("클립보드와 복원표를 확인하고 있습니다.")

        def done(result):
            nonlocal submitting
            message, error = result
            submitting = False
            close()
            app.notice(error or message)

        app.submit(lambda: _attempt(
            lambda: approve(preview, owner), "클립보드나 명부를 확인하지 못했습니다. 미리보기를 다시 여세요."
        ), done)

    manual = ttk.Button(controls, name="cover", text="선택한 글 가리기", command=cover)
    manual.pack(side="left", padx=6)
    confirm = ttk.Button(controls, name="approve", text="가명본 복사", command=copy)
    confirm.pack(side="right")
    cancel = ttk.Button(controls, name="cancel", text="취소", command=close)
    cancel.pack(side="right", padx=6)
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", lambda _: close())
    render()
    return window


def self_test(app) -> None:
    """격리된 Windows CI에서 창의 승인·취소와 실제 클립보드 교체를 확인한다."""
    if (sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise RuntimeError("클립보드 검토 실사용 시험은 격리된 Windows CI에서만 실행합니다.")
    from pii_guard.masking import restore_text

    phone = "010-7234-8910"
    extra = "임시번호표"
    source = f"인수 메모\n{phone} / {extra}"
    original = clipboard.snapshot_text()
    owner = app.root.winfo_id()

    def set_clip(text):
        assert clipboard.replace_text(clipboard.snapshot_text(), text, owner=owner, prepare=lambda: None)

    def wait_for(condition):
        deadline = time.monotonic() + 15
        while not condition() and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.02)
        assert condition()

    old_home = os.environ.get("PII_GUARD_HOME")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        os.environ["PII_GUARD_HOME"] = folder
        app.drain()
        try:
            set_clip(source)
            open_review(app)
            wait_for(lambda: not app.busy)
            first = app.clip_review_window
            box = first.nametowidget("body.pane.preview")
            assert phone not in box.get("1.0", "end") and box.tag_ranges("token")
            box.tag_add("sel", "1.0", "end-1c")
            box.event_generate("<<Copy>>")
            assert clipboard.get_text() == source
            first.nametowidget("body.controls.cancel").invoke()
            assert not first.winfo_exists() and not default_map_path().exists()

            open_review(app)
            wait_for(lambda: not app.busy)
            current = app.clip_review_window
            box = current.nametowidget("body.pane.preview")
            start = box.search(extra, "1.0", "end", exact=True)
            box.tag_add("sel", start, f"{start}+{len(extra)} chars")
            current.nametowidget("body.controls.kind").set("민감정보")
            current.nametowidget("body.controls.cover").invoke()
            assert f"[{PREFIX['KR_SENSITIVE']}_" in box.get("1.0", "end")
            # 같은 원문을 다시 복사해도 이전에 확인한 클립보드를 덮어쓰지 않는다.
            set_clip(source)
            current.nametowidget("body.controls.approve").invoke()
            wait_for(lambda: not app.busy)
            assert clipboard.get_text() == source and not default_map_path().exists()
            assert "클립보드가 바뀌었습니다" in app.result.get(), app.result.get()

            open_review(app)
            wait_for(lambda: not app.busy)
            preview = app.clip_review_window
            expected = preview.nametowidget("body.pane.preview").get("1.0", "end-1c")
            assert "[전화_" in expected
            before = clipboard.snapshot_text()
            preview.nametowidget("body.controls.approve").invoke()
            wait_for(lambda: not app.busy)
            sequence, changed = clipboard.snapshot_text()
            assert "복사했습니다" in app.result.get(), app.result.get()
            assert default_map_path().exists()
            assert not preview.winfo_exists()
            assert sequence != before[0] and changed == expected, (sequence != before[0], len(changed), len(expected))
            assert phone not in changed and "[전화_" in changed
            assert restore_text(changed, TokenMap.load()) == source
        finally:
            set_clip(original[1])
            if old_home is None:
                os.environ.pop("PII_GUARD_HOME", None)
            else:
                os.environ["PII_GUARD_HOME"] = old_home
