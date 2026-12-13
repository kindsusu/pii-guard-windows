"""합성 텍스트로 미리보기부터 승인·복원까지 확인한다."""

from collections import Counter

import pytest

from pii_guard import audit, cli, clip_review, clipboard, tokens
from pii_guard.masking import restore_text

PHONE = "010-7234-8910"
PLATE = "123하1234"
VIN = "KMHE341DBNA123456"


class Clip:
    def __init__(self):
        self.snapshot = (1, "")
        self.copies = 0

    def put(self, text):
        self.snapshot = (self.snapshot[0] + 1, text)

    def replace(self, expected, text, *, owner, prepare):
        assert owner == 27
        if expected != self.snapshot:
            return False
        prepare()
        self.put(text)
        self.copies += 1
        return True


@pytest.fixture
def local_clip(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "machine.json"))
    monkeypatch.delenv("PII_GUARD_AUDIT", raising=False)
    monkeypatch.setattr(tokens, "_dpapi", lambda data, *, protect: data)
    clip = Clip()
    monkeypatch.setattr(clipboard, "snapshot_text", lambda: clip.snapshot)
    monkeypatch.setattr(clipboard, "replace_text", clip.replace)
    return clip


def test_preview_without_writes_then_apply_and_restore(local_clip):
    text = f"연락처 {PHONE} / {PLATE} / {VIN}\n별칭 벚잎두리"
    local_clip.put(text)
    preview = clip_review.prepare()
    assert local_clip.snapshot[1] == text
    assert not tokens.default_map_path().exists()
    assert not audit.read()
    assert preview.counts == {"전화": 1, "차량번호": 1, "차대번호": 1}
    assert all(value not in preview.text for value in (PHONE, PLATE, VIN))
    pos = preview.text.index("벚잎두리")
    preview.cover(pos, pos + len("벚잎두리"), "이름")
    with pytest.raises(clip_review.ReviewError):
        preview.cover(pos, pos + 5, "이름")
    assert "[이름_" in preview.text and "벚잎두리" not in preview.text
    assert not tokens.default_map_path().exists()

    assert "4건" in clip_review.approve(preview, 27)
    assert local_clip.copies == 1
    assert restore_text(local_clip.snapshot[1], tokens.TokenMap.load()) == text
    rows = audit.read()
    assert len(rows) == 1 and rows[0]["counts"] == dict(preview.counts)
    assert not {"target", "reason"} & rows[0].keys()
    assert all(value not in str(rows) for value in (PHONE, PLATE, VIN, "벚잎두리"))


def test_reuses_table_processing(local_clip):
    text = f"성명\t연락처\t차량번호\r\n벚잎두리\t{PHONE}\t{PLATE}\r\n"
    local_clip.put(text)
    preview = clip_review.prepare()
    assert preview.counts == {"이름": 1, "전화": 1, "차량번호": 1}
    assert preview.text.splitlines()[0] == "성명\t연락처\t차량번호"
    assert restore_text(preview.text, preview.tokens) == text


@pytest.mark.parametrize("text", ("완전히 달라진 클립보드", f"연락처 {PHONE}"))
def test_rejects_clipboard_modified_after_preview(local_clip, text):
    local_clip.put(f"연락처 {PHONE}")
    preview = clip_review.prepare()
    local_clip.put(text)
    with pytest.raises(clip_review.ReviewError, match="클립보드가 바뀌었습니다"):
        clip_review.approve(preview, 27)
    assert local_clip.snapshot[1] == text and not local_clip.copies
    assert not tokens.default_map_path().exists()
    assert not audit.read()


def test_rejects_map_write_after_preview(local_clip):
    original_map = tokens.TokenMap()
    original_map.token_for("PERSON", "벚잎두리")
    original_map.save()
    local_clip.put(PHONE)
    preview = clip_review.prepare()
    original_map.token_for("KR_SENSITIVE", "가상 메모")
    original_map.save()
    revision = tokens.default_map_path().read_bytes()
    with pytest.raises(clip_review.ReviewError, match="복원표가 바뀌었습니다"):
        clip_review.approve(preview, 27)
    assert not local_clip.copies and local_clip.snapshot[1] == PHONE
    assert tokens.default_map_path().read_bytes() == revision


def test_manual_review_can_cover_unrecognized_text(local_clip):
    local_clip.put("가상인수표")
    preview = clip_review.prepare()
    assert preview.counts == Counter()
    with pytest.raises(clip_review.ReviewError, match="바뀐 항목이 없습니다"):
        clip_review.approve(preview, 27)
    preview.cover(0, len(preview.text), "민감정보")
    clip_review.approve(preview, 27)
    assert restore_text(local_clip.snapshot[1], tokens.TokenMap.load()) == "가상인수표"


def test_missing_roster_during_preview_refuses_cached_rules(local_clip, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_dpapi", lambda data, *, protect: data)
    roster = tmp_path / "test-roster.csv"
    roster.write_text("성명\n벚잎두리\n", encoding="utf-8")
    cli.save_config({"rosters": [str(roster)]})
    local_clip.put(f"인수 {PHONE}")
    preview = clip_review.prepare()
    roster.unlink()
    with pytest.raises(clip_review.ReviewError, match="명부를 새로 읽지 못했습니다"):
        clip_review.approve(preview, 27)
    assert not local_clip.copies and not tokens.default_map_path().exists()


def test_updated_roster_requires_fresh_preview(local_clip, tmp_path):
    roster = tmp_path / "test-roster.csv"
    roster.write_text("성명\n벚잎두리\n", encoding="utf-8")
    cli.save_config({"rosters": [str(roster)]})
    local_clip.put(PHONE)
    preview = clip_review.prepare()
    roster.write_text("성명\n오솔길\n", encoding="utf-8")
    with pytest.raises(clip_review.ReviewError, match="명부나 설정이 바뀌었습니다"):
        clip_review.approve(preview, 27)
    assert not local_clip.copies and not tokens.default_map_path().exists()


def test_token_save_failure_leaves_source_and_logs_untouched(local_clip, monkeypatch):
    local_clip.put(PHONE)
    preview = clip_review.prepare()

    def unavailable(*args, **kwargs):
        raise OSError("테스트용 파일 저장 오류")

    monkeypatch.setattr(tokens.TokenMap, "save", unavailable)
    result, error = clip_review._attempt(lambda: clip_review.approve(preview, 27), "저장하지 못했습니다.")
    assert result is None and error == "저장하지 못했습니다."
    assert not local_clip.copies and local_clip.snapshot[1] == PHONE
    assert not audit.read() and not tokens.default_map_path().exists()


def test_manual_cover_handles_unicode_offsets(local_clip):
    text = f"🏷️ 🎗️ 향유나무 / {PHONE}"
    local_clip.put(text)
    preview = clip_review.prepare()
    target = "향유나무"
    offset = preview.text.index(target)
    preview.cover(offset, offset + len(target), "이름")
    clip_review.approve(preview, 27)
    assert target not in local_clip.snapshot[1]
    assert restore_text(local_clip.snapshot[1], tokens.TokenMap.load()) == text


def test_replace_validates_and_prepares_under_same_lock(monkeypatch):
    class WinAPI:
        def __init__(self):
            self.seq = 42
            self.snapshot = "기존 내용"
            self.open = False
            self.published = False
            self.freed = []

        def OpenClipboard(self, owner):
            assert owner == 27 and not self.open
            self.open = True
            return True

        def CloseClipboard(self):
            assert self.open
            self.open = False

        def GetClipboardSequenceNumber(self):
            assert self.open
            return self.seq

        def GlobalFree(self, handle):
            self.freed.append(handle)

        def read_open(self, *args):
            assert self.open
            return self.snapshot

        def write_open(self, user32, handle):
            assert self.open and handle == 123
            assert self.prepared
            self.published = True

    api = WinAPI()
    monkeypatch.setattr(clipboard, "_api", lambda: (api, api))
    monkeypatch.setattr(clipboard, "_read_open", api.read_open)
    monkeypatch.setattr(clipboard, "_write_open", api.write_open)
    monkeypatch.setattr(clipboard, "_text_handle", lambda api, text: 123)

    def prepare():
        assert api.open and not api.published
        api.prepared = True

    assert not clipboard.replace_text((41, api.snapshot), "새 글", owner=27,
                                      prepare=lambda: pytest.fail("저장 시도"))
    assert not api.open and not api.published and api.freed == [123]
    assert clipboard.replace_text((42, api.snapshot), "새 글", owner=27, prepare=prepare)
    assert not api.open and api.published and api.freed == [123]
