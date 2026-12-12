"""GUI 없이 입력 보호와 클립보드 처리 경계를 확인한다."""

import pytest

from pii_guard import desktop, tokens
from pii_guard.masking import restore_text
from pii_guard.tokens import TokenMap


@pytest.fixture
def local_map(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path))
    monkeypatch.setattr(tokens, "_dpapi", lambda data, *, protect: data)


def test_mask_selected_text_and_save_map(local_map):
    original = "담당 라마바 검토"
    masked = desktop._masked_selection(original, 3, 6)
    assert "라마바" not in masked
    assert restore_text(masked, TokenMap.load()) == original


def test_refuses_overlapping_token(local_map):
    text = TokenMap().token_for("PERSON", "라마바") + " 확인"
    with pytest.raises(ValueError):
        desktop._masked_selection(text, 2, 5)
    assert not tokens.default_map_path().exists()


def test_foreign_clipboard_kept(local_map, monkeypatch):
    foreign = TokenMap().token_for("PERSON", "라마바")
    monkeypatch.setattr(desktop.clipboard, "get_text", lambda: foreign)
    monkeypatch.setattr(desktop.clipboard, "set_text", lambda text: pytest.fail("clipboard overwritten"))
    assert "유지했습니다" in desktop._clipboard_action("restore")


def test_clipboard_change_while_masking_does_not_overwrite(local_map, monkeypatch):
    sequence = iter(["원래 내용", "다른 프로그램에서 복사한 텍스트"])
    monkeypatch.setattr(desktop.clipboard, "get_text", lambda: next(sequence))
    monkeypatch.setattr(desktop.clipboard, "set_text", lambda text: pytest.fail("clipboard overwritten"))
    monkeypatch.setattr(desktop.Guard, "tokenize", lambda self, text: ("가명", {"이름": 1}))
    assert "클립보드가 바뀌어" in desktop._clipboard_action("mask")


def test_own_clipboard_token_restores_explicitly(local_map, monkeypatch):
    table = TokenMap()
    token = table.token_for("PERSON", "라마바")
    table.save()
    clipboard = [f"담당 {token}"]
    monkeypatch.setattr(desktop.clipboard, "get_text", lambda: clipboard[-1])
    monkeypatch.setattr(desktop.clipboard, "set_text", clipboard.append)
    monkeypatch.setattr(desktop.audit, "record", lambda *args, **kwargs: None)
    assert "실명 복원 1건" in desktop._clipboard_action("restore")
    assert clipboard[-1] == "담당 라마바"
