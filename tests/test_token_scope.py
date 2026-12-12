"""매핑표가 다른 토큰은 복원하지 않고 이전 매핑표의 기록은 보존한다."""

import json

from pii_guard import Roster, build_analyzer
from pii_guard.detector import detect
from pii_guard.files import mask_pasted_table
from pii_guard.masking import RestoreStats, restore_text
from pii_guard.tokens import TokenMap


def test_same_number_in_separate_maps_does_not_restore():
    first, second = TokenMap(), TokenMap()
    first_token = first.token_for("PERSON", "가나다")
    second_token = second.token_for("PERSON", "라마바")
    assert first_token == f"[이름_{first.scope}_0001]"
    assert second_token == f"[이름_{second.scope}_0001]"
    assert first_token != second_token
    stats = RestoreStats()
    assert restore_text(f"{first_token} / {second_token}", second, stats) == f"{first_token} / 라마바"
    assert stats.restored == 1 and stats.unknown == [first_token]


def test_legacy_migration_preserves_history_and_new_scope(tmp_path, monkeypatch):
    from pii_guard import tokens

    # 암호화 자체는 test_tokenmap_is_encrypted_on_disk에서 Windows DPAPI로 시험한다.
    monkeypatch.setattr(tokens, "_dpapi", lambda data, *, protect: data)
    old_token = "[이름_0001]"
    path = tmp_path / "tokenmap.bin"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "forward": {"이름\x00가나다\x000": old_token},
                "reverse": {old_token: {"v": "가나다", "n": False}},
                "next": {"이름": 2},
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    initial = path.read_bytes()
    safe = TokenMap.load(path)
    assert safe.needs_upgrade and safe.lookup(old_token) is None and path.read_bytes() == initial
    assert TokenMap.load(path, allow_legacy=True).lookup(old_token)["v"] == "가나다"
    scoped = safe.token_for("PERSON", "가나다")
    assert scoped == f"[이름_{safe.scope}_0001]"
    assert len(safe) == 2
    safe.save(path)
    assert not safe.needs_upgrade and path.with_suffix(".bin.bak").read_bytes() == initial
    reloaded = TokenMap.load(path)
    assert reloaded.scope == safe.scope and reloaded.token_for("PERSON", "가나다") == scoped
    assert restore_text(old_token, reloaded) == old_token
    assert restore_text(f"{old_token} {scoped}", TokenMap.load(path, allow_legacy=True)) == "가나다 가나다"


def test_spaced_tokens_restore_without_brackets():
    tokens = TokenMap()
    tokens.token_for("PERSON", "가나다")
    assert restore_text(f"확인 이름 _ {tokens.scope} _ 0001님", tokens) == "확인 가나다님"


def test_existing_scoped_token_is_not_detected_as_a_short_emp_id():
    tokens = TokenMap()
    token = tokens.token_for("PERSON", "가나다")
    analyzer = build_analyzer(Roster.from_lists(["가나다"], ["0001"]))
    detections = detect(analyzer, f"{token} 사번 0001")
    assert len(detections) == 1
    assert detections[0].entity == "EMP_ID" and detections[0].start > len(token)


def test_phone_following_a_spaced_label_is_not_treated_as_a_legacy_token():
    analyzer = build_analyzer()
    text = "전화 _ 01012345678"
    assert any(span.entity == "KR_PHONE" and text[span.start:span.end] == "01012345678"
               for span in detect(analyzer, text))


def test_foreign_and_legacy_tokens_keep_their_form_in_a_labeled_table():
    local, foreign = TokenMap(), TokenMap()
    foreign_token = foreign.token_for("PERSON", "가나다")
    content = f"성명\t비고\n{foreign_token}\t승인\n[이름_0001]\t완료\n"
    masked, counts = mask_pasted_table(build_analyzer(), content, local)
    assert masked == content and not counts and len(local) == 0
