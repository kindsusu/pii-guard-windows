"""비교용 가명, 공통 문구와 보호 항목을 함께 검증한다."""
import json

import pytest

from pii_guard import Roster, build_analyzer
from pii_guard.aliases import AliasBatches, current_aliases, document_batch
from pii_guard.detector import detect
from pii_guard.masking import mask_text, restore_text
from pii_guard.tokens import TokenMap


def test_batch_aliases_do_not_persist_or_mix_sources():
    batches = AliasBatches()
    request = {"site": "chatgpt.com", "aliasBatch": "a" * 32}
    a = batches.select(request)
    with document_batch(a):
        assert current_aliases() is a
    assert current_aliases() is not a
    assert batches.select(request) is a
    assert batches.select(dict(request, site="claude.ai")) is not a
    assert batches.select(dict(request, aliasBatch="b" * 32)) is not a
    assert a.label("KR_PHONE", "+82 10 0000 1111") == a.label("KR_PHONE", "010-0000-1111")
    assert a.label("KR_CAR_PLATE", "12가3456") == a.label("KR_CAR_PLATE", "12가 3456")
    assert a.label("KR_VIN", "ABCD") != a.label("KR_CAR_PLATE", "ABCD")
    assert a.label("SECRET", "sensitive") is None
    assert a.label("CONFIDENTIAL", "sensitive") is None
    assert len({a.label("PERSON", f"인물{i:04}") for i in range(1500)}) == 1500


@pytest.mark.parametrize("phrase", [
    "등록되지 않은 운전자 사용 시 이용을 제한한다.", "운전자 사용 시에는 확인하세요.",
    "고객 동의 없이 제공하지 않습니다.", "운전자 범위 변경", "고객 동의 여부",
    "입원 10일 이상 수술은 최대 7일, 외래 수술은 3일을 지원한다.",
])
def test_context_preserved_but_adjacent_identifiers_masked(phrase):
    source = phrase + "\n담당자: 홍길동 / 연락처 010-0000-1111"
    mapping = TokenMap()
    masked, _ = mask_text(build_analyzer(), source, mapping)
    assert phrase in masked and "홍길동" not in masked and "1111" not in masked
    assert restore_text(masked, mapping) == source


@pytest.mark.parametrize("source", ["운전자 사용호", "성명: 사용", "운전자: 사용", "고객: 동의"])
def test_role_exceptions_are_not_name_exclusions(source):
    assert any(s.entity == "PERSON" for s in detect(build_analyzer(), source))


def test_roster_and_confidential_terms_override_phrase_hint():
    analyzer = build_analyzer(Roster.from_lists(["사용"], []), confidential_terms=("고객 동의 없이",))
    masked, _ = mask_text(analyzer, "운전자 사용 시 고객 동의 없이 제공 금지", TokenMap())
    assert "사용" not in masked and "고객 동의 없이" not in masked


def test_date_does_not_consume_following_line():
    source = "생년월일: 1993-01-01\r\n신청일: 다음 주"
    mapping = TokenMap()
    masked, _ = mask_text(build_analyzer(), source, mapping)
    assert "1993" not in masked and "]\r\n신청일" in masked and restore_text(masked, mapping) == source


@pytest.mark.parametrize("source", [
    '{"batch_id":180000000000,"price":9000}',
    '[180000000000, 180000000001, -180000000000]',
    '{"list":[180000000000, {"id":"180000000000"}], "count":2}',
    r'{"number":"\u0030\u0031\u0030-0000-1234","other":[true,null]}',
    '{\r\n"batch": -180000000000,\r\n\r\n"flag":true, "items":[]\r\n}',
])
def test_json_numbers_strings_and_escaped_identifier_round_trip(source):
    from pii_guard.masking import text_chunks
    mapping = TokenMap()
    assert text_chunks(source, max_chars=4) == [(1, source)]
    masked, stats = mask_text(build_analyzer(), source, mapping)
    assert stats.total and "18000000000" not in masked and "1234" not in masked
    value = json.loads(masked)
    if isinstance(value, dict):
        for key in ("price", "count", "items", "other", "flag"):
            if key in value:
                assert value[key] == json.loads(source)[key]
    assert restore_text(masked, mapping) == source


def test_secret_number_is_never_restored_and_json_structure_cannot_change():
    from pii_guard.masking import _checked_json
    source = '{"password":180000000000, "flag":true}'
    mapping = TokenMap()
    masked, _ = mask_text(build_analyzer(), source, mapping)
    assert json.loads(masked)["flag"] is True
    assert "180000000000" not in restore_text(masked, mapping)
    for invalid in ('{"password":[],"flag":true}', '{"password":1}', '{"password":1,}'):
        with pytest.raises(ValueError, match="JSON"):
            _checked_json(source, invalid)
