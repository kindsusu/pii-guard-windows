"""합성 녹취의 휴대전화번호 탐지와 원문 복원을 검증한다."""

import pytest

from pii_guard import TokenMap, build_analyzer, mask_text, restore_text
from pii_guard.files import mask_file, restore_file


@pytest.fixture(scope="module")
def analyzer():
    return build_analyzer()


@pytest.mark.parametrize(("prefix", "number", "suffix"), [
    ("", "공일공 일이삼사 오육칠팔", ""),
    ("제 연락처는", "공일공일이삼사오육칠팔", "입니다."),
    ("전화번호 ", "영일영-일이삼사-오육칠팔", "이라고 합니다."),
    ("연락처 ", "01공 12삼4 오6칠8", "로 전화 주세요."),
    ("발신 번호 ", "공 일 공.일 이 삼 사.오 육 칠 팔", "이에요."),
    ("이전 번호 ", "공일일 일이삼 사오육칠", ""),
    ("이전 번호 ", "공일일 일이삼 사오육칠", " 이 번호로 전화 주세요."),
    ("다시 ", "０１공–12삼4–오6칠8", "로 연락해 주세요."),
])
def test_spoken_phone_replaces_only_number_and_restores_original(analyzer, prefix, number, suffix):
    original = prefix + number + suffix
    tokens = TokenMap()
    masked, stats = mask_text(analyzer, original, tokens)
    assert stats.replaced == {"전화": 1}
    assert masked.startswith(prefix + "[전화_")
    assert masked.endswith("]" + suffix)
    assert number not in masked
    assert restore_text(masked, tokens) == original


@pytest.mark.parametrize("text", [
    "공일공 일이삼사 오육칠",  # 짧은 010
    "공일공 일이삼사 오육칠팔구",
    "공일공 일이삼사 오육칠팔-9",
    "공일공 일이삼사 오육칠팔월",
    "비고공일공 일이삼사 오육칠팔",  # 일반 단어의 뒤쪽 일치
    "공일공 일이삼사\n오육칠팔",
    "공일공 일이삼사\t오육칠팔",
    "일이삼사 오육칠팔 구일이",
    "잔여 수량 일 이 삼 사 오 육 칠 팔 구 일 이",
])
def test_spoken_phone_does_not_match_invalid_or_unrelated_numbers(analyzer, text):
    masked, stats = mask_text(analyzer, text, TokenMap())
    assert masked == text and not stats.replaced


@pytest.mark.parametrize("suffix", [".txt", ".csv"])
def test_spoken_phone_round_trips_in_files(analyzer, tmp_path, suffix):
    original = "상담 내용\r\n고객 연락처는 공일공 일이삼사 오육칠팔입니다.\r\n"
    src = tmp_path / f"transcript{suffix}"
    masked = tmp_path / f"transcript.masked{suffix}"
    restored = tmp_path / f"transcript.restored{suffix}"
    src.write_bytes(original.encode("utf-8-sig"))
    tokens = TokenMap()

    report = mask_file(src, masked, analyzer, tokens)
    assert report.stats.replaced == {"전화": 1}
    assert "[전화_" in masked.read_text(encoding="utf-8-sig")
    restore_file(masked, restored, tokens)
    assert restored.read_bytes() == src.read_bytes()
