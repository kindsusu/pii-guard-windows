import csv
import io

import pytest

from pii_guard import build_analyzer, files
from pii_guard.tokens import TokenMap


@pytest.fixture(scope="module")
def analyzer():
    return build_analyzer()


def _values(text, delimiter):
    return list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True))


def test_second_pass_must_not_merge_tabular_cells_or_records():
    source = "성명\t금액\r\n가상\t3000"
    masked = source.replace("가상", "[가명]")
    assert files.checked_pasted_table(source, masked) == masked
    for altered in (masked.replace("\r\n", ""), masked.replace("\t3000", "3000")):
        with pytest.raises(ValueError, match="행과 열"):
            files.checked_pasted_table(source, altered)


def _source(text, suffix, tmp_path):
    source = tmp_path / f"source{suffix}"
    source.write_bytes(text.encode("utf-8"))
    return source, tmp_path / f"masked{suffix}", tmp_path / f"restored{suffix}"


@pytest.mark.parametrize(("suffix", "delimiter"), [(".csv", ","), (".tsv", "\t"), (".csv", "\t")])
def test_file_roundtrip_keeps_logical_fields_and_record_endings(tmp_path, suffix, delimiter, analyzer):
    header = delimiter.join(("성명", "메모", "빈 칸"))
    before = f'"기록{delimiter}""확인""\r다음\n마지막"'
    fixture = f'합성 표\r\n{header}\n가나다{delimiter}{before}{delimiter}\r\n\r\n라마바{delimiter}완료{delimiter}'
    source, masked, restored = _source(fixture, suffix, tmp_path)
    tokens = TokenMap()
    files.mask_file(source, masked, analyzer, tokens)
    masked_text = masked.read_bytes().decode("utf-8")
    assert "가나다" not in masked_text and "라마바" not in masked_text
    parsed = _values(masked_text, delimiter)
    original = _values(fixture, delimiter)
    assert [len(row) for row in parsed] == [len(row) for row in original]
    assert parsed[2][1:] == original[2][1:]
    assert parsed[4][1:] == original[4][1:]
    assert masked_text.startswith(f"합성 표\r\n{header}\n")
    assert f"{before}{delimiter}\r\n\r\n" in masked_text
    assert masked_text.endswith(f"완료{delimiter}")
    files.restore_file(masked, restored, tokens)
    assert _values(restored.read_bytes().decode("utf-8"), delimiter) == original


def test_comma_csv_is_not_inferred_as_tsv_from_quoted_cell(tmp_path, analyzer):
    fixture = '성명,메모\n가나다,"첫\t\t\t\t\t\t째"\n라마바,둘째\n'
    source, masked, restored = _source(fixture, ".csv", tmp_path)
    tokens = TokenMap()
    files.mask_file(source, masked, analyzer, tokens)
    values = _values(masked.read_bytes().decode(), ",")
    assert values[0] == ["성명", "메모"]
    assert values[1][0] != "가나다"
    assert values[1][1] == "첫\t\t\t\t\t\t째"
    files.restore_file(masked, restored, tokens)
    assert _values(restored.read_bytes().decode(), ",") == _values(fixture, ",")


def test_pasted_tsv_with_quoted_multiline_and_tab_keeps_label_rules_and_shape(analyzer):
    fixture = '성명\t메모\t빈 칸\r\n가나다\t"안\t""인용""\r다음\n줄"\t\n라마바\t완료\t'
    text, counts = files.mask_pasted_table(analyzer, fixture, TokenMap())
    source = _values(fixture, "\t")
    masked = _values(text, "\t")
    assert counts == {"이름": 2}
    assert [len(row) for row in masked] == [len(row) for row in source]
    assert masked[0] == source[0]
    assert masked[1][1:] == source[1][1:]
    assert masked[2][1:] == source[2][1:]
    assert text.endswith("완료\t")


@pytest.mark.parametrize("operation", ["mask", "restore"])
def test_bad_table_quotes_fail_without_overwriting_output(tmp_path, operation):
    source, output, _ = _source('성명,메모\n가나다,"열린 칸', ".csv", tmp_path)
    output.write_bytes(b"existing output")
    with pytest.raises(ValueError, match="인용부호") as error:
        if operation == "mask":
            files.mask_file(source, output, None, TokenMap())
        else:
            files.restore_file(source, output, TokenMap())
    assert "가나다" not in str(error.value)
    assert output.read_bytes() == b"existing output"


def test_malformed_labeled_paste_does_not_fall_back_to_plain_text():
    with pytest.raises(ValueError, match="인용부호"):
        files.mask_pasted_table(None, '성명\t메모\n가나다\t"열린 칸', TokenMap())
    assert files.mask_pasted_table(None, '메모\tA\n내용\t"열린 칸', TokenMap()) is None


def test_restore_puts_embedded_separator_quote_and_lone_newlines_in_one_cell(tmp_path):
    tokens = TokenMap()
    original = '안,쪽\t""첫""\r둘\n셋'
    token = tokens.token_for("PERSON", original)
    source, _, restored = _source(f"성명,메모\n{token},그대로\n", ".csv", tmp_path)
    files.restore_file(source, restored, tokens)
    assert _values(restored.read_bytes().decode(), ",") == [["성명", "메모"], [original, "그대로"]]


def test_invalid_transformed_shape_is_not_written(tmp_path, monkeypatch):
    source, output, _ = _source("성명,메모\n가나다,확인\n", ".csv", tmp_path)
    monkeypatch.setattr(files._Masker, "rows", lambda self, rows: rows + [["잘못된 추가 행"]])
    with pytest.raises(ValueError, match="행과 열"):
        files.mask_file(source, output, None, TokenMap())
    assert not output.exists()


def test_blank_record_is_distinct_from_empty_quoted_cell(tmp_path, analyzer):
    fixture = '성명,메모\r가나다,완료\r\r""\r라마바,대기\r'
    source, masked, restored = _source(fixture, ".csv", tmp_path)
    tokens = TokenMap()
    files.mask_file(source, masked, analyzer, tokens)
    masked_text = masked.read_bytes().decode()
    assert _values(masked_text, ",")[2:4] == [[], [""]]
    assert masked_text.count("\r") == fixture.count("\r")
    restore_stats = files.restore_file(masked, restored, tokens)
    assert restore_stats.restored == 2
    assert restored.read_bytes() == source.read_bytes()


def test_reparse_checks_same_shape_cell_values_before_publish(tmp_path, monkeypatch, analyzer):
    source, output, _ = _source("성명,메모\n가나다,확인\n", ".csv", tmp_path)
    read_rows = files._csv_rows
    original_text = source.read_bytes().decode()

    def changed_cells(text, suffix):
        rows, delimiter, endings = read_rows(text, suffix)
        if text != original_text:
            rows[1][1] = "값 변경"
        return rows, delimiter, endings

    monkeypatch.setattr(files, "_csv_rows", changed_cells)
    with pytest.raises(ValueError, match="셀 값"):
        files.mask_file(source, output, analyzer, TokenMap())
    assert not output.exists()
