import pytest

from pii_guard.row_check import MAX_INPUT_CHARS, compare_tables, format_report, parse_table


def _compare(original, result, columns=("고정",), key="ID"):
    return compare_tables(parse_table(original), parse_table(result), key, columns)


def test_reordered_rows_and_columns_across_excel_csv_and_markdown():
    original = parse_table('ID\t고정\t메모\r\n001\t"가,나"\tA\r\n002\t다|라\tB')
    result = parse_table('고정,ID,메모\n다|라,002,변경\n"가,나",001,변경')
    markdown = parse_table('| ID | 고정 |\n| --- | :---: |\n| 002 | 다\\|라 |\n| 001 | 가,나 |')
    for table in (result, markdown):
        report = compare_tables(original, table, "ID", ("고정",))
        assert report.matched == 2
        assert not report.issues
        assert "지정한 열의 값이 모두 일치합니다" in format_report(report)


def test_reports_missing_new_duplicate_blank_and_mismatch_rows_without_values():
    report = _compare(
        "ID\t고정\ncase-a\tprivate-a\ncase-missing\tX\ncase-dup\tF\ncase-dup\tZ\n\tF",
        "ID\t고정\ncase-new\tY\ncase-dup\tZ\ncase-a\tprivate-b",
    )
    assert report.matched == 1
    assert [(issue.original, issue.result) for issue in report.issues["불일치"]] == [((2,), (4,))]
    assert [(issue.original, issue.result) for issue in report.issues["중복 키"]] == [((4, 5), (3,))]
    assert report.issues["빠진 키"][0].original == (3,)
    assert report.issues["새 키"][0].result == (2,)
    assert report.issues["빈 키"][0].original == (6,)
    output = format_report(report)
    assert "판단 불가" in output
    assert "private" not in output
    assert "case-" not in output


def test_duplicate_results_are_not_arbitrarily_matched():
    report = _compare("ID,고정\nx,1", "ID,고정\nx,1\nx,2")
    assert report.matched == 0
    assert set(report.issues) == {"중복 키"}
    assert report.issues["중복 키"][0].result == (2, 3)


def test_detects_two_way_swaps_within_column_and_within_row():
    report = _compare(
        "ID,고정,다른\na,1,west\nb,2,east\nc,3,north",
        "ID,고정,다른\nc,north,3\nb,1,east\na,2,west",
        ("고정", "다른"),
    )
    assert len(report.issues["불일치"]) == 3
    assert report.issues["행 간 값 교환 후보"][0].original == (2, 3)
    assert report.issues["행 간 값 교환 후보"][0].result == (4, 3)
    assert report.issues["열 간 값 교환 후보"][0].original == (4,)
    assert report.issues["열 간 값 교환 후보"][0].result == (2,)


def test_repeated_values_do_not_create_a_swap_claim():
    report = _compare("ID,고정\na,1\nb,2\nc,1", "ID,고정\na,2\nb,1\nc,1")
    assert len(report.issues["불일치"]) == 2
    assert "행 간 값 교환 후보" not in report.issues


def test_same_key_values_required_and_another_key_can_be_selected():
    original = parse_table("ID,공통,고정\nAB-01,001,값")
    result = parse_table("ID,공통,고정\nAB-02,001,값")
    assert "공통된 고유 키" in format_report(compare_tables(original, result, "ID", ("고정",)))
    assert not compare_tables(original, result, "공통", ("고정",)).issues


def test_physical_paste_line_numbers_survive_quotes_and_markdown_separators():
    orig = parse_table('ID,고정\n001,"hello\nworld"\n002,second')
    reply = parse_table('ID | 고정\n--- | ---\n002 | different\n001 | hello')
    report = compare_tables(orig, reply, "ID", ("고정",))
    assert [(issue.original, issue.result) for issue in report.issues["불일치"]] == [((2,), (4,)), ((4,), (3,))]


@pytest.mark.parametrize("value", [
    "ID,ID\na,b", "ID,\na,b", "ID,고정\na", 'ID,고정\na,"broken',
    "| ID | 고정 |\n| --- | --- |\n| a | b | c |", "ID,고정",
    "ID,고정\na,\0", "ID,고정\n" + "a" * MAX_INPUT_CHARS,
])
def test_invalid_tables_fail_with_non_data_error(value):
    with pytest.raises(ValueError, match="판단 불가") as error:
        parse_table(value)
    assert "broken" not in str(error.value)


def test_comparison_rejects_missing_or_ambiguous_column_selection():
    for key, columns in (("없는 열", ("고정",)), ("ID", ()), ("ID", ("ID",)), ("ID", ("없는 열",))):
        with pytest.raises(ValueError, match="판단 불가"):
            _compare("ID,고정\na,x", "ID,고정\na,x", columns, key)


def test_blank_cells_and_whitespace_are_literal_in_excel_input():
    report = _compare("ID\t고정\n001\t\n002\t x ", "ID\t고정\n001\t\n002\tx")
    assert report.matched == 2
    assert len(report.issues["불일치"]) == 1


def test_explicit_formats_handle_ambiguous_delimiters():
    csv = '"ID|원본",고정\na,b'
    assert parse_table(csv, "CSV").headers == ("ID|원본", "고정")
    assert parse_table(csv).headers == ("ID|원본", "고정")
    markdown = "| ID,원본 | 고정 |\n| --- | --- |\n| a | b |"
    assert parse_table(markdown).headers == ("ID,원본", "고정")


def test_row_and_cell_limits_are_checked_separately_from_character_limit():
    from pii_guard.row_check import MAX_CELLS, MAX_ROWS

    with pytest.raises(ValueError, match="데이터 행"):
        parse_table("ID,고정\n" + "a,b\n" * (MAX_ROWS + 1))
    width = 100
    header = "\t".join(str(n) for n in range(width))
    row = "\t".join("x" for _ in range(width))
    with pytest.raises(ValueError, match="데이터 셀"):
        parse_table(header + "\n" + (row + "\n") * (MAX_CELLS // width + 1))


def test_three_way_value_rotation_is_reported_as_mismatch_not_two_way_swap():
    comparison = _compare("ID,고정\na,1\nb,2\nc,3", "ID,고정\na,2\nb,3\nc,1")
    assert set(comparison.issues) == {"불일치"}
    assert len(comparison.issues["불일치"]) == 3
