"""사용자가 붙여넣은 표의 고유 키와 고정 열을 메모리에서 대조한다."""

from __future__ import annotations

import csv
from collections import Counter, defaultdict
from dataclasses import dataclass
from io import StringIO
import re


MAX_INPUT_CHARS = 512 * 1024
MAX_ROWS = 5000
MAX_COLUMNS = 128
MAX_CELLS = 50_000
FORMATS = ("Excel TSV", "CSV", "Markdown")


@dataclass(frozen=True)
class TableRow:
    line: int
    cells: tuple[str, ...]


@dataclass(frozen=True)
class Table:
    headers: tuple[str, ...]
    rows: tuple[TableRow, ...]


@dataclass(frozen=True)
class Finding:
    original: tuple[int, ...] = ()
    result: tuple[int, ...] = ()
    columns: tuple[tuple[int, ...], tuple[int, ...]] | None = None


@dataclass(frozen=True)
class Comparison:
    matched: int
    issues: dict[str, list[Finding]]


def _markdown_cells(line: str) -> tuple[str, ...]:
    fields: list[list[str]] = [[]]
    start = 0
    line = line.strip()
    for match in re.finditer(r"\\[\\|]|\|", line):
        fields[-1].append(line[start:match.start()])
        token = match.group()
        if token == "|":
            fields.append([])
        else:
            fields[-1].append(token[1:])
        start = match.end()
    fields[-1].append(line[start:])
    cells = ["".join(parts) for parts in fields]
    if not cells[0] and len(cells) > 1:
        cells.pop(0)
    if not cells[-1] and len(cells) > 1:
        cells.pop()
    return tuple(cell.strip() for cell in cells)


def _markdown_rows(text: str):
    lines = [(number, line) for number, line in enumerate(text.split("\n"), 1) if line.strip()]
    if len(lines) < 2:
        raise ValueError("판단 불가 · Markdown 표에 제목 행과 구분 행이 필요합니다.")
    header_number, header_line = lines[0]
    headers = _markdown_cells(header_line)
    separator = _markdown_cells(lines[1][1])
    if len(separator) != len(headers) or not all(re.fullmatch(r":?-{3,}:?", cell) for cell in separator):
        raise ValueError("판단 불가 · Markdown 표에 제목 행과 구분 행이 필요합니다.")
    yield TableRow(header_number, headers)
    for number, line in lines[2:]:
        yield TableRow(number, _markdown_cells(line))


def _delimited_rows(text: str, delimiter: str):
    reader = csv.reader(StringIO(text, newline=""), delimiter=delimiter, strict=True)
    try:
        while True:
            number = reader.line_num + 1
            cells = next(reader, None)
            if cells is None:
                return
            if cells:
                yield TableRow(number, tuple(cells))
    except csv.Error:
        raise ValueError(f"판단 불가 · 형식이나 셀 길이를 확인하세요 ({number}줄).") from None


def parse_table(text: str, table_format: str | None = None) -> Table:
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(f"판단 불가 · 표마다 {MAX_INPUT_CHARS:,}자 이하를 붙여넣으세요.")
    if "\0" in text or not text.strip():
        raise ValueError("판단 불가 · 제목 행과 데이터가 있는 텍스트 표를 붙여넣으세요.")
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if table_format is None:
        lines = (line for line in text.split("\n") if line.strip())
        header, second = next(lines, ""), next(lines, "")
        if "\t" in header:
            table_format = "Excel TSV"
        elif "|" in header and ("," not in header or re.fullmatch(r"[|:\s-]+", second)):
            table_format = "Markdown"
        else:
            table_format = "CSV"

    if table_format == "Markdown":
        source = _markdown_rows(text)
    elif table_format in ("Excel TSV", "CSV"):
        source = _delimited_rows(text, "\t" if table_format == "Excel TSV" else ",")
    else:
        raise ValueError("판단 불가 · Excel TSV, CSV, Markdown 중 표 형식을 선택하세요.")

    header = next(source, None)
    headers = tuple(value.strip() for value in header.cells) if header else ()
    if not 2 <= len(headers) <= MAX_COLUMNS or not all(headers) or len(headers) != len(set(headers)):
        raise ValueError(f"판단 불가 · 서로 다른 빈칸 없는 열 제목을 2~{MAX_COLUMNS}개 넣으세요.")

    rows = []
    for row in source:
        if len(rows) >= MAX_ROWS:
            raise ValueError(f"판단 불가 · 표마다 데이터 행을 {MAX_ROWS:,}개 이하로 넣으세요.")
        if len(row.cells) != len(headers):
            raise ValueError(f"판단 불가 · {row.line}줄의 셀 수가 제목 행과 다릅니다.")
        if (len(rows) + 1) * len(headers) > MAX_CELLS:
            raise ValueError(f"판단 불가 · 표마다 데이터 셀을 {MAX_CELLS:,}개 이하로 넣으세요.")
        rows.append(row)
    if not rows:
        raise ValueError("판단 불가 · 제목 행 아래에 데이터 행을 넣으세요.")
    return Table(headers, tuple(rows))


def _index_keys(table: Table, column: int):
    by_key = defaultdict(list)
    empty = []
    for row in table.rows:
        value = row.cells[column]
        if value.strip():
            by_key[value].append(row)
        else:
            empty.append(row.line)
    return by_key, empty


def _swap_pairs(changes):
    """서로 다른 두 값이 각 방향에 한 번씩 있고 정확히 맞바뀐 경우만 찾는다."""
    transitions = defaultdict(list)
    for index, (before, after) in enumerate(changes):
        if before != after:
            transitions[before, after].append(index)
    for (before, after), direct in transitions.items():
        reverse = transitions.get((after, before), ())
        if len(direct) == len(reverse) == 1 and direct[0] < reverse[0]:
            yield direct[0], reverse[0]


def _find_issues(left, right, indices, issues):
    def locations(offsets):
        return tuple(tuple(columns[i] + 1 for i in offsets) for columns in indices)

    left_values, right_values = (
        [tuple(row.cells[column] for column in columns) for row in rows]
        for rows, columns in zip((left, right), indices)
    )
    for original, result, before, after in zip(left, right, left_values, right_values):
        changed = tuple(i for i, pair in enumerate(zip(before, after)) if pair[0] != pair[1])
        if changed:
            lines = ((original.line,), (result.line,))
            issues["불일치"].append(Finding(*lines, locations(changed)))
            before_counts, after_counts = Counter(before), Counter(after)
            for first, second in _swap_pairs(zip(before, after)):
                if before_counts[before[first]] == before_counts[before[second]] == 1 and (
                    after_counts[after[first]] == after_counts[after[second]] == 1
                ):
                    issues["열 간 값 교환 후보"].append(Finding(*lines, locations((first, second))))

    for offset, (before_column, after_column) in enumerate(zip(*indices)):
        before = [row[offset] for row in left_values]
        after = [row[offset] for row in right_values]
        before_counts, after_counts = Counter(before), Counter(after)
        for first, second in _swap_pairs(zip(before, after)):
            if before_counts[before[first]] == before_counts[before[second]] == 1 and (
                after_counts[after[first]] == after_counts[after[second]] == 1
            ):
                issues["행 간 값 교환 후보"].append(Finding(
                    (left[first].line, left[second].line),
                    (right[first].line, right[second].line),
                    ((before_column + 1,), (after_column + 1,)),
                ))


def compare_tables(original: Table, result: Table, key: str, fixed: tuple[str, ...]) -> Comparison:
    common = set(original.headers) & set(result.headers)
    if key not in common or not fixed or len(fixed) != len(set(fixed)) or not set(fixed) <= common - {key}:
        raise ValueError("판단 불가 · 두 표에 공통인 고유 키 열과 별도의 고정 열을 선택하세요.")

    left, left_empty = _index_keys(original, original.headers.index(key))
    right, right_empty = _index_keys(result, result.headers.index(key))
    issues = defaultdict(list)
    issues["빈 키"].extend(Finding((line,), ()) for line in left_empty)
    issues["빈 키"].extend(Finding((), (line,)) for line in right_empty)

    matched_left, matched_right = [], []
    for value in dict.fromkeys((*left, *right)):
        left_rows, right_rows = left.get(value, ()), right.get(value, ())
        if len(left_rows) == len(right_rows) == 1:
            matched_left.append(left_rows[0])
            matched_right.append(right_rows[0])
            continue
        lines = (tuple(row.line for row in left_rows), tuple(row.line for row in right_rows))
        if len(left_rows) > 1 or len(right_rows) > 1:
            issues["중복 키"].append(Finding(*lines))
        if not left_rows:
            issues["새 키"].append(Finding(*lines))
        if not right_rows:
            issues["빠진 키"].append(Finding(*lines))

    indices = tuple(tuple(table.headers.index(column) for column in fixed) for table in (original, result))
    _find_issues(matched_left, matched_right, indices, issues)
    return Comparison(len(matched_left), {category: items for category, items in issues.items() if items})


def format_report(report: Comparison) -> str:
    issues = report.issues
    if not report.matched:
        status = "판단 불가 · 두 표에 공통된 고유 키가 없습니다."
    elif "중복 키" in issues or "빈 키" in issues:
        status = "일부 판단 불가 · 키가 비었거나 중복된 행은 값 비교에서 제외했습니다."
    elif issues:
        status = "차이가 있습니다."
    else:
        status = "지정한 열의 값이 모두 일치합니다."

    counts = [f"고유 키로 대조한 행 {report.matched:,}건"]
    counts.extend(f"{category} {len(items):,}건" for category, items in issues.items())
    lines = [status, " · ".join(counts)]
    if issues:
        lines.append("줄 번호는 각 입력창의 첫 줄부터 셉니다. 교환 후보는 불일치 건에 포함됩니다.")
    for category, items in issues.items():
        lines.append(f"\n{category}")
        for item in items:
            locations = []
            for label, rows, columns in zip(("원본", "AI 결과"), (item.original, item.result),
                                             item.columns or ((), ())):
                if rows:
                    row_list = ", ".join(str(row) for row in rows)
                    column_list = ", ".join(str(column) for column in columns)
                    location = f"{label} {row_list}줄"
                    if columns:
                        location += f" ({column_list}열)"
                    locations.append(location)
            lines.append(" · ".join(locations))
    return "\n".join(lines)
