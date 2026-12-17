import io
import zipfile
from collections import Counter

from lxml import etree
import openpyxl
import pytest
import xlsxwriter

from pii_guard import Roster, build_analyzer
from pii_guard import xlsx_copy
from pii_guard.aliases import LayoutAliases
from pii_guard.hooks import Blocked, Guard
from pii_guard.office_copy import redact_office
from pii_guard.xlsx_copy import mask_workbook

PHONE = "010-2345-6789"
NAME = "Sujin Example"
SHEET = "홍길동 내역"


@pytest.fixture
def guard():
    return Guard(build_analyzer(Roster.from_lists(["홍길동"], [])),
                 {"strict_protection": True, "rosters": [], "strict_names": []})


def make_book(*, bad_formula=False):
    out = io.BytesIO()
    with xlsxwriter.Workbook(out) as wb:
        sheet = wb.add_worksheet(SHEET)
        report = wb.add_worksheet("Summary")
        private = wb.add_worksheet("previous")
        private.hide()
        fmt1 = wb.add_format({"bold": True})
        fmt2 = wb.add_format({"italic": True})
        number = wb.add_format({"num_format": "#,##0.00", "border": 1})
        sheet.write_row(0, 0, ["Full Name", "전화번호", "금액", "세금", "참고"])
        sheet.write(1, 0, NAME)
        sheet.write_number(1, 1, 1023456789)
        sheet.write_number(1, 2, 1456.25, number)
        sheet.write_formula(1, 3, "=C2*0.1", number)
        sheet.write_rich_string(1, 4, fmt1, "안내 010-", fmt2, "2345-6789 끝")
        report.write_formula(0, 0, f"=SUM('{SHEET}'!C2:C2)", None, PHONE)
        if bad_formula:
            report.write_formula(1, 0, '="' + PHONE + '"')
        report.merge_range("C2:E2", "정상 병합")
        private.write("A1", PHONE)
        private.write("A2", NAME)
        private.write("A3", "Memo for "+NAME)
        private.set_footer("&L"+NAME)
        chart = wb.add_chart({"type": "line"})
        chart.add_series({"values": f"='{SHEET}'!$C$2:$C$2"})
        report.insert_chart("G5", chart)
        sheet.add_table("G4:H5", {"columns": [{"header": "상품"}, {"header": "금액"}]})
    return out.getvalue()


def unpack(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        return {part: zf.read(part) for part in zf.namelist()}


def pack(parts):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for part, raw in parts.items():
            zf.writestr(part, raw)
    out.seek(0)
    return out


def test_structure_openpyxl_preserved_with_masked_original_values(guard):
    parts = unpack(make_book())
    counts = Counter()
    preview = mask_workbook(parts, guard, counts)
    wb = openpyxl.load_workbook(pack(parts), rich_text=True)
    first, report, hidden = wb.worksheets
    assert first.title.startswith("가명시트")
    assert first["A1"].value == "Full Name" and first["A2"].value.startswith("P")
    assert first["B2"].value.startswith("T") and len(first["B2"].value) == 10
    assert first["C2"].value == 1456.25 and first["C2"].number_format == "#,##0.00"
    assert first["D2"].value == "=C2*0.1" and first["D2"].style_id == first["C2"].style_id
    assert str(first["E2"].value) == f'안내 {hidden["A1"].value} 끝'
    assert first["E2"].value[0].font.b and first["E2"].value[-1].font.i
    assert report["A1"].value == f"=SUM('{first.title}'!C2:C2)"
    assert "C2:E2" in report.merged_cells and len(report._charts) == 1 and len(first.tables) == 1
    assert report._charts[0].series[0].val.numRef.f == f"'{first.title}'!$C$2:$C$2"
    assert hidden.sheet_state == "hidden" and hidden["A1"].value.rstrip("*") == first["B2"].value.rstrip("*")
    assert hidden["A2"].value == first["A2"].value
    assert hidden["A3"].value == "Memo for "+first["A2"].value
    assert NAME not in hidden.oddFooter.left.text
    assert PHONE not in preview and NAME not in preview
    assert wb.worksheets[0]["A1"].value == "Full Name"
    assert openpyxl.load_workbook(pack(parts), data_only=True)["Summary"]["A1"].value is None
    assert counts["이름"] >= 2 and counts["전화"] >= 3
    case = b" ".join(parts[p] for p in parts if "/worksheets/" in p or p.endswith("sharedStrings.xml"))
    assert PHONE.encode() not in case and NAME.encode() not in case and b"1023456789" not in case


def test_identifiers_match_across_rows_and_sheets(guard):
    wb = openpyxl.Workbook()
    first = wb.active
    hidden = wb.create_sheet("이전")
    hidden.sheet_state = "hidden"
    original = ("김가상", PHONE, "12가3456", "ZZZXX00X0X0000001")
    other = ("나가상", "010-2345-6790", "12가3457", "ZZZXX00X0X0000002")
    for sheet in (first, hidden):
        sheet.append(("성명", "전화번호", "차량번호", "차대번호", "금액"))
        sheet.append((*original, 37))
        sheet.append((*other, 42))
    first.append((*original, "=E2+E3"))
    hidden["B2"] = 1023456789
    hidden["B2"].number_format = "00000000000"
    first["A2"].font = openpyxl.styles.Font(bold=True)
    out = io.BytesIO()
    wb.save(out)
    parts = unpack(out.getvalue())
    preview = mask_workbook(parts, guard, Counter())
    copy = openpyxl.load_workbook(pack(parts))
    first, hidden = copy.worksheets

    def labels(row):
        return [cell.value.rstrip("*") for cell in row[:4]]

    baseline = labels(first[2])
    assert [label[0] for label in baseline] == ["P", "T", "V", "F"]
    assert baseline == labels(first[4]) == labels(hidden[2])
    assert all(a != b for a, b in zip(baseline, labels(first[3]), strict=True))
    assert labels(first[3]) == labels(hidden[3])
    assert first["A2"].font.bold and hidden.sheet_state == "hidden"
    assert hidden["B2"].number_format == "00000000000" and first["E4"].value == "=E2+E3"
    combined = b" ".join(parts.values())
    assert all(value not in preview and value.encode() not in combined
               for value in (*original, *other, "1023456789"))


def test_alias_is_not_replaced_as_another_persons_original_value(guard):
    aliases = LayoutAliases()
    first = "김가상"
    alias = aliases.cover("PERSON", first)
    wb = openpyxl.Workbook()
    for row in [("성명",), (first,), (alias,), (first,)]:
        wb.active.append(row)
    previous = wb.create_sheet("이전")
    previous["A1"] = alias
    out = io.BytesIO()
    wb.save(out)
    parts = unpack(out.getvalue())
    mask_workbook(parts, guard, Counter(), aliases=aliases)
    copy = openpyxl.load_workbook(pack(parts))
    assert copy.active["A2"].value == copy.active["A4"].value == alias
    assert copy.active["A3"].value == copy["이전"]["A1"].value != alias


def test_private_literals_in_formula_rejected(guard):
    with pytest.raises(Blocked, match="수식"):
        mask_workbook(unpack(make_book(bad_formula=True)), guard, Counter())


def test_private_context_blocked_and_hidden_data_checked(guard):
    workbook = openpyxl.Workbook()
    ws = workbook.active
    ws.append(["password", "설명"])
    ws.append(["MyExamplePassword", "테스트"])
    ws.row_dimensions[2].hidden = True
    out = io.BytesIO()
    workbook.save(out)
    with pytest.raises(Blocked, match="인증정보"):
        mask_workbook(unpack(out.getvalue()), guard, Counter())


def test_unused_shared_values_and_phonetics_are_removed(guard):
    parts = unpack(make_book())
    sst = etree.fromstring(parts["xl/sharedStrings.xml"])
    q = "{"+etree.QName(sst).namespace+"}"
    item = etree.SubElement(sst, q+"si")
    etree.SubElement(item, q+"t").text = "UNREFERENCED_PRIVATE"
    hidden = etree.SubElement(sst[0], q+"rPh", sb="0", eb="1")
    etree.SubElement(hidden, q+"t").text = "PHONETIC_PRIVATE"
    parts["xl/sharedStrings.xml"] = etree.tostring(sst)
    mask_workbook(parts, guard, Counter())
    after = b" ".join(parts.values())
    assert b"UNREFERENCED_PRIVATE" not in after and b"PHONETIC_PRIVATE" not in after


def test_composed_phone_from_formula_literals_rejected(guard):
    workbook = openpyxl.Workbook()
    workbook.active["A1"] = '=CONCAT("010-", "2345-", "6789")'
    out = io.BytesIO()
    workbook.save(out)
    with pytest.raises(Blocked, match="수식"):
        mask_workbook(unpack(out.getvalue()), guard, Counter())


def test_calculation_chain_remains_address_only(guard):
    parts = unpack(make_book())
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    parts["xl/calcChain.xml"] = f'<calcChain xmlns="{ns}"><c i="1" r="D2"/></calcChain>'.encode()
    mask_workbook(parts, guard, Counter())
    assert etree.fromstring(parts["xl/calcChain.xml"])[0].get("r") == "D2"
    parts["xl/calcChain.xml"] = f'<calcChain xmlns="{ns}"><c i="1" r="D2">invalid</c></calcChain>'.encode()
    with pytest.raises(Blocked, match="확인하지"):
        mask_workbook(parts, guard, Counter())


def test_formula_with_empty_cache_survives(guard):
    workbook = openpyxl.Workbook()
    workbook.calculation.fullCalcOnLoad = False
    workbook.active["C2"] = "=1+2"
    out = io.BytesIO()
    workbook.save(out)
    parts = unpack(out.getvalue())
    assert b"<f>1+2</f><v></v>" in parts["xl/worksheets/sheet1.xml"]
    mask_workbook(parts, guard, Counter())
    reopened = openpyxl.load_workbook(pack(parts))
    assert reopened.active["C2"].value == "=1+2"
    assert reopened.calculation.fullCalcOnLoad is False
    assert openpyxl.load_workbook(pack(parts), data_only=True).active["C2"].value is None


def test_final_office_copy_preserves_formula_locations_types_and_literals(guard, tmp_path):
    workbook = openpyxl.Workbook()
    data = workbook.active
    data.title = "홍길동 '표'"
    data["B2"] = 42
    data["C3"] = openpyxl.worksheet.formula.ArrayFormula("C3:C4", '=LEN("텍스트 ""B2!""")')
    data["D1"], data["D2"] = "=B1+1", "=B2+1"
    report = workbook.create_sheet("Summary")
    report["F5"] = """='홍길동 ''표'''!$B$2&"문자 ""$B$2!"" " """
    workbook.calculation.calcMode = "manual"
    workbook.calculation.fullCalcOnLoad = False
    out = io.BytesIO()
    workbook.save(out)
    parts = unpack(out.getvalue())
    path = "xl/worksheets/sheet1.xml"
    sheet = etree.fromstring(parts[path])
    q = f"{{{etree.QName(sheet).namespace}}}"
    for coord, attrs in (
        ("D1", {"t": "shared", "si": "0", "ref": "D1:D2"}),
        ("D2", {"t": "shared", "si": "0"}),
    ):
        formula = sheet.find(f".//{q}c[@r='{coord}']/{q}f")
        formula.attrib.update(attrs)
        if coord == "D2":
            formula.text = None
    parts[path] = etree.tostring(sheet)
    source = tmp_path / "synthetic.xlsx"
    source.write_bytes(pack(parts).getvalue())
    safe = redact_office(guard, source, source.name)
    result = unpack(safe.data)
    after = etree.fromstring(result[path])
    assert [node.get("r") for node in after.iter(q+"c")] == ["D1", "B2", "D2", "C3"]
    assert [dict(node.attrib) for node in after.iter(q+"f")] == [dict(node.attrib) for node in sheet.iter(q+"f")]
    assert [node.text for node in after.iter(q+"f")] == [node.text for node in sheet.iter(q+"f")]
    assert not any(cell.find(q+"v") is not None for cell in after.iter(q+"c") if cell.find(q+"f") is not None)
    reopened = openpyxl.load_workbook(io.BytesIO(safe.data))
    assert len(reopened.sheetnames) == 2
    assert reopened["Summary"]["F5"].value == report["F5"].value.replace("'홍길동 ''표'''!", f"'{reopened.sheetnames[0]}'!")
    assert reopened.calculation.calcMode == "manual" and reopened.calculation.fullCalcOnLoad is False
    assert "홍길동".encode() not in b"".join(result.values())


@pytest.mark.parametrize("tamper", ["sheet", "cell", "position", "missing", "added", "reference", "literal", "attribute"])
def test_serialized_structure_is_checked_before_return(guard, monkeypatch, tamper):
    workbook = openpyxl.Workbook()
    workbook.active["A1"] = 1
    workbook.active["B2"] = '=CONCAT(A1, "안내")'
    out = io.BytesIO()
    workbook.save(out)
    parts = unpack(out.getvalue())
    original = parts.copy()
    serialize = xlsx_copy._serialize

    def serialize_tampered(root):
        q = f"{{{etree.QName(root).namespace}}}"
        if tamper == "sheet" and root.tag == q+"workbook":
            root.find(q+"sheets").remove(root.find(q+"sheets/"+q+"sheet"))
        elif root.tag == q+"worksheet":
            cell = root.find(f".//{q}c[@r='B2']")
            formula = cell.find(q+"f")
            if tamper == "cell":
                cell.set("r", "D2")
            elif tamper == "position":
                root.find(f".//{q}c[@r='A1']").append(formula)
            elif tamper == "missing":
                cell.remove(formula)
            elif tamper == "added":
                etree.SubElement(root.find(f".//{q}c[@r='A1']"), q+"f").text = "2+2"
            elif tamper == "reference":
                formula.text = formula.text.replace("A1", "A7")
            elif tamper == "literal":
                formula.text = formula.text.replace("안내", "수정")
            elif tamper == "attribute":
                formula.set("t", "array")
        return serialize(root)

    monkeypatch.setattr(xlsx_copy, "_serialize", serialize_tampered)
    with pytest.raises(Blocked, match="구조가 원본과 일치하지 않습니다"):
        mask_workbook(parts, guard, Counter())
    assert parts == original
