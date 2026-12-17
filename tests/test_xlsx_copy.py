import io
import zipfile
from collections import Counter

from lxml import etree
import openpyxl
import pytest
import xlsxwriter

from pii_guard import Roster, build_analyzer
from pii_guard.hooks import Blocked, Guard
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
    assert first["A1"].value == "Full Name" and first["A2"].value == "***** *******"
    assert first["B2"].value == "*" * 10
    assert first["C2"].value == 1456.25 and first["C2"].number_format == "#,##0.00"
    assert first["D2"].value == "=C2*0.1" and first["D2"].style_id == first["C2"].style_id
    assert str(first["E2"].value) == "안내 ***-****-**** 끝"
    assert first["E2"].value[0].font.b and first["E2"].value[-1].font.i
    assert report["A1"].value == f"=SUM('{first.title}'!C2:C2)"
    assert "C2:E2" in report.merged_cells and len(report._charts) == 1 and len(first.tables) == 1
    assert report._charts[0].series[0].val.numRef.f == f"'{first.title}'!$C$2:$C$2"
    assert hidden.sheet_state == "hidden" and hidden["A1"].value == "***-****-****"
    assert hidden["A2"].value == first["A2"].value
    assert hidden["A3"].value == "Memo for "+first["A2"].value
    assert NAME not in hidden.oddFooter.left.text
    assert PHONE not in preview and NAME not in preview
    assert wb.worksheets[0]["A1"].value == "Full Name"
    assert openpyxl.load_workbook(pack(parts), data_only=True)["Summary"]["A1"].value is None
    assert counts["이름"] >= 2 and counts["전화"] >= 3
    case = b" ".join(parts[p] for p in parts if "/worksheets/" in p or p.endswith("sharedStrings.xml"))
    assert PHONE.encode() not in case and NAME.encode() not in case and b"1023456789" not in case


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
    workbook.active["C2"] = "=1+2"
    out = io.BytesIO()
    workbook.save(out)
    parts = unpack(out.getvalue())
    assert b"<f>1+2</f><v></v>" in parts["xl/worksheets/sheet1.xml"]
    mask_workbook(parts, guard, Counter())
    reopened = openpyxl.load_workbook(pack(parts))
    assert reopened.active["C2"].value == "=1+2"
    assert reopened.calculation.fullCalcOnLoad
    assert openpyxl.load_workbook(pack(parts), data_only=True).active["C2"].value is None
