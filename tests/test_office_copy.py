"""Editable attachment integration tests. No external program opens arbitrary user data."""
import base64
from collections import Counter
import hashlib
from io import BytesIO
from time import monotonic
from zipfile import ZipFile

from docx import Document
from docx.shared import Inches
from lxml import etree as ET
import openpyxl
from PIL import Image, PngImagePlugin
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE
import pytest

from pii_guard import Roster, build_analyzer, documents, ocr
from pii_guard.hooks import Blocked, Guard
from pii_guard.native import Host
from pii_guard.office_copy import mask_image, OFFICE_MIME, redact_office

PHONE = "010-2345-6789"
PERSON = "김가상"
EMAIL = "tester@example.test"


@pytest.fixture
def guard(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "protected"))
    monkeypatch.setenv("PII_GUARD_VIEW", str(tmp_path / "view"))
    return Guard(build_analyzer(Roster.from_lists(["홍길동"], []), confidential_terms=["기밀예제단어"]),
                 {"rosters": [], "strict_names": [], "strict_protection": True})


def _zip(raw):
    with ZipFile(BytesIO(raw)) as z:
        assert z.testzip() is None
        return {n: z.read(n) for n in z.namelist()}


def _pack(parts):
    raw = BytesIO()
    with ZipFile(raw, "w") as z:
        for name, blob in parts.items():
            z.writestr(name, blob)
    return raw.getvalue()


def _document():
    doc = Document()
    doc.core_properties.author = "synthetic-operator"
    p = doc.add_paragraph("예시 안내 ")
    p.add_run("010-23").bold = True
    p.add_run("45-6789").italic = True
    p.add_run(" · 유효")
    table = doc.add_table(2, 2, style="Table Grid")
    table.cell(0, 0).text, table.cell(0, 1).text = "성명", "구분"
    table.cell(1, 0).text, table.cell(1, 1).text = PERSON, "항목 A"
    doc.sections[0].header.paragraphs[0].text = "연락처 " + PHONE
    doc.sections[0].footer.paragraphs[0].text = "문의 " + EMAIL
    return doc


def test_word_styles_table_headers_split_text_and_metadata(guard, tmp_path):
    path = tmp_path / "source.docx"
    _document().save(path)
    original = path.read_bytes()
    result = redact_office(guard, path, path.name)
    assert not result.ocr and result.counts["전화"] == 2 and result.counts["이름"] == 1
    assert path.read_bytes() == original
    parts = _zip(result.data)
    assert not any(p.startswith(("customXml/", "docProps/")) for p in parts)
    xml = b"\n".join(parts.values())
    for value in (PHONE, PERSON, EMAIL, "synthetic-operator"):
        assert value.encode() not in xml and value not in result.text
    copy = Document(BytesIO(result.data))
    p = copy.paragraphs[0]
    alias = p.runs[1].text + p.runs[2].text
    assert alias != PHONE and len(alias) == len(PHONE)
    assert p.text == f"예시 안내 {alias} · 유효"
    assert p.runs[1].bold and p.runs[2].italic and len(p.runs[1].text) == 6
    table = copy.tables[0]
    assert table.style.name == "Table Grid"
    assert table.cell(1, 0).text.startswith("P") and table.cell(1, 1).text == "항목 A"
    assert copy.sections[0].header.paragraphs[0].text == f"연락처 {alias}"
    assert "문의" in copy.sections[0].footer.paragraphs[0].text


def test_slides_notes_chart_table_and_embedded_workbook(guard, tmp_path):
    path = tmp_path / "source.pptx"
    pres = Presentation()
    slide = pres.slides.add_slide(pres.slide_layouts[6])
    slide.notes_slide.notes_text_frame.text = "담당 홍길동 " + EMAIL
    tbl = slide.shapes.add_table(2, 2, Inches(1), Inches(2), Inches(6), Inches(2)).table
    tbl.cell(0, 0).text = "성명"
    tbl.cell(1, 0).text = PERSON
    tbl.cell(1, 1).text = "정상"
    data = CategoryChartData()
    data.categories = ["1분기", PHONE]
    data.add_series("실적", (8, 9))
    slide.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(1), Inches(5),
                           Inches(6), Inches(2), data)
    repeat = pres.slides.add_slide(pres.slide_layouts[6])
    other = repeat.shapes.add_table(2, 2, Inches(1), Inches(2), Inches(6), Inches(2)).table
    other.cell(0, 0).text, other.cell(0, 1).text = "성명", "구분"
    other.cell(1, 0).text, other.cell(1, 1).text = PERSON, "항목 B"
    repeat.notes_slide.notes_text_frame.text = "연락처 " + PHONE
    pres.save(path)
    result = redact_office(guard, path, path.name)
    parts = _zip(result.data)
    raw = b" ".join(parts.values())
    for value in (PHONE, PERSON, EMAIL, "홍길동"):
        assert value.encode() not in raw and value not in result.text
    book, = (data for name, data in parts.items() if name.endswith(".xlsx"))
    assert PHONE.encode() not in b" ".join(_zip(book).values())
    copy = Presentation(BytesIO(result.data))
    assert copy.slide_width == pres.slide_width and copy.slide_height == pres.slide_height
    layout, chart = copy.slides[0].shapes
    assert layout.left == Inches(1) and layout.table.cell(1, 0).text.startswith("P")
    assert layout.table.cell(1, 1).text == "정상" and chart.chart.series[0].values == (8, 9)
    assert "담당" in copy.slides[0].notes_slide.notes_text_frame.text
    assert copy.slides[1].shapes[0].table.cell(1, 0).text == layout.table.cell(1, 0).text
    alias = chart.chart.plots[0].categories[1].label
    assert alias.startswith("T") and f"연락처 {alias}" in copy.slides[1].notes_slide.notes_text_frame.text
    embedded = openpyxl.load_workbook(BytesIO(book))
    assert embedded.active["A3"].value == alias


def test_hwpx_table_and_preview(guard, tmp_path):
    md = tmp_path / "fixture.md"
    path = md.with_suffix(".hwpx")
    md.write_text(f"예시 자료 {PHONE}\n\n| 성명 | 구분 |\n| --- | --- |\n| {PERSON} | 일반 |\n", encoding="utf-8")
    documents.markdown_to_hwpx(md, path)
    result = redact_office(guard, path, path.name)
    parts = _zip(result.data)
    assert next(iter(parts)) == "mimetype" and parts["mimetype"] == b"application/hwp+zip"
    assert all(not name.startswith("Preview/") for name in parts)
    assert all(x.encode() not in b"".join(parts.values()) for x in (PERSON, PHONE))
    assert next(ET.fromstring(parts["Contents/section0.xml"]).iter("{*}tbl")) is not None
    masked = tmp_path / "copy.hwpx"
    masked.write_bytes(result.data)
    text = documents.to_markdown(masked)
    assert "일반" in text and "예시 자료" in text and PERSON not in text and PHONE not in text


def test_drawing_and_ocr_review(guard, tmp_path, monkeypatch):
    png = BytesIO()
    info = PngImagePlugin.PngInfo()
    info.add_text("Author", EMAIL)
    Image.new("RGB", (250, 160), "orange").save(png, format="PNG", pnginfo=info)
    doc = Document()
    doc.add_paragraph("그림 설명")
    doc.add_picture(BytesIO(png.getvalue()), width=Inches(2))
    path = tmp_path / "picture.docx"
    doc.save(path)
    monkeypatch.setattr(ocr, "recognize_words", lambda *a, **k: [[(PHONE, (25, 40, 90, 65))]])
    result = redact_office(guard, path, path.name)
    assert result.ocr and result.counts["전화"] == 1
    with Image.open(BytesIO(_zip(result.data)["word/media/image1.png"])) as image:
        assert image.size == (250, 160) and image.getpixel((55, 56)) == (0, 0, 0)
        assert image.getpixel((1, 1)) == (255, 165, 0) and "Author" not in image.info
    assert Document(BytesIO(result.data)).inline_shapes[0].width == Inches(2)
    with pytest.raises(Blocked):
        mask_image(png.getvalue(), ".jpg", guard, Counter(), monotonic()+30)


def test_native_only_authorizes_reencoded_same_format_copy(guard, tmp_path):
    source = tmp_path / "workbook.xlsx"
    wb = openpyxl.Workbook()
    wb.active.append(["전화번호", "설명"])
    wb.active.append([PHONE, "정상"])
    wb.create_sheet("숨김").sheet_state = "hidden"
    wb["숨김"]["A1"] = EMAIL
    wb.save(source)
    raw = source.read_bytes()
    guard.config["strict_protection"] = False
    host = Host(guard)
    request = dict(op="mask_file", site="chatgpt.com", name="홍길동.XLSX", index=2,
                   format="safe-office-v3", data=base64.b64encode(raw).decode())
    answer = host.handle(request)
    assert answer["ok"] and answer["name"] == "문서-2.masked.xlsx"
    assert answer["mime"] == OFFICE_MIME[".xlsx"] and not answer["ocr"]
    copy = base64.b64decode(answer["data"])
    reopened = openpyxl.load_workbook(BytesIO(copy))
    assert reopened.active["A2"].value.startswith("T") and reopened["숨김"]["A1"].value != EMAIL
    for data, ok in [(raw, False), (copy[:-1]+b"x", False), (copy, True)]:
        fp = dict(size=len(data), name=answer["name"], sha256=hashlib.sha256(data).hexdigest())
        assert host.handle(dict(op="check", site="chatgpt.com", text="", fileCount=1,
                                format="safe-copy-v3", files=[fp]))["ok"] == ok
    for name in ("source.docx", "source.xls", "source.zip", "source.restored.xlsx", "source.txt"):
        assert not host.handle({**request, "name": name})["ok"]
    guard.config["strict_protection"] = True
    denied = host.handle(request)
    assert not denied["ok"] and "data" not in denied and "엄격 보호" in denied["error"]


@pytest.mark.parametrize("change", ["macro", "external", "doctype", "alias", "secret", "table-secret", "bad"])
def test_unsafe_files_fail_without_fallback(guard, tmp_path, change):
    path = tmp_path / "document.docx"
    doc = _document()
    if change == "secret":
        doc.add_paragraph("기밀예제단어")
    elif change == "table-secret":
        doc.tables[0].cell(1, 0).text = "기밀예제단어"
    doc.save(path)
    parts = _zip(path.read_bytes())
    if change == "macro":
        parts["word/vbaProject.bin"] = b"invalid"
    if change == "external":
        key = "word/_rels/document.xml.rels"
        root = ET.fromstring(parts[key])
        ET.SubElement(root, "Relationship", Id="rExt", Type="image", TargetMode="External",
                      Target="https://example.invalid/never")
        parts[key] = ET.tostring(root)
    if change == "doctype":
        parts["word/document.xml"] = b'<!DOCTYPE document [<!ENTITY x "test">]><document>&x;</document>'
    if change == "alias":
        parts["Word/DOCUMENT.xml"] = parts["word/document.xml"]
    path.write_bytes(b"bad" if change == "bad" else _pack(parts))
    with pytest.raises(Blocked):
        redact_office(guard, path, path.name)
