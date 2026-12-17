"""브라우저 PDF 사본과 위치별 지우기. 합성 문서로 검증한다."""
import base64
from contextlib import closing
import hashlib
import io
import re

from PIL import Image
import pypdfium2 as pdf
import pytest
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfgen.canvas import Canvas

from pii_guard import Roster, build_analyzer, ocr, pdf_copy
from pii_guard.hooks import Blocked, Guard
from pii_guard.native import Host

PHONE = "010-2345-6789"
SITE = "chatgpt.com"


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PII_GUARD_VIEW", str(tmp_path / "view"))
    analyzer = build_analyzer(Roster.from_lists([], []), confidential_terms=["SYNTHETIC-CONFIDENTIAL"])
    return Host(Guard(analyzer, {"rosters": [], "strict_names": [], "strict_protection": False}))


def make_pdf(line=PHONE, *, rotation=0, image=False, password=None, annotation=False):
    out = io.BytesIO()
    c = Canvas(out, pagesize=(420, 240), encrypt=password, invariant=1)
    c.setPageRotation(rotation)
    c.setAuthor("SYNTHETIC_AUTHOR")
    c.setFont("Helvetica", 16)
    c.drawString(50, 195, "Example table")
    c.drawString(50, 120, line)
    c.rect(30, 85, 168, 66)
    c.line(30, 109, 198, 109)
    if image:
        c.drawImage(ImageReader(Image.new("RGB", (80, 35), "#887799")), 235, 120, 150, 60)
    if annotation:
        c.textAnnotation("private", Rect=(10, 20, 30, 40))
    c.showPage()
    c.setPageSize((230, 380))
    c.drawString(30, 60, "Second page")
    c.save()
    return out.getvalue()


def submit(host, data, **kwargs):
    q = dict(op="mask_file", format="safe-pdf-v3", site=SITE, index=2, name="private.PDF",
             data=base64.b64encode(data).decode())
    return host.handle({**q, **kwargs})


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_native_redacts_pixels_search_text_and_metadata(host, rotation):
    original = make_pdf(rotation=rotation)
    res = submit(host, original)
    assert res["ok"] and res["counts"] == {"전화": 1} and res["pages"] == 2
    assert res["format"] == "safe-pdf-v3" and res["mime"] == "application/pdf"
    assert res["name"] == "문서-2.masked.pdf" and not res["ocr"]
    assert PHONE not in res["preview"] and "Example" in res["preview"]
    data = base64.b64decode(res["data"])
    assert data.startswith(b"%PDF-") and data != original
    assert b"SYNTHETIC_AUTHOR" not in data and PHONE.encode() not in data
    with pdf.PdfDocument(original) as before, pdf.PdfDocument(data) as after:
        assert len(before) == len(after) == 2
        for i in range(2):
            assert before.get_page_size(i) == after.get_page_size(i)
        with closing(before[0]) as a, closing(after[0]) as b:
            with closing(b.get_textpage()) as t:
                assert PHONE not in t.get_text_range() and "Example" in t.get_text_range()
            with closing(a.render(scale=3)) as aa, closing(b.render(scale=3)) as bb, closing(a.get_textpage()) as ta:
                position = aa.get_posconv(a)
                rendered = bb.to_pil().convert("L")
                offset = ta.get_text_range().index(PHONE)
                boxes = [pdf_copy._rectangle(position, ta.get_charbox(i))
                         for i in range(offset, offset + len(PHONE))]
                if rotation == 0:
                    l, t, r, b = next(pdf_copy._join_boxes(boxes))
                    assert rendered.crop((l, t, r, b)).getextrema() == (0, 255)
                    assert rendered.crop((l, t, r, t+1)).getextrema()[1] < 30
                    assert re.search(r"\bT[A-Z]+\b", res["preview"])
                else:
                    for box in boxes:
                        assert rendered.crop(box).getextrema()[1] < 30


def test_pdf_search_layer_reuses_customer_and_vehicle_aliases_across_pages(host):
    names = ("김가상", "이가상")
    plates = ("12가3456", "34나5678")
    host = Host(Guard(build_analyzer(Roster.from_lists(list(names))), {}))
    output = io.BytesIO()
    font = "HYSMyeongJo-Medium"
    pdfmetrics.registerFont(UnicodeCIDFont(font))
    canvas = Canvas(output, pagesize=(360, 220))
    for i in (0, 1, 0):
        canvas.setFont(font, 20)
        canvas.drawString(40, 150, f"성명 {names[i]}")
        canvas.drawString(40, 100, f"차량번호 {plates[i]}")
        canvas.showPage()
    canvas.save()
    result = submit(host, output.getvalue())
    assert result["ok"], result
    assert all(value not in result["preview"] for value in (*names, *plates))
    with pdf.PdfDocument(base64.b64decode(result["data"])) as doc:
        labels = []
        for page in doc:
            with closing(page), closing(page.get_textpage()) as tp:
                search_text = tp.get_text_range()
                assert all(value not in search_text for value in (*names, *plates))
                labels.append(re.findall(r"\b[PV][A-Z]+\b", search_text))
    assert all(len(page_labels) == 2 for page_labels in labels)
    assert labels[0] == labels[2] and all(a != b for a, b in zip(labels[0], labels[1]))


def test_mixed_approval_requires_matching_data_name_and_site(host, monkeypatch):
    from pii_guard import tokens

    monkeypatch.setattr(tokens, "_dpapi", lambda data, *, protect: data)
    raw = make_pdf()
    res = submit(host, raw)
    pdf_bytes = base64.b64decode(res["data"])
    text = host.handle(dict(op="mask_file", site=SITE, name="example.txt",
                            data=base64.b64encode(b"case").decode()))
    assert text["ok"]

    def fingerprint(name, data):
        return dict(name=name, sha256=hashlib.sha256(data).hexdigest(), size=len(data))

    items = [fingerprint(text["name"], base64.b64decode(text["data"])), fingerprint(res["name"], pdf_bytes)]
    check = dict(op="check", format="safe-copy-v3", site=SITE, fileCount=2, files=items, text="")
    assert host.handle(check)["ok"]
    assert not host.handle({**check, "site": "claude.ai"})["ok"]
    for bad in (fingerprint("other.pdf", pdf_bytes), fingerprint(res["name"], raw),
                fingerprint(res["name"], pdf_bytes[:-1]+b"X")):
        assert not host.handle({**check, "files": [items[0], bad]})["ok"]


def test_image_only_ocr_word_redacts_pixels_without_carrying_original(host, monkeypatch):
    out = io.BytesIO()
    c = Canvas(out, pagesize=(240, 100))
    c.drawImage(ImageReader(Image.new("RGB", (240, 100), "orange")), 0, 0, 240, 100)
    c.save()
    monkeypatch.setattr(ocr, "recognize_words", lambda *a, **kw: [
        [("example", (3, 3, 65, 36)), (PHONE, (100, 120, 315, 175))]])
    res = submit(host, out.getvalue())
    assert res["ok"] and res["ocr"] and res["counts"] == {"전화": 1}
    assert res["preview"] == "example"
    with pdf.PdfDocument(base64.b64decode(res["data"])) as doc, closing(doc[0]) as page:
        with closing(page.render(scale=3)) as bitmap:
            image = bitmap.to_pil().convert("RGB")
            assert image.getpixel((155, 150)) == (0, 0, 0)
            assert image.getpixel((350, 125)) == (255, 165, 0)
        with closing(page.get_textpage()) as tp:
            assert PHONE not in tp.get_text_range()


def test_private_image_inside_digital_page_is_checked(host, monkeypatch):
    monkeypatch.setattr(ocr, "recognize_words", lambda *a, **kw: [[(PHONE, (25, 30, 110, 65))]])
    result = submit(host, make_pdf("Office", image=True))
    assert result["ok"] and result["ocr"] and result["counts"] == {"전화": 1}
    with pdf.PdfDocument(base64.b64decode(result["data"])) as doc, closing(doc[0]) as p:
        with closing(p.render(scale=3)) as bitmap:
            rgb = bitmap.to_pil().convert("RGB")
            assert rgb.getpixel((745, 220)) == (0, 0, 0)
            assert rgb.getpixel((920, 250)) == (136, 119, 153)


def test_precaution_for_opaque_overlay_and_hidden_text(host):
    out = io.BytesIO()
    c = Canvas(out, pagesize=(420, 220))
    c.drawString(35, 150, "Visible table")
    c.drawString(35, 80, "BEHINDMASK")
    c.setFillColorRGB(0, 0, 0)
    c.rect(20, 55, 250, 60, fill=1)
    c.save()
    res = submit(host, out.getvalue())
    assert res["ok"] and "BEHINDMASK" not in res["preview"]
    with pdf.PdfDocument(base64.b64decode(res["data"])) as doc, closing(doc[0]) as page:
        with closing(page.get_textpage()) as tp:
            assert "BEHINDMASK" not in tp.get_text_range()


@pytest.mark.parametrize("case", ["locked", "annotated", "invalid", "wrong-type", "protected-name",
                                  "unmapped", "bad-ocr", "unverified", "too-large"])
def test_unchecked_pdf_never_has_payload_or_approval(host, monkeypatch, case):
    kw = {}
    if case == "wrong-type":
        kw["name"] = "test.txt"
    if case == "protected-name":
        kw["name"] = "private.restored.pdf"
    if case == "unmapped":
        monkeypatch.setattr(pdf_copy.documents, "pdf_table_text", lambda path: "문의 010-5555-6789")
    if case == "bad-ocr":
        def unavailable(*a, **kw):
            raise ocr.OcrError("SYNTHETIC_AUTHOR")
        monkeypatch.setattr(ocr, "recognize_words", unavailable)
    if case == "unverified":
        def fail(*args):
            raise Blocked("재검사 실패")
        monkeypatch.setattr(pdf_copy, "_verify", fail)
    data = make_pdf(PHONE, password="locked" if case == "locked" else None,
                    image=case == "bad-ocr", annotation=case == "annotated")
    if case == "too-large":
        monkeypatch.setattr(pdf_copy, "MAX_SCAN_BYTES", len(data) + 1)
    res = submit(host, b"not a PDF" if case == "invalid" else data, **kw)
    assert not res["ok"] and "data" not in res and "SYNTHETIC_AUTHOR" not in res["error"]
    assert not host._converted


def test_strict_pdf_engine_rejects_confidential_content(host, tmp_path):
    host.guard.config["strict_protection"] = True
    path = tmp_path / "example.pdf"
    path.write_bytes(make_pdf("SYNTHETIC-CONFIDENTIAL"))
    with pytest.raises(Blocked, match="기밀"):
        pdf_copy.redact_pdf(host.guard, path, path.name)


def test_cover_title_and_footer_remain_separate(host):
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont

    output = io.BytesIO()
    pdfmetrics.registerFont(UnicodeCIDFont("HYSMyeongJo-Medium"))
    c = Canvas(output, pagesize=(480, 650))
    c.setFont("HYSMyeongJo-Medium", 23)
    c.drawString(40, 480, "예시 문서 안내")
    c.drawString(40, 60, "주식회사 가상상호")
    c.save()
    result = submit(host, output.getvalue())
    assert result["ok"] and "문서 안내" in result["preview"] and "가상상호" not in result["preview"]
    assert result["counts"] == {"법인명": 1}


@pytest.mark.parametrize("ocr_phone", ["010-/654-3210", "O10-7654-3210", "010-7654-32I0"])
def test_ocr_mobile_with_one_bad_digit_is_still_covered(host, monkeypatch, ocr_phone):
    monkeypatch.setattr(ocr, "recognize_words", lambda *a, **kw: [[(ocr_phone, (25, 30, 110, 65))]])
    result = submit(host, make_pdf("Office", image=True))
    assert result["ok"] and result["counts"] == {"전화": 1}
    assert not pdf_copy._spans(host.guard, ocr_phone, {}, set(), True)
    assert not pdf_copy._spans(host.guard, "2030-08-15", {}, set(), True, from_image=True)
    with pdf.PdfDocument(base64.b64decode(result["data"])) as doc, closing(doc[0]) as p:
        with closing(p.render(scale=3)) as bitmap:
            assert bitmap.to_pil().convert("RGB").getpixel((745, 220)) == (0, 0, 0)
