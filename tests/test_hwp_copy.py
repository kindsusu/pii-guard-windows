"""HWP 5 attachment tests use a generated document and an independent WASM reader."""
from pathlib import Path
import subprocess
import base64
from collections import Counter
from io import BytesIO
import re
from types import SimpleNamespace
import sys
from time import monotonic
from xml.etree import ElementTree
from zipfile import ZipFile

import pytest
from PIL import Image

from pii_guard import build_analyzer, documents, ocr
from pii_guard.hooks import Blocked, Guard
from pii_guard.hwp_copy import _read, mask_hwp

_NODE_ROOT = Path(__file__).resolve().parents[1] / "tools/kordoc"
_INIT = """
import {readFileSync} from "node:fs";
import {deflateRawSync, crc32} from "node:zlib";
import init, {HwpDocument} from "@rhwp/core";
import cfb from "cfb";
await init({module_or_path:readFileSync("node_modules/@rhwp/core/rhwp_bg.wasm")});
"""
_CREATE = """
const d = HwpDocument.createEmpty();
d.insertText(0,0,0, process.env.SYNTHETIC_TEXT || "예시 문서 안내 연락처 010-2345-6789");
const t = JSON.parse(d.createTable(0,0,0,2,2));
d.insertTextInCell(0,t.paraIdx,t.controlIdx,0,0,0,"성명");
d.insertTextInCell(0,t.paraIdx,t.controlIdx,1,0,0,"항목");
d.insertTextInCell(0,t.paraIdx,t.controlIdx,2,0,0,"김가상");
d.insertTextInCell(0,t.paraIdx,t.controlIdx,3,0,0,"사용 기준");
if (process.env.SYNTHETIC_IMAGE) {
    const image = Buffer.from(process.env.SYNTHETIC_IMAGE, "base64");
    d.insertPicture(0,t.paraIdx,0,"",image,3000,4000,120,80,"png","",null,null);
}
const ole = cfb.read(Buffer.from(d.exportHwp()));
const header = cfb.find(ole,"FileHeader");
header.content[35] = 5;
cfb.utils.cfb_add(ole, "PrvImage", Buffer.from("test-preview-unused"));
cfb.utils.cfb_add(ole, "\u0005HwpSummaryInformation", Buffer.from("synthetic private author"));
const mode = process.argv[1];
if (mode === "compressed") {
    header.content[36] = 1;
    for (const name of ["DocInfo", "Section0"]) {
        const part = cfb.find(ole,name);
        const data = Buffer.from(part.content);
        const tail = Buffer.alloc(8);
        tail.writeUInt32LE(crc32(data),0);
        tail.writeUInt32LE(data.length,4);
        part.content = Buffer.concat([deflateRawSync(data),tail]);
        part.size = part.content.length;
    }
}
if (mode === "unsupported") cfb.utils.cfb_add(ole, "Scripts/DefaultJScript", Buffer.from("test-script"));
if (mode === "locked") header.content[36] = 2;
process.stdout.write(cfb.write(ole,{type:"buffer"}));
"""
_REOPEN = """
const loaded = new HwpDocument(new Uint8Array(readFileSync(0)));
const info = JSON.parse(loaded.getDocumentInfo());
const svg = loaded.renderPageSvg(0);
if (!svg.includes("<svg")) throw new Error("HWP cannot render");
process.stdout.write(svg);
"""


def _node(script, mode="", *, raw=None, extra_env=None):
    import os

    return subprocess.run(
        ["node", "--input-type=module", "-e", _INIT + script, mode], input=raw, cwd=_NODE_ROOT,
        env={**os.environ, **(extra_env or {})}, capture_output=True, check=True, timeout=20,
    ).stdout


@pytest.fixture
def guard():
    return Guard(build_analyzer(confidential_terms=["SYNTHETIC-HWP-SECRET"]),
                 {"strict_protection": True, "rosters": []})


@pytest.mark.parametrize("mode", ["plain", "compressed"])
def test_hwp_copy_preserves_rendered_tables_and_erases_private_streams(guard, mode):
    original = _node(_CREATE, mode)
    first_svg = _node(_REOPEN, raw=original).decode()
    first_text = "".join(ElementTree.fromstring(first_svg).itertext())
    assert "김가상" in "".join(first_text.split()) and "2345-6789" in "".join(first_text.split())
    masked, preview, counts, review = mask_hwp(original, guard, monotonic()+45)
    assert masked.startswith(original[:8]) and masked != original
    assert not review and counts == {"전화": 1, "이름": 1}
    assert "예시 문서 안내" in preview and "사용 기준" in preview
    streams = _read(masked, monotonic()+10)
    assert not {"PrvImage", "PrvText", "\x05HwpSummaryInformation"}.intersection(streams)
    last_svg = _node(_REOPEN, raw=masked).decode()
    last_text = "".join("".join(ElementTree.fromstring(last_svg).itertext()).split())
    assert "2345-6789" not in last_text and "김가상" not in last_text
    assert "예시문서" in last_text and "사용기준" in last_text
    assert last_svg.count("<rect") == first_svg.count("<rect")
    assert b"synthetic private author" not in masked
    assert re.search(r"(?<![A-Z])P[A-Z]+(?![A-Z])", last_text)


def test_hwp_reuses_aliases_without_changing_text_record_lengths(guard):
    phones = ("010-2345-6789", "010-5555-6789")
    plates = ("12가3456", "34나5678")
    text = " / ".join(f"연락처 {phones[i]}, 차량번호 {plates[i]}" for i in (0, 1, 0))
    original = _node(_CREATE, extra_env={"SYNTHETIC_TEXT": text})
    masked, preview, counts, review = mask_hwp(original, guard, monotonic()+45)
    assert not review and counts == {"전화": 3, "차량번호": 3, "이름": 1}
    before = _read(original, monotonic()+10)["BodyText/Section0"]
    after = _read(masked, monotonic()+10)["BodyText/Section0"]
    assert len(before) == len(after)
    svg = _node(_REOPEN, raw=masked).decode()
    rendered = "".join("".join(ElementTree.fromstring(svg).itertext()).split())
    for value in (*phones, *plates):
        assert value not in preview and value not in rendered
        assert value.encode("utf-16-le") not in after
    for kind in ("T", "V"):
        labels = re.findall(rf"(?<![A-Z]){kind}[A-Z]+(?=\*)", rendered)
        assert len(labels) == 3 and labels[0] == labels[2] != labels[1], rendered


@pytest.mark.parametrize("mode", ["unsupported", "locked"])
def test_hwp_refuses_uninspectable_streams(guard, mode):
    with pytest.raises(Blocked):
        mask_hwp(_node(_CREATE, mode), guard, monotonic()+45)


def test_hwp_refuses_confidential_content(guard):
    confidential = _node(_CREATE, extra_env={"SYNTHETIC_TEXT": "SYNTHETIC-HWP-SECRET"})
    with pytest.raises(Blocked, match="기밀"):
        mask_hwp(confidential, guard, monotonic()+45)

def test_hwp_rebuilds_image_through_local_masker(guard, monkeypatch):
    native_image, edited_image = BytesIO(), BytesIO()
    Image.new("RGB", (120, 80), "red").save(native_image, "PNG")
    Image.new("RGB", (120, 80), "green").save(edited_image, "PNG")

    def replace_image(data, suffix, current_guard, counts, deadline):
        assert suffix == ".png" and current_guard is guard and monotonic() < deadline
        assert Image.open(BytesIO(data)).getpixel((5, 5)) == (255, 0, 0)
        assert isinstance(counts, Counter)
        counts["전화"] += 1
        return edited_image.getvalue()

    monkeypatch.setitem(sys.modules, "pii_guard.office_copy", SimpleNamespace(mask_image=replace_image))
    original = _node(_CREATE, extra_env={"SYNTHETIC_IMAGE": base64.b64encode(native_image.getvalue()).decode("ascii")})
    data, preview, counts, review = mask_hwp(original, guard, monotonic()+45)
    assert review and counts == {"전화": 2, "이름": 1}
    streams = _read(data, monotonic()+15)
    assert streams["BinData/BIN0001.png"] == edited_image.getvalue()
    assert "예시 문서" in preview and b"<image" in _node(_REOPEN, raw=data)


def test_hwpx_with_drawing_alpha_flag_keeps_picture_but_not_sensitive_pixels(guard, tmp_path, monkeypatch):
    from pii_guard.office_copy import redact_office

    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "protected"))
    source = tmp_path / "original.hwpx"
    draft = tmp_path / "fixture.md"
    draft.write_text("한글 그림 안내", encoding="utf-8")
    documents.markdown_to_hwpx(draft, source)
    png = BytesIO()
    Image.new("RGB", (120, 80), "white").save(png, "PNG")
    code = """
const d = new HwpDocument(new Uint8Array(readFileSync(process.argv[1])));
const image = Buffer.from(process.env.SYNTHETIC_IMAGE, "base64");
d.insertPicture(0,0,0,"",image,3000,4000,120,80,"png","",null,null);
process.stdout.write(Buffer.from(d.exportHwpx()));
"""
    source.write_bytes(_node(code, str(source), extra_env={"SYNTHETIC_IMAGE": base64.b64encode(png.getvalue()).decode()}))
    monkeypatch.setattr(ocr, "recognize_words", lambda *a, **kw: [[("010-2345-6789", (5, 10, 80, 30))]])
    result = redact_office(guard, source, source.name)
    assert result.ocr and result.counts["전화"] == 1
    with ZipFile(BytesIO(result.data)) as z:
        assert z.read("META-INF/rhwp-byte-alpha") == b"1"
        with Image.open(BytesIO(z.read("BinData/image1.png"))) as img:
            assert img.size == (120, 80) and img.getpixel((46, 18)) == (0, 0, 0)
            assert img.getpixel((110, 60)) == (255, 255, 255)
    copy = tmp_path / "checked.hwpx"
    copy.write_bytes(result.data)
    assert "한글 그림 안내" in documents.to_markdown(copy)
