"""Exercise the installed browser extension against synthetic, offline AI pages.

Run on a disposable Windows runner with the bundle installed and Playwright's
full Chromium installed. The browser uses a new profile and every page request
is fulfilled or aborted locally. CDP reads the closed shadow root so assertions
and trusted mouse clicks can exercise the same controls as a user.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import re
import subprocess
import sys
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile


MASKED_PHONE = re.compile(r"\[전화_[A-Z]{12}_[0-9]{4,}\]")
FAKE_PHONE = "010-1234-5678"
FAKE_FILE_PHONE = "010-2345-6789"
UPLOAD_PATH = "/api/upload"
RAW_UPLOAD_PATH = "/api/upload/binary"


@dataclass(frozen=True)
class Site:
    name: str
    origin: str
    editor_markup: str
    message_path: str
    format: str

    def page(self, *, guest=False):
        account_control = {
            "ChatGPT": '<button id="fixture-account" type="button" aria-haspopup="menu" aria-label="프로필 메뉴 열기">Account</button>',
            "Claude": '<button id="fixture-account" type="button" data-testid="user-menu-trigger">Account</button>',
            "Gemini": '<a id="fixture-account" href="https://accounts.google.com/SignOutOptions">Account</a>',
        }[self.name]
        identity = ('<form id="fixture-auth" action="/auth/login" method="post">'
                    '<input name="email" type="email" autocomplete="username">'
                    '<input name="password" type="password" autocomplete="current-password">'
                    '<input name="next" type="hidden">'
                    '<button type="submit">Sign in</button></form>' if guest else account_control)
        settings = json.dumps([self.message_path, UPLOAD_PATH, self.format])
        return f"""<!doctype html>
<meta charset="utf-8">
<title>PII Guard synthetic integration fixture</title>
<h1>PII Guard synthetic integration fixture</h1>
{identity}
<form>
  {self.editor_markup}
  <button type="button" id="send" data-testid="send-button" aria-label="Send message">Send message</button>
</form>
<label>Attachment <input type="file" id="attachment"></label>
<output id="prompt-count">0</output>
<output id="file-count">0</output>
<script>
const [messagePath, uploadPath, messageFormat] = {settings};
const editor = document.querySelector('[contenteditable="true"]');
document.querySelector("#send").addEventListener("click", async () => {{
  const text = editor.innerText;
  const counter = document.querySelector("#prompt-count");
  counter.value = Number(counter.value) + 1;
  const body = messageFormat === "form"
    ? new URLSearchParams({{"f.req": JSON.stringify([[[text]]])}})
    : JSON.stringify({{ messages: [{{ content: {{ parts: [text] }} }}] }});
  await fetch(messagePath, {{ method: "POST", body }});
}});
document.querySelector("#attachment").addEventListener("change", async (event) => {{
  const counter = document.querySelector("#file-count");
  counter.value = Number(counter.value) + 1;
  const body = new FormData();
  // Record the exact File objects given to fetch. Chromium's network
  // inspection may omit the Blob bytes from multipart postData.
  window.fixtureFiles = [];
  for (const file of event.target.files) {{
    body.append("upload", file);
    let payload;
    if (!file.type.startsWith("text/")) {{
      payload = await new Promise((resolve, reject) => {{
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result.split(",", 2)[1]);
        reader.onerror = reject;
        reader.readAsDataURL(file);
      }});
    }} else {{
      payload = await file.text();
    }}
    window.fixtureFiles.push([file.name, payload, file.type]);
  }}
  await fetch(uploadPath, {{ method: "POST", body }});
}});
</script>
"""


SITES = (
    Site("Claude", "https://claude.ai", '<div id="composer" contenteditable="true"></div>',
         "/api/organizations/synthetic/chat_conversations/fixture/completion", "json"),
    Site("ChatGPT", "https://chatgpt.com",
         '<textarea hidden></textarea><div id="prompt-textarea" contenteditable="true"></div>',
         "/backend-api/conversation", "json"),
    Site("Gemini", "https://gemini.google.com",
         '<rich-textarea><div class="ql-editor" contenteditable="true"></div></rich-textarea>',
         "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate", "form"),
)
SITE_BY_ORIGIN = {site.origin: site for site in SITES}


class Receiver:
    """The only network handler. Record the bytes that reach each synthetic endpoint."""

    def __init__(self):
        self.requests = []

    def route(self, route):
        request = route.request
        url = urlsplit(request.url)
        site = SITE_BY_ORIGIN.get(f"{url.scheme}://{url.netloc}")
        if site is None:
            route.abort()
        elif request.method == "GET" and url.path in ("/fixture", "/auth/login"):
            route.fulfill(status=200, content_type="text/html; charset=utf-8",
                          body=site.page(guest=url.path == "/auth/login"))
        elif request.method == "POST" and url.path in ("/auth/login", "/api/auth/logout"):
            self.requests.append((site, url.path, "", request.post_data_buffer))
            route.fulfill(status=200, content_type="application/json", body='{"ok":true}')
        elif ((request.method == "POST" and url.path in (site.message_path, UPLOAD_PATH))
              or (request.method == "PUT" and url.path == RAW_UPLOAD_PATH)):
            data = request.post_data_buffer if url.path != UPLOAD_PATH else None
            self.requests.append((site, url.path, request.headers.get("content-type", ""), data))
            route.fulfill(status=200, content_type="application/json", body='{"ok":true}')
        else:
            route.abort()

    def single(self, site, path):
        assert len(self.requests) == 1, f"{site.name} expected exactly one request after review"
        actual_site, actual_path, content_type, data = self.requests.pop()
        assert (site, path) == (actual_site, actual_path), f"{site.name} sent an unexpected endpoint"
        return content_type, data


def find(node, predicate):
    if predicate(node):
        return node
    for child in (*node.get("children", ()), *node.get("shadowRoots", ())):
        result = find(child, predicate)
        if result is not None:
            return result
    return None


def attrs(node):
    pairs = iter(node.get("attributes", ()))
    return dict(zip(pairs, pairs))


def content(node):
    return node.get("nodeValue", "") + "".join(content(child) for child in node.get("children", ()))


class ReviewPanel:
    def __init__(self, context, page):
        self.page = page
        self.cdp = context.new_cdp_session(page)

    def node(self, selector):
        document = self.cdp.send("DOM.getDocument", {"depth": -1, "pierce": True})["root"]
        host = find(document, lambda node: node.get("localName") == "pii-guard-ui")
        if host is not None:
            return find(host, selector)
        return None

    def state(self):
        node = self.node(lambda item: "state" in attrs(item).get("class", "").split())
        return content(node) if node else ""

    def dialog(self):
        return self.node(lambda item: item.get("localName") == "dialog" and "open" in attrs(item))

    def wait_for(self, probe, description, *, timeout=20_000):
        deadline = time.monotonic() + timeout / 1000
        while time.monotonic() < deadline:
            if result := probe():
                return result
            self.page.wait_for_timeout(100)
        notes = self.node(lambda item: "notes" in attrs(item).get("class", "").split())
        detail = content(notes).strip() if notes else ""
        diagnosis = self.node(lambda item: "diagnosis" in attrs(item).get("class", "").split())
        result = content(diagnosis) if diagnosis else ""
        raise AssertionError(f"{description} timed out. Extension status: {self.state()!r}. {detail} {result}")

    def review(self, title, phone):
        dialog = self.wait_for(self.dialog, f"{title} dialog")
        title_node = find(dialog, lambda item: attrs(item).get("id") == "review-title")
        assert title_node and content(title_node) == title
        preview = find(dialog, lambda item: attrs(item).get("class") == "preview")
        shown = content(preview) if preview else ""
        assert MASKED_PHONE.search(shown), f"{title} preview contains no phone token"
        assert phone not in shown, f"{title} preview contains the original number"

    def click_node(self, node):
        quad = self.cdp.send("DOM.getBoxModel", {"backendNodeId": node["backendNodeId"]})["model"]["content"]
        self.page.mouse.click(sum(quad[::2]) / 4, sum(quad[1::2]) / 4)

    def diagnose(self, site):
        button = self.wait_for(
            lambda: self.node(lambda item: "diagnose" in attrs(item).get("class", "").split()),
            f"{site.name} diagnostic button",
        )
        self.click_node(button)
        self.wait_for(
            lambda: self.node(
                lambda item: "diagnosis" in attrs(item).get("class", "").split()
                and "점검 통과" in content(item)
            ),
            f"{site.name} synthetic integration diagnostic",
        )

    def click(self, action):
        dialog = self.dialog()
        assert dialog, "Review dialog closed before user action"
        button = find(dialog, lambda item: attrs(item).get("class") == action)
        assert button, f"Missing review control {action}"
        self.click_node(button)
        self.wait_for(lambda: self.dialog() is None, f"{action} dialog closing")


def verify_background_blocks(page, panel, receiver, site):
    # Simulate background requests without opening a real account or sending data.
    counts = page.evaluate("""async path => {
      history.pushState({}, "", "/fixture?screen=settings");
      let blocked = 0;
      for (let n = 0; n < 12; n++) {
        try { await fetch(path, {method:"POST", body:new Uint8Array([0, 1])}); }
        catch { blocked++; }
      }
      const ac = new AbortController();
      ac.abort();
      let cancelled = false;
      try { await fetch(path, {method:"POST", body:new Uint8Array([1]), signal:ac.signal}); }
      catch (error) { cancelled = error.name === "AbortError"; }
      return [blocked, cancelled];
    }""", site.message_path)
    assert counts == [12, True] and not receiver.requests

    def text_of(cls):
        node = panel.node(lambda item: cls in attrs(item).get("class", "").split())
        return content(node) if node else ""

    panel.wait_for(lambda: "12건" in text_of("request-status"), "single background block counter")
    assert "검사할 수 없는 요청" in text_of("request-status") and not text_of("notes")
    page.evaluate('history.pushState({}, "", "/fixture?screen=payment")')
    panel.wait_for(lambda: not text_of("request-status"), "reset after navigation")
    assert not receiver.requests
    print("Verified 12 blocked background requests, no toast stack, abort and navigation reset.", flush=True)


def verify_prompts(context, page, receiver, site):
    page.goto(f"{site.origin}/fixture")
    panel = ReviewPanel(context, page)
    panel.wait_for(lambda: "pii-guard 연결됨" in panel.state(), f"{site.name} connection")
    if site.name == "ChatGPT":
        verify_background_blocks(page, panel, receiver, site)
    editor = page.locator("[contenteditable=true]")
    editor.fill(f"연락처 {FAKE_PHONE}")
    page.get_by_role("button", name="Send message").click()
    panel.review("전송 전 가명 내용 확인", FAKE_PHONE)
    assert not receiver.requests and page.locator("#prompt-count").inner_text() == "0"
    panel.click("cancel")
    assert not receiver.requests and page.locator("#prompt-count").inner_text() == "0"
    assert FAKE_PHONE in editor.inner_text(), f"{site.name} changed the draft on cancellation"

    editor.press("Enter")
    panel.review("전송 전 가명 내용 확인", FAKE_PHONE)
    assert not receiver.requests
    panel.click("approve")
    panel.wait_for(lambda: receiver.requests, f"{site.name} masked request")
    _, data = receiver.single(site, site.message_path)
    if site.format == "form":
        text = json.loads(parse_qs(data.decode("utf-8"))["f.req"][0])[0][0][0]
    else:
        text = json.loads(data)["messages"][0]["content"]["parts"][0]
    assert MASKED_PHONE.search(text) and FAKE_PHONE not in text, f"{site.name} request was not masked"
    assert page.locator("#prompt-count").inner_text() == "1"
    panel.diagnose(site)
    verify_reply(page, panel, site, text)
    assert not receiver.requests
    return panel


def verify_reply(page, panel, site, masked):
    # Check a synthetic assistant response without sending a second message.
    page.evaluate("""([site, text]) => {
        const reply = document.createElement(site === "Gemini" ? "model-response" : "div");
        if (site === "ChatGPT") reply.setAttribute("data-message-author-role", "assistant");
        if (site === "Claude") reply.className = "font-claude-response";
        reply.id = "assistant-fixture";
        reply.textContent = text;
        document.body.appendChild(reply);
    }""", [site.name, f"연락처 {FAKE_PHONE} https://example.invalid/"])

    def status():
        node = panel.node(lambda n: "reply" in attrs(n).get("class", "").split())
        return content(node) if node else ""

    panel.wait_for(lambda: "보호할 항목" in status() and "링크" in status(), "auto reply warning")
    assert FAKE_PHONE not in status()
    page.evaluate("""text => {
        const el = document.getElementById("assistant-fixture");
        el.textContent = text;
    }""", masked)
    panel.wait_for(lambda: "검출된 보호 항목 없음" in status(), "safe reply inspection")
    page.evaluate("""() => {
        const el = document.getElementById("assistant-fixture");
        const range = document.createRange();
        range.selectNodeContents(el);
        getSelection().removeAllRanges();
        getSelection().addRange(range);
    }""")
    panel.click_node(panel.node(lambda n: attrs(n).get("class") == "view"))
    dialog = panel.wait_for(panel.dialog, "reply restoration")
    assert FAKE_PHONE in content(dialog)
    assert FAKE_PHONE not in page.locator("#assistant-fixture").inner_text()
    panel.click("cancel")
    print(f"Verified {site.name} reply warning, approved token view and unchanged page.", flush=True)


def verify_attachment(page, receiver, site, panel):
    page.locator("#attachment").set_input_files({
        "name": "전화번호.txt",
        "mimeType": "text/plain",
        "buffer": f"연락처 {FAKE_FILE_PHONE}\n".encode("utf-8"),
    })
    panel.review("첨부할 가명 사본 확인", FAKE_FILE_PHONE)
    assert not receiver.requests and page.locator("#file-count").inner_text() == "0"
    assert page.locator("#attachment").evaluate("(input) => input.files.length") == 0

    panel.click("approve")
    panel.wait_for(lambda: receiver.requests, f"{site.name} masked attachment")
    content_type, _ = receiver.single(site, UPLOAD_PATH)
    assert content_type.startswith("multipart/form-data;")
    files = page.evaluate("window.fixtureFiles")
    assert len(files) == 1 and files[0][0].endswith(".masked.txt")
    text = files[0][1]
    assert MASKED_PHONE.search(text) and FAKE_FILE_PHONE not in text, "Attachment was not masked"
    assert page.locator("#file-count").inner_text() == "1"
    # The same name and size with different content must not reach our receiver.
    assert page.evaluate("""async () => {
      const [[name, text]] = window.fixtureFiles;
      const body = new FormData();
      body.append("upload", new File([text.replace("전화", "번호")], name, {type:"text/plain"}));
      try { await fetch("/api/upload", {method: "POST", body}); return false; }
      catch { return true; }
    }""")
    assert not receiver.requests
    print("Verified altered attachment rejected after user approval.", flush=True)


def pdf_fixture():
    from PIL import Image
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen.canvas import Canvas

    buffer = io.BytesIO()
    pdf = Canvas(buffer, pagesize=(360, 240))
    pdf.setAuthor(FAKE_FILE_PHONE)
    pdf.setFont("Helvetica", 18)
    pdf.drawString(48, 170, FAKE_FILE_PHONE)
    pdf.rect(25, 32, 150, 55)
    pdf.line(25, 61, 175, 61)
    pdf.line(96, 32, 96, 87)
    pdf.drawImage(ImageReader(Image.new("RGB", (16, 16), (40, 145, 220))), 220, 36, 85, 55)
    pdf.showPage()
    pdf.setPageSize((240, 360))
    pdf.drawString(28, 312, "Sample document")
    pdf.save()
    return buffer.getvalue()


def verify_pdf_contents(original, masked):
    import pypdfium2 as pdfium

    assert masked.startswith(b"%PDF-") and original != masked
    with pdfium.PdfDocument(original) as source, pdfium.PdfDocument(masked) as result:
        assert len(source) == len(result) == 2
        assert result.get_page_size(0) == source.get_page_size(0) == (360, 240)
        assert result.get_page_size(1) == source.get_page_size(1) == (240, 360)
        assert result.get_metadata_value("Author") != FAKE_FILE_PHONE
        with closing(source[0]) as source_page, closing(result[0]) as result_page:
            with closing(result_page.get_textpage()) as text:
                assert FAKE_FILE_PHONE not in text.get_text_range()
            with closing(source_page.render()) as original_bitmap, closing(result_page.render()) as masked_bitmap:
                before = original_bitmap.to_pil().convert("RGB")
                after = masked_bitmap.to_pil().convert("RGB")
                # RGB samples through table rules, white space and the embedded image.
                for point in ((60, 179), (96, 165), (44, 192), (262, 173)):
                    assert max(abs(a - b) for a, b in zip(before.getpixel(point), after.getpixel(point))) < 45
                box = (48, 52, 169, 70)

                def dark_fraction(image):
                    values = image.crop(box).convert("L").histogram()
                    return sum(values[:64]) / sum(values)

                assert dark_fraction(after) > dark_fraction(before) + 0.30


def verify_approved_upload(page, receiver, site, original, masked, mime):
    # The raw body route lets Playwright verify the network bytes even where
    # Chromium omits multipart file bytes from its network inspection API.
    assert page.evaluate("""async original => {
      const [name, encoded, mime] = window.fixtureFiles[0];
      const toBytes = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
      const approved = toBytes(encoded);
      const altered = approved.slice();
      altered[altered.length - 1] ^= 1;
      const put = async bytes => {
        try {
          return (await fetch("/api/upload/binary",
            {method: "PUT", body: new File([bytes], name, {type: mime})})).ok;
        } catch {
          return false;
        }
      };
      return !(await put(toBytes(original))) && !(await put(altered)) && await put(approved);
    }""", base64.b64encode(original).decode("ascii"))
    content_type, data = receiver.single(site, RAW_UPLOAD_PATH)
    assert content_type == mime and data == masked


def verify_pdf_attachment(page, receiver, site, panel):
    original = pdf_fixture()
    previous_selections = int(page.locator("#file-count").inner_text())
    selected = {
        "name": "original.pdf",
        "mimeType": "application/pdf",
        "buffer": original,
    }
    preview = b""
    for action in ("cancel", "approve"):
        page.locator("#attachment").set_input_files(selected)
        dialog = panel.wait_for(panel.dialog, "installed PDF image review", timeout=90_000)
        assert not receiver.requests and int(page.locator("#file-count").inner_text()) == previous_selections
        if action == "approve":
            save = find(dialog, lambda node: node.get("localName") == "button"
                        and content(node) == "마스킹된 PDF 저장")
            assert save, "PDF review has no local download"
            with page.expect_download() as download:
                panel.click_node(save)
            preview = download.value.path().read_bytes()
            assert panel.dialog() and not receiver.requests
        panel.click(action)
        if action == "cancel":
            assert not receiver.requests and int(page.locator("#file-count").inner_text()) == previous_selections
    panel.wait_for(lambda: receiver.requests, "approved PDF attachment")
    content_type, _ = receiver.single(site, UPLOAD_PATH)
    assert content_type.startswith("multipart/form-data;")
    (name, data, mime), = page.evaluate("window.fixtureFiles")
    assert name == "문서-1.masked.pdf" and mime == "application/pdf"
    assert int(page.locator("#file-count").inner_text()) == previous_selections + 1
    masked = base64.b64decode(data, validate=True)
    assert preview == masked
    verify_pdf_contents(original, masked)

    verify_approved_upload(page, receiver, site, original, masked, mime)
    print("Verified installed PDF preserves table, image and page geometry, removes PII, and rejects other bytes.",
          flush=True)



def image_fixture(*, has_phone):
    from PIL import Image, ImageDraw, ImageFont, PngImagePlugin

    image = Image.new("RGB", (840, 218), "#f6f7fb")
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 839, 34), fill="#dbe9ff")
    draw.text((16, 8), "Sample Desktop", font=ImageFont.load_default(18), fill="black")
    draw.text((24, 57), r"C:\Sample\Programs\Sample Tool 5.1.lnk",
              font=ImageFont.load_default(19), fill="black")
    draw.text((24, 94), "Windows cannot find the specified file.",
              font=ImageFont.load_default(19), fill="black")
    phone_box = None
    if has_phone:
        draw.text((24, 151), "Phone:", font=ImageFont.load_default(23), fill="black")
        phone_font = ImageFont.load_default(31)
        origin = (148, 143)
        draw.text(origin, FAKE_FILE_PHONE, font=phone_font, fill="black")
        phone_box = draw.textbbox(origin, FAKE_FILE_PHONE, font=phone_font)
    # Check that the pixels can be preserved while ancillary data is discarded.
    metadata = PngImagePlugin.PngInfo()
    metadata.add_text("Comment", "Synthetic image fixture metadata")
    out = io.BytesIO()
    image.save(out, format="PNG", pnginfo=metadata)
    return out.getvalue(), phone_box


def check_image_pixels(baseline, result, phone_box):
    from PIL import Image, ImageChops

    with Image.open(io.BytesIO(baseline)) as before, Image.open(io.BytesIO(result)) as after:
        assert after.format == "PNG" and before.size == after.size
        assert "Comment" not in after.info
        rgb = after.convert("RGB")
        original = before.convert("RGB")
        changed = ImageChops.difference(original, rgb).getbbox()
        if phone_box is None:
            assert changed is None, "Error dialog without PII changed during masking"
            return
        assert changed is not None, "Image with a phone number was not masked"
        l, t, r, b = phone_box
        # OCR boxes can include some padding, but should stay near the number.
        assert l - 14 <= changed[0] < changed[2] <= r + 14
        assert t - 14 <= changed[1] < changed[3] <= b + 14
        # The prior number's ink and antialiasing should be under opaque black pixels.
        source_ink = original.crop(phone_box).convert("L").tobytes()
        result_ink = rgb.crop(phone_box).convert("L").tobytes()
        assert all(new == 0 for old, new in zip(source_ink, result_ink, strict=True) if old < 225)


def rendered_image_preview(panel, node):
    remote = panel.cdp.send("DOM.resolveNode", {"backendNodeId": node["backendNodeId"]})["object"]
    object_id = remote["objectId"]
    try:
        value = panel.cdp.send("Runtime.callFunctionOn", {
            "objectId": object_id,
            "functionDeclaration": """function () {
              return this.hidden ? null : this.toDataURL("image/png");
            }""",
            "returnByValue": True,
        })
        assert "exceptionDetails" not in value, "Cannot read rendered image preview pixels"
        return value["result"].get("value")
    finally:
        panel.cdp.send("Runtime.releaseObject", {"objectId": object_id})


def verify_image_attachment(page, receiver, site, panel):
    from PIL import Image, ImageChops

    selections = int(page.locator("#file-count").inner_text())
    for has_phone in (False, True):
        original, phone_box = image_fixture(has_phone=has_phone)
        page.locator("#attachment").set_input_files({
            "name": "original.png", "mimeType": "image/png", "buffer": original,
        })
        dialog = panel.wait_for(panel.dialog, "installed image review", timeout=40_000)
        assert not receiver.requests and int(page.locator("#file-count").inner_text()) == selections
        assert page.locator("#attachment").evaluate("(input) => input.files.length") == 0

        def rendered():
            opened = panel.dialog()
            canvas = find(opened, lambda node: node.get("localName") == "canvas"
                          and "hidden" not in attrs(node)) if opened else None
            return rendered_image_preview(panel, canvas) if canvas else None

        raster = panel.wait_for(rendered, "decoded image preview")
        assert raster.startswith("data:image/png;base64,")
        preview = base64.b64decode(raster.split(",", 1)[1], validate=True)
        check_image_pixels(original, preview, phone_box)
        if not has_phone:
            assert "자동 탐지된 항목 없음" in content(dialog)
            zoom = find(panel.dialog(), lambda node: node.get("localName") == "button"
                        and content(node) == "원본 크기")
            assert zoom and attrs(zoom).get("aria-pressed") == "false"
            panel.click_node(zoom)
            panel.wait_for(lambda: panel.node(lambda node: node.get("localName") == "canvas"
                           and "actual-size" in attrs(node).get("class", "").split()), "actual-size image")
            fit = find(panel.dialog(), lambda node: node.get("localName") == "button"
                       and content(node) == "창 너비에 맞춤")
            assert fit and attrs(fit).get("aria-pressed") == "true"
            panel.click_node(fit)
            panel.click("cancel")
            assert not receiver.requests and int(page.locator("#file-count").inner_text()) == selections
            continue

        panel.click("approve")
        panel.wait_for(lambda: receiver.requests, "approved PNG attachment")
        content_type, _ = receiver.single(site, UPLOAD_PATH)
        assert content_type.startswith("multipart/form-data;")
        assert int(page.locator("#file-count").inner_text()) == selections + 1
        (name, data, mime), = page.evaluate("window.fixtureFiles")
        assert name == "이미지-1.masked.png" and mime == "image/png"
        masked = base64.b64decode(data, validate=True)
        check_image_pixels(original, masked, phone_box)
        with Image.open(io.BytesIO(preview)) as shown, Image.open(io.BytesIO(masked)) as sent:
            assert ImageChops.difference(shown.convert("RGB"), sent.convert("RGB")).getbbox() is None
        verify_approved_upload(page, receiver, site, original, masked, mime)

    print("Verified installed image review, unchanged error dialog, local phone masking and approved bytes.",
          flush=True)


def office_fixtures():
    """Generate editable documents with a split phone, styled table, or slide geometry."""
    from docx import Document
    from openpyxl import Workbook
    from openpyxl.styles import Font
    from pptx import Presentation
    from pptx.util import Inches

    doc = Document()
    paragraph = doc.add_paragraph("Contact ")
    paragraph.add_run(FAKE_FILE_PHONE[:8]).bold = True
    paragraph.add_run(FAKE_FILE_PHONE[8:]).italic = True
    doc.add_table(1, 2, style="Table Grid").cell(0, 0).text = "Office fixture"
    sheet_file = Workbook()
    sheet = sheet_file.active
    sheet.title = "Examples"
    sheet.append(["연락처", "Office fixture", "Formula"])
    sheet.append([FAKE_FILE_PHONE, 18, "=1+2"])
    sheet["A2"].font = Font(bold=True)
    slides = Presentation()
    slide = slides.slides.add_slide(slides.slide_layouts[6])
    shape = slide.shapes.add_textbox(Inches(1), Inches(2), Inches(3), Inches(1))
    shape.text = f"Office fixture {FAKE_FILE_PHONE}"
    table = slide.shapes.add_table(2, 2, Inches(1), Inches(4), Inches(3), Inches(1)).table
    table.cell(0, 0).text, table.cell(0, 1).text = "Section", "Status"
    table.cell(1, 0).text, table.cell(1, 1).text = "Example", "Ready"

    result = {}
    for ext, part, package in (("docx", "word/document.xml", doc),
                               ("xlsx", "xl/worksheets/sheet1.xml", sheet_file),
                               ("pptx", "ppt/slides/slide1.xml", slides)):
        data = io.BytesIO()
        package.save(data)
        result[ext] = (part, data.getvalue())
    sheet_file.close()

    # Generate HWP 5 with the repository's test-only WASM tool.
    generate = """
import {readFileSync} from "node:fs";
import init, {HwpDocument} from "@rhwp/core";
import cfb from "cfb";
await init({module_or_path:readFileSync("node_modules/@rhwp/core/rhwp_bg.wasm")});
const d = HwpDocument.createEmpty();
d.insertText(0,0,0,"Office fixture 연락처 " + process.argv[1]);
const table = JSON.parse(d.createTable(0,0,0,1,2));
d.insertTextInCell(0,table.paraIdx,table.controlIdx,0,0,0,"Examples");
d.insertTextInCell(0,table.paraIdx,table.controlIdx,1,0,0,"Details");
const ole = cfb.read(Buffer.from(d.exportHwp()));
cfb.find(ole,"FileHeader").content[35] = 5;
process.stdout.write(cfb.write(ole,{type:"buffer"}));
"""
    kordoc = Path(__file__).resolve().with_name("kordoc")
    run = subprocess.run(["node", "--input-type=module", "-e", generate, FAKE_FILE_PHONE],
                         cwd=kordoc, capture_output=True, check=True, timeout=25)
    result["hwp"] = (None, run.stdout)

    from pii_guard.documents import markdown_to_hwpx

    with TemporaryDirectory(prefix="pii-guard-hwpx-fixture-") as directory:
        src = Path(directory) / "fixture.md"
        dst = src.with_suffix(".hwpx")
        src.write_text(f"Office fixture 연락처 {FAKE_FILE_PHONE}\n\n"
                       "| Examples | Details |\n| --- | --- |\n| Section | Detail |\n", encoding="utf-8")
        markdown_to_hwpx(src, dst)
        result["hwpx"] = ("Contents/section0.xml", dst.read_bytes())
    return result


def verify_office_copy(ext, part, data):
    if part:
        assert data.startswith(b"PK")
        with ZipFile(io.BytesIO(data)) as archive:
            assert archive.testzip() is None and part in archive.namelist()
            for entry in archive.namelist():
                body = archive.read(entry)
                assert FAKE_FILE_PHONE.encode() not in body
                assert FAKE_FILE_PHONE.encode("utf-16-le") not in body
    if ext == "docx":
        from docx import Document

        doc = Document(io.BytesIO(data))
        assert FAKE_FILE_PHONE not in doc.paragraphs[0].text
        assert doc.paragraphs[0].text.startswith("Contact")
        assert doc.paragraphs[0].runs[1].bold and doc.paragraphs[0].runs[2].italic
        assert doc.tables[0].cell(0, 0).text == "Office fixture"
        assert doc.tables[0].style.name == "Table Grid"
    elif ext == "xlsx":
        from openpyxl import load_workbook

        with closing(load_workbook(io.BytesIO(data))) as doc:
            sheet = doc["Examples"]
            assert sheet["A2"].value != FAKE_FILE_PHONE and sheet["A2"].font.bold
            assert sheet["B2"].value == 18 and sheet["C2"].value == "=1+2"
            assert sheet["A1"].value == "연락처"
    elif ext == "pptx":
        from pptx import Presentation
        from pptx.util import Inches

        slides = Presentation(io.BytesIO(data))
        assert len(slides.slides) == 1
        shape = slides.slides[0].shapes[0]
        assert shape.left == Inches(1) and shape.top == Inches(2) and shape.width == Inches(3)
        assert FAKE_FILE_PHONE not in shape.text and "Office fixture" in shape.text
        table = slides.slides[0].shapes[1]
        assert table.top == Inches(4) and table.has_table and table.table.cell(1, 1).text == "Ready"
    else:
        from pii_guard.documents import to_markdown

        if ext == "hwp":
            assert data.startswith(bytes.fromhex("d0cf11e0a1b11ae1"))
        with TemporaryDirectory(prefix="pii-guard-office-fixture-") as directory:
            document = Path(directory) / f"verified.{ext}"
            document.write_bytes(data)
            text = to_markdown(document)
        assert FAKE_FILE_PHONE not in text and "Office fixture" in text and "| Examples | Details |" in text


def verify_office_attachment(page, receiver, site, panel):
    from pii_guard.office_copy import OFFICE_MIME

    file_counter = page.locator("#file-count")
    for ext, (part, original) in office_fixtures().items():
        previous_count = int(file_counter.inner_text())
        mime = OFFICE_MIME["." + ext]
        page.locator("#attachment").set_input_files({
            "name": f"original.{ext}",
            "mimeType": mime,
            "buffer": original,
        })
        panel.wait_for(panel.dialog, f"installed {ext} attachment review", timeout=40_000)
        assert not receiver.requests and int(file_counter.inner_text()) == previous_count
        assert page.locator("#attachment").evaluate("(input) => input.files.length") == 0
        panel.click("approve")
        panel.wait_for(lambda: receiver.requests, f"approved {ext} attachment")
        content_type, _ = receiver.single(site, UPLOAD_PATH)
        assert content_type.startswith("multipart/form-data;")
        assert int(file_counter.inner_text()) == previous_count + 1
        (name, encoded, received_mime), = page.evaluate("window.fixtureFiles")
        assert name == f"문서-1.masked.{ext}" and received_mime == mime
        masked = base64.b64decode(encoded, validate=True)
        assert masked != original
        verify_office_copy(ext, part, masked)

        verify_approved_upload(page, receiver, site, original, masked, mime)
        print(f"Verified installed browser attachment, layout and approved bytes for {ext}", flush=True)

    # Session changes must revoke a previously approved copy even if the site
    # restores its account UI without replacing the current document.
    page.locator("#fixture-account").evaluate("element => element.remove()")
    page.wait_for_function('document.querySelector("pii-guard-ui").hidden')
    page.evaluate("""() => document.body.insertAdjacentHTML("afterbegin",
      '<button type="button" id="fixture-account" aria-haspopup="menu" aria-label="프로필 메뉴 열기">Account</button>')
    """)
    page.wait_for_function('!document.querySelector("pii-guard-ui").hidden')
    assert page.evaluate("""async url => {
      const [name, encoded, mime] = window.fixtureFiles[0];
      const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
      try {
        await fetch(url, {method: "PUT", body: new File([bytes], name, {type: mime})});
        return false;
      } catch {
        return true;
      }
    }""", RAW_UPLOAD_PATH)
    assert not receiver.requests
    print("Verified previously approved document cannot upload after logout and sign-in.", flush=True)


def verify_login_transition(context, page, receiver, site):
    """Exercise an auth screen and same-document login/logout before signed-in tests."""
    redirect = "%2F%3Futm_content%3D180000000000"
    entry = f"{site.origin}/auth/login?next={redirect}"
    page.goto(entry)
    assert page.url == entry
    assert page.locator("pii-guard-ui").count() == 0
    assert page.evaluate("""async () => {
        const form = document.querySelector("#fixture-auth");
        form.elements.email.value = "user@example.test";
        form.elements.password.value = "synthetic-password";
        form.elements.next.value = new URL(location.href).searchParams.get("next");
        return (await fetch(form.action, {method: form.method, body: new URLSearchParams(new FormData(form))})).ok;
    }""")
    _, body = receiver.single(site, "/auth/login")
    assert parse_qs(body.decode("ascii")) == {
        "email": ["user@example.test"],
        "password": ["synthetic-password"],
        "next": ["/?utm_content=180000000000"],
    }

    def send():
        return page.evaluate("""async url => {
            try { return (await fetch(url, {method: "POST", body: "synthetic message"})).ok; }
            catch { return false; }
        }""", site.message_path)

    assert not send() and not receiver.requests
    assert page.evaluate("""async path => {
        try {
          await fetch(path, {method: "PUT", body: new Blob(["synthetic"])});
          return false;
        } catch {
          return true;
        }
    }""", RAW_UPLOAD_PATH)
    assert not receiver.requests
    page.evaluate("""() => {
        document.querySelector("#fixture-auth").remove();
        history.replaceState({}, "", "/");
        document.body.insertAdjacentHTML("afterbegin",
            '<div inert><button aria-haspopup="menu" aria-label="프로필 메뉴 열기">Hidden</button></div>' +
            '<button type="button" id="fixture-account" aria-haspopup="menu" aria-label="프로필 메뉴 열기">Account</button>');
    }""")
    panel = ReviewPanel(context, page)
    try:
        panel.wait_for(lambda: "연결됨" in panel.state(), "protection active after SPA sign-in")
        assert send()
        receiver.single(site, site.message_path)
        assert page.evaluate("""async () =>
            (await fetch("/api/auth/logout", {method: "POST", body: "synthetic"})).ok""")
        receiver.single(site, "/api/auth/logout")
        page.locator("#fixture-account").evaluate("el => el.remove()")
        page.wait_for_function('document.querySelector("pii-guard-ui").hidden')
        assert not send() and not receiver.requests
    finally:
        panel.cdp.detach()
    print("Verified auth and redirect passed unchanged and sign-in/out changed chat protection.", flush=True)


def main():
    if (sys.platform != "win32" or os.getenv("GITHUB_ACTIONS") != "true"
            or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Run on a disposable GitHub-hosted Windows runner with PII Guard installed.")

    from playwright.sync_api import sync_playwright

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-dir", type=Path, default=Path(os.environ["ProgramFiles"]) / "pii-guard")
    args = parser.parse_args()
    extension = (args.installed_dir / "extension").resolve(strict=True)
    assert (extension / "manifest.json").is_file(), "Installed extension is missing its manifest"

    with TemporaryDirectory(prefix="pii-guard-chromium-", dir=os.environ.get("RUNNER_TEMP")) as profile:
        with sync_playwright() as playwright:
            context = playwright.chromium.launch_persistent_context(
                profile,
                channel="chromium",
                headless=True,
                args=[
                    f"--disable-extensions-except={extension}",
                    f"--load-extension={extension}",
                    "--host-resolver-rules=MAP * ~NOTFOUND",
                    "--disable-background-networking",
                    "--no-proxy-server",
                ],
            )
            try:
                receiver = Receiver()
                context.route("**/*", receiver.route)
                page = context.pages[0] if context.pages else context.new_page()
                page.set_default_timeout(20_000)
                for site in SITES:
                    if site.name == "ChatGPT":
                        verify_login_transition(context, page, receiver, site)
                    panel = verify_prompts(context, page, receiver, site)
                    if site.name == "ChatGPT":
                        verify_attachment(page, receiver, site, panel)
                        verify_pdf_attachment(page, receiver, site, panel)
                        verify_image_attachment(page, receiver, site, panel)
                        verify_office_attachment(page, receiver, site, panel)
                    panel.cdp.detach()
                    print(f"Verified offline {site.name} fixture in Chromium with the installed native host", flush=True)
            finally:
                context.close()


if __name__ == "__main__":
    main()
