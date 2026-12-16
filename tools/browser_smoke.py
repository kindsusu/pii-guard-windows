"""Exercise the installed browser extension against synthetic, offline AI pages.

Run on a disposable Windows runner with the bundle installed and Playwright's
full Chromium installed. The browser uses a new profile and every page request
is fulfilled or aborted locally. CDP reads the closed shadow root so assertions
and trusted mouse clicks can exercise the same controls as a user.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit


MASKED_PHONE = re.compile(r"\[전화_[A-Z]{12}_[0-9]{4,}\]")
FAKE_PHONE = "010-1234-5678"
FAKE_FILE_PHONE = "010-2345-6789"
UPLOAD_PATH = "/api/upload"


@dataclass(frozen=True)
class Site:
    name: str
    origin: str
    editor_markup: str
    message_path: str
    format: str

    def page(self):
        settings = json.dumps([self.message_path, UPLOAD_PATH, self.format])
        return f"""<!doctype html>
<meta charset="utf-8">
<title>PII Guard synthetic integration fixture</title>
<h1>PII Guard synthetic integration fixture</h1>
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
    window.fixtureFiles.push([file.name, await file.text()]);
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
        elif request.method == "GET" and url.path == "/fixture":
            route.fulfill(status=200, content_type="text/html; charset=utf-8", body=site.page())
        elif request.method == "POST" and url.path in (site.message_path, UPLOAD_PATH):
            data = request.post_data_buffer if url.path == site.message_path else None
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
                    panel = verify_prompts(context, page, receiver, site)
                    if site.name == "ChatGPT":
                        verify_attachment(page, receiver, site, panel)
                    panel.cdp.detach()
                    print(f"Verified offline {site.name} fixture in Chromium with the installed native host", flush=True)
            finally:
                context.close()


if __name__ == "__main__":
    main()
