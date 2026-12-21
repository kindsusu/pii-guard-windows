// 브라우저 이벤트와 PC 프로그램 응답을 흉내 내 검토/취소 동작을 확인한다.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";

const source = fs.readFileSync(path.join(path.dirname(process.argv[2]), "session-isolated.js"), "utf8") + "\n" +
  fs.readFileSync(process.argv[2], "utf8");
const TOKEN = "[이름_ABCDEFGHIJKL_0001]";
const ORIGINAL = "가짜고객";
const DRAFT = `${ORIGINAL} 계약`;
const MASKED = `${TOKEN} 계약`;
const tick = () => new Promise((resolve) => setImmediate(resolve));

class BrowserEvent {
  constructor(type, options = {}) {
    this.type = type;
    this.isTrusted = false;
    Object.assign(this, options);
  }
  preventDefault() { this.defaultPrevented = true; }
  stopImmediatePropagation() { this.stopped = true; }
}

class EventTarget {
  listeners = new Map();
  addEventListener(type, callback) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(callback);
  }
  removeEventListener(type, callback) { this.listeners.get(type)?.delete(callback); }
  dispatchEvent(event) {
    event.target ||= this;
    for (const callback of this.listeners.get(event.type) || []) {
      callback(event);
      if (event.stopped) break;
    }
    return !event.defaultPrevented;
  }
}

class Element extends EventTarget {
  isConnected = true;
  children = [];
  content = "";
  open = false;
  hidden = false;
  constructor(tagName) { super(); this.tagName = tagName.toUpperCase(); }
  set textContent(content) { this.content = content; this.children = []; }
  get textContent() { return this.content + this.children.map((c) => c.textContent).join(""); }
  appendChild(element) { element.parent = this; this.children.push(element); }
  replaceChildren() { this.children = []; }
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter(child => child !== this);
  }
  focus() {}
  getContext(kind) {
    assert.equal(kind, "2d");
    return { drawImage: image => { this.drawn = image; } };
  }
  setAttribute(name, value) { this[name] = value; }
  getAttribute() { return null; }
  closest() { return null; }
  contains(element) { return element === this; }
  showModal() { this.open = true; }
  close() { this.open = false; }
}

class Input extends Element {
  constructor() { super("input"); }
  type = "file";
  files = [];
  set value(value) {
    assert.equal(value, "");
    this.files = [];
  }
}

class TextArea extends Element {
  constructor() { super("textarea"); }
  contents = "";
  selectionStart = 0;
  selectionEnd = 0;
  get value() { return this.contents; }
  set value(value) { this.contents = value; }
  setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end; }
  closest(selector) { return selector.startsWith("textarea") ? this : null; }
}

class DataTransfer {
  files = [];
  strings = new Map();
  items = { add: (file) => this.files.push(file) };
  getData(type) { return this.strings.get(type) || ""; }
  setData(type, data) { this.strings.set(type, data); }
}

class Reader {
  async readAsDataURL(file) {
    this.result = `data:application/octet-stream;base64,${Buffer.from(await file.arrayBuffer()).toString("base64")}`;
    this.onload();
  }
}

function openPage(withInspector = true) {
  const elements = new Map();
  const scheduled = new Map();
  const editor = new TextArea();
  const input = new Input();
  const send = new Element("button");
  send.textContent = "보내기";
  send.closest = (selector) => selector === "button" ? send : null;
  send.getAttribute = (key) => key === "data-testid" ? "send-button" : null;

  const document = new EventTarget();
  const window = new EventTarget();
  const navigation = new EventTarget();
  const location = { href: "https://chatgpt.com/c/fake" };
  window.navigation = navigation;
  if (withInspector) document.addEventListener("pii-guard:probe", () =>
    document.dispatchEvent(new BrowserEvent("pii-guard:ready")));
  let selected = "";
  let member = true;
  let loginDialog = false;
  let timerId = 0;
  let now = 0;
  const dialogRoot = { querySelector: find };
  const createElement = (tagName) => {
    const element = new Element(tagName);
    element.attachShadow = ({ mode }) => {
      assert.equal(mode, "closed");
      return dialogRoot;
    };
    return element;
  };
  function find(selector) {
    if (!elements.has(selector)) elements.set(selector, new Element(selector));
    return elements.get(selector);
  }

  const sent = [], chosen = [], requested = [], copied = [];
  const imageDecodes = [];
  const handlers = {
    decode_image: async () => ({ width: 1, height: 1, close() { this.closed = true; } }),
    ping: () => ({ ok: true, roster: "ok", count: 2, version: "1.2.0" }),
    note: () => ({ ok: true }),
    mask_text: (p) => ({
      ok: true, strict: false, text: p.text.replaceAll(ORIGINAL, TOKEN),
      counts: p.text.includes(ORIGINAL) ? { "이름": 1 } : {},
    }),
    check: (p) => ({ ok: true, strict: false, total: p.text.includes(ORIGINAL) ? 1 : 0 }),
    mask_file: () => ({
      ok: true, name: "계약.masked.md", data: Buffer.from(MASKED, "utf8").toString("base64"),
      preview: MASKED, truncated: false, counts: { "이름": 1 }, mime: "text/markdown",
    }),
    inspect_reply: (p) => ({ok: true, strict: false, total: 0, counts: {}, tokens: p.text.includes(TOKEN) ? 1 : 0, unknown: 0, unsafe: false}),
    restore_text: (p) => (
      { ok: true, strict: false, text: p.text.replaceAll(TOKEN, ORIGINAL), restored: 1, unknown: 0 }
    ),
  };

  send.addEventListener("click", () => sent.push(editor.value));
  input.addEventListener("input", () => chosen.push([...input.files]));
  input.addEventListener("change", () => chosen.push([...input.files]));
  editor.addEventListener("paste", (event) => chosen.push([...event.clipboardData.files]));
  editor.addEventListener("drop", (event) => chosen.push([...event.dataTransfer.files]));

  Object.assign(document, {
    readyState: "complete",
    hidden: false,
    body: new Element("body"),
    createElement,
    querySelector: () => editor,
    querySelectorAll(selector) {
      if (selector.includes('input[type="password"]')) return loginDialog ? [editor] : [];
      if (selector.includes("profile-button")) return member ? [send] : [];
      return [send];
    },
  });
  Object.assign(window, { getSelection: () => selected });
  let clock = 1_000_000;
  const context = vm.createContext({
    Date: { now: () => clock },
    document, window, crypto: globalThis.crypto, Event: BrowserEvent, MouseEvent: BrowserEvent, KeyboardEvent: BrowserEvent,
    ClipboardEvent: BrowserEvent, DragEvent: BrowserEvent, CustomEvent: BrowserEvent,
    createImageBitmap(file) {
      imageDecodes.push(file);
      return handlers.decode_image(file);
    },
    HTMLInputElement: Input, HTMLTextAreaElement: TextArea, File, FileReader: Reader, DataTransfer, atob,
    URL,
    navigator: { clipboard: { writeText: async (value) => copied.push(value) } },
    performance: { now: () => now },
    location,
    setTimeout(callback, ms) { scheduled.set(++timerId, { callback, ms }); return timerId; },
    clearTimeout(id) { scheduled.delete(id); },
    setInterval(callback, ms) { scheduled.set(++timerId, { callback, ms }); return timerId; },
    chrome: { runtime: {
      sendMessage({ payload }, callback) {
        requested.push(payload);
        Promise.resolve(handlers[payload.op](payload)).then(callback);
      },
    } },
  });
  vm.runInContext(source, context);
  function fire(target, type, options) {
    const event = new BrowserEvent(type, { target, isTrusted: true, ...options });
    window.dispatchEvent(event);
    if (!event.stopped) target.dispatchEvent(event);
    return event;
  }
  function press(selector, trusted = true) {
    find(selector).dispatchEvent(new BrowserEvent("click", { isTrusted: trusted }));
  }
  function fireTimer(ms) {
    const timer = [...scheduled.values()].find((entry) => entry.ms === ms);
    assert.ok(timer, `expected timer at ${ms} ms`);
    timer.callback();
  }
  function navigate(href) {
    location.href = href;
    navigation.dispatchEvent(new BrowserEvent("currententrychange"));
  }
  return { expireReview: () => { clock += 31 * 60 * 1000; }, editor, input, send, document, window, find, press, fire, fireTimer, sent, chosen, requested, copied, imageDecodes, navigate,
    handlers, setSession(active, dialog = false) { member = active; loginDialog = dialog; },
    select: (text) => { selected = text; }, advance: (ms) => { now += ms; } };
}

async function reviewSend() {
  const app = openPage();
  app.editor.value = DRAFT;
  assert.ok(app.fire(app.send, "click").stopped);
  await tick();
  assert.equal(app.editor.value, DRAFT);
  assert.equal(app.find(".previews").textContent.includes(MASKED), true);
  assert.equal(app.find(".previews").textContent.includes(ORIGINAL), false);
  app.press(".approve", false); // 페이지가 일으킨 이벤트는 승인할 수 없다
  await tick();
  assert.deepEqual(app.sent, []);
  app.press(".cancel");
  await tick();
  assert.deepEqual(app.sent, []);
  assert.equal(app.find(".previews").textContent, "");

  app.fire(app.editor, "keydown", { key: "Enter" });
  await tick();
  app.press(".approve");
  await tick();
  assert.deepEqual(app.sent, [MASKED]);
  assert.equal(app.find(".previews").textContent, "");
}

async function editedDraft() {
  const app = openPage();
  let completeMasking;
  app.handlers.mask_text = () => new Promise((resolve) => { completeMasking = resolve; });
  app.editor.value = DRAFT;
  app.fire(app.send, "click");
  app.editor.value = "편집한 초안";
  app.fire(app.editor, "input");
  app.fire(app.send, "click");
  completeMasking({ ok: true, text: MASKED });
  await tick();
  assert.equal(app.find("dialog").open, false);
  assert.equal(app.editor.value, "편집한 초안");
  assert.deepEqual(app.sent, []);
}

async function editedInReview() {
  const app = openPage();
  app.editor.value = DRAFT;
  app.fire(app.send, "click");
  await tick();
  app.editor.value = "이벤트 없이 바뀐 초안";
  app.press(".approve");
  await tick();
  assert.equal(app.editor.value, "이벤트 없이 바뀐 초안");
  assert.deepEqual(app.sent, []);
}

async function reviewPastedText() {
  const app = openPage();
  const payload = new DataTransfer();
  payload.setData("text/plain", DRAFT);
  app.editor.value = " 앞 뒤";
  app.editor.setSelectionRange(2, 2);
  const paste = app.fire(app.editor, "paste", { clipboardData: payload });
  assert.ok(paste.defaultPrevented && paste.stopped);
  await tick();
  assert.equal(app.editor.value, " 앞 뒤");
  assert.ok(app.find(".previews").textContent.includes(MASKED));
  app.editor.setSelectionRange(4, 4); // 검토 화면에서 선택 위치가 달라질 수 있다
  app.press(".approve");
  await tick();
  assert.equal(app.editor.value, ` 앞${MASKED} 뒤`);
  assert.deepEqual(app.sent, []);
}

async function reviewFile() {
  const app = openPage();
  const choose = () => {
    app.input.files = [new File([DRAFT], `${ORIGINAL}.md`, {type: "text/markdown"})];
    assert.ok(app.fire(app.input, "input").stopped);
    assert.ok(app.fire(app.input, "change").stopped);
    assert.deepEqual(app.input.files, []);
  };
  choose();
  for (let i = 0; i < 100 && !app.find("dialog").open; i++) {
    await new Promise(resolve => setTimeout(resolve, 5));
  }
  assert.equal(app.find("dialog").open, true);
  assert.deepEqual(app.chosen, []);
  assert.ok(app.find(".previews").textContent.includes("매핑표로 복원 가능"));
  assert.ok(app.find(".previews").textContent.includes(MASKED));
  assert.equal(app.find(".previews").textContent.includes(ORIGINAL), false);
  app.press(".cancel");
  await tick();
  assert.deepEqual(app.chosen, []);

  choose();
  for (let i = 0; i < 100 && !app.find("dialog").open; i++) {
    await new Promise(resolve => setTimeout(resolve, 5));
  }
  assert.equal(app.find("dialog").open, true);
  app.press(".approve");
  await tick();
  assert.equal(app.chosen.length, 2);
  assert.ok(app.chosen.every(([file]) => file.name === "계약.masked.md"));
  assert.equal(await app.chosen[0][0].text(), MASKED);
  const file = app.chosen[0][0];
  const sha256 = Buffer.from(await crypto.subtle.digest("SHA-256", await file.arrayBuffer())).toString("hex");
  const results = [];
  app.document.addEventListener("pii-guard:result", e => results.push(JSON.parse(e.detail)));
  async function check(details) {
    const id = results.length + 1;
    const payload = {id, text: "", files: [{name: file.name, size: file.size, sha256, ...details}]};
    app.document.dispatchEvent(new BrowserEvent("pii-guard:check", {detail: JSON.stringify(payload)}));
    await tick();
    assert.equal(results.at(-1).id, id);
    return results.at(-1);
  }
  assert.equal((await check({})).ok, true);
  assert.equal(app.requested.at(-1).fileCount, 1);
  assert.equal(app.requested.at(-1).format, "safe-copy-v3");
  assert.equal(app.requested.at(-1).files[0].sha256, sha256);
  assert.equal((await check({sha256: "0".repeat(64)})).ok, false);
  assert.equal((await check({name: "다름.masked.md"})).ok, false);
  assert.equal((await check({size: file.size + 1})).ok, false);
  app.handlers.check = () => ({ok: true});
  assert.equal((await check({})).ok, false);
  app.handlers.check = () => ({ok: true, total: 0});
  app.navigate("https://chatgpt.com/c/another");
  assert.equal((await check({})).ok, false);
  assert.equal(app.find(".previews").textContent, "");
}

async function oldHostFile() {
  const app = openPage();
  app.handlers.mask_file = () => ({ ok: true, name: "계약.masked.md" });
  app.input.files = [new File([DRAFT], "계약.md")];
  app.fire(app.input, "input");
  app.fire(app.input, "change");
  await tick();
  assert.equal(app.find("dialog").open, false);
  assert.deepEqual(app.chosen, []);
  assert.ok(app.find(".notes").textContent.includes("미리 볼 수 없습니다"));
}

async function sendReviewed(app) {
  app.editor.value = DRAFT;
  app.fire(app.send, "click");
  await tick();
  app.press(".approve");
  await tick();
  assert.deepEqual(app.sent, [MASKED]);
}

async function explicitRestore() {
  const app = openPage();
  app.select(TOKEN);
  app.press(".view");
  await tick();
  assert.ok(!app.requested.some(p => p.op === "restore_text"));
  await sendReviewed(app);
  app.select(TOKEN);
  app.document.dispatchEvent(new BrowserEvent("copy", { isTrusted: true }));
  await tick();
  assert.ok(!app.requested.some((payload) => payload.op === "restore_text"));
  assert.deepEqual(app.copied, []);

  app.select(`${TOKEN} [이름_0001]`);
  app.press(".copy");
  await tick();
  assert.ok(!app.requested.some((payload) => payload.op === "restore_text"));
  app.select(TOKEN);
  const restore = app.handlers.restore_text;
  app.press(".copy");
  await tick();
  assert.ok(!app.requested.some(p => p.op === "restore_text"));
  app.press(".cancel");
  await tick();
  assert.ok(!app.requested.some(p => p.op === "restore_text"));
  app.handlers.restore_text = () => ({ ok: true, strict: false, text: DRAFT, restored: 1, unknown: 1 });
  app.press(".copy");
  await tick();
  app.press(".approve");
  await tick();
  assert.equal(app.find("dialog").open, false);
  assert.deepEqual(app.copied, []);

  app.handlers.restore_text = restore;
  app.press(".copy");
  await tick();
  assert.equal(app.find("dialog").open, true);
  assert.equal(app.find(".previews").textContent, TOKEN);
  assert.deepEqual(app.copied, []);
  app.press(".approve");
  await tick();
  assert.deepEqual(app.copied, [ORIGINAL]);

  app.press(".view");
  await tick();
  assert.equal(app.find("dialog").open, true);
  assert.equal(app.find(".approve").hidden, true);
  assert.equal(app.find(".previews").textContent, ORIGINAL);
  app.fireTimer(20000);
  assert.equal(app.find(".previews").textContent, "");
  assert.equal(app.find("dialog").open, false);
}

async function healthChanges() {
  const app = openPage();
  await tick();
  assert.equal(app.find(".state").textContent, "pii-guard 연결됨 · 명부 2개 확인");
  app.handlers.ping = () => ({ ok: false, connection: false });
  app.fireTimer(30000);
  await tick();
  assert.equal(app.find(".state").textContent, "pii-guard 연결 끊김");
  app.handlers.ping = () => ({ ok: true, roster: "cached", version: "1.2.0" });
  app.document.dispatchEvent(new BrowserEvent("visibilitychange"));
  await tick();
  assert.equal(app.find(".state").textContent, "pii-guard 연결됨 · 이전에 읽은 명부 사용 중");
  assert.equal(app.find(".dot").className, "dot warn");
  app.handlers.ping = () => ({ ok: true }); // 구버전 PC 프로그램
  app.window.dispatchEvent(new BrowserEvent("online"));
  await tick();
  assert.equal(app.find(".state").textContent, "pii-guard 연결됨 · PC 프로그램 버전 확인 필요");
}

async function diagnose() {
  const app = openPage(false);
  app.editor.value = DRAFT;
  app.handlers.diagnose = () => ({ ok: true, detected: true });
  await tick();
  app.requested.length = 0;
  app.press(".diagnose", false);
  assert.equal(app.requested.length, 0);
  app.press(".diagnose");
  await tick();
  assert.match(app.find(".diagnosis").textContent, /검사기가 응답하지/);
  app.document.addEventListener("pii-guard:probe", () =>
    app.document.dispatchEvent(new BrowserEvent("pii-guard:ready")));
  app.press(".diagnose");
  await tick();
  assert.match(app.find(".diagnosis").textContent, /점검 통과/);
  app.handlers.diagnose = () => ({ ok: false });
  app.press(".diagnose");
  await tick();
  assert.match(app.find(".diagnosis").textContent, /PC 프로그램 연결/);
  assert.equal(app.editor.value, DRAFT);
  assert.equal(app.sent.length, 0);
  assert.equal(JSON.stringify(app.requested), JSON.stringify(Array(3).fill({ op: "diagnose" })));
  app.fireTimer(15000);
  assert.ok(app.find(".diagnosis").hidden);
}

async function strictReview() {
  const app = openPage();
  app.handlers.mask_text = ({text}) => ({ok: true, strict: true, text, counts: {}});
  app.handlers.check = () => ({ok: true, strict: true, total: 0});
  app.editor.value = "일반 업무 안내";
  app.fire(app.send, "click");
  await tick();
  assert.equal(app.find("dialog").open, true);
  assert.deepEqual(app.sent, []);
  app.press(".approve");
  await tick();
  assert.deepEqual(app.sent, ["일반 업무 안내"]);
  app.editor.value = "가".repeat(4001);
  app.fire(app.send, "click");
  await tick();
  assert.equal(app.find("dialog").open, false);
  assert.equal(app.sent.length, 1);
}

async function replyRisks() {
  const app = openPage();
  await sendReviewed(app);
  app.select(TOKEN);
  const clean = app.handlers.inspect_reply;
  for (const change of [{unsafe: true}, {total: 1}, {unknown: 1}, {strict: true}, {ok: false}, {tokens: 0}]) {
    app.handlers.inspect_reply = p => ({ ...clean(p), ...change });
    app.press(".copy");
    await tick();
    assert.ok(!app.find("dialog").open);
    assert.ok(!app.requested.some(p => p.op === "restore_text"));
    assert.deepEqual(app.copied, []);
  }
  app.handlers.inspect_reply = p => ({...clean(p), total: 1, unsafe: true});
  app.press(".inspect");
  await tick();
  assert.match(app.find(".reply").textContent, /보호할 항목 1건/);
  assert.match(app.find(".reply").textContent, /링크/);
  assert.ok(!app.find(".reply").textContent.includes(TOKEN));
  app.handlers.inspect_reply = clean;
  app.select("글".repeat(64001));
  app.press(".inspect");
  await tick();
  assert.match(app.find(".reply").textContent, /64,000/);
  app.select(TOKEN);
  app.press(".view");
  app.select("선택이 변경되었습니다");
  await tick();
  assert.ok(!app.find("dialog").open);
  app.select(TOKEN);
  app.window.dispatchEvent(new BrowserEvent("popstate"));
  app.press(".view");
  await tick();
  assert.ok(!app.requested.some(p => p.op === "restore_text"));
}

async function failedChecks() {
  for (const mode of ["missing", "broken", "policy", "bad-mask"]) {
    const app = openPage(mode !== "missing");
    if (mode === "broken") app.handlers.check = () => ({ok: false});
    if (mode === "policy") app.handlers.check = () => ({ok: true, strict: true, total: 0});
    if (mode === "bad-mask") app.handlers.mask_text = () => ({ok: true, text: "test"});
    app.editor.value = "일반 글";
    app.fire(app.send, "click");
    await tick();
    assert.deepEqual(app.sent, []);
  }
}

async function requestWarnings() {
  const app = openPage();
  const notes = app.find(".notes");
  const status = app.find(".request-status");
  const block = (code = "unreadable-request", details = {}) => app.document.dispatchEvent(
    new BrowserEvent("pii-guard:blocked", { detail: JSON.stringify({ code, ...details }) }),
  );
  for (let i = 0; i < 30; i++) block();
  block("check-failed", { message: ORIGINAL });
  assert.match(status.textContent, /31건.*요청 검사 실패/);
  assert.equal(status.hidden, false);
  assert.equal(notes.children.length, 0);

  const settingsButton = new Element("button");
  settingsButton.textContent = "Send feedback";
  settingsButton.closest = () => settingsButton;
  app.fire(settingsButton, "click");
  await tick();
  block();
  assert.equal(notes.children.length, 0);
  app.editor.value = "일반 안내";
  app.fire(app.send, "click", { isTrusted: false });
  await tick();
  block();
  assert.equal(notes.children.length, 0);

  app.fire(app.send, "click");
  await tick();
  block();
  assert.equal(notes.children.length, 1);
  assert.match(notes.textContent, /검사할 수 없는 요청/);
  app.advance(8999);
  block("check-failed");
  assert.match(notes.textContent, /검사할 수 없는 요청/);
  app.advance(1);
  block("check-failed");
  assert.equal(notes.children.length, 1);
  assert.match(notes.textContent, /요청 검사 실패/);
  app.advance(6001);
  block();
  assert.match(notes.textContent, /요청 검사 실패/);

  app.window.dispatchEvent(new BrowserEvent("popstate"));
  block();
  assert.equal(notes.children.length, 0);
  assert.match(status.textContent, /1건/);
  app.fire(app.editor, "keydown", { key: "Enter" });
  await tick();
  block();
  assert.equal(notes.children.length, 1);
  app.navigate("https://chatgpt.com/c/another");
  block();
  assert.equal(notes.children.length, 0);
  app.fire(app.send, "click");
  await tick();
  app.advance(15001);
  block();
  assert.equal(notes.children.length, 0);
  block("sensitive", { total: 2, message: ORIGINAL });
  block("raw-upload", { message: ORIGINAL });
  assert.equal(notes.children.length, 2);
  assert.match(notes.textContent, /보호할 항목 2건/);
  assert.match(notes.textContent, /다시 첨부/);
  assert.ok(!notes.textContent.includes(ORIGINAL));
}

// The file fingerprint runs in the WebCrypto thread pool. setImmediate turns
// can finish before the digest, so wait for the actual review or rejection.
async function waitForFileDecision(app) {
  const end = Date.now() + 3000;
  while (!app.find("dialog").open && !app.find(".notes").textContent) {
    if (Date.now() >= end) assert.fail("No attachment review or rejection within 3s");
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

async function editableAttachmentReviewAndLogout() {
  const app = openPage();
  const mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
  const response = {
    ok: true, format: "safe-office-v3", name: "문서-1.masked.docx", preview: "가명 사본", data: "UEsDBA==",
    mime, truncated: false, strict: false, ocr: true, counts: {},
  };
  app.handlers.mask_file = payload => {
    assert.equal(payload.format, "safe-office-v3");
    assert.equal(payload.index, 1);
    return response;
  };
  app.input.files = [new File(["원본"], "source.DOCX")];
  app.fire(app.input, "input");
  await waitForFileDecision(app);
  assert.equal(app.find("dialog").open, true);
  assert.match(app.find("#review-info").textContent, /그림/);
  assert.match(app.find(".previews").textContent, /사본에서 복원 불가/);
  assert.deepEqual(app.chosen, []);
  app.press(".approve");
  await tick();
  assert.equal(app.chosen[0][0].type, mime);
  const fingerprint = app.requested.at(-1).files[0];
  const results = [];
  app.document.addEventListener("pii-guard:result", e => results.push(JSON.parse(e.detail)));
  app.setSession(false);
  app.window.dispatchEvent(new BrowserEvent("focus"));
  await tick();
  assert.equal(app.document.body.children[0].hidden, true);
  const sent = app.requested.length;
  app.document.dispatchEvent(new BrowserEvent("pii-guard:check", {
    detail: JSON.stringify({id: 1, text: "", files: [fingerprint]}),
  }));
  assert.equal(app.requested.length, sent);
  assert.equal(results.at(-1).ok, false);
  app.setSession(true);
  app.window.dispatchEvent(new BrowserEvent("focus"));
  app.document.dispatchEvent(new BrowserEvent("pii-guard:check", {
    detail: JSON.stringify({id: 2, text: "", files: [fingerprint]}),
  }));
  await tick();
  assert.equal(results.at(-1).ok, false);
  assert.equal(app.document.body.children[0].hidden, false);
}

async function wrongDocumentResponseDoesNotAttach() {
  const valid = {
    ok: true, format: "safe-pdf-v3", name: "문서-1.masked.pdf", mime: "application/pdf",
    preview: "가명 사본", data: "JVBERi0=", truncated: false, strict: false, ocr: false, counts: {}, pages: 1,
  };
  for (const change of [{}, {data: "UEsDBA=="}, {mime: "text/markdown"}, {pages: 0},
                        {format: undefined}, {name: "원본.pdf"}]) {
    const app = openPage();
    app.handlers.mask_file = () => ({...valid, ...change});
    app.input.files = [new File(["원본"], "source.pdf")];
    app.fire(app.input, "input");
    await waitForFileDecision(app);
    assert.deepEqual(app.chosen, []);
    assert.equal(app.find("dialog").open, !Object.keys(change).length);
    if (Object.keys(change).length) assert.match(app.find(".notes").textContent, /사본/);
    if (app.find("dialog").open) {
      app.press(".approve");
      await tick();
      assert.equal(app.chosen[0][0].type, "application/pdf");
    }
  }
}

async function compareRelations() {
  const app = openPage();
  const other = TOKEN.replace("_0001", "_0002");
  const rows = TOKEN + " 승인 12,000원\n" + other + " 보류";
  app.handlers.mask_text = () => ({ok:true, text:rows, strict:false, total:2, counts:{"이름":2}});
  app.handlers.inspect_reply = p => ({ok:true, total:0, tokens:(p.text.match(/이름_/g)||[]).length,
    unknown:0, strict:false, unsafe:false});
  app.editor.value = DRAFT;
  app.fire(app.send, "click");
  await tick();
  if (app.find("dialog").open) app.press(".approve");
  await tick();
  assert.deepEqual(app.sent, [rows]);
  for (const [reply, issue] of [
    [rows.split("\n").reverse().join("\n"), null],
    ["자유롭게 작성한 요약", null],
    [other + " 승인 12,000원\n" + TOKEN + " 보류", "변경"],
    [rows.replace("12,000","23,000"), "변경"],
    [TOKEN + " 승인 12,000원", "누락"],
    [rows.replace(other, TOKEN), "중복"],
  ]) {
    app.select(reply);
    app.press(".inspect");
    await tick();
    const note = app.find(".reply").textContent;
    assert(!note.includes(TOKEN));
    if (!issue) assert(!note.includes("행 대조"));
    else {
      assert(note.includes(issue), note);
      app.press(".view");
      await tick();
      assert(!app.requested.some(r => r.op === "restore_text"));
    }
  }
  app.expireReview();
  app.press(".inspect");
  await tick();
  assert(!app.find(".reply").textContent.includes("행 대조"));
}

// A one-pixel PNG. The test substitutes a delayed decoder while exercising the real file flow.
const IMAGE_PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aHioAAAAASUVORK5CYII=";

async function imagePreviewAndAttachment() {
  for (const path of ["choose", "paste", "drop", "mixed", "cancel", "decode-fail", "invalid-reply", "logout", "navigate"]) {
    const app = openPage();
    let resolveDecode, rejectDecode;
    app.handlers.decode_image = () => new Promise((resolve, reject) => {
      resolveDecode = resolve;
      rejectDecode = reject;
    });
    const bitmap = { width: 1, height: 1, close() { this.closed = true; } };
    const otherFile = app.handlers.mask_file;
    app.handlers.mask_file = request => {
      if (request.name === "table.txt") return otherFile(request);
      assert.equal(request.format, "safe-image-v3");
      assert.equal(request.index, 1);
      assert.match(request.aliasBatch, /^[a-f0-9]{32}$/);
      assert.equal(request.name, path === "paste" ? "image.png" : "file.webp");
      return {
        ok: true, format: "safe-image-v3", name: "이미지-1.masked.png", mime: "image/png",
        data: IMAGE_PNG, preview: path === "invalid-reply" ? ORIGINAL : "",
        strict: false, ocr: true, truncated: false, counts: path === "drop" ? { "전화": 1 } : {},
      };
    };
    const raw = new File(["original bytes"], path === "paste" ? "" : "file.webp",
      { type: path === "paste" ? "image/png" : "image/webp" });
    if (path === "paste" || path === "drop") {
      const dt = new DataTransfer();
      dt.items.add(raw);
      const event = app.fire(app.editor, path, path === "paste" ? {clipboardData: dt} : {dataTransfer: dt});
      assert.equal(event.stopped, true);
    } else {
      app.input.files = path === "mixed" ? [raw, new File(["sample"], "table.txt")] : [raw];
      assert.equal(app.fire(app.input, "input").stopped, true);
      assert.equal(app.fire(app.input, "change").stopped, true);
    }

    await waitForFileDecision(app);
    if (path === "invalid-reply") {
      assert.equal(app.find("dialog").open, false);
      assert.deepEqual(app.chosen, []);
      assert.equal(app.imageDecodes.length, 0);
      continue;
    }
    const figure = app.find(".previews").children.find(c => c.className === "image-preview");
    assert.ok(figure, path + " " + app.find(".notes").textContent);
    const [zoom, canvas] = figure.children;
    assert.equal(canvas.hidden, true);
    assert.equal(app.find(".approve").disabled, true);
    app.press(".approve");
    assert.deepEqual(app.chosen, []);
    assert.equal(app.imageDecodes.length, 1);
    assert.equal(app.imageDecodes[0].type, "image/png");
    assert.equal(Buffer.from(await app.imageDecodes[0].arrayBuffer()).toString("base64"), IMAGE_PNG);

    if (path === "decode-fail") {
      rejectDecode(new Error("Cannot decode"));
      await tick();
      assert.equal(app.find(".approve").disabled, true);
      assert.match(app.find("#review-info").textContent, /미리보기를 열 수 없습니다/);
      app.press(".cancel");
      assert.equal(canvas.width, 0);
      assert.equal(app.find("dialog").open, false);
      assert.deepEqual(app.chosen, []);
      continue;
    }
    if (path === "logout" || path === "navigate" || path === "cancel") {
      if (path === "cancel") app.press(".cancel");
      else if (path === "navigate") app.navigate("https://chatgpt.com/c/another");
      else { app.setSession(false); app.window.dispatchEvent(new BrowserEvent("focus")); }
      await tick();
      resolveDecode(bitmap);
      await tick();
      assert.equal(app.find("dialog").open, false);
      assert.equal(canvas.width, 0);
      assert.equal(bitmap.closed, true);
      assert.deepEqual(app.chosen, []);
      continue;
    }

    resolveDecode(bitmap);
    await tick();
    assert.equal(bitmap.closed, true);
    assert.equal(canvas.drawn, bitmap);
    assert.equal(canvas.hidden, false);
    assert.equal(app.find(".approve").disabled, false);
    assert.match(app.find(".previews").textContent, path === "drop" ? /가림 전화 1건/ : /자동 탐지된 항목 없음/);
    assert(!app.find(".previews").textContent.includes(ORIGINAL));
    zoom.dispatchEvent(new BrowserEvent("click", { isTrusted: true }));
    assert.equal(canvas.className, "actual-size");
    assert.equal(zoom.textContent, "창 너비에 맞춤");
    zoom.dispatchEvent(new BrowserEvent("click", { isTrusted: true }));
    assert.equal(canvas.className, "");
    assert.equal(zoom.textContent, "원본 크기");
    app.press(".approve");
    await tick();
    assert.equal(canvas.width, 0);
    assert.equal(canvas.height, 0);
    assert.equal(app.chosen[0][0], app.imageDecodes[0]);
    assert.notEqual(app.chosen[0][0], raw);
    assert.equal(app.chosen[0].length, path === "mixed" ? 2 : 1);
    if (path === "mixed") assert.equal(await app.chosen[0][1].text(), MASKED);
    assert(app.requested.some(r => r.op === "check" &&
      r.files?.[0]?.name === "이미지-1.masked.png" && /^[a-f0-9]{64}$/.test(r.files[0].sha256)));
  }
}

const cases = [
  imagePreviewAndAttachment,
  compareRelations,
  editableAttachmentReviewAndLogout, wrongDocumentResponseDoesNotAttach,
  requestWarnings, replyRisks, failedChecks, strictReview, diagnose, reviewSend, editedDraft, editedInReview, reviewPastedText, reviewFile, oldHostFile, explicitRestore, healthChanges,
];
for (const fn of cases) await fn();
console.log(`${cases.length} browser behavior scenarios passed`);
