// page.js를 Node에서 돌려 지원 사이트의 요청 본문 검사와 첨부 전송을 확인한다.
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";
import { webcrypto } from "node:crypto";

const src = fs.readFileSync(path.join(path.dirname(process.argv[2]), "session.js"), "utf8") + "\n" +
  fs.readFileSync(process.argv[2], "utf8");
const FILE_NAME = "고객명단.masked.txt";
const CONTENT = "합성 가명 사본";
const MODIFIED = "합성 다른 사본";
const UPLOAD = "https://files.oaiusercontent.com/file-test?se=1";
const CHECK_URL = "https://gemini.google.com/api/send";
const bytes = new TextEncoder().encode(CONTENT);
const digest = Buffer.from(await webcrypto.subtle.digest("SHA-256", bytes)).toString("hex");
const listeners = {};
const checked = [];
const blocked = [];
const sent = [];
let native = "ok";
let approval = "approved";
let duringCheck = null;
let member = true;
let loginDialog = false;
const document = {
  querySelectorAll(selector) {
    return selector.includes('input[type="password"]') ? (loginDialog ? [{}] : []) : (member ? [{}] : []);
  },
  addEventListener: (type, handler) => ((listeners[type] ||= []).push(handler)),
  dispatchEvent: (event) => {
    if (event.type === "pii-guard:check") {
      const req = JSON.parse(event.detail);
      checked.push(req);
      const authorized = req.files.every(({ name, size, sha256 }) =>
        approval === "approved" && (!name || name === FILE_NAME) && size === bytes.length && sha256 === digest);
      const total = /010-\d{4}-\d{4}|900101-1234567|password=samplevalue|password=123456/.test(req.text) ? 1 : 0;
      const result = !authorized ? { ok: false, code: "raw-upload" } :
        native === "strict" && req.files.length ? { ok: false, error: "엄격 모드" } :
        native === "failed" ? { ok: false } : native === "invalid" ? { ok: true } : { ok: true, total };
      duringCheck?.();
      setTimeout(() => (listeners["pii-guard:result"] || []).forEach((fn) =>
        fn({ detail: JSON.stringify({ id: req.id, ...result }) })), 0);
    }
    if (event.type === "pii-guard:blocked") blocked.push(JSON.parse(event.detail).code);
    return true;
  },
};

class CustomEvent {
  constructor(type, init) {
    this.type = type;
    this.detail = init?.detail;
  }
}

class MockXHR {
  open(method, url) { this.url = url; }
  abort() {}
  setRequestHeader() {}
  dispatchEvent() {}
  send(body) {
    sent.push({ url: this.url, body: body instanceof FormData ? [...body.keys()] : body });
  }
}

const ctx = {
  document, CustomEvent, URL, URLSearchParams, FormData, Blob, File, Request, Response, TextDecoder,
  setTimeout, clearTimeout, queueMicrotask, DOMException, AbortController, crypto: webcrypto,
  location: {
    href: "https://gemini.google.com/app",
    get origin() { return new URL(this.href).origin; },
  },
  fetch: async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const type = request.headers.get("Content-Type") || "";
    const body = type.startsWith("multipart/form-data") ?
      [...(await request.formData()).keys()] : await request.text();
    sent.push({ url: request.url, body });
    return { ok: true };
  },
  XMLHttpRequest: MockXHR,
  ProgressEvent: class {},
  navigator: {},
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(src, ctx);

const form = new FormData();
form.append("attachment", new File([CONTENT], FILE_NAME, { type: "text/plain" }));
const fReq = JSON.stringify([null, JSON.stringify([["고객 홍길동 010-1234-5678 보험 안내", 0, null, null, null, null, 0]])]);
const blobRequest = () => new Request(UPLOAD, { method: "PUT", body: new Blob([CONTENT], { type: "text/plain" }) });
const approvedFile = () => new File([CONTENT], FILE_NAME, { type: "text/plain" });

const cases = {
  gemini_form: ["https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?bl=x", { method: "POST", body: "f.req=" + encodeURIComponent(fReq) + "&at=AJvLN6abc%3A1700000000000&" }],
  gemini_clean: ["https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=x", { method: "POST", body: "f.req=" + encodeURIComponent(JSON.stringify([[["x", JSON.stringify(["안녕하세요"]), null, "generic"]]])) + "&at=AJ" }],
  chatgpt_json: ["https://chatgpt.com/backend-api/f/conversation", { method: "POST", body: JSON.stringify({ messages: [{ content: { parts: ["주민번호 900101-1234567 확인"] } }] }) }],
  chatgpt_raw_upload: [UPLOAD, { method: "PUT", body: new File(["자료"], "고객명단.txt") }],
  chatgpt_masked_upload: [UPLOAD, { method: "PUT", body: approvedFile() }],
  chatgpt_changed_file: [UPLOAD, { method: "PUT", body: new File([MODIFIED], FILE_NAME, { type: "text/plain" }) }],
  chatgpt_changed_name: [UPLOAD, { method: "PUT", body: new File([CONTENT], "다른.masked.txt", { type: "text/plain" }) }],
  chatgpt_blob_without_name: [UPLOAD, { method: "PUT", body: approvedFile().slice() }],
  chatgpt_request_blob: [blobRequest()],
  chatgpt_request_multipart: [new Request(CHECK_URL, { method: "POST", body: form })],
  chatgpt_strict_upload: [UPLOAD, { method: "PUT", body: approvedFile() }],
  chatgpt_no_approval: [UPLOAD, { method: "PUT", body: approvedFile() }],
  native_check_failed: [UPLOAD, { method: "PUT", body: approvedFile() }],
  native_check_invalid: [CHECK_URL, { method: "POST", body: "안내문" }],
  uninspectable_upload: [UPLOAD, { method: "PUT", body: new ArrayBuffer(4) }],
  unreadable_request: [new Request(UPLOAD, { method: "PUT", body: new Blob([CONTENT], { type: "image/png" }) })],
  json_fields: [CHECK_URL, { method: "POST", body: JSON.stringify({ password: 123456, "개별 표지": { serial: 123456789 } }) }],
  json_large_integer: [CHECK_URL, { method: "POST", body: '{"serial":1234567890123456789}' }],
  json_sensitive_key: [CHECK_URL, { method: "POST", body: JSON.stringify({ "010-1234-5678": true }) }],
  form_fields: [CHECK_URL, { method: "POST", body: new URLSearchParams({ password: "samplevalue" }) }],
  other_site_ignored: ["https://example.com/collect", { method: "POST", body: "010-1234-5678" }],
  form_mutation: [CHECK_URL, { method: "POST", body: form }],
};

function result() {
  return {
    sent: sent.length === 1,
    body: sent[0]?.body instanceof URLSearchParams ? sent[0].body.toString() : sent[0]?.body,
    blocked: [...blocked],
    checked: checked.map((req) => req.text).join("\n"),
    files: checked.flatMap((req) => req.files),
  };
}

function reset() {
  checked.length = 0;
  blocked.length = 0;
  sent.length = 0;
  approval = "approved";
  native = "ok";
  duringCheck = null;
  member = true;
  loginDialog = false;
  ctx.location.href = "https://gemini.google.com/app";
}

const out = {};
for (const [name, args] of Object.entries(cases)) {
  reset();
  if (name === "chatgpt_json") ctx.location.href = "https://chatgpt.com/";
  if (name === "chatgpt_strict_upload") native = "strict";
  if (name === "chatgpt_no_approval") approval = "none";
  if (name === "native_check_failed") native = "failed";
  if (name === "native_check_invalid") native = "invalid";
  if (name === "form_mutation") duringCheck = () => form.append("later", new File([MODIFIED], FILE_NAME));
  try { await ctx.window.fetch(...args); } catch {}
  out[name] = result();
}

reset();
const xhrForm = new FormData();
xhrForm.append("attachment", approvedFile());
const xhr = new MockXHR();
xhr.open("POST", CHECK_URL);
duringCheck = () => xhrForm.append("later", new File([MODIFIED], FILE_NAME));
xhr.send(xhrForm);
await new Promise((resolve) => setTimeout(resolve, 25));
out.xhr_form_mutation = result();

reset();
xhr.open("POST", CHECK_URL);
duringCheck = () => xhr.abort();
xhr.send(approvedFile());
await new Promise((resolve) => setTimeout(resolve, 25));
let repeatedSend;
try { xhr.send(approvedFile()); } catch (error) { repeatedSend = error.name; }
out.xhr_abort = { ...result(), repeatedSend };

for (const [name, mode] of [
  ["fetch_preaborted", "before"],
  ["fetch_unreadable_aborted", "unreadable"],
  ["fetch_aborted_during_check", "during"],
]) {
  reset();
  const controller = new AbortController();
  const reason = new DOMException("합성 요청 취소", "AbortError");
  const body = mode === "during" ? "010-1234-5678" : new ArrayBuffer(4);
  const options = { method: "POST", body, signal: controller.signal };
  if (mode === "before") controller.abort(reason);
  if (mode === "during") duringCheck = () => controller.abort(reason);
  const pending = mode === "before" ?
    ctx.fetch(new Request(CHECK_URL, options)) : ctx.fetch(CHECK_URL, options);
  if (mode === "unreadable") controller.abort(reason);
  let rejection;
  try { await pending; } catch (error) { rejection = error; }
  out[name] = { ...result(), preservedReason: rejection === reason };
}

for (const transport of ["fetch", "xhr"]) {
  const perform = async (target, body) => {
    if (transport === "fetch") {
      try { await ctx.fetch(target, {method: "POST", body}); } catch {}
    } else {
      const request = new MockXHR();
      request.open("POST", target);
      request.send(body);
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    return result();
  };
  const signIn = "https://chatgpt.com/auth/login?next=%2F%3Futm_content%3D180000000000";
  const chat = "https://chatgpt.com/backend-api/f/conversation";
  const auth = new URLSearchParams({email: "example@example.test", password: "samplevalue"});
  reset();
  ctx.location.href = signIn;
  member = false;
  out[`auth_${transport}`] = await perform(signIn, auth);
  out[`auth_location_${transport}`] = ctx.location.href;
  reset();
  ctx.location.href = "https://chatgpt.com/";
  loginDialog = true;
  out[`modal_${transport}`] = await perform(signIn, auth);
  reset();
  ctx.location.href = "https://chatgpt.com/";
  member = false;
  out[`guest_${transport}`] = await perform(chat, "synthetic message");
  reset();
  ctx.location.href = "https://chatgpt.com/";
  member = false;
  out[`guest_upload_${transport}`] = await perform(UPLOAD, approvedFile());
  reset();
  ctx.location.href = "https://chatgpt.com/";
  out[`background_${transport}`] = await perform("https://chatgpt.com/api/metadata", "010-1234-5678");
  reset();
  ctx.location.href = "https://chatgpt.com/";
  duringCheck = () => { member = false; };
  out[`logout_${transport}`] = await perform(chat, "synthetic message");
}

console.log(JSON.stringify(out));
