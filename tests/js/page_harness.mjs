// page.js(2차 방어)를 Node에서 돌려, 사이트별 요청 본문에서 검사할 글을 제대로 꺼내는지 본다.
// 사용: node page_harness.mjs <page.js 경로>  → 표준 출력에 사례별 결과 JSON
import fs from "node:fs";
import vm from "node:vm";

const src = fs.readFileSync(process.argv[2], "utf8");
const listeners = {};
const checked = [];
const blocked = [];
const document = {
  addEventListener: (t, f) => ((listeners[t] ||= []).push(f)),
  dispatchEvent: (e) => {
    if (e.type === "pii-guard:check") {
      const req = JSON.parse(e.detail);
      checked.push(req.text);
      const total = /010-\d{4}-\d{4}|900101-1234567/.test(req.text) ? 1 : 0;
      setTimeout(() => (listeners["pii-guard:result"] || []).forEach((f) => f({ detail: JSON.stringify({ id: req.id, ok: true, total }) })), 0);
    }
    if (e.type === "pii-guard:blocked") blocked.push(JSON.parse(e.detail).code);
    return true;
  },
};
class CustomEvent { constructor(type, init) { this.type = type; this.detail = init.detail; } }
const sent = [];
const ctx = {
  document, CustomEvent, URL, URLSearchParams, FormData, Blob, File, Request, JSON, Promise, setTimeout, Map, TypeError,
  location: { href: "https://gemini.google.com/app", origin: "https://gemini.google.com" },
  fetch: async (input) => { sent.push(typeof input === "string" ? input : input.url); return { ok: true }; },
  XMLHttpRequest: class { open() {} send() {} dispatchEvent() {} },
  ProgressEvent: class {},
  navigator: {},
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(src, ctx);

const fReq = JSON.stringify([null, JSON.stringify([["고객 홍길동 010-1234-5678 보험 안내", 0, null, null, null, null, 0]])]);
const cases = {
  gemini_form: ["https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?bl=x", { method: "POST", body: "f.req=" + encodeURIComponent(fReq) + "&at=AJvLN6abc%3A1700000000000&" }],
  gemini_clean: ["https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=x", { method: "POST", body: "f.req=" + encodeURIComponent(JSON.stringify([[["x", JSON.stringify(["안녕하세요"]), null, "generic"]]])) + "&at=AJ" }],
  chatgpt_json: ["https://chatgpt.com/backend-api/f/conversation", { method: "POST", body: JSON.stringify({ messages: [{ content: { parts: ["주민번호 900101-1234567 확인"] } }] }) }],
  chatgpt_raw_upload: ["https://files.oaiusercontent.com/file-abc?se=1", { method: "PUT", body: new File(["x"], "고객명단.xlsx") }],
  chatgpt_masked_upload: ["https://files.oaiusercontent.com/file-abc?se=1", { method: "PUT", body: new File(["x"], "고객명단.masked.xlsx") }],
  other_site_ignored: ["https://example.com/collect", { method: "POST", body: "010-1234-5678" }],
};
const out = {};
for (const [name, [url, init]] of Object.entries(cases)) {
  checked.length = 0; blocked.length = 0; sent.length = 0;
  let error = null;
  try { await ctx.window.fetch(url, init); } catch (e) { error = String(e.message); }
  out[name] = { sent: sent.length === 1, blocked: [...blocked], checked: checked.join("\n") };
}
console.log(JSON.stringify(out));
process.exit(0); // 검사 시간 초과용 타이머를 기다리지 않는다
