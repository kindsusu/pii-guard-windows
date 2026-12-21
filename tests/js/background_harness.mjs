import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(process.argv[2], "utf8");
const pieceSize = 700_000;
const success = (fields = {}) => ({ protocol: 195, ok: true, ...fields });

function encode(value) {
  // Python 호스트의 ensure_ascii=True와 같은 형식으로 응답을 만든다.
  const ascii = JSON.stringify(value).replace(/[^\x00-\x7f]/g, char =>
    "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0"));
  return Buffer.from(ascii, "ascii").toString("base64");
}

function frames(id, value) {
  const encoded = encode(value);
  const messages = [];
  for (let offset = 0; offset < encoded.length; offset += pieceSize) {
    messages.push({
      id,
      seq: messages.length,
      last: offset + pieceSize >= encoded.length,
      piece: encoded.slice(offset, offset + pieceSize),
    });
  }
  return messages;
}

function fixture(options = {}) {
  let refresh;
  let reloads = 0;
  let marker;
  let active = options.active;
  const manifest = { name: "PII Guard", version: "1.9.7", key: "fixture", host_permissions: ["https://chatgpt.com/*"] };
  let handleMessage;
  let now = 0;
  let nextTimer = 0;
  let runtimeError;
  let failConnect = false;
  const ports = [];
  const timers = new Map();

  function connectNative(name) {
    assert.equal(name, "pii_guard.native");
    if (failConnect) throw new Error("synthetic connect failure");
    let receive;
    let disconnect;
    const port = {
      requests: [],
      onMessage: { addListener(fn) { receive = fn; } },
      onDisconnect: { addListener(fn) { disconnect = fn; } },
      emit(frame) { receive(frame); },
      emitResponse(id, value) {
        for (const frame of frames(id, value)) receive(frame);
      },
      postMessage(request) { this.requests.push(request); },
      disconnect() {
        this.closed = true;
        runtimeError = { message: "synthetic OS path" };
        disconnect();
        runtimeError = undefined;
      },
    };
    ports.push(port);
    return port;
  }

  vm.runInNewContext(source, {
    atob, URL, Date: {now: () => now},
    fetch: async url => {
      assert.equal(url, "local/manifest.json");
      return { ok: true, json: async () => ({ ...manifest, version: options.version || "1.9.7" }) };
    },
    chrome: {
      tabs: { onRemoved: { addListener(fn) { refresh = fn; } },
              async query(filter) { assert.equal(filter.url, manifest.host_permissions); return active ? [{}] : []; } },
      storage: { local: {
        async get() { return {reloadAttempt: marker}; },
        async set(data) { marker = data.reloadAttempt; },
        async remove() { marker = undefined; },
      } },
      runtime: {
        id: options.id || "monogofkccggcmdcldncplihpcenmiim",
        onStartup: { addListener(fn) { refresh = fn; } },
        getManifest: () => manifest,
        getURL: path => "local/" + path,
        reload() { reloads++; },
        connectNative,
        get lastError() { return runtimeError; },
        onMessage: { addListener(fn) { handleMessage = fn; } },
      },
    },
    setTimeout(fn, delay) {
      timers.set(++nextTimer, { fn, delay, deadline: now + delay });
      return nextTimer;
    },
    clearTimeout(id) { timers.delete(id); },
  });

  function request(op, fields = {}, sender = { url: "https://chatgpt.com/c/synthetic", frameId: 0 }, staysOpen = true) {
    let resolve;
    const response = new Promise(done => { resolve = done; });
    const result = handleMessage({ type: "pii-guard", payload: { op, ...fields } }, sender, resolve);
    assert.equal(result, staysOpen);
    return response;
  }

  function advance(ms) {
    now += ms;
    for (const [id, timer] of timers) {
      if (timer.deadline <= now) {
        timers.delete(id);
        timer.fn();
      }
    }
  }

  return {
    request, advance,
    get refresh() { return refresh; },
    get reloads() { return reloads; },
    set active(value) { active = value; },
    get port() { return ports.at(-1); },
    get lastRequest() { return ports.at(-1).requests.at(-1); },
    get timerCount() { return [...timers.values()].filter(t => t.fn.name !== "disconnectIdle").length; },
    set failConnect(value) { failConnect = value; },
  };
}

async function nativeResponses() {
  const f = fixture();
  const cases = {
    ping: { version: "1.9.5", roster: "ok", count: 0, strict: false },
    diagnose: { detected: true },
    check: { total: 0, counts: {}, strict: false },
    mask_text: { text: "가명된 상담 확인 ✅", total: 1, counts: { 이름: 1 }, strict: false },
    inspect_reply: { total: 0, counts: {}, strict: false, tokens: 1, unknown: 0, unsafe: false },
    note: {},
    restore_text: { text: "합성 이름", restored: 1, unknown: 0, strict: false },
  };
  for (const [op, fields] of Object.entries(cases)) {
    const response = f.request(op);
    f.port.emitResponse(f.lastRequest.id, success(fields));
    assert.deepEqual(JSON.parse(JSON.stringify(await response)), success(fields));
  }
  assert.equal(f.timerCount, 0);
}

async function fullSizeKoreanAttachment() {
  const f = fixture();
  const data = Buffer.alloc(5 * 1024 * 1024, 65).toString("base64");
  const name = "합성문서.masked.txt";
  const preview = "가명문서 😀".repeat(1000); // 8,000 Unicode 코드 포인트와 Python의 ASCII escape
  const response = f.request("mask_file", { data, name, id: 999 });
  assert.notEqual(f.lastRequest.id, 999);
  assert.equal(f.lastRequest.site, "chatgpt.com");
  const fragments = frames(f.lastRequest.id, success({
    name, data, preview, mime: "text/plain", truncated: false, counts: {},
  }));
  assert.ok(fragments.length > 1);
  for (const fragment of fragments) f.port.emit(fragment);
  const resolved = await response;
  assert.ok(resolved.ok);
  assert.equal(resolved.name, name);
  assert.equal(resolved.preview, preview);
  assert.equal(resolved.data, data);
  assert.equal(f.timerCount, 0);
}

async function attachmentSenderAndNativeFormat() {
  const f = fixture();
  for (const sender of [
    {url: "https://example.invalid/"}, {url: "https://chatgpt.com/", frameId: 2},
    {url: "http://chatgpt.com/"}, {},
  ]) {
    const refused = await f.request("mask_file", {site: "chatgpt.com"}, sender, false);
    assert.equal(refused.ok, false);
    assert.equal(f.port, undefined);
  }
  const office = {
    format: "safe-office-v3", name: "문서-1.masked.docx", preview: "가명 사본", data: "UEsDBA==",
    mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    truncated: false, strict: false, ocr: false, counts: {},
  };
  for (const changes of [{}, {mime: "application/pdf"}, {name: "original.docx"}, {strict: true}]) {
    const response = f.request("mask_file", {name: "source.docx", site: "example.invalid"});
    assert.equal(f.lastRequest.site, "chatgpt.com");
    for (const frame of frames(f.lastRequest.id, success({...office, ...changes}))) f.port.emit(frame);
    assert.equal((await response).ok, !Object.keys(changes).length);
  }
}

async function nativeAttachmentPortLivesThroughReview() {
  const f = fixture();
  const response = f.request("mask_file", {name: "source.txt"});
  const port = f.port;
  port.emitResponse(f.lastRequest.id, success({
    name: "가명.txt", preview: "샘플", data: "QQ==", mime: "text/plain", truncated: false, counts: {},
  }));
  assert.equal((await response).ok, true);
  f.advance(5 * 60_000);
  assert.ok(!port.closed);
  const checked = f.request("check", {fileCount: 1, format: "safe-copy-v3", files: []});
  assert.equal(f.port, port);
  port.emitResponse(f.lastRequest.id, success({total: 0, counts: {}, strict: false}));
  assert.equal((await checked).ok, true);
  f.advance(5 * 60_000);
  assert.equal(port.closed, true);

  const failed = f.request("mask_file", {name: "source.txt"});
  const secondPort = f.port;
  secondPort.emitResponse(f.lastRequest.id, {protocol: 195, ok: false, error: "지원하지 않는 파일"});
  assert.equal((await failed).ok, false);
  f.advance(20_000);
  assert.equal(secondPort.closed, true);

  const updating = fixture({active: true, version: "2.0.0"});
  const copied = updating.request("mask_file", {name: "source.txt"});
  const previous = updating.port;
  previous.emitResponse(updating.lastRequest.id, success({
    name: "가명.txt", preview: "샘플", data: "QQ==", mime: "text/plain", truncated: false, counts: {},
  }));
  assert.equal((await copied).ok, true);
  await updating.refresh();
  assert.ok(!previous.closed);
  updating.active = false;
  const refresh = updating.refresh();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(previous.closed);
  assert.equal(updating.lastRequest.op, "ping");
  updating.port.emitResponse(updating.lastRequest.id, success({
    version: "2.0.0", roster: "none", count: 0, strict: false,
  }));
  await refresh;
  assert.equal(updating.reloads, 1);
}

async function duplicateOrMissingSequences() {
  const f = fixture();
  for (const mode of ["duplicate", "gap", "non-final-short"]) {
    const response = f.request("mask_text");
    const first = { id: f.lastRequest.id, seq: 0, last: false, piece: "A".repeat(pieceSize) };
    if (mode === "non-final-short") {
      f.port.emit({ ...first, piece: "AAAA" });
    } else {
      f.port.emit(first);
      f.port.emit({ ...first, seq: mode === "gap" ? 2 : 0 });
    }
    assert.equal((await response).ok, false, mode);
  }
  assert.equal(f.timerCount, 0);
}

async function invalidFramesAndPayloads() {
  const f = fixture();
  for (const fields of [
    { piece: "A".repeat(pieceSize + 4) },
    { piece: "AA?=" },
    { piece: "" },
    { piece: "=AAA" },
    { piece: "AAAAA" },
    { piece: "AAAA" },
    { seq: "0" },
    { last: "true" },
  ]) {
    const response = f.request("check");
    f.port.emit({ id: f.lastRequest.id, seq: 0, last: true, piece: "e30=", ...fields });
    assert.equal((await response).ok, false, JSON.stringify(Object.keys(fields)));
  }
  for (const payload of [null, [], success({ total: -1, counts: {} }), success({ total: 0 }),
    { protocol: 195, ok: "true", total: 0 }, success({ total: 0, counts: [], strict: false }),
    success({ total: 0, counts: { 이름: 1 }, strict: false }), success({ total: 0, counts: {} })]) {
    const response = f.request("check");
    f.port.emitResponse(f.lastRequest.id, payload);
    assert.equal((await response).ok, false);
  }

  const oversized = f.request("check");
  const id = f.lastRequest.id;
  for (const frame of frames(id, success({ total: 0, counts: {}, strict: false, padding: "A".repeat(900_000) }))) f.port.emit(frame);
  assert.equal((await oversized).ok, false);
  assert.equal(f.timerCount, 0);
}

async function versionErrorAndSafeFailure() {
  const f = fixture();
  for (const protocol of [undefined, 190, "195"]) {
    const response = f.request("check");
    f.port.emitResponse(f.lastRequest.id, { protocol, ok: true, total: 0, counts: {}, strict: false });
    const rejected = await response;
    assert.equal(rejected.connection, false);
    assert.match(rejected.error, /버전/);
  }
  const response = f.request("restore_text");
  const error = "복원할 수 없는 내용입니다.";
  f.port.emitResponse(f.lastRequest.id, { protocol: 195, ok: false, error, text: "합성 원문" });
  assert.equal((await response).error, error);
  assert.equal((await response).text, undefined);
}

async function currentRequestsOnly() {
  const f = fixture();
  const first = f.request("check");
  const firstId = f.lastRequest.id;
  const second = f.request("check");
  const secondId = f.lastRequest.id;
  assert.notEqual(firstId, secondId);
  f.port.emitResponse(secondId + 1, success({ total: 99, counts: { 이름: 99 }, strict: false }));
  f.port.emitResponse(secondId, success({ total: 2, counts: { 이름: 2 }, strict: false }));
  f.port.emitResponse(secondId, success({ total: 99, counts: { 이름: 99 }, strict: false }));
  f.port.emitResponse(firstId, success({ total: 1, counts: { 이름: 1 }, strict: false }));
  assert.equal((await first).total, 1);
  assert.equal((await second).total, 2);
  assert.equal(f.timerCount, 0);
}

async function timeoutDiscardsLateResponse() {
  const f = fixture();
  const response = f.request("check");
  const stalePort = f.port;
  const staleRequest = f.lastRequest;
  stalePort.emit({ id: staleRequest.id, seq: 0, last: false, piece: "A".repeat(pieceSize) });
  f.advance(24_999);
  assert.equal(f.timerCount, 1);
  f.advance(1);
  assert.match((await response).error, /제때 응답/);
  assert.equal(f.timerCount, 0);
  assert.equal(stalePort.closed, true);

  const next = f.request("check");
  const { id } = f.lastRequest;
  stalePort.emitResponse(id, success({ total: 15, counts: { 이름: 15 }, strict: false }));
  f.port.emitResponse(staleRequest.id, success({ total: 10, counts: { 이름: 10 }, strict: false }));
  f.port.emitResponse(id, success({ total: 0, counts: {}, strict: false }));
  assert.equal((await next).total, 0);
}

async function disconnectAndQueueLimit() {
  const f = fixture();
  const requests = Array.from({ length: 16 }, () => f.request("check"));
  const overflow = await f.request("check");
  assert.equal(overflow.ok, false);
  assert.match(overflow.error, /대기 중인 검사/);
  assert.equal(f.port.requests.length, 16);
  f.port.disconnect();
  for (const result of await Promise.all(requests)) {
    assert.equal(result.connection, false);
    assert.equal(result.detail, undefined);
    assert.ok(!result.error.includes("synthetic OS path"));
  }
  assert.equal(f.timerCount, 0);
  f.failConnect = true;
  const response = await f.request("check");
  assert.equal(response.connection, false);
  assert.equal(f.timerCount, 0);
  assert.equal((await f.request("constructor")).ok, false);
}

async function idleAndRefresh() {
  const f = fixture({active: true, version: "1.10.0"});
  const first = f.request("check");
  const old = f.port;
  f.advance(20000);
  assert.ok(!old.closed);
  old.emitResponse(f.lastRequest.id, success({total: 0, counts: {}, strict: false}));
  await first;
  f.advance(19999);
  assert.ok(!old.closed);
  const second = f.request("check");
  f.advance(1000);
  assert.ok(!old.closed);
  f.port.emitResponse(f.lastRequest.id, success({total: 0, counts: {}, strict: false}));
  await second;
  f.advance(20000);
  assert.ok(old.closed);
  await f.refresh();
  assert.equal(f.reloads, 0);
  f.active = false;
  const refresh = f.refresh();
  await new Promise(resolve => setImmediate(resolve));
  assert.notEqual(f.port, old);
  assert.equal(f.lastRequest.op, "ping");
  f.port.emitResponse(f.lastRequest.id, success({version: "1.10.0", roster: "none", count: 0, strict: false}));
  await refresh;
  assert.equal(f.reloads, 1);
  await f.refresh();
  assert.equal(f.reloads, 1);
  for (const version of ["1.9.7", "1.9.6", "bogus"]) {
    const same = fixture({version});
    await same.refresh();
    assert.equal(same.port, undefined);
    assert.equal(same.reloads, 0);
  }
  assert.equal(fixture({id: "cbgnbnkcajfegcacinppmajoebdfploc"}).refresh, undefined);
}

async function safeImageResponses() {
  const f = fixture();
  const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";
  const good = {format: "safe-image-v3", name: "이미지-2.masked.png", preview: "", data: png,
    mime: "image/png", truncated: false, strict: false, ocr: true, counts: {"전화": 1}};
  for (const changes of [{}, {mime: "text/plain"}, {name: "이미지-1.masked.png"}, {data: "YQ=="},
                        {format: "safe-text-v3"}, {preview: "OCR 텍스트"}, {truncated: true},
                        {ocr: false}, {strict: undefined}, {counts: {"전화": -1}}]) {
    const request = f.request("mask_file", {format: "safe-image-v3", index: 2, name: "source.png"});
    f.port.emitResponse(f.lastRequest.id, success({...good, ...changes}));
    assert.equal((await request).ok, Object.keys(changes).length === 0);
  }
  const office = f.request("mask_file", {format: "safe-office-v3", index: 2, name: "source.docx"});
  f.port.emitResponse(f.lastRequest.id, success(good));
  assert.equal((await office).ok, false);
}

const tests = [safeImageResponses, idleAndRefresh, nativeResponses, fullSizeKoreanAttachment, attachmentSenderAndNativeFormat, nativeAttachmentPortLivesThroughReview, duplicateOrMissingSequences, invalidFramesAndPayloads,
  versionErrorAndSafeFailure, currentRequestsOnly, timeoutDiscardsLateResponse, disconnectAndQueueLimit];
for (const test of tests) await test();
console.log(`${tests.length} native messaging scenarios passed`);
