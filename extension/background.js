// 확장 프로그램 ↔ PC의 pii-guard(네이티브 연결) 중계.
const HOST = "pii_guard.native";
let port = null;
let nextId = 1;
const pending = new Map();
const connectionError = {
  ok: false,
  connection: false,
  error: "PC의 pii-guard에 연결하지 못해 막았습니다. 'pii-guard native-install'을 확인하십시오.",
};

function finish(id, response) {
  const job = pending.get(id);
  if (!job) return;
  pending.delete(id);
  clearTimeout(job.timer);
  job.resolve(response);
}

function connect() {
  const opened = chrome.runtime.connectNative(HOST);
  port = opened;
  opened.onMessage.addListener((msg) => {
    if (port !== opened) return;
    const job = pending.get(msg.id);
    if (!job) return;
    job.pieces.push(msg.piece);
    if (!msg.last) return;
    try {
      finish(msg.id, JSON.parse(atob(job.pieces.join(""))));
    } catch {
      finish(msg.id, { ok: false, error: "pii-guard 응답을 읽지 못해 막았습니다." });
    }
  });
  opened.onDisconnect.addListener(() => {
    // 런타임 연결 오류는 이 콜백에서 읽어야 브라우저가 콘솔에 별도로 기록하지 않는다.
    const reason = chrome.runtime.lastError?.message;
    if (port !== opened) return;
    port = null;
    for (const id of pending.keys()) finish(id, { ...connectionError, detail: reason });
  });
  return opened;
}

function call(request) {
  return new Promise((resolve) => {
    const id = nextId++;
    const timeout = request.op === "mask_file" ? 120000 : request.op === "ping" ? 10000 : 25000;
    const timer = setTimeout(() => finish(id, {
      ok: false,
      connection: request.op === "ping" ? false : undefined,
      error: "PC의 pii-guard가 제때 응답하지 않아 막았습니다. 다시 시도하십시오.",
    }), timeout);
    pending.set(id, { resolve, pieces: [], timer });
    try {
      const opened = port || connect();
      opened.postMessage({ ...request, id });
    } catch {
      finish(id, connectionError);
    }
  });
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (!request || request.type !== "pii-guard" || !request.payload) return false;
  call(request.payload).then(sendResponse);
  return true;
});
