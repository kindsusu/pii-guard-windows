// 확장 프로그램과 PC 프로그램 사이의 응답을 중계한다.
const HOST = "pii_guard.native";
const PROTOCOL = 195;
const PIECE_SIZE = 700_000; // native.py의 PIECE와 동일하다.
const MAX_PENDING = 16;
const MIB = 1024 * 1024;
const ATTACHMENT_ORIGINS = new Set([
  "https://chatgpt.com", "https://claude.ai", "https://gemini.google.com", "http://127.0.0.1:8765",
]);
const OFFICE_MIME = {
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  hwpx: "application/hwp+zip",
  hwp: "application/x-hwp",
};
const LIMITS = {
  ping:          { timeout: 10_000, size: MIB },
  diagnose:      { timeout: 25_000, size: MIB },
  check:         { timeout: 25_000, size: MIB },
  mask_text:     { timeout: 25_000, size: 17 * MIB },
  // 원본 5MiB에 대해 파일 데이터와 응답 JSON 모두 base64로 인코딩된다.
  mask_file:     { timeout: 410_000, size: 10 * MIB },
  note:          { timeout: 25_000, size: MIB },
  restore_text:  { timeout: 25_000, size: 2 * MIB },
  inspect_reply: { timeout: 25_000, size: MIB },
};

const connectionError = {
  ok: false,
  connection: false,
  error: "PC의 pii-guard에 연결하지 못해 막았습니다. 'pii-guard native-install'을 확인하십시오.",
};
const responseError = { ok: false, error: "PC 프로그램의 검사 응답을 확인하지 못해 막았습니다." };
const versionError = {
  ok: false,
  connection: false,
  error: "브라우저 확장과 PC 프로그램의 버전이 맞지 않습니다. 초안을 보관한 뒤 PC 프로그램과 확장을 업데이트하고 대화 탭을 다시 여세요.",
};

let port = null;
let idleTimer;
let attachmentWindowUntil = 0;
const IDLE_MS = 20_000;
const ATTACHMENT_WINDOW_MS = 10 * 60_000;
function disconnectIdle() {
  clearTimeout(idleTimer);
  if (!port || pending.size) return;
  const old = port;
  port = null;
  attachmentWindowUntil = 0;
  old.disconnect();
}
let nextId = 1;
const pending = new Map();

function finish(id, response) {
  const job = pending.get(id);
  if (!job) return;
  pending.delete(id);
  clearTimeout(job.timer);
  if (response.ok && job.op === "mask_file") attachmentWindowUntil = Date.now() + ATTACHMENT_WINDOW_MS;
  job.resolve(response);
  if (!pending.size && port) {
    // PC가 사본의 해시를 이 연결에 잠시 보관하므로 검토 시간 동안 유지한다.
    idleTimer = setTimeout(disconnectIdle, Math.max(IDLE_MS, attachmentWindowUntil - Date.now()));
  }
}

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function validCounts(counts, total) {
  if (!isObject(counts)) return false;
  const values = Object.values(counts);
  return values.every(isCount) && (total === undefined || values.reduce((sum, count) => sum + count, 0) === total);
}

function validFileFormat(response) {
  if (!Object.hasOwn(response, "format")) return true;
  if (response.strict !== false || typeof response.ocr !== "boolean" || typeof response.name !== "string") return false;
  const match = /^문서-(?:[1-9]|1[0-6])\.masked\.(pdf|xlsx|docx|pptx|hwpx|hwp)$/.exec(response.name);
  if (!match) return false;
  const ext = match[1];
  if (ext === "pdf") {
    return response.format === "safe-pdf-v3" && response.mime === "application/pdf" &&
      Number.isInteger(response.pages) && response.pages >= 1 && response.pages <= 100;
  }
  return response.format === "safe-office-v3" && response.mime === OFFICE_MIME[ext];
}

function validSuccess(op, response) {
  switch (op) {
    case "ping":
      return typeof response.version === "string" && typeof response.roster === "string" &&
        isCount(response.count) && typeof response.strict === "boolean";
    case "diagnose":
      return typeof response.detected === "boolean";
    case "check":
      return isCount(response.total) && validCounts(response.counts, response.total) &&
        typeof response.strict === "boolean";
    case "mask_text":
      return typeof response.text === "string" && typeof response.strict === "boolean" &&
        isCount(response.total) && validCounts(response.counts, response.total);
    case "mask_file": {
      if (!validFileFormat(response)) return false;
      return typeof response.name === "string" && typeof response.preview === "string" &&
        typeof response.truncated === "boolean" && typeof response.data === "string" &&
        typeof response.mime === "string" && validCounts(response.counts);
    }
    case "inspect_reply":
      return isCount(response.total) && validCounts(response.counts, response.total) && typeof response.unsafe === "boolean" &&
        isCount(response.tokens) && isCount(response.unknown) && response.unknown <= response.tokens &&
        typeof response.strict === "boolean";
    case "restore_text":
      return typeof response.text === "string" && isCount(response.restored) && response.restored > 0 &&
        response.unknown === 0 && typeof response.strict === "boolean";
    case "note":
      return true;
    default:
      return false;
  }
}

function validImageCopy(job, response) {
  const index = job.imageIndex;
  return job.image && Number.isInteger(index) && index >= 1 && index <= 16 &&
    response.format === "safe-image-v3" && response.mime === "image/png" &&
    response.name === `이미지-${index}.masked.png` && response.preview === "" &&
    response.ocr === true && response.truncated === false &&
    typeof response.strict === "boolean" && validCounts(response.counts) &&
    typeof response.data === "string" && /^iVBORw0KGg[opqr]/.test(response.data);
}

function decode(job) {
  try {
    const response = JSON.parse(atob(job.pieces.join("")));
    if (!isObject(response) || typeof response.ok !== "boolean") return responseError;
    if (response.protocol !== PROTOCOL) return versionError;
    if (response.ok) {
      const image = job.op === "mask_file" && (job.image || response.format === "safe-image-v3");
      if (!(image ? validImageCopy(job, response) : validSuccess(job.op, response))) return responseError;
    }
    if (!response.ok) {
      // 실패 응답의 데이터 필드를 중계하지 않는다.
      return typeof response.error === "string" && response.error.length <= 500
        ? { ok: false, protocol: PROTOCOL, error: response.error }
        : responseError;
    }
    return response;
  } catch {
    return responseError;
  }
}

function receive(opened, message) {
  if (port !== opened || !isObject(message) || !Number.isSafeInteger(message.id)) return;
  const job = pending.get(message.id);
  if (!job) return; // 시간 초과 등으로 이미 종료된 요청의 응답
  const { id, seq, last, piece } = message;
  if (seq !== job.pieces.length || typeof last !== "boolean" || typeof piece !== "string" ||
      !piece.length || piece.length > PIECE_SIZE || piece.length % 4 !== 0 ||
      (!last && piece.length !== PIECE_SIZE) ||
      !(last ? /^[A-Za-z0-9+/]+={0,2}$/.test(piece) : /^[A-Za-z0-9+/]+$/.test(piece)) ||
      job.size + piece.length > job.limit) {
    finish(id, responseError);
    return;
  }
  job.pieces.push(piece);
  job.size += piece.length;
  if (last) finish(id, decode(job));
}

function connect() {
  const opened = chrome.runtime.connectNative(HOST);
  port = opened;
  opened.onMessage.addListener((message) => receive(opened, message));
  opened.onDisconnect.addListener(() => {
    // 런타임 연결 오류를 여기서 읽어 브라우저 콘솔의 중복 출력을 막는다.
    void chrome.runtime.lastError;
    if (port !== opened) return;
    port = null;
    attachmentWindowUntil = 0;
    clearTimeout(idleTimer);
    for (const id of pending.keys()) finish(id, connectionError);
  });
  return opened;
}

function call(request) {
  if (typeof request.op !== "string" || !Object.hasOwn(LIMITS, request.op)) {
    return Promise.resolve(responseError);
  }
  if (pending.size >= MAX_PENDING) {
    return Promise.resolve({ ok: false, error: "대기 중인 검사가 너무 많습니다. 잠시 후 다시 시도하십시오." });
  }
  clearTimeout(idleTimer);
  const id = nextId++;
  const { timeout, size } = LIMITS[request.op];

  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      const error = "PC의 pii-guard가 제때 응답하지 않아 막았습니다. 다시 시도하십시오.";
      finish(id, request.op === "ping" ? { ok: false, connection: false, error } : { ok: false, error });
      // 네이티브가 멈췄고 대기 중인 요청이 없으면 다음 요청은 새 연결을 시작한다.
      disconnectIdle();
    }, timeout);
    pending.set(id, { resolve, op: request.op, pieces: [], size: 0, limit: size, timer,
      image: request.format === "safe-image-v3", imageIndex: request.index });
    try {
      const opened = port || connect();
      opened.postMessage({ ...request, id });
    } catch {
      finish(id, connectionError);
      disconnectIdle();
    }
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type !== "pii-guard" || !isObject(message.payload)) return false;
  const payload = { ...message.payload };
  delete payload.site;
  if (payload.op === "mask_file" || payload.op === "check" && payload.fileCount) {
    try {
      const url = new URL(sender.url || sender.tab?.url);
      if (!ATTACHMENT_ORIGINS.has(url.origin) || (sender.frameId !== undefined && sender.frameId !== 0)) {
        sendResponse(responseError);
        return false;
      }
      payload.site = url.hostname;
    } catch {
      sendResponse(responseError);
      return false;
    }
  }
  call(payload).then(sendResponse);
  return true;
});

// 동봉판만 자체 폴더의 새 버전을 반영한다. 스토어판은 브라우저가 업데이트한다.
// 열려 있는 대화 탭은 새로고침하지 않는다. 등록된 사이트를 전부 닫은 뒤에만 교체한다.
const UNPACKED_ID = "monogofkccggcmdcldncplihpcenmiim";
let updating = false;

function newer(candidate, current) {
  const valid = value => typeof value === "string" && /^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(value);
  if (!valid(candidate) || !valid(current)) return false;
  const parts = current.split(".").map(Number);
  for (const [i, n] of candidate.split(".").map(Number).entries()) {
    if (n !== parts[i]) return n > parts[i];
  }
  return false;
}

async function refreshUnpacked() {
  if (updating || pending.size || chrome.runtime.id !== UNPACKED_ID) return;
  updating = true;
  try {
    const current = chrome.runtime.getManifest();
    const active = async () => (await chrome.tabs.query({ url: current.host_permissions })).length > 0;
    if (attachmentWindowUntil && !await active() && !pending.size) disconnectIdle();
    const url = chrome.runtime.getURL("manifest.json");
    const file = await fetch(url, { cache: "no-store" });
    if (!file.ok) return;
    const next = await file.json();
    if (next.name !== current.name || next.key !== current.key || !newer(next.version, current.version)) return;
    if (await active() || pending.size) return;
    const marker = current.version + ":" + next.version;
    if ((await chrome.storage.local.get("reloadAttempt")).reloadAttempt === marker) return;
    // 보호 탭이 모두 닫혔으므로 사본 승인도 보관할 필요가 없다.
    disconnectIdle();
    // 설치 중이거나 다른 폴더의 호스트라면 연결 성공 전까지 기다린다.
    const result = await call({ op: "ping" });
    if (!result.ok || result.version !== next.version || await active() || pending.size) return;
    await chrome.storage.local.set({ reloadAttempt: marker });
    if (await active() || pending.size) {
      await chrome.storage.local.remove("reloadAttempt");
      return;
    }
    disconnectIdle();
    chrome.runtime.reload();
  } catch {
    // 파일 교체 중·스토리지 접근 실패 시 현재 보호를 유지한다. 페이지를 강제로 바꾸지 않는다.
  } finally {
    updating = false;
  }
}

if (chrome.runtime.id === UNPACKED_ID) {
  chrome.runtime.onStartup.addListener(refreshUnpacked);
  chrome.tabs.onRemoved.addListener(refreshUnpacked);
}
