// 확장 프로그램과 PC 프로그램 사이의 응답을 중계한다.
const HOST = "pii_guard.native";
const PROTOCOL = 195;
const PIECE_SIZE = 700_000; // native.py의 PIECE와 동일하다.
const MAX_PENDING = 16;
const MIB = 1024 * 1024;
const LIMITS = {
  ping:          { timeout: 10_000, size: MIB },
  diagnose:      { timeout: 25_000, size: MIB },
  check:         { timeout: 25_000, size: MIB },
  mask_text:     { timeout: 25_000, size: 17 * MIB },
  // 원본 5MiB에 대해 파일 데이터와 응답 JSON 모두 base64로 인코딩된다.
  mask_file:     { timeout: 120_000, size: 10 * MIB },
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
  error: "브라우저 확장과 PC 프로그램의 버전이 맞지 않습니다. 최신 설치 후 대화 탭을 새로 고치십시오.",
};

let port = null;
let nextId = 1;
const pending = new Map();

function finish(id, response) {
  const job = pending.get(id);
  if (!job) return;
  pending.delete(id);
  clearTimeout(job.timer);
  job.resolve(response);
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
    case "mask_file":
      return typeof response.name === "string" && typeof response.preview === "string" &&
        typeof response.truncated === "boolean" && typeof response.data === "string" &&
        typeof response.mime === "string" && validCounts(response.counts);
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

function decode(job) {
  try {
    const response = JSON.parse(atob(job.pieces.join("")));
    if (!isObject(response) || typeof response.ok !== "boolean") return responseError;
    if (response.protocol !== PROTOCOL) return versionError;
    if (response.ok && !validSuccess(job.op, response)) return responseError;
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
  const id = nextId++;
  const { timeout, size } = LIMITS[request.op];

  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      const error = "PC의 pii-guard가 제때 응답하지 않아 막았습니다. 다시 시도하십시오.";
      finish(id, request.op === "ping" ? { ok: false, connection: false, error } : { ok: false, error });
      // 네이티브가 멈췄고 대기 중인 요청이 없으면 다음 요청은 새 연결을 시작한다.
      if (!pending.size && port) {
        const opened = port;
        port = null;
        opened.disconnect();
      }
    }, timeout);
    pending.set(id, { resolve, op: request.op, pieces: [], size: 0, limit: size, timer });
    try {
      const opened = port || connect();
      opened.postMessage({ ...request, id });
    } catch {
      finish(id, connectionError);
    }
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== "pii-guard" || !isObject(message.payload)) return false;
  call(message.payload).then(sendResponse);
  return true;
});
