// 지원 사이트의 요청을 보내기 전에 본문과 승인된 가명 첨부를 확인한다.
// 첨부 승인표와 PC 프로그램 연결은 별도의 브라우저 실행 환경(content.js)에 둔다.
(() => {
  const aiSession = globalThis.piiGuardAiSession;
  const WATCH = /completion|chat_conversations|upload|convert_document|\/files|\/api\/send|\/api\/upload|backend-api|oaiusercontent|content-push\.googleapis/i;
  const UPLOAD_PATH = /\/(?:files|upload|convert_document)(?:\/|$)/i;
  const UPLOAD_HOST = /(?:^|\.)oaiusercontent\.com$|^content-push\.googleapis\.com$/i;
  const MAX_FILE_BYTES = 5 * 1024 * 1024;
  const MAX_BODY_BYTES = 21 * 1024 * 1024; // 20MiB 첨부와 폼 인코딩 여유
  const MAX_FILE_COUNT = 16;
  const MAX_TEXT_CHARS = 2 * 1024 * 1024;
  const CHECK_FAILED = { code: "check-failed", message: "pii-guard 검사에 실패해 막았습니다." };
  const UNREADABLE = { code: "unreadable-request", message: "pii-guard: 내용을 검사할 수 없는 요청이라 막았습니다." };

  const CHATGPT = "https://chatgpt.com";
  const authEndpoint = /^(?:\/(?:api|backend-api|backend-anon))?\/auth\/(?:login|log-in|signin|sign-in|signup|sign-up|logout|log-out|signout|sign-out|verify|verify-email|verify-phone|callback(?:\/(?:credentials|google|apple|saml|okta))?|token|session|mfa(?:\/(?:challenge|verify))?)\/?$/i;
  const directAuthEndpoint = /^\/(?:login|log-in|signin|sign-in|signup|sign-up|logout|log-out|signout|sign-out|verify)(?:\/(?:email|phone|code|otp))?\/?$/i;

  function authRequest(url, method) {
    if (!/^(?:POST|PUT|PATCH)$/i.test(method)) return false;
    const from = new URL(location.href);
    const target = new URL(url, from);
    if (![CHATGPT, "https://claude.ai", "https://gemini.google.com"].includes(from.origin) || target.username || target.password) return false;
    if (target.origin === from.origin) {
      return authEndpoint.test(target.pathname) || directAuthEndpoint.test(target.pathname);
    }
    if (from.origin === "https://chatgpt.com" && target.origin === "https://auth.openai.com") {
      return authEndpoint.test(target.pathname) || directAuthEndpoint.test(target.pathname) ||
        /^\/(?:oauth\/token|u\/(?:login|signup)(?:\/(?:identifier|password|passwordless-email-challenge))?)\/?$/i.test(target.pathname);
    }
    if (target.origin === "https://accounts.google.com") {
      return /^\/(?:v3\/signin\/(?:identifier|challenge\/(?:pwd|totp))|_\/signin\/sl\/lookup)\/?$/i.test(target.pathname);
    }
    return false;
  }

  document.addEventListener("pii-guard:probe", () => {
    document.dispatchEvent(new CustomEvent("pii-guard:ready"));
  });
  let seq = 0;
  const waiting = new Map();

  document.addEventListener("pii-guard:result", (e) => {
    let res;
    try {
      res = JSON.parse(e.detail);
    } catch {
      return;
    }
    const done = waiting.get(res?.id);
    if (done) done(res);
  });

  function ask(text, files, signal) {
    return new Promise((resolve) => {
      const id = ++seq;
      function done(result) {
        waiting.delete(id);
        clearTimeout(timeout);
        signal?.removeEventListener("abort", cancelled);
        resolve(result);
      }
      const cancelled = () => done(null);
      if (signal?.aborted) {
        resolve(null);
        return;
      }
      const timeout = setTimeout(() =>
        done({ ok: false, error: "pii-guard 검사가 제때 끝나지 않아 막았습니다." }), 30000);
      waiting.set(id, done);
      signal?.addEventListener("abort", cancelled, { once: true });
      document.dispatchEvent(new CustomEvent("pii-guard:check", { detail: JSON.stringify({ id, text, files }) }));
    });
  }

  // Gemini f.req 등은 글 안에 다시 JSON을 넣기도 한다.
  function parseJson(text) {
    try {
      return JSON.parse(text, (key, value, context) => {
        // 정수 정밀도에 맞춰 반올림된 값 대신 실제 전송할 숫자 표기를 본다.
        if (typeof value !== "number") return value;
        if (context?.source !== undefined) return context.source;
        if (Number.isSafeInteger(value)) return String(value);
        throw new TypeError("숫자 원문을 읽을 수 없습니다.");
      });
    } catch {
      return undefined;
    }
  }

  function fields(value, add, key = "", depth = 0) {
    if (depth > 64) throw new TypeError("중첩된 요청을 읽을 수 없습니다.");
    if (Array.isArray(value)) {
      for (const item of value) fields(item, add, key, depth + 1);
    } else if (value && typeof value === "object") {
      for (const [name, item] of Object.entries(value)) {
        add(name);
        fields(item, add, name, depth + 1);
      }
    } else if (typeof value === "string" || typeof value === "number") {
      // 암호·기밀 표지처럼 필드와 값이 함께 있어야 하는 탐지 규칙을 적용한다.
      const scalar = String(value);
      add(key ? `${key}=${scalar}` : scalar);
      if (typeof value === "string" && /^[\[{"]/.test(value.trimStart())) {
        const nested = parseJson(value);
        if (nested !== undefined) fields(nested, add, key, depth + 1);
      }
    }
  }

  async function fileFingerprint(blob, name = typeof blob.name === "string" ? blob.name : null) {
    if (blob.size === 0 || blob.size > MAX_FILE_BYTES || (name !== null && (!name || name.length > 255))) {
      throw new TypeError("첨부 파일을 검사할 수 없습니다.");
    }
    const hash = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
    const sha256 = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
    return { name, size: blob.size, sha256 };
  }

  // 검사와 전송에 같은 사본을 쓴다. FormData와 URLSearchParams는 그동안 바뀔 수 있다.
  function copyBody(body) {
    if (body instanceof FormData) {
      const copy = new FormData();
      for (const [key, value] of body) copy.append(key, value);
      return copy;
    }
    return body instanceof URLSearchParams ? new URLSearchParams(body) : body;
  }

  async function inspectBody(body) {
    const out = [], blobs = [];
    let charCount = 0;
    const add = (text) => {
      charCount += text.length + 1;
      if (charCount > MAX_TEXT_CHARS) throw new TypeError("요청 본문이 너무 깁니다.");
      out.push(text);
    };
    if (typeof body === "string") {
      if (body.length > MAX_TEXT_CHARS) throw new TypeError("요청 본문이 너무 깁니다.");
      const json = parseJson(body);
      if (json !== undefined) fields(json, add);
      else if (/^[\w.\-%]+=[^\s]*$/.test(body)) body = new URLSearchParams(body);
      else add(body);
    }
    if (body instanceof URLSearchParams || body instanceof FormData) {
      for (const [key, value] of body) {
        add(key);
        if (typeof value === "string") fields(value, add, key);
        else blobs.push([value]);
      }
    } else if (body instanceof Blob) {
      blobs.push([body]);
    } else if (body != null && typeof body !== "string") {
      return null; // ArrayBuffer·스트림·Document 등 출처와 형식을 확인할 수 없는 본문
    }
    return inspectParts(out, blobs);
  }

  async function inspectParts(out, blobs) {
    const text = out.join("\n");
    if (text.length > MAX_TEXT_CHARS || blobs.length > MAX_FILE_COUNT ||
        blobs.reduce((total, [blob]) => total + blob.size, 0) > MAX_BODY_BYTES - 1024 * 1024) return null;
    const files = [];
    for (const [blob, name] of blobs) files.push(await fileFingerprint(blob, name));
    return { text, files };
  }

  async function readRequestBody(request) {
    const signal = request.signal;
    signal.throwIfAborted();
    const reader = request.clone().body.getReader();
    // 복제본의 취소는 원래 요청의 본문 소비를 기다릴 수 있다.
    const cancelRead = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener("abort", cancelRead, { once: true });
    const chunks = [];
    let size = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        signal.throwIfAborted();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_BODY_BYTES) throw new TypeError("요청 본문이 너무 큽니다.");
        chunks.push(value);
      }
    } catch (error) {
      cancelRead();
      throw error;
    } finally {
      signal.removeEventListener("abort", cancelRead);
      reader.releaseLock();
    }
    const data = new Uint8Array(size);
    let pos = 0;
    for (const chunk of chunks) {
      data.set(chunk, pos);
      pos += chunk.byteLength;
    }
    return data;
  }

  async function inspectRequest(request, originalBody) {
    if (!request.body) return inspectBody(null);
    if (originalBody != null && !(typeof originalBody === "string" || originalBody instanceof Blob ||
        originalBody instanceof FormData || originalBody instanceof URLSearchParams)) return null;
    const type = request.headers.get("Content-Type") || "";
    const mime = type.split(";", 1)[0].trim().toLowerCase();
    const data = await readRequestBody(request);
    if (originalBody instanceof Blob) {
      const name = typeof originalBody.name === "string" ? originalBody.name : null;
      return inspectParts([], [[new Blob([data]), name]]);
    }
    if (mime === "multipart/form-data") {
      const response = new Response(data, { headers: { "Content-Type": type } });
      return inspectBody(await response.formData());
    }
    if (originalBody instanceof FormData) return null;
    const { hostname, pathname } = new URL(request.url);
    const possibleUpload = UPLOAD_HOST.test(hostname) || UPLOAD_PATH.test(pathname);
    if (mime === "application/octet-stream" || (!mime && originalBody == null) ||
        (possibleUpload && mime.startsWith("text/"))) {
      return inspectParts([], [[new Blob([data]), null]]);
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(data);
    if (mime === "application/x-www-form-urlencoded") return inspectBody(new URLSearchParams(text));
    if (!mime || mime.startsWith("text/") || /^application\/(?:[\w.+-]+\+)?json$/.test(mime)) {
      return inspectBody(text);
    }
    return null;
  }

  function watched(url) {
    try {
      const u = new URL(url, location.href);
      return u.origin === location.origin || WATCH.test(u.href);
    } catch {
      return true;
    }
  }

  const LOGIN_REQUIRED = { code: "login-required",
    message: "AI 사이트에 로그인한 뒤 대화나 파일 첨부를 다시 시도하세요." };

  function userRequest(url, hasFiles) {
    if (hasFiles) return true;
    try {
      const target = new URL(url, location.href);
      const { pathname, hostname, origin } = target;
      if (UPLOAD_HOST.test(hostname) || UPLOAD_PATH.test(pathname)) return true;
      if (origin !== location.origin) return false;
      return pathname === "/api/send" ||
        (origin === CHATGPT && /^\/backend-(?:api|anon)\/(?:f\/)?conversation(?:\/prepare)?\/?$/.test(pathname)) ||
        (origin === "https://claude.ai" && /\/chat_conversations\/[^/]+\/(?:completion|retry_completion)\/?$/.test(pathname)) ||
        (origin === "https://gemini.google.com" && /\/StreamGenerate\/?$/.test(pathname));
    } catch {
      return true;
    }
  }

  function requestMode(url, method, hasFiles = false) {
    if (!/^(POST|PUT|PATCH)$/i.test(method) || !watched(url)) return "ignore";
    try {
      if (!hasFiles && authRequest(url, method)) return "ignore";
      if (aiSession.ready()) return "check";
    } catch {
      return "blocked";
    }
    return userRequest(url, hasFiles) ? "blocked" : "ignore";
  }

  function containsFile(body) {
    return body instanceof Blob || (body instanceof FormData &&
      Array.from(body.values()).some(value => value instanceof Blob));
  }

  function isMember() {
    return !!aiSession.ready();
  }

  async function verdict(parts, signal) {
    signal?.throwIfAborted();
    if (parts === null) return UNREADABLE;
    if (!parts.files.length && !parts.text.trim()) return null;
    const res = await ask(parts.text, parts.files, signal);
    signal?.throwIfAborted();
    if (res.ok !== true || !Number.isSafeInteger(res.total) || res.total < 0) {
      return {
        code: res.code === "raw-upload" ? "raw-upload" : CHECK_FAILED.code,
        message: typeof res.error === "string" && res.error || CHECK_FAILED.message,
      };
    }
    if (res.total > 0) {
      return { code: "sensitive", total: res.total, message: `pii-guard: 보내려는 내용에 보호할 항목 ${res.total}건이 남아 있어 막았습니다.` };
    }
    return null;
  }

  function report(problem, url, hasFiles = false) {
    if (problem === LOGIN_REQUIRED && aiSession.screen()) return;
    const notice = problem.code === "sensitive" && !userRequest(url, hasFiles) ?
      { code: "sensitive-background" } : problem;
    document.dispatchEvent(new CustomEvent("pii-guard:blocked", { detail: JSON.stringify(notice) }));
  }

  const originalFetch = window.fetch;
  window.fetch = async function (input, init) {
    const url = input instanceof Request ? input.url : String(input);
    const options = init == null ? undefined : { ...init };
    const method = options?.method ?? (input instanceof Request ? input.method : "GET");
    const hasFiles = containsFile(options?.body) ||
      (input instanceof Request && /^multipart\/form-data\b/i.test(input.headers.get("Content-Type") || ""));
    const mode = requestMode(url, method, hasFiles);
    if (mode === "ignore") return originalFetch.call(this, input, options);
    if (mode === "blocked") {
      report(LOGIN_REQUIRED, url, hasFiles);
      throw new TypeError(LOGIN_REQUIRED.message);
    }
    const signal = options?.signal === undefined && input instanceof Request ? input.signal : options?.signal;
    signal?.throwIfAborted();
    let request;
    let problem;
    try {
      request = new Request(input, options);
      const parts = await inspectRequest(request, options?.body);
      problem = isMember() ? await verdict(parts, request.signal) : LOGIN_REQUIRED;
    } catch {
      problem = UNREADABLE;
    }
    request?.signal.throwIfAborted();
    signal?.throwIfAborted();
    if (!isMember()) problem = LOGIN_REQUIRED;
    if (problem) {
      report(problem, url, hasFiles);
      throw new TypeError(problem.message);
    }
    return originalFetch.call(this, request);
  };

  const xhrs = new WeakMap();
  const xhr = XMLHttpRequest.prototype;
  const open = xhr.open;
  const send = xhr.send;
  const abort = xhr.abort;
  const setRequestHeader = xhr.setRequestHeader;
  xhr.open = function (method, url, ...rest) {
    const previous = xhrs.get(this);
    const info = { method: String(method), url: String(url), synchronous: rest[0] === false, inspection: null };
    xhrs.set(this, info);
    try {
      const result = open.call(this, info.method, info.url, ...rest);
      previous?.inspection?.abort();
      return result;
    } catch (error) {
      if (xhrs.get(this) === info) {
        if (previous) xhrs.set(this, previous);
        else xhrs.delete(this);
      }
      throw error;
    }
  };
  xhr.abort = function () {
    xhrs.get(this)?.inspection?.abort();
    return abort.call(this);
  };
  xhr.setRequestHeader = function (...args) {
    if (xhrs.get(this)?.inspection) throw new DOMException("요청을 검사하고 있습니다.", "InvalidStateError");
    return setRequestHeader.apply(this, args);
  };
  xhr.send = function (body) {
    const info = xhrs.get(this);
    if (!info) return send.call(this, body);
    const hasFiles = containsFile(body);
    const mode = requestMode(info.url, info.method, hasFiles);
    if (mode === "ignore") return send.call(this, body);
    if (mode === "blocked") {
      report(LOGIN_REQUIRED, info.url, hasFiles);
      if (info.synchronous) throw new TypeError(LOGIN_REQUIRED.message);
      queueMicrotask(() => {
        if (xhrs.get(this) === info) this.dispatchEvent(new ProgressEvent("error"));
      });
      return;
    }
    if (info.inspection) throw new DOMException("요청을 검사하고 있습니다.", "InvalidStateError");
    if (info.synchronous) {
      report(UNREADABLE, info.url, hasFiles);
      throw new TypeError(UNREADABLE.message);
    }
    info.inspection = new AbortController();
    const { signal } = info.inspection;
    let snapshot;
    const inspect = async () => {
      snapshot = copyBody(body);
      const parts = await inspectBody(snapshot);
      return isMember() ? verdict(parts, signal) : LOGIN_REQUIRED;
    };
    inspect().catch(() => UNREADABLE).then((problem) => {
      // 검사 중 open/abort가 호출된 요청은 보낼 수 없다.
      if (signal.aborted || xhrs.get(this) !== info) return;
      if (!isMember()) problem = LOGIN_REQUIRED;
      if (problem) {
        report(problem, info.url, hasFiles);
        this.dispatchEvent(new ProgressEvent("error"));
        return;
      }
      send.call(this, snapshot);
    }).catch(() => {
      if (!signal.aborted && xhrs.get(this) === info) this.dispatchEvent(new ProgressEvent("error"));
    });
  };

  if (navigator.sendBeacon) {
    const beacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url, data) {
      if (data != null && requestMode(String(url), "POST", containsFile(data)) !== "ignore") return false;
      return beacon(url, data);
    };
  }
})();
