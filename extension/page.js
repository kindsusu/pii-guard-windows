// 2차 방어(페이지 안에서 실행). claude.ai·ChatGPT·Gemini가 서버로 보내는 요청을 나가기 직전에 한 번 더 검사한다.
// 글에 개인정보가 남아 있거나, 가명 처리하지 않은 파일을 올리려 하거나, 검사를 못 하면 요청을 막는다.
// 요청 내용을 고치지는 않는다(검사 후 차단만). 가명 처리는 입력 단계(content.js)에서 한다.
(() => {
  // 다른 사이트로 가는 요청 중에서는 이 주소만 본다. claude.ai(같은 출처)로 가는 본문 있는 요청은 모두 본다.
  // (프로젝트 지식·지침처럼 새로 생긴 주소로 글이 나가도 검사에서 빠지지 않게)
  // claude.ai: completion·chat_conversations·convert_document / ChatGPT: backend-api·파일 저장소 / Gemini: content-push(파일 올리기)
  const WATCH = /completion|chat_conversations|upload|convert_document|\/files|\/api\/send|\/api\/upload|backend-api|oaiusercontent|content-push\.googleapis/i;
  const MARK = ".masked";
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
    const done = waiting.get(res.id);
    if (done) {
      waiting.delete(res.id);
      done(res);
    }
  });

  function ask(text, files) {
    return new Promise((resolve) => {
      const id = ++seq;
      waiting.set(id, resolve);
      document.dispatchEvent(new CustomEvent("pii-guard:check", { detail: JSON.stringify({ id, text, files }) }));
      setTimeout(() => {
        if (waiting.delete(id)) resolve({ ok: false, error: "pii-guard 검사가 제때 끝나지 않아 막았습니다." });
      }, 30000);
    });
  }

  // 글 안에 다시 JSON이 든 경우(Gemini의 f.req 등)는 풀어서 본다
  function nested(text) {
    const t = text.trim();
    if (t.length < 2 || !/^[[{"]/.test(t)) return undefined;
    try {
      return JSON.parse(t);
    } catch {
      return undefined;
    }
  }

  function strings(value, out, depth = 0) {
    if (typeof value === "string") {
      const inner = depth < 6 ? nested(value) : undefined;
      if (inner !== undefined && typeof inner !== "string") strings(inner, out, depth + 1);
      else out.push(value);
    }
    else if (Array.isArray(value)) value.forEach((v) => strings(v, out, depth));
    else if (value && typeof value === "object") Object.values(value).forEach((v) => strings(v, out, depth));
    return out;
  }

  // 요청 본문에서 검사할 글과 파일 이름을 꺼낸다. 읽을 수 없는 본문이면 null(막음).
  async function extract(body) {
    if (body == null) return { text: "", files: [] };
    if (typeof body === "string") {
      try {
        return { text: strings(JSON.parse(body), []).join("\n"), files: [] };
      } catch {
        // 폼 형식(a=1&b=2, Gemini 등)은 % 인코딩을 풀어서 본다
        if (/^[\w.\-%]+=[^\s]*$/.test(body)) {
          try {
            return { text: strings([...new URLSearchParams(body).values()], []).join("\n"), files: [] };
          } catch {}
        }
        return { text: body, files: [] };
      }
    }
    if (body instanceof URLSearchParams) return { text: strings([...body.values()], []).join("\n"), files: [] };
    if (body instanceof FormData) {
      const text = [];
      const files = [];
      for (const [, v] of body.entries()) {
        if (typeof v === "string") strings(v, text);
        else files.push(v.name || "(이름 없는 파일)");
      }
      return { text: text.join("\n"), files };
    }
    if (body instanceof Blob) return { text: "", files: [body.name || "(이름 없는 파일)"] };
    return null; // ArrayBuffer·스트림 등: 내용을 알 수 없다
  }

  function watched(url) {
    try {
      const u = new URL(url, location.href);
      return u.origin === location.origin || WATCH.test(u.href);
    } catch {
      return true; // 주소를 해석하지 못하면 검사한다
    }
  }

  async function verdict(url, method, body) {
    if (!/^(POST|PUT|PATCH)$/i.test(method || "GET") || !watched(url)) return null;
    const parts = await extract(body);
    if (parts === null) return { code: "unreadable-request", message: "pii-guard: 내용을 검사할 수 없는 요청이라 막았습니다." };
    const raw = parts.files.filter((name) => !name.includes(MARK));
    if (raw.length) return { code: "raw-upload", message: "pii-guard: 가명 처리하지 않은 파일은 올릴 수 없어 막았습니다. 파일을 다시 끌어다 놓거나 선택하십시오." };
    if (!parts.text.trim()) return null;
    const res = await ask(parts.text, parts.files);
    if (!res.ok) return { code: "check-failed", message: res.error || "pii-guard 검사에 실패해 막았습니다." };
    if (res.total > 0) return { code: "", message: `pii-guard: 보내려는 글에 개인정보 ${res.total}건이 남아 있어 막았습니다. 입력창에서 Enter를 다시 눌러 가명으로 바꾸십시오.` }; // 기록은 PC 쪽 재검사가 남김
    return null;
  }

  function report(problem) {
    document.dispatchEvent(new CustomEvent("pii-guard:blocked", { detail: JSON.stringify(problem) }));
  }

  const originalFetch = window.fetch;
  window.fetch = async function (input, init) {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (init && init.method) || (input instanceof Request ? input.method : "GET");
    let body = init && "body" in init ? init.body : undefined;
    let problem = null;
    if (body === undefined && input instanceof Request && !/^(GET|HEAD)$/i.test(input.method)) {
      // Request에 담긴 본문: 파일 올리기(multipart)는 파일 단위로, 나머지는 글로 읽는다
      try {
        const type = input.headers.get("content-type") || "";
        body = /multipart\/form-data/i.test(type) ? await input.clone().formData() : await input.clone().text();
      } catch {
        problem = { code: "unreadable-request", message: "pii-guard: 내용을 검사할 수 없는 요청이라 막았습니다." };
      }
    }
    problem = problem || (await verdict(url, method, body));
    if (problem) {
      report(problem);
      throw new TypeError(problem.message);
    }
    return originalFetch.call(this, input, init);
  };

  const open = XMLHttpRequest.prototype.open;
  const send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method, url, ...rest) {
    this.__piiGuard = { method, url: String(url) };
    return open.call(this, method, url, ...rest);
  };
  XMLHttpRequest.prototype.send = function (body) {
    const info = this.__piiGuard || {};
    verdict(info.url || "", info.method, body)
      .catch(() => ({ code: "check-failed", message: "pii-guard 검사에 실패해 막았습니다." }))
      .then((problem) => {
        if (problem) {
          report(problem);
          this.dispatchEvent(new ProgressEvent("error"));
          return;
        }
        send.call(this, body);
      });
  };

  // sendBeacon: 결과를 기다릴 수 없으므로 claude.ai로 가는 본문 있는 신호는 보내지 않는다(화면 기록 등).
  if (navigator.sendBeacon) {
    const beacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url, data) {
      if (data != null && watched(String(url))) return false;
      return beacon(url, data);
    };
  }
})();
