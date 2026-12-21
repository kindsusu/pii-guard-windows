// 입력과 첨부를 PC의 pii-guard로 검사한다. 가명 처리 결과는 전송 전에 사용자가 확인한다.
// 실명 복원은 별도 버튼으로만 실행하며 복원한 값은 페이지에 쓰지 않는다.
(() => {
  const aiSession = globalThis.piiGuardAiSession;
  const OFFICE_MIME = Object.freeze({
    xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    hwpx: "application/hwp+zip",
    hwp: "application/x-hwp",
  });
  const SAFE_COPY = "safe-copy-v3";
  const PREFIX = "(?:이름|사번|주민번호|외국인번호|전화|이메일|계좌|카드|차량번호|차대번호|면허번호|여권번호|사업자번호|주소|법인명|생년월일|건강보험번호|IP주소|기기번호|학번|민감정보|기밀|정보)";
  const TOKEN = new RegExp(String.raw`(?:\[\s*${PREFIX}\s*_\s*[A-Z]{12}\s*_\s*\d{4,}\s*\]|(?<![\[\p{L}\p{N}_])${PREFIX}\s*_\s*[A-Z]{12}\s*_\s*\d{4,}(?![\d\]]))`, "u");
  const LEGACY_TOKEN = new RegExp(String.raw`(?:\[\s*${PREFIX}\s*_\s*\d{4,}\s*\]|(?<![\[\p{L}\p{N}_])${PREFIX}_\d{4,}(?![\d\]]))`, "u");
  const PREVIEW_LIMIT = 4000;
  const UNSCANNABLE = /\.(xls|xlsm|xlsb|doc|docm|ppt|pptm|heic|zip|7z|egg|alz)$/i;
  const IMAGE_V3 = "safe-image-v3";
  const IMAGE_SUFFIX = /\.(?:png|jpe?g|bmp|tiff?|webp|gif)$/i;
  const IMAGE_SUFFIX_BY_MIME = {
    "image/png": "png", "image/jpeg": "jpg", "image/bmp": "bmp",
    "image/tiff": "tiff", "image/webp": "webp", "image/gif": "gif",
  };
  const MAX_IMAGE_SIDE = 4096;
  const PNG_SIGNATURE = [137, 80, 78, 71, 13, 10, 26, 10];
  const MAX_BYTES = 5 * 1024 * 1024;
  const SEND_BUTTON = /send|보내기|전송|제출/i;
  const COMPOSER_SEND_ID = /^(?:send-button|composer-submit-button|composer-submit)$/i;
  const SEND_WINDOW_MS = 15000;
  const REQUEST_WARNING_MS = 9000;
  // 사이트별 입력창 (앞에 있는 것부터 찾는다). ChatGPT는 숨은 textarea가 함께 있어 편집기를 먼저 고른다
  const COMPOSERS = [
    "#prompt-textarea[contenteditable]", // ChatGPT (ProseMirror)
    "rich-textarea .ql-editor[contenteditable]", // Gemini (Quill)
    'div[contenteditable="true"]', // claude.ai (ProseMirror) 등
    "textarea:not([hidden]):not([aria-hidden=true])",
  ];
  let replaying = false; // 우리가 다시 일으킨 이벤트는 그냥 통과
  let pending = null;
  const ours = new WeakSet(); // 확인을 마친 가명 파일
  const intercepted = new WeakSet(); // 파일 선택기가 이어서 보내는 change 이벤트를 막는다

  // ── pii-guard 호출 ──
  function call(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: "pii-guard", payload }, (res) => {
          if (chrome.runtime.lastError || !res) resolve({ ok: false, connection: false, error: "pii-guard 확장 프로그램이 응답하지 않아 막았습니다. 초안을 보관한 뒤 대화 탭을 다시 여세요." });
          else resolve(res);
        });
      } catch {
        resolve({ ok: false, connection: false, error: "pii-guard 확장 프로그램이 응답하지 않아 막았습니다. 초안을 보관한 뒤 대화 탭을 다시 여세요." });
      }
    });
  }

  function inspectorReady() {
    let ready = false;
    const receive = () => { ready = true; };
    document.addEventListener("pii-guard:ready", receive);
    try {
      document.dispatchEvent(new CustomEvent("pii-guard:probe"));
    } finally {
      document.removeEventListener("pii-guard:ready", receive);
    }
    if (!ready) notify("요청 검사기가 응답하지 않아 중단했습니다. 확장과 탭을 다시 여세요.", "warn");
    return ready;
  }

  // ── 알림과 검토 ──
  let ui = null;
  let closeReview = null;
  let lastSend = -Infinity;
  let lastRequestWarning = -Infinity;
  let requestWarning;
  let requestBlocks = 0;
  function panel() {
    if (ui) return ui;
    const hostEl = document.createElement("pii-guard-ui");
    const root = hostEl.attachShadow({ mode: "closed" });
    root.innerHTML = `
      <style>
        .bar{position:fixed;right:16px;bottom:16px;z-index:2147483647;font:13px/1.5 "Malgun Gothic",sans-serif;
             display:flex;flex-direction:column;gap:8px;align-items:flex-end;max-width:min(440px,calc(100vw - 32px))}
        .note{background:#1f2937;color:#fff;padding:10px 12px;border-radius:8px;box-shadow:0 4px 16px #0003;white-space:pre-wrap}
        .note.warn{background:#9f1239}.note.ok{background:#065f46}
        .request-status{flex-basis:100%;color:#9f1239}
        .tool{display:flex;flex-wrap:wrap;gap:6px;align-items:center;background:#fff;border:1px solid #d1d5db;border-radius:12px;padding:6px 10px;color:#374151}
        .dot{width:8px;height:8px;border-radius:50%;background:#9ca3af}.dot.on{background:#047857}.dot.off{background:#be123c}.dot.warn{background:#a16207}
        button{font:inherit;border:1px solid transparent;background:#eef2ff;color:#3730a3;border-radius:6px;padding:4px 10px;cursor:pointer}
        button:focus-visible{outline:2px solid #4f46e5;outline-offset:2px}
        dialog{font:14px/1.5 "Malgun Gothic",sans-serif;color:#111827;background:#fff;border:1px solid #d1d5db;
               border-radius:12px;padding:20px;width:min(620px,calc(100vw - 48px));max-height:85vh;box-sizing:border-box}
        dialog::backdrop{background:#111827aa}
        h2{font-size:18px;margin:0 0 6px}
        p{margin:6px 0}
        .previews{max-height:48vh;overflow:auto;overflow-wrap:anywhere}
        .image-preview{margin:8px 0 12px;overflow:auto}
        .image-preview canvas{max-width:100%;height:auto;background:#fff}
        .image-preview canvas.actual-size{max-width:none}
        .preview{margin:8px 0 12px;padding:10px;background:#f3f4f6;border:1px solid #e5e7eb;border-radius:6px;white-space:pre-wrap}
        .preview.real{user-select:none}
        .actions{display:flex;justify-content:flex-end;gap:8px;margin-top:16px}
        .approve{background:#4338ca;color:white}
      </style>
      <div class="bar">
        <div class="notes" aria-live="polite"></div>
        <div class="diagnosis note" role="status" hidden></div>
        <div class="reply note" role="status" hidden></div>
        <div class="tool"><span class="dot" aria-hidden="true"></span><span class="state" role="status">pii-guard 연결 확인 중</span><button type="button" class="refresh">새로고침</button><button type="button" class="diagnose">연동 점검</button><button type="button" class="inspect">답변 검사</button><button type="button" class="view">실명 보기</button><button type="button" class="copy">실명 복사</button><span class="request-status" role="status" hidden></span></div>
      </div>
      <dialog aria-labelledby="review-title" aria-describedby="review-info">
        <h2 id="review-title"></h2>
        <p id="review-info"></p>
        <div class="previews"></div>
        <div class="actions"><button type="button" class="cancel" autofocus>취소</button><button type="button" class="approve"></button></div>
      </dialog>`;
    (document.body || document.documentElement).appendChild(hostEl);
    ui = {
      hostEl,
      notes: root.querySelector(".notes"),
      requestStatus: root.querySelector(".request-status"),
      reply: root.querySelector(".reply"),
      dot: root.querySelector(".dot"),
      state: root.querySelector(".state"),
      dialog: root.querySelector("dialog"),
      title: root.querySelector("#review-title"),
      info: root.querySelector("#review-info"),
      previews: root.querySelector(".previews"),
      cancel: root.querySelector(".cancel"),
      approve: root.querySelector(".approve"),
    };
    root.querySelector(".refresh").addEventListener("click", (e) => {
      if (e.isTrusted) status();
    });
    const inspect = root.querySelector(".inspect");
    inspect.addEventListener("mousedown", e => e.preventDefault());
    inspect.addEventListener("click", e => {
      if (e.isTrusted) {
        clearTimeout(replyTimer);
        inspectReply(true);
      }
    });
    const diagnose = root.querySelector(".diagnose");
    const result = root.querySelector(".diagnosis");
    ui.diagnosis = result;
    let hideResult;
    diagnose.addEventListener("click", async (e) => {
      if (!e.isTrusted || diagnose.disabled || !aiSessionActive()) return;
      diagnose.disabled = true;
      clearTimeout(hideResult);
      result.hidden = false;
      result.className = "diagnosis note";
      result.textContent = "입력창과 PC 프로그램을 점검하고 있습니다.";
      // 페이지에는 신호만 보내고 PC에는 점검 명령만 보낸다. 초안은 읽지 않는다.
      let ready = false;
      const onReady = () => { ready = true; };
      document.addEventListener("pii-guard:ready", onReady);
      document.dispatchEvent(new CustomEvent("pii-guard:probe"));
      document.removeEventListener("pii-guard:ready", onReady);
      const url = location.href;
      const generation = sessionGeneration;
      const res = await call({ op: "diagnose" });
      diagnose.disabled = false;
      if (!aiSessionActive() || generation !== sessionGeneration) return;
      const problem = url !== location.href ? "화면이 바뀌었습니다. 다시 점검하세요." :
        !composer() ? "채팅 입력창을 찾지 못했습니다. 대화 화면에서 다시 점검하세요." :
        !ready ? "요청 검사기가 응답하지 않습니다. 페이지를 새로 고치세요." :
        !res.ok || !res.detected ? "PC 프로그램 연결과 버전, 명부 설정을 확인하세요." : "";
      result.textContent = problem || "점검 통과 · 입력창, 요청 검사기 응답, PC의 예시 전화번호 탐지";
      result.className = "diagnosis note " + (problem ? "warn" : "ok");
      hideResult = setTimeout(() => { result.hidden = true; }, 15000);
    });
    for (const [selector, show] of [[".copy", false], [".view", true]]) {
      const button = root.querySelector(selector);
      button.addEventListener("mousedown", (e) => e.preventDefault()); // 선택 유지
      button.addEventListener("click", (e) => {
        if (e.isTrusted) restoreSelection(show);
      });
    }
    ui.dialog.addEventListener("cancel", (e) => {
      e.preventDefault();
      if (closeReview) closeReview(false);
    });
    ui.cancel.addEventListener("click", (e) => {
      if (e.isTrusted && closeReview) closeReview(false);
    });
    return ui;
  }

  function review({ title, info, approve, entries, seconds }) {
    const u = panel();
    u.title.textContent = title;
    u.info.textContent = info;
    u.approve.hidden = !approve;
    u.approve.textContent = approve || "";
    u.cancel.textContent = approve ? "취소" : "닫기";
    const imagePreviews = [];
    u.approve.disabled = entries.some(entry => entry.image);
    for (const entry of entries) {
      if (entry.label) {
        const label = document.createElement("p");
        label.textContent = entry.label;
        u.previews.appendChild(label);
      }
      if (entry.extension) {
        const download = document.createElement("button");
        download.type = "button";
        download.textContent = "마스킹된 " + entry.extension.toUpperCase() + " 저장";
        download.addEventListener("click", (event) => {
          if (!event.isTrusted || !closeReview || !pending || !aiSessionActive()) return;
          pending.reviewingFileLocally = true;
          const url = URL.createObjectURL(entry.file);
          const link = document.createElement("a");
          link.href = url;
          link.download = entry.file.name;
          try {
            link.click();
          } finally {
            setTimeout(() => URL.revokeObjectURL(url), 60_000);
          }
        });
        u.previews.appendChild(download);
      }
      if (entry.image) {
        const figure = document.createElement("div");
        figure.className = "image-preview";
        const canvas = document.createElement("canvas");
        canvas.setAttribute("role", "img");
        canvas.setAttribute("aria-label", entry.label);
        canvas.hidden = true;
        const zoom = document.createElement("button");
        zoom.type = "button";
        zoom.textContent = "원본 크기";
        zoom.disabled = true;
        zoom.setAttribute("aria-pressed", "false");
        zoom.addEventListener("click", e => {
          if (!e.isTrusted || zoom.disabled) return;
          const actual = canvas.className !== "actual-size";
          canvas.className = actual ? "actual-size" : "";
          zoom.setAttribute("aria-pressed", String(actual));
          zoom.textContent = actual ? "창 너비에 맞춤" : "원본 크기";
        });
        figure.appendChild(zoom);
        figure.appendChild(canvas);
        u.previews.appendChild(figure);
        imagePreviews.push({ file: entry.file, canvas, zoom });
        continue;
      }
      const preview = document.createElement("div");
      preview.className = entry.real ? "preview real" : "preview";
      const clipped = entry.text.length > PREVIEW_LIMIT;
      preview.textContent = entry.text.slice(0, PREVIEW_LIMIT) +
        (entry.truncated || clipped ? "\n… 앞부분만 표시됩니다." : "");
      u.previews.appendChild(preview);
    }
    return new Promise((resolve) => {
      function accept(e) {
        if (e.isTrusted && !u.approve.disabled) closeReview(true);
      }
      let timer;
      const finish = closeReview = (accepted) => {
        clearTimeout(timer);
        closeReview = null;
        u.approve.removeEventListener("click", accept);
        u.dialog.close();
        for (const { canvas } of imagePreviews) canvas.width = canvas.height = 0;
        u.approve.disabled = false;
        u.previews.replaceChildren();
        u.info.textContent = "";
        resolve(accepted);
      };
      u.approve.addEventListener("click", accept);
      u.dialog.showModal();
      if (imagePreviews.length) (async () => {
        try {
          // Draw the exact approved file inside our closed shadow root without creating a URL.
          for (const { file, canvas, zoom } of imagePreviews) {
            const bitmap = await createImageBitmap(file);
            try {
              if (closeReview !== finish) return;
              if (!bitmap.width || !bitmap.height || bitmap.width > MAX_IMAGE_SIDE || bitmap.height > MAX_IMAGE_SIDE) {
                throw new Error("Invalid preview dimensions");
              }
              canvas.width = bitmap.width;
              canvas.height = bitmap.height;
              canvas.getContext("2d").drawImage(bitmap, 0, 0);
              canvas.hidden = false;
              zoom.disabled = false;
            } finally {
              bitmap.close();
            }
          }
          if (closeReview === finish) u.approve.disabled = false;
        } catch {
          if (closeReview !== finish) return;
          u.info.textContent = "이미지 미리보기를 열 수 없습니다. 취소한 뒤 사진을 다시 선택하세요.";
        }
      })();
      if (seconds) timer = setTimeout(() => closeReview(false), seconds * 1000);
    });
  }

  function showError(res) {
    if (res.connection === false) connectionLost(res);
    notify(res.error || "pii-guard 처리에 실패했습니다. 다시 시도하십시오.", "warn");
  }

  function notify(message, kind = "") {
    if (!aiSessionActive()) return;
    const box = document.createElement("div");
    box.className = `note ${kind}`;
    box.textContent = message;
    panel().notes.appendChild(box);
    setTimeout(() => box.remove(), kind === "warn" ? 9000 : 6000);
    return box;
  }

  function summary(counts) {
    return Object.entries(counts || {}).map(([k, n]) => `${k} ${n}건`).join(", ");
  }

  // ── 입력창 ──
  function editableOf(el) {
    return el && el.closest ? el.closest('textarea, [contenteditable="true"], [contenteditable=""]') : null;
  }
  function composer() {
    for (const sel of COMPOSERS) {
      const el = document.querySelector(sel);
      if (el) return el;
    }
    return null;
  }
  function isSendButton(b) {
    if (!b) return false;
    const id = b.getAttribute("data-testid") || "";
    if (/send-button|composer-submit/i.test(id)) return true;
    return SEND_BUTTON.test(b.getAttribute("aria-label") || b.textContent || "");
  }
  function isComposerSendButton(button, ed) {
    if (COMPOSER_SEND_ID.test(button.getAttribute("data-testid") || "")) return true;
    const container = ed.closest("form, .input-area");
    return Boolean(container?.contains(button));
  }
  function textOf(ed) {
    return ed.tagName === "TEXTAREA" ? ed.value : ed.innerText;
  }

  function replay(target, event) {
    replaying = true;
    try {
      return target.dispatchEvent(event);
    } finally {
      replaying = false;
    }
  }

  // 입력창 내용을 바꾼다. 편집기가 붙여넣기를 직접 처리하게 해서 줄바꿈을 지킨다.
  function insertText(ed, text, replaceAll) {
    ed.focus();
    if (ed.tagName === "TEXTAREA") {
      const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
      const start = replaceAll ? 0 : ed.selectionStart;
      const end = replaceAll ? ed.value.length : ed.selectionEnd;
      setter.call(ed, ed.value.slice(0, start) + text + ed.value.slice(end));
      ed.selectionStart = ed.selectionEnd = start + text.length;
      replay(ed, new Event("input", { bubbles: true }));
      return;
    }
    if (replaceAll) {
      const range = document.createRange();
      range.selectNodeContents(ed);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
    const dt = new DataTransfer();
    dt.setData("text/plain", text);
    const handled = !replay(ed, new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
    if (!handled) {
      // 기본 편집기의 동기 input은 승인한 가명본 삽입으로 발생한다.
      replaying = true;
      try {
        document.execCommand("insertText", false, text);
      } finally {
        replaying = false;
      }
    }
  }

  // ── 검토 중의 편집·화면 이동 확인 ──
  async function runAction(target, work, editor = null) {
    if (!aiSessionActive()) return;
    if (pending) {
      notify("진행 중인 가명 처리를 먼저 완료하십시오.", "warn");
      return;
    }
    const action = { target, editor, text: editor && textOf(editor), url: location.href, cancelled: false };
    pending = action;
    try {
      await work(action);
    } catch {
      notify("pii-guard 처리를 완료하지 못했습니다. 다시 시도하십시오.", "warn");
    } finally {
      if (closeReview) closeReview(false);
      pending = null;
    }
  }

  function stillCurrent(action) {
    return aiSessionActive() && !action.cancelled && action.url === location.href && action.target.isConnected &&
      (!action.editor || (action.editor.isConnected && textOf(action.editor) === action.text));
  }

  function requireCurrent(action) {
    if (stillCurrent(action)) return true;
    notify("처리 중 내용이나 화면이 바뀌었습니다. 확인 후 다시 시도하십시오.", "warn");
    return false;
  }

  function cancelPending() {
    if (!pending) return;
    pending.cancelled = true;
    if (closeReview) closeReview(false);
  }

  window.addEventListener("input", (e) => {
    if (replaying || !aiSessionActive()) return;
    if (handleFileInput(e)) return;
    if (pending && pending.editor && (pending.editor === e.target || pending.editor.contains(e.target))) {
      cancelPending();
    }
  }, true);

  // ── 보내기 ──
  function guardSend(ed, replaySend, trusted) {
    if (trusted) markSend();
    function resend() {
      if (trusted) markSend();
      replaySend();
    }
    return runAction(ed, async (action) => {
      if (!inspectorReady()) return;
      const text = action.text;
      if (!text.trim()) {
        const checked = await call({op: "check", text: ""});
        if (!requireCurrent(action) || !inspectorReady()) return;
        if (checked.ok !== true || checked.total !== 0) {
          showError(checked);
          return;
        }
        resend();
        return;
      }
      const res = await call({ op: "mask_text", text });
      if (!requireCurrent(action)) return;
      if (res.ok !== true || typeof res.strict !== "boolean" || typeof res.text !== "string" || !res.text) {
        showError(res);
        return;
      }
      if (res.strict && res.text.length > PREVIEW_LIMIT) {
        notify("엄격 보호에서는 전체 내용을 확인할 수 있도록 4,000자 이하로 나눠 주세요.", "warn");
        return;
      }
      if (res.strict || res.text !== text || TOKEN.test(res.text) || LEGACY_TOKEN.test(res.text)) {
        const accepted = await review({
          title: "전송 전 가명 내용 확인",
          info: "남겨도 되는 내용인지 직접 확인하십시오. 이름 등 일부 정보가 탐지되지 않을 수 있습니다.",
          approve: "확인하고 보내기",
          entries: [{ label: summary(res.counts), text: res.text }],
        });
        if (!accepted || !requireCurrent(action)) return;
      }
      const edited = res.text;
      if (edited !== text) insertText(ed, edited, true);
      action.text = textOf(ed);
      // 편집기가 가명본을 그대로 넣었는지 확인한다. 페이지는 실제 전송 요청도 검사한다.
      if (action.text.replace(/\r\n/g, "\n") !== edited.replace(/\r\n/g, "\n")) {
        notify("입력창을 가명본으로 바꾸지 못했습니다. 글을 확인하고 다시 보내십시오.", "warn");
        return;
      }
      const check = await call({ op: "check", text: action.text });
      if (!requireCurrent(action)) return;
      if (!inspectorReady()) return;
      if (check.ok !== true || check.total !== 0 || check.strict !== res.strict) {
        showError(check.ok ? { error: "보내기 전 검사에서 개인정보로 보이는 내용이 남았습니다." } : check);
        return;
      }
      rememberReviewed(action.text);
      rememberRows(action.text);
      resend();
    }, ed);
  }

  window.addEventListener("keydown", (e) => {
    if (replaying || !aiSessionActive() || e.key !== "Enter" || e.shiftKey || e.isComposing || e.keyCode === 229) return;
    const ed = editableOf(e.target);
    if (!ed || composer() !== ed) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    guardSend(ed, () => {
      if (composer() !== ed) return;
      const buttons = ed.closest("form")?.querySelectorAll("button") || document.querySelectorAll("button");
      const button = [...buttons].find((item) => isSendButton(item) && !item.disabled && item.getAttribute("aria-disabled") !== "true");
      if (button) {
        replay(button, new MouseEvent("click", { bubbles: true, cancelable: true }));
      } else {
        replay(ed, new KeyboardEvent("keydown", { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true }));
      }
    }, e.isTrusted);
  }, true);

  window.addEventListener("click", (e) => {
    if (replaying || !aiSessionActive()) return;
    const button = e.target.closest && e.target.closest("button");
    if (!isSendButton(button)) return;
    const ed = composer();
    if (!ed) {
      if (/send-button|composer-submit/i.test(button.getAttribute("data-testid") || "")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        notify("입력창을 찾지 못해 전송을 중단했습니다.", "warn");
      }
      return;
    }
    e.preventDefault();
    e.stopImmediatePropagation();
    guardSend(ed, () => {
      if (button.isConnected && composer() === ed) replay(button, new MouseEvent("click", { bubbles: true, cancelable: true }));
    }, e.isTrusted && isComposerSendButton(button, ed));
  }, true);

  // ── 붙여넣기 ──
  function captureSelection(ed) {
    if (ed.tagName === "TEXTAREA") {
      const start = ed.selectionStart, end = ed.selectionEnd;
      return () => {
        ed.focus();
        ed.setSelectionRange(start, end);
        return true;
      };
    }
    const sel = window.getSelection();
    const range = sel && sel.rangeCount && sel.getRangeAt(0).cloneRange();
    return () => {
      if (!range || !ed.contains(range.startContainer) || !ed.contains(range.endContainer)) return false;
      ed.focus();
      sel.removeAllRanges();
      sel.addRange(range);
      return true;
    };
  }

  window.addEventListener("paste", (e) => {
    if (replaying || !aiSessionActive()) return;
    const ed = editableOf(e.target);
    if (!ed) return;
    let files = [...(e.clipboardData ? e.clipboardData.files : [])];
    const text = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
    if (!files.length && !text) return;
    // 엑셀·워드에서 텍스트와 화면 그림을 함께 복사하면 텍스트만 받는다.
    if (text && files.length && files.every((f) => /^image\//.test(f.type))) files = [];
    e.preventDefault();
    e.stopImmediatePropagation();
    const restoreCaret = captureSelection(ed);
    if (files.length) {
      guardFiles(ed, files, (dt) => {
        ed.focus();
        replay(ed, new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
      }, ed);
      return;
    }
    runAction(ed, async (action) => {
      const res = await call({ op: "mask_text", text });
      if (!requireCurrent(action)) return;
      if (res.ok !== true || typeof res.strict !== "boolean" || typeof res.text !== "string" || !res.text) {
        showError(res);
        return;
      }
      if (res.strict && res.text.length > PREVIEW_LIMIT) {
        notify("엄격 보호에서는 전체 내용을 확인할 수 있도록 4,000자 이하로 나눠 주세요.", "warn");
        return;
      }
      if (res.strict || res.text !== text || TOKEN.test(res.text) || LEGACY_TOKEN.test(res.text)) {
        const accepted = await review({
          title: "붙여넣을 가명 내용 확인",
          info: "입력창에 넣기 전에 가명 처리된 내용을 확인하십시오.",
          approve: "가명 내용 붙여넣기",
          entries: [{ label: summary(res.counts), text: res.text }],
        });
        if (!accepted || !requireCurrent(action)) return;
      }
      if (!restoreCaret()) {
        notify("붙여넣을 위치가 바뀌었습니다. 다시 붙여넣으십시오.", "warn");
        return;
      }
      insertText(ed, res.text, false);
    }, ed);
  }, true);

  // ── 파일 ──
  function readBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(",", 2)[1] || "");
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(file);
    });
  }

  const APPROVAL_MS = 5 * 60 * 1000;
  const MAX_FILE_COUNT = 16;
  const MAX_APPROVALS = 64;
  const MAX_CHECK_CHARS = 2 * 1024 * 1024;
  const approvals = new Map();
  let approvalTimer;
  let approvalPage = location.href;

  function resetApprovals() {
    cancelPending();
    clearTimeout(approvalTimer);
    approvals.clear();
    approved.clear();
    rowReference = null;
    clearTimeout(tokenExpiry);
    ++replyRevision;
    clearTimeout(replyTimer);
    if (ui) replyStatus("");
    lastSend = -Infinity;
    lastRequestWarning = -Infinity;
    requestWarning?.remove();
    requestWarning = null;
    requestBlocks = 0;
    if (ui) {
      ui.requestStatus.textContent = "";
      ui.requestStatus.hidden = true;
    }
    approvalPage = location.href;
  }

  function checkPage() {
    if (approvalPage !== location.href) resetApprovals();
  }

  function markSend() {
    checkPage();
    lastSend = performance.now();
  }

  function discardExpiredApprovals() {
    checkPage();
    clearTimeout(approvalTimer);
    const now = Date.now();
    let next = Infinity;
    for (const [key, { expires }] of approvals) {
      if (expires <= now || expires - now > APPROVAL_MS) approvals.delete(key);
      else next = Math.min(next, expires);
    }
    if (next < Infinity) approvalTimer = setTimeout(discardExpiredApprovals, next - now);
  }

  function approveFiles(entries) {
    discardExpiredApprovals();
    const expires = Date.now() + APPROVAL_MS;
    for (const { fingerprint } of entries) {
      const key = JSON.stringify([fingerprint.name, fingerprint.size, fingerprint.sha256]);
      approvals.delete(key);
      approvals.set(key, { ...fingerprint, expires });
      if (approvals.size > MAX_APPROVALS) approvals.delete(approvals.keys().next().value);
    }
    discardExpiredApprovals();
  }

  function wasApproved(file) {
    if (!file || (file.name !== null && (typeof file.name !== "string" || !file.name || file.name.length > 255)) ||
        !Number.isSafeInteger(file.size) || file.size < 1 || file.size > MAX_BYTES ||
        typeof file.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(file.sha256)) return false;
    // Presigned PUT의 원시 본문에는 파일명이 없을 수 있다. 이 경우에는 승인한 크기와 바이트를 확인한다.
    if (file.name === null) {
      return [...approvals.values()].some((entry) => entry.size === file.size && entry.sha256 === file.sha256);
    }
    return approvals.has(JSON.stringify([file.name, file.size, file.sha256]));
  }

  function fileCheck(text, files) {
    return files.length ? { op: "check", text, fileCount: files.length, format: SAFE_COPY, files } :
      { op: "check", text, fileCount: 0 };
  }

  function preservesFormat(res, ext, format, index, bytes) {
    const signature = ext === "pdf" ? [37,80,68,70,45] :
      ext === "hwp" ? [208,207,17,224,161,177,26,225] : [80,75,3,4];
    return res.format === format && res.name === `문서-${index}.masked.${ext}` &&
      res.mime === (ext === "pdf" ? "application/pdf" : OFFICE_MIME[ext]) &&
      typeof res.ocr === "boolean" && typeof res.truncated === "boolean" && res.strict === false &&
      (ext !== "pdf" || Number.isInteger(res.pages) && res.pages >= 1 && res.pages <= 100) &&
      signature.every((byte, offset) => bytes[offset] === byte);
  }

  const IMAGE_REVIEW_INFO = "보낼 이미지 사본입니다. 작은 글씨, 얼굴, QR 코드는 직접 확인하세요. ";

  function imageLabel(name, counts) {
    return name + " · " + (counts ? "가림 " + counts : "자동 탐지된 항목 없음");
  }

  function imageRequestName(file) {
    if (IMAGE_SUFFIX.test(file.name)) return file.name;
    const suffix = Object.hasOwn(IMAGE_SUFFIX_BY_MIME, file.type) && IMAGE_SUFFIX_BY_MIME[file.type];
    if (!suffix || /\.[^./\\]+$/.test(file.name)) return null;
    return "image." + suffix;
  }

  function validImageCopy(res, index, bytes) {
    if (res.format !== IMAGE_V3 || res.name !== `이미지-${index}.masked.png` || res.mime !== "image/png" ||
        res.preview !== "" || res.truncated !== false || res.ocr !== true || typeof res.strict !== "boolean" ||
        !res.counts || typeof res.counts !== "object" || Array.isArray(res.counts) ||
        !Object.values(res.counts).every(n => Number.isInteger(n) && n >= 0) ||
        bytes.length < 33 || !PNG_SIGNATURE.every((byte, pos) => bytes[pos] === byte)) return false;
    const header = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const width = header.getUint32(16);
    const height = header.getUint32(20);
    return header.getUint32(8) === 13 && header.getUint32(12) === 0x49484452 &&
      width > 0 && height > 0 && width <= MAX_IMAGE_SIDE && height <= MAX_IMAGE_SIDE;
  }

  function recoveryHint(layout) {
    return layout ? "가린 부분은 사본에서 복원 불가 · 원본 보관" :
      "정식 가명만 매핑표로 복원 가능 · 삭제된 인증정보 제외";
  }

  async function maskFiles(files, action) {
    const aliasBatch = Array.from(crypto.getRandomValues(new Uint8Array(16)),
      byte => byte.toString(16).padStart(2, "0")).join("");
    const entries = [], problems = [];
    for (const [offset, file] of files.entries()) {
      if (!stillCurrent(action)) break;
      const index = offset + 1;
      const imageName = imageRequestName(file);
      const image = imageName !== null;
      if (/\.pgbackup$/i.test(file.name)) {
        problems.push("매핑표 백업은 첨부할 수 없습니다.");
        continue;
      }
      if (UNSCANNABLE.test(file.name) || (!image && /^image\//i.test(file.type))) {
        problems.push("지원하지 않는 이미지·압축·구형 오피스 파일은 제외했습니다.");
        call({ op: "note", code: "file-unscannable" });
        continue;
      }
      if (file.size > MAX_BYTES) {
        problems.push("5MB가 넘는 파일은 제외했습니다. 필요한 부분만 나눠 주십시오.");
        call({ op: "note", code: "file-too-large" });
        continue;
      }
      const extension = /\.(pdf|xlsx|docx|pptx|hwp|hwpx)$/i.exec(file.name)?.[1].toLowerCase();
      const format = image ? IMAGE_V3 : extension === "pdf" ? "safe-pdf-v3" : extension ? "safe-office-v3" : undefined;
      let res;
      try {
        const data = await readBase64(file);
        if (!stillCurrent(action)) break;
        res = await call({ op: "mask_file", name: imageName || file.name, data, ...(format ? { format, index, aliasBatch } : {}) });
      } catch {
        res = { ok: false, error: "파일을 읽지 못했습니다." };
      }
      if (!res.ok || typeof res.preview !== "string") {
        if (res.connection === false) connectionLost(res);
        problems.push(res.error || "가명 사본을 미리 볼 수 없습니다. PC의 pii-guard 버전을 확인하십시오.");
        continue;
      }
      if (typeof res.name !== "string" || !res.name || res.name.length > 255 || typeof res.data !== "string" ||
          res.data.length > 4 * Math.ceil(MAX_BYTES / 3)) {
        problems.push("가명 사본의 파일명이나 크기를 확인할 수 없어 제외했습니다.");
        continue;
      }
      let bytes;
      try {
        bytes = Uint8Array.from(atob(res.data), (c) => c.charCodeAt(0));
      } catch {
        problems.push("가명 사본의 파일 데이터를 확인할 수 없어 제외했습니다.");
        continue;
      }
      if (!bytes.length || bytes.length > MAX_BYTES) {
        problems.push("가명 사본이 비어 있거나 5MB를 넘어 제외했습니다.");
        continue;
      }
      if (image ? !validImageCopy(res, index, bytes) || res.strict :
          format && !preservesFormat(res, extension, format, index, bytes)) {
        problems.push("원본 형식의 가명 사본을 확인할 수 없어 제외했습니다. PC 프로그램과 확장 버전을 확인하세요.");
        continue;
      }
      const masked = new File([bytes], res.name, { type: res.mime });
      const hash = await crypto.subtle.digest("SHA-256", bytes);
      const sha256 = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
      const fingerprint = { name: masked.name, size: masked.size, sha256 };
      const counts = summary(res.counts);
      entries.push({
        label: image ? imageLabel(masked.name, counts) :
          [masked.name, extension === "pdf" ? `${res.pages}쪽` : "", counts, recoveryHint(extension)].filter(Boolean).join(" · "),
        file: masked,
        extension, image,
        ocr: res.ocr === true,
        fingerprint,
        text: res.preview,
        truncated: res.truncated,
      });
    }
    [...new Set(problems)].forEach((p) => notify(p, "warn"));
    return { entries, omitted: files.length - entries.length };
  }

  function guardFiles(target, files, attach, editor) {
    return runAction(target, async (action) => {
      if (!inspectorReady()) return;
      if (files.length > MAX_FILE_COUNT) {
        notify("파일은 한 번에 최대 16개까지 검토할 수 있습니다.", "warn");
        return;
      }
      const { entries, omitted } = await maskFiles(files, action);
      if (!requireCurrent(action) || !entries.length) return;
      const hasImage = entries.some(entry => entry.image);
      const accepted = await review({
        title: hasImage ? "첨부할 이미지 사본 확인" : "첨부할 가명 사본 확인",
        info: (hasImage ? IMAGE_REVIEW_INFO : "") + (entries.some(entry => entry.ocr && !entry.image) ?
          "가명 사본을 저장해 그림에서 가려진 위치를 원본과 대조하세요. " : "") +
          `파일 ${entries.length}개를 첨부합니다.${omitted ? ` 가명 처리되지 않은 ${omitted}개는 제외했습니다.` : ""} 미리보기에 나오지 않는 부분은 로컬에서 확인하십시오.`,
        approve: "가명 사본 첨부",
        entries,
        seconds: entries.some(entry => entry.extension || entry.image) ? APPROVAL_MS / 1000 : undefined,
      });
      if (!accepted || !requireCurrent(action)) return;
      const dt = new DataTransfer();
      for (const entry of entries) {
        ours.add(entry.file);
        dt.items.add(entry.file);
      }
      if (!inspectorReady()) return;
      const checked = await call(fileCheck("", entries.map(entry => entry.fingerprint)));
      if (!requireCurrent(action) || !inspectorReady()) return;
      if (checked.ok !== true || checked.total !== 0 || checked.strict !== false) {
        showError({error: "보호 설정이나 검사 결과를 확인할 수 없어 첨부를 중단했습니다."});
        return;
      }
      approveFiles(entries);
      for (const entry of entries) rememberReviewed(entry.text);
      rememberRows(entries.map(entry => entry.text).join("\n"), true);
      attach(dt);
    }, editor);
  }

  window.addEventListener("drop", (e) => {
    if (replaying || !aiSessionActive() || !e.dataTransfer || !e.dataTransfer.files.length) return;
    const files = [...e.dataTransfer.files];
    if (files.every((f) => ours.has(f))) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const target = e.target, clientX = e.clientX, clientY = e.clientY;
    guardFiles(target, files, (dt) => {
      replay(target, new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true, clientX, clientY }));
    }, composer());
  }, true);

  function handleFileInput(e) {
    const input = e.target;
    if (!(input instanceof HTMLInputElement) || input.type !== "file") return false;
    const files = [...input.files];
    if (!files.length) {
      if (e.type !== "change" || !intercepted.delete(input)) return false;
      e.stopImmediatePropagation();
      return true;
    }
    if (files.every((f) => ours.has(f))) return false;
    e.stopImmediatePropagation();
    input.value = ""; // 첫 이벤트에서 원본 파일을 선택창에서 지운다
    if (e.type === "input") intercepted.add(input);
    else intercepted.delete(input);
    if (pending && pending.target === input) cancelPending();
    guardFiles(input, files, (dt) => {
      input.files = dt.files;
      replay(input, new Event("input", { bubbles: true }));
      replay(input, new Event("change", { bubbles: true }));
    }, composer());
    return true;
  }

  window.addEventListener("change", (e) => {
    if (!replaying && aiSessionActive()) handleFileInput(e);
  }, true);

  // 승인한 토큰만 잠시 보관한다. 원문이나 복원된 값은 보관하지 않는다.
  const approved = new Map();
  const MAX_REPLY = 64000;
  const APPROVED_MS = 30 * 60 * 1000;
  const canonicalTokens = (text) => text.match(new RegExp("\\[" + PREFIX + "_[A-Z]{12}_\\d{4,}\\]", "gu")) || [];
  let tokenExpiry;
  function expireTokens() {
    clearTimeout(tokenExpiry);
    const now = Date.now();
    let next = Infinity;
    if (rowReference) {
      if (rowReference.until <= now || rowReference.until - now > APPROVED_MS) rowReference = null;
      else next = Math.min(next, rowReference.until);
    }
    for (const [token, expiry] of approved) {
      if (expiry <= now || expiry - now > APPROVED_MS) approved.delete(token);
      else next = Math.min(next, expiry);
    }
    if (next < Infinity) tokenExpiry = setTimeout(expireTokens, next - now);
  }

  // Compare only masked keys and a small set of fixed fields. Never keep source sentences.
  let rowReference = null;
  const rowIdentity = new RegExp("\\[" + PREFIX + "_[A-Z]{12}_\\d{4,}\\]|(?<![A-Za-z0-9_])[PTVFEMC][A-Z]{1,5}(?![A-Za-z0-9_])", "gu");
  function rowFacts(text, layout) {
    const rows = new Map();
    for (const line of text.slice(0, MAX_REPLY).split(/\r?\n|[;；]|[,，]\s*(?=\[|[PTVFEMC][A-Z])/u)) {
      const keys = (line.match(rowIdentity) || []).filter(k => layout || k.startsWith("["));
      if (!keys.length || keys.length > 32) continue;
      const decisions = line.replace(rowIdentity, " ").match(/미승인|승인|보류|거절|반려|취소|완료|대기|재신청|미지급|지급|미납|납부|반납|연체|환불|합격|불합격|\d[\d,]{0,16}\s*원/gu) || [];
      if (keys.length === 1 && !decisions.length) continue;
      for (const key of keys) {
        const pair = keys.filter(k => k !== key).sort().join(" ");
        const fact = pair + "|" + decisions.map(s => s.replace(/[,\s]/gu, "")).sort().join(" ");
        if (!rows.has(key)) rows.set(key, []);
        rows.get(key).push(fact);
      }
    }
    return rows;
  }

  function rememberRows(text, layout = false) {
    const rows = rowFacts(text, layout);
    if (rows.size) {
      rowReference = { rows, layout, until: Date.now() + APPROVED_MS };
      expireTokens();
    } else if (layout) rowReference = null;
  }

  function checkRows(text) {
    if (approvalPage !== location.href) resetApprovals();
    expireTokens();
    if (!rowReference) return "";
    const source = rowReference.rows;
    const result = rowFacts(text, rowReference.layout);
    if (!result.size) return ""; // Free summaries are not required to reproduce a table.
    let missing = 0, duplicate = 0, changed = 0, added = 0;
    for (const [key, facts] of source) {
      const items = result.get(key) || [];
      missing += Number(items.length < facts.length);
      duplicate += Number(items.length > facts.length);
      if (items.length && items.length === facts.length &&
          [...items].sort().join("\n") !== [...facts].sort().join("\n")) changed++;
    }
    for (const key of result.keys()) if (!source.has(key)) added++;
    const detail = [["연결·값 변경", changed], ["누락", missing], ["중복", duplicate], ["새 표식", added]]
      .filter(([, n]) => n).map(([label, n]) => label + " " + n).join(", ");
    return detail ? "행 대조 주의 · " + detail + " (최근 가명 자료 기준). 원본과 대조하세요." : "";
  }

  function rememberReviewed(text) {
    discardExpiredApprovals();
    const expires = Date.now() + APPROVED_MS;
    for (const token of canonicalTokens(text.slice(0, PREVIEW_LIMIT))) {
      approved.delete(token);
      approved.set(token, expires);
      if (approved.size > 2048) approved.delete(approved.keys().next().value);
    }
    expireTokens();
  }

  function approvedFor(text) {
    discardExpiredApprovals();
    expireTokens();
    const requested = [...new Set(canonicalTokens(text))];
    return requested.length && requested.every(token => approved.has(token)) ? requested : null;
  }

  function selectionHasLink() {
    const sel = window.getSelection();
    if (!sel?.rangeCount) return false;
    const selector = "a, img, iframe, video, audio, object, embed, [role=link]";
    for (let i = 0; i < sel.rangeCount; i++) {
      const range = sel.getRangeAt(i);
      const parent = range.commonAncestorContainer;
      const el = parent.nodeType === 1 ? parent : parent.parentElement;
      if (!el || el.closest(selector)) return true;
      for (const child of el.querySelectorAll(selector)) if (range.intersectsNode(child)) return true;
    }
    return false;
  }

  const replySelector = {
    "chatgpt.com": '[data-message-author-role="assistant"]',
    "claude.ai": '.font-claude-response, [data-testid="assistant-message"]',
    "gemini.google.com": 'model-response',
  }[location.hostname];

  let replyRevision = 0;
  let replyTimer;
  function latestReply() {
    if (!replySelector) return null;
    const items = document.querySelectorAll(replySelector);
    return items[items.length - 1] || null;
  }

  function replyStatus(message, warn = false) {
    const el = panel().reply;
    el.className = "reply note" + (warn ? " warn" : "");
    el.hidden = !message;
    el.textContent = message;
  }

  function validReply(res) {
    return res.ok === true && typeof res.unsafe === "boolean" && typeof res.strict === "boolean" &&
      [res.total, res.tokens, res.unknown].every(n => Number.isSafeInteger(n) && n >= 0);
  }

  async function inspectReply(manual) {
    if (!aiSessionActive()) return;
    const revision = ++replyRevision;
    const url = location.href;
    const selection = manual ? String(window.getSelection() || "") : "";
    const node = selection ? null : latestReply();
    const text = selection || node?.innerText || "";
    if (!text.trim()) {
      replyStatus(manual ? "답변을 찾지 못했습니다. 검사할 글을 선택하세요." : "", true);
      return;
    }
    if (text.length > MAX_REPLY) {
      replyStatus("답변이 깁니다. 64,000자 이하로 나눠 선택해 검사하세요.", true);
      return;
    }
    const linked = selection ? selectionHasLink() : Boolean(node.querySelector("a, img, iframe, [role=link]"));
    replyStatus("답변 검사 중");
    const res = await call({ op: "inspect_reply", text });
    if (revision !== replyRevision || document.hidden) return;
    if (url !== location.href || (selection ? String(window.getSelection() || "") !== selection :
        !node.isConnected || latestReply() !== node || node.innerText !== text)) {
      replyStatus("답변이 바뀌었습니다. 다시 검사하세요.", true);
      return;
    }
    if (!validReply(res)) {
      replyStatus("답변 검사 실패 · PC 연결과 보호 설정을 확인하세요.", true);
      return;
    }
    const issues = [];
    if (res.total) issues.push("보호할 항목 " + res.total + "건");
    if (res.unsafe || linked) issues.push("링크 또는 서식 주의");
    if (res.unknown || (res.tokens && !approvedFor(text))) issues.push("미확인 토큰");
    const mismatch = checkRows(text);
    if (mismatch) issues.push(mismatch);
    const subject = selection ? "선택 영역" : "최근 답변";
    replyStatus(subject + " · " + (issues.join(" · ") || "검출된 보호 항목 없음"), !!issues.length);
  }

  function observeReplies() {
    if (!replySelector || !document.body || typeof MutationObserver === "undefined") return;
    let current;
    function schedule() {
      if (!aiSessionActive()) return;
      ++replyRevision;
      clearTimeout(replyTimer);
      replyStatus("");
      current = latestReply();
      if (current && !document.hidden) replyTimer = setTimeout(() => inspectReply(false), 1100);
    }
    const observer = new MutationObserver((records) => {
      if (document.hidden) return;
      if (records.some(r => current?.contains(r.target) ||
          [...r.addedNodes, ...r.removedNodes].some(n => n.nodeType === 1 &&
            (n.matches(replySelector) || n.querySelector(replySelector))))) schedule();
    });
    observer.observe(document.body, { subtree: true, childList: true, characterData: true });
    document.addEventListener("visibilitychange", schedule);
    schedule();
  }

  // ── 명시적 실명 보기·복사 ──
  function restoreSelection(show) {
    if (!aiSessionActive()) return;
    const text = String(window.getSelection() || "");
    if (LEGACY_TOKEN.test(text) || text.length > PREVIEW_LIMIT || selectionHasLink()) {
      notify("링크나 이전 형식 토큰이 없는 4,000자 이하의 일반 글을 선택하세요.", "warn");
      return;
    }
    if (!TOKEN.test(text)) {
      notify("정식 가명이 든 글을 선택하세요. 문서의 짧은 표식과 검게 가린 부분은 원본에서 확인하세요.");
      return;
    }
    const mismatch = checkRows(text);
    if (mismatch) {
      replyStatus(mismatch + " PC의 행 대조에서 비교할 수 있습니다.", true);
      return;
    }
    const approvedTokens = approvedFor(text);
    if (!approvedTokens) {
      notify("이 탭에서 최근 승인한 토큰만 복원할 수 있습니다. 이전 작업은 PC에서 수동 복원하세요.", "warn");
      return;
    }
    runAction(panel().state, async (action) => {
      const unchanged = () => requireCurrent(action) && !document.hidden && approvedFor(text) &&
        String(window.getSelection() || "") === text && !selectionHasLink();
      const report = await call({ op: "inspect_reply", text });
      if (!unchanged() || !validReply(report) || report.total || report.unknown || report.unsafe ||
          report.tokens !== canonicalTokens(text).length) {
        notify("답변 검사를 통과하지 못했습니다. 토큰과 주변 글을 확인하세요.", "warn");
        return;
      }
      if (!show && report.strict) {
        notify("엄격 보호 중에는 실명 보기만 가능합니다.", "warn");
        return;
      }
      if (!show) {
        const accepted = await review({
          title: "실명으로 복사",
          info: "토큰 " + report.tokens + "개를 복원합니다. 클립보드 기록과 동기화에 실명이 남을 수 있습니다.",
          approve: "실명 복사",
          entries: [{ text }],
          seconds: 30,
        });
        if (!accepted || !requireCurrent(action) || document.hidden || !approvedFor(text)) return;
      }
      const res = await call({ op: "restore_text", text, purpose: show ? "view" : "copy", approvedTokens });
      if (!(show ? unchanged() : requireCurrent(action) && !document.hidden && approvedFor(text)) ||
          res.ok !== true || res.strict !== report.strict || res.unknown !== 0 || res.restored !== report.tokens ||
          typeof res.text !== "string" || !res.text || res.text.length > PREVIEW_LIMIT) {
        notify("복원할 수 없습니다. 선택한 글과 보호 설정을 확인하세요.", "warn");
        return;
      }
      if (show) {
        await review({
          title: "실명 보기",
          info: "이 내용은 20초 뒤 자동으로 닫힙니다.",
          entries: [{ real: true, text: res.text }],
          seconds: 20,
        });
        return;
      }
      try {
        await navigator.clipboard.writeText(res.text);
        notify("실명으로 복사했습니다.", "ok");
      } catch {
        notify("실명으로 복사하지 못했습니다. 브라우저 클립보드 권한을 확인하십시오.", "warn");
      }
    });
  }

  // ── 2차 방어(page.js)와의 연결 ──
  document.addEventListener("pii-guard:check", async (e) => {
    let req;
    try {
      req = JSON.parse(e.detail);
    } catch {
      return; // 요청 번호를 모르면 답할 수 없다. page.js는 시간 초과로 막는다
    }
    if (!Number.isSafeInteger(req?.id) || req.id < 1) return;
    let result;
    try {
      if (!aiSessionActive() || typeof req.text !== "string" || req.text.length > MAX_CHECK_CHARS ||
          !Array.isArray(req.files) || req.files.length > MAX_FILE_COUNT) {
        result = { ok: false, error: "검사할 수 없는 요청이라 막았습니다." };
      } else {
        discardExpiredApprovals();
        if (!req.files.every(wasApproved)) {
          result = { ok: false, code: "raw-upload", error: "승인한 가명 사본과 동일한 파일만 올릴 수 있습니다. 다시 첨부하고 확인하세요." };
        } else {
          const generation = sessionGeneration;
          const files = req.files.map(({ name, size, sha256 }) => ({ name, size, sha256 }));
          const res = await call(fileCheck(req.text, files));
          // PC 검사 중에 승인 시간이 지났거나 탭 승인표에서 사라진 파일도 막는다.
          discardExpiredApprovals();
          if (!aiSessionActive() || generation !== sessionGeneration || !req.files.every(wasApproved)) {
            result = { ok: false, code: "raw-upload", error: "가명 사본의 승인 시간이 지났습니다. 다시 첨부하고 확인하세요." };
          } else if (res.ok === true && (!files.length || res.strict === false) &&
                     Number.isSafeInteger(res.total) && res.total >= 0) {
            result = { ok: true, total: res.total };
          } else {
            result = { ok: false, error: typeof res.error === "string" ? res.error : "PC 프로그램이 올바른 검사 결과를 반환하지 않았습니다." };
          }
        }
      }
    } catch {
      result = { ok: false, error: "pii-guard 검사에 실패해 막았습니다." };
    }
    document.dispatchEvent(new CustomEvent("pii-guard:result", { detail: JSON.stringify({ id: req.id, ...result }) }));
  });
  document.addEventListener("pii-guard:blocked", (e) => {
    let problem;
    try {
      problem = JSON.parse(e.detail);
    } catch {
      return;
    }
    if (!aiSessionActive()) {
      if (problem?.code === "login-required" && !aiSession.screen()) showLoginHint();
      return;
    }
    checkPage();
    if (problem?.code === "unreadable-request" || problem?.code === "check-failed") {
      const reason = problem.code === "unreadable-request" ? "내용을 검사할 수 없는 요청" : "요청 검사 실패";
      const status = panel().requestStatus;
      status.textContent = `검사 불가 차단 ${++requestBlocks}건 · 최근 사유 ${reason}`;
      status.hidden = false;
      const now = performance.now();
      if (!document.hidden && now - lastSend <= SEND_WINDOW_MS && now - lastRequestWarning >= REQUEST_WARNING_MS) {
        lastRequestWarning = now;
        requestWarning?.remove();
        requestWarning = notify(`${reason} 때문에 차단했습니다. 초안과 첨부를 확인한 뒤 다시 보내세요.`, "warn");
      }
      call({ op: "note", code: problem.code });
    } else if (problem?.code === "raw-upload") {
      notify("승인한 가명 사본을 확인할 수 없어 막았습니다. 다시 첨부하고 확인하세요.", "warn");
      call({ op: "note", code: problem.code });
    } else if (problem?.code === "sensitive-background") {
      const status = panel().requestStatus;
      status.textContent = `사이트 백그라운드 요청 차단 ${++requestBlocks}건`;
      status.hidden = false;
    } else if (problem?.code === "sensitive" && Number.isSafeInteger(problem.total) && problem.total > 0) {
      notify(`보호할 항목 ${problem.total}건이 남아 있어 막았습니다. 초안과 첨부를 수정한 뒤 다시 보내세요.`, "warn");
    }
  });

  // ── 연결·명부 상태 ──
  let statusSequence = 0;
  let memberActive = false;
  let sessionGeneration = 0;
  let loginHint;
  let loginHintTimer;

  function showLoginHint() {
    if (loginHint) return;
    loginHint = document.createElement("pii-guard-login");
    const root = loginHint.attachShadow({ mode: "closed" });
    root.innerHTML = `<style>
      div{position:fixed;right:16px;bottom:16px;z-index:2147483647;max-width:calc(100vw - 40px);
          padding:10px 12px;border-radius:8px;background:#1f2937;color:white;font:13px sans-serif}
    </style><div role="status">AI 사이트에 로그인한 뒤 대화나 파일 첨부를 다시 시도하세요.</div>`;
    (document.body || document.documentElement).appendChild(loginHint);
    loginHintTimer = setTimeout(clearLoginHint, 8000);
  }

  function clearLoginHint() {
    clearTimeout(loginHintTimer);
    loginHint?.remove();
    loginHint = undefined;
  }

  function aiSessionActive() {
    const active = Boolean(aiSession.ready());
    if (memberActive !== active) {
      memberActive = active;
      ++sessionGeneration;
      if (!active) {
        resetApprovals();
        if (ui) {
          ui.notes.replaceChildren();
          ui.diagnosis.hidden = true;
        }
      }
    }
    if (ui && ui.hostEl.hidden === active) ui.hostEl.hidden = !active;
    if (loginHint && (active || aiSession.screen())) clearLoginHint();
    return active;
  }
  const rosterStatus = {
    none: "등록된 명부 없음",
    missing: "명부를 읽을 수 없음",
    cached: "이전에 읽은 명부 사용 중",
  };

  function connectionLost(res) {
    statusSequence += 1;
    if (aiSessionActive()) showStatus(res);
  }

  function showStatus(res) {
    const u = panel();
    if (!res.ok) {
      u.dot.className = "dot off";
      u.state.textContent = "pii-guard 연결 끊김";
      return;
    }
    const current = typeof res.version === "string" && res.roster === "ok" && Number.isInteger(res.count) && res.count > 0;
    u.dot.className = `dot ${current ? "on" : "warn"}`;
    const roster = typeof res.version !== "string" ? "PC 프로그램 버전 확인 필요" :
      current ? `명부 ${res.count}개 확인` : rosterStatus[res.roster] || "명부 상태 확인 불가";
    u.state.textContent = `pii-guard 연결됨 · ${res.strict ? '엄격 보호 · ' : ''}${roster}`;
  }

  async function status() {
    if (!aiSessionActive()) return;
    const generation = sessionGeneration;
    const request = ++statusSequence;
    const res = await call({ op: "ping" });
    if (request === statusSequence && aiSessionActive() && generation === sessionGeneration) showStatus(res);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      if (!pending?.reviewingFileLocally) cancelPending();
    } else status();
  });
  window.addEventListener("focus", status);
  window.addEventListener("blur", () => {
    if (pending && panel().dialog.open && panel().title.textContent.startsWith("실명")) cancelPending();
  });
  window.addEventListener("online", status);
  for (const event of ["pagehide", "popstate", "hashchange"]) window.addEventListener(event, resetApprovals);
  window.navigation?.addEventListener("currententrychange", checkPage);
  setInterval(() => {
    if (!document.hidden) status();
  }, 30000);
  function start() {
    status();
    observeReplies();
    if (typeof MutationObserver !== "undefined") {
      const observer = new MutationObserver(() => {
        const previous = memberActive;
        if (aiSessionActive() && !previous) status();
      });
      observer.observe(document.documentElement, {
        subtree: true, childList: true, attributes: true,
        attributeFilter: ["data-testid", "href", "hidden", "inert", "aria-hidden",
                          "aria-haspopup", "aria-label", "type", "autocomplete", "open"],
      });
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
  else start();
})();
