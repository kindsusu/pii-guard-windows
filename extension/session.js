// Chrome은 같은 스크립트 경로를 두 실행 환경에서 중복 실행하지 않는다.
// session.js와 session-isolated.js의 로그인 기준은 동일하게 유지한다.
Object.defineProperty(globalThis, "piiGuardAiSession", { value: (() => {
  const authScreen = /^\/(?:auth(?:[\/-]|$)|login(?:[\/-]|$)|log-in(?:[\/-]|$)|signup(?:[\/-]|$)|sign-up(?:[\/-]|$)|signin(?:[\/-]|$)|sign-in(?:[\/-]|$)|logout(?:[\/-]|$)|log-out(?:[\/-]|$)|verify(?:[\/-]|$)|callback(?:[\/-]|$)|mfa(?:[\/-]|$))/i;
  const loginControls = [
    'input[type="password"]', 'input[autocomplete="one-time-code"]',
    'form[action="/auth/login"]', 'form[action="/login"]', 'form[action="/signup"]',
    '[data-testid="login-button"]', '[data-testid="signup-button"]',
  ].join(",");
  const accounts = {
    "https://chatgpt.com": [
      'button[aria-haspopup="menu"][aria-label="프로필 메뉴 열기"]',
      'button[aria-haspopup="menu"][aria-label="Open profile menu" i]',
      '[data-testid="profile-button"]', '[data-testid="accounts-profile-button"]',
    ].join(","),
    "https://claude.ai": '[data-testid="user-menu-trigger"], [data-testid="account-menu-trigger"], [data-testid="user-menu-button"]',
    "https://gemini.google.com": 'a[href^="https://accounts.google.com/SignOutOptions"], a[href^="https://accounts.google.com/Logout"]',
  };
  function visible(element) {
    return !element.closest?.('[hidden], [inert], [aria-hidden="true"]') &&
      (!element.getClientRects || element.getClientRects().length > 0);
  }

  function loginControlIsVisible() {
    return [...document.querySelectorAll(loginControls)].some(visible);
  }

  function screen() {
    return authScreen.test(new URL(location.href).pathname) || loginControlIsVisible();
  }

  function ready() {
    const origin = new URL(location.href).origin;
    // 배포 도구가 테스트 빌드에서만 사용하는 로컬 페이지.
    if (origin === "http://127.0.0.1:8765") return !screen() && document.documentElement;
    return !screen() && Object.hasOwn(accounts, origin) &&
      [...document.querySelectorAll(accounts[origin])].find(visible);
  }

  return Object.freeze({ ready, screen });
})() });
