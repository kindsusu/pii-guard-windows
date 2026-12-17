"""Exercise the signed store extension against an installed EXE on a disposable Windows VM."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

if (not __debug__ or sys.platform != "win32" or os.getenv("GITHUB_ACTIONS") != "true"
        or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"):
    sys.exit("Only run on a disposable GitHub-hosted Windows runner")

import winreg

from playwright.sync_api import TimeoutError, sync_playwright
from browser_smoke import ReviewPanel

# Independent expectations, so the installer cannot silently substitute a development ID.
STORES = {
    "chrome": ("Google\\Chrome", "cbgnbnkcajfegcacinppmajoebdfploc",
               "https://clients2.google.com/service/update2/crx"),
    "msedge": ("Microsoft\\Edge", "feckhiejbgkfnoeikdjeijeoeeganfbh",
               "https://edge.microsoft.com/extensionwebstorebase/v1/crx"),
}
ROOT = Path(os.environ["ProgramFiles"]) / "pii-guard"
HOST = "pii_guard.native"


def install(path):
    subprocess.run([str(path), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"],
                   check=True, timeout=200)


def registration(vendor):
    key = rf"SOFTWARE\{vendor}\NativeMessagingHosts\{HOST}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as h:
        path = Path(winreg.QueryValueEx(h, "")[0])
    assert path == ROOT / "native" / (HOST + ".json")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    assert manifest["name"] == HOST and manifest["type"] == "stdio"
    assert Path(manifest["path"]).is_file()
    assert sorted(manifest["allowed_origins"]) == sorted(
        f"chrome-extension://{i}/" for i in ["monogofkccggcmdcldncplihpcenmiim",
                                             *(s[1] for s in STORES.values())])
    print(f"Verified {vendor} native registration, launcher and exact extension origins.", flush=True)


def exercise(context, extension_id, version, channel, profile, installer):
    page = context.pages[0] if context.pages else context.new_page()
    folder = profile / "Default" / "Extensions" / extension_id
    deadline = time.monotonic() + 65
    while time.monotonic() < deadline:
        packages = list(folder.glob("*/manifest.json"))
        if packages:
            break
        page.wait_for_timeout(500)
    else:
        raise AssertionError(f"Store installation missing: {extension_id}")
    manifest = json.loads(packages[0].read_text(encoding="utf-8-sig"))
    assert "nativeMessaging" in manifest["permissions"]
    print(f"Verified store package: {extension_id}, version {manifest['version']}", flush=True)
    # Exercise the actual content script, not a mocked port or the unpacked build.
    html = """<!doctype html><meta charset="utf-8">
    <textarea id="prompt-textarea"></textarea><button aria-label="Send">Send</button>
    <span data-testid="profile-button">Synthetic account</span>
    <input type="file"><script>
      window.sent = [];
      document.querySelector('button').onclick = () => window.sent.push(document.querySelector('textarea').value);
      document.querySelector('input').onchange = async e => {
        const file = e.target.files[0];
        if (file) window.attachment = [file.name, await file.text()];
      };
    </script>"""
    page.route("**/*", lambda route: route.fulfill(status=200, content_type="text/html", body=html))
    page.set_default_timeout(25000)
    for attempt in range(3):
        page.goto("https://chatgpt.com/", wait_until="domcontentloaded")
        try:
            page.locator("pii-guard-ui").wait_for(state="attached", timeout=9000)
            break
        except TimeoutError:
            print("Waiting for store content script", flush=True)
    else:
        print("Content script hosts:", manifest.get("host_permissions"), flush=True)
        raise AssertionError("Store content script not active")
    print("Store content script active on local synthetic page.", flush=True)
    sample = "010-1234-5678"
    # Both the older two-click UI and the newer review dialog are in circulation.
    panel = None if manifest["version"] == "1.1.0" else ReviewPanel(context, page)
    field = page.locator("textarea")
    field.fill(sample)
    page.locator("button").click()
    if panel:
        panel.review("전송 전 가명 내용 확인", sample)
        assert page.evaluate("window.sent") == [] and field.input_value() == sample
        panel.click("approve")
    else:
        page.wait_for_function("() => document.querySelector('textarea').value.includes('[전화_')")
        assert sample not in field.input_value() and page.evaluate("window.sent") == []
        page.wait_for_timeout(750)
        page.locator("button").click()
    print(f"Verified {channel} native masking and first-send interception with {version}", flush=True)
    page.wait_for_function("() => window.sent.length > 0")
    masked = field.input_value()
    assert "[전화_" in masked and sample not in masked and page.evaluate("window.sent") == [masked]
    page.locator("input").set_input_files({"name": "sample.txt", "mimeType": "text/plain",
                                           "buffer": sample.encode("utf-8")})
    if panel:
        panel.review("첨부할 가명 사본 확인", sample)
        assert page.evaluate("window.attachment === undefined")
        panel.click("approve")
    page.wait_for_function("() => window.attachment !== undefined")
    name, output = page.evaluate("window.attachment")
    assert name.endswith(".masked.txt") and "[전화_" in output and sample not in output
    print("Verified masked text confirmation and file masking via installed store extension.", flush=True)

    draft = "Synthetic draft 010-2222-3333"
    field.fill(draft)
    subprocess.run([installer, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-",
                    "/NOCLOSEAPPLICATIONS"], check=True, timeout=180)
    assert field.input_value() == draft and page.evaluate("window.sent") == [masked]
    page.locator("button").click()
    if panel:
        panel.review("전송 전 가명 내용 확인", "010-2222-3333")
        panel.click("cancel")
        panel.wait_for(lambda: not panel.dialog(), "review cancelled")
        assert field.input_value() == draft
        panel.cdp.detach()
    else:
        page.wait_for_function("() => document.querySelector('textarea').value.includes('[전화_')")
        assert "2222-3333" not in field.input_value()
    assert page.evaluate("window.sent") == [masked]
    print("Verified draft preservation and native reconnection after in-place install.", flush=True)


def main(channel):
    vendor, extension_id, update_url = STORES[channel]
    [installer] = Path("dist").glob("PII-Guard-Setup-*.exe")
    version = installer.stem.removeprefix("PII-Guard-Setup-")
    assert not ROOT.exists()
    policy = rf"SOFTWARE\Policies\{vendor}\ExtensionInstallForcelist"
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as work:
        os.environ["PII_GUARD_HOME"] = str(Path(work) / "profile")
        install(installer.resolve())
        try:
            registration(vendor)
            # Test-only store provisioning in a clean profile. Never replace existing policy.
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, policy) as key:
                assert winreg.QueryInfoKey(key)[1] == 0
                winreg.SetValueEx(key, "1", 0, winreg.REG_SZ, f"{extension_id};{update_url}")
                try:
                    with sync_playwright() as pw:
                        ctx = pw.chromium.launch_persistent_context(
                            str(Path(work) / "browser"), channel=channel, headless=False,
                            ignore_default_args=["--disable-extensions", "--disable-background-networking",
                                                 "--disable-component-update", "--disable-default-apps",
                                                 "--disable-component-extensions-with-background-pages"],
                        )
                        try:
                            print(f"Running {channel}", ctx.pages[0].evaluate("navigator.userAgent"), flush=True)
                            exercise(ctx, extension_id, version, channel, Path(work) / "browser", installer.resolve())
                        finally:
                            ctx.close()
                finally:
                    winreg.DeleteValue(key, "1")
        finally:
            install(ROOT / "unins000.exe")
        assert not (ROOT / "pii-guard.exe").exists()
        print(f"Verified {channel} store integration and uninstall.", flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
