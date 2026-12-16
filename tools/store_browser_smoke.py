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

from playwright.sync_api import sync_playwright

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


def exercise(context, extension_id, version, channel, profile):
    scheme = "chrome" if channel == "chrome" else "edge"
    probe = context.new_page()
    probe.goto(scheme + "://policy")
    probe.wait_for_timeout(1500)
    rows = probe.locator("policy-row").all_inner_texts()
    print("Policy rows:", [s[:240] for s in rows if "ExtensionInstallForcelist" in s], flush=True)
    probe.goto(scheme + "://version")
    print("Relevant browser flags:", [s for s in probe.locator("body").inner_text().split()
                                     if s.startswith("--disable-") and any(t in s for t in
                                     ["extension", "network", "update"])][:8], flush=True)
    probe.close()
    page = context.pages[0] if context.pages else context.new_page()
    prefix = f"chrome-extension://{extension_id}/"
    # A published MV3 service worker may stay dormant until a matching tab sends a message.
    page.route("**/*", lambda route: route.fulfill(status=200, content_type="text/html",
               body="<html><body><textarea id='prompt-textarea'></textarea></body></html>"))
    deadline = time.monotonic() + 65
    next_fixture = time.monotonic() + 2
    while time.monotonic() < deadline:
        worker = next((w for w in context.service_workers if w.url.startswith(prefix)), None)
        if worker:
            break
        if time.monotonic() >= next_fixture:
            folders = list((profile / "Default" / "Extensions" / extension_id).glob("*/manifest.json"))
            print("Signed package in profile:", [p.parent.name for p in folders], flush=True)
            page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=10000)
            next_fixture = time.monotonic() + 8
        page.wait_for_timeout(500)
    else:
        diag = context.new_page()
        diag.goto(scheme + "://extensions")
        diag.wait_for_timeout(1500)
        print("Extension details:", [s[:250] for s in diag.locator("extensions-item").all_inner_texts()
                                    if "PII Guard" in s], flush=True)
        raise AssertionError(f"No store service worker for {extension_id}")
    identity = worker.evaluate("() => [chrome.runtime.id, chrome.runtime.getManifest().version]")
    assert identity[0] == extension_id
    print(f"Verified live store worker: {identity}", flush=True)
    # Invoke the published extension's own native bridge using synthetic data only.
    result = worker.evaluate("""async () => {
        const text = '010-1234-5678';
        const ping = await call({op: 'ping'});
        if (!ping.ok) throw Error('Native ping failed: ' + (ping.detail || ping.error));
        const checked = await call({op: 'check', text});
        const masked = await call({op: 'mask_text', text});
        if (!masked.ok || !masked.text) throw Error('Masking failed');
        const after = await call({op: 'check', text: masked.text});
        const file = await call({op: 'mask_file', name: 'sample.txt', data: btoa(text)});
        const denied = await call({op: 'restore_text', text: masked.text});
        return [ping.version, checked.ok && checked.total === 1,
                masked.text.includes('[전화_') && !masked.text.includes(text),
                after.ok && after.total === 0, denied.ok === false && !denied.text,
                file.ok && file.preview.includes('[전화_') && !atob(file.data).includes(text)];
    }""")
    assert result == [version, True, True, True, True, True], result
    print(f"Store worker -> installed host {version}: ping, detection, masking, recheck, "
          "unapproved restore denial, text file masking passed.", flush=True)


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
                            exercise(ctx, extension_id, version, channel, Path(work) / "browser")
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
