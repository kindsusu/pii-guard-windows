"""Verify the public release on a fresh Windows runner with the v1.5.0 updater."""

import base64
import hashlib
from importlib.metadata import version
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError

from pii_guard import native, setup, updates


def ping(exe: Path) -> str:
    request = BytesIO()
    native.write_message(request, {"id": 1, "op": "ping"})
    result = subprocess.run([exe, "native"], input=request.getvalue(), stdout=subprocess.PIPE,
                            check=True, timeout=90)
    msg = native.read_message(BytesIO(result.stdout))
    assert msg and msg["last"]
    response = json.loads(base64.b64decode(msg["piece"]))
    assert response["ok"]
    return response["version"]


def verify_installed(exe: Path, expected: str) -> None:
    metadata = sorted(p.name for p in (exe.parent / "_internal").glob("pii_guard-*.dist-info"))
    reported = ping(exe)
    print(f"Installed native host reports {reported}, expected {expected}, metadata {metadata}", flush=True)
    assert reported == expected and metadata == [f"pii_guard-{expected}.dist-info"]


def verify_idle_upgrade(installer: Path) -> None:
    exe = setup.target_dir() / "pii-guard.exe"
    with subprocess.Popen([exe, "native"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as host:
        try:
            for seq in (1, 2):
                native.write_message(host.stdin, {"id": seq, "op": "ping"})
            for seq in (1, 2):
                reply = native.read_message(host.stdout)
                assert reply and reply["id"] == seq and json.loads(base64.b64decode(reply["piece"]))["ok"]
            assert host.poll() is None
            subprocess.run([installer, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-",
                            "/NOCLOSEAPPLICATIONS"], check=True, timeout=180)
            assert host.wait(timeout=10) == 0
            print("Verified graceful idle native exit during install without closing applications.")
        finally:
            host.stdin.close()


def verify(root: Path) -> None:
    expected = os.environ["RELEASE_VERSION"]
    digest = os.environ["RELEASE_SHA256"]
    assert version("pii-guard") == "1.5.0"
    old = Path("baseline/dist/pii-guard/pii-guard.exe").resolve()
    exe = setup.target_dir() / old.name
    assert not exe.parent.exists() and not setup.managed_settings_path().exists()
    os.environ["PII_GUARD_HOME"] = str(root / "profile")
    subprocess.run([old, "setup"], check=True, timeout=180)
    assert ping(exe) == "1.5.0"
    sample = root / "sample.txt"
    sample.write_bytes("전화 010-1234-5678\r\n".encode())
    subprocess.run([exe, "mask", sample], check=True, timeout=90)
    masked = root / "sample.masked.txt"
    assert "[전화_" in masked.read_text(encoding="utf-8")
    token_map = root / "profile" / "tokenmap.bin"
    before = token_map.read_bytes()
    updates.set_enabled(True)
    assert updates.enabled() and updates._claim_daily_check() and not updates._claim_daily_check()
    for attempt in range(5):
        try:
            release = updates._latest()
            if release and release.version == expected:
                break
        except (URLError, TimeoutError, updates._UpdateError):
            if attempt == 4:
                raise
        time.sleep(8)
    else:
        raise RuntimeError("Published release did not appear in the public update feed")
    assert release.sha256 == digest
    installer = root / release.filename
    updates._download(release, installer)
    updates._verify(release, installer)
    with installer.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    print(f"Verified public download {release.filename} ({release.size} bytes), SHA-256 {digest}", flush=True)
    subprocess.run([installer, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"],
                   check=True, timeout=240)
    verify_installed(exe, expected)
    assert subprocess.check_output([exe, "update", "--status"], text=True, timeout=90).strip() == "on"
    assert updates.enabled() and token_map.read_bytes() == before
    subprocess.run([exe, "doctor"], check=True, timeout=120)
    subprocess.run([exe, "restore", masked], check=True, timeout=90)
    assert (root / "sample.restored.txt").read_bytes() == sample.read_bytes()
    print(f"Verified installed upgrade from 1.5.0 to {expected}, saved preference and original token restoration.")


if __name__ == "__main__":
    if (sys.platform != "win32" or os.getenv("GITHUB_ACTIONS") != "true"
            or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted" or not __debug__):
        sys.exit("Only supported on a disposable hosted Windows runner with assertions enabled.")
    if len(sys.argv) == 3 and sys.argv[1] == "--idle-upgrade":
        verify_idle_upgrade(Path(sys.argv[2]))
        sys.exit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--check-installed":
        verify_installed(setup.target_dir() / "pii-guard.exe", sys.argv[2])
        sys.exit(0)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        verify(Path(tmp))
