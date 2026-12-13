"""Exercise only a fresh disposable GitHub-hosted Windows runner with synthetic data."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

if (sys.platform != "win32" or os.getenv("GITHUB_ACTIONS") != "true"
        or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"):
    sys.exit("This test modifies the registry and clipboard. Use a disposable hosted Windows runner.")

import winreg

from pii_guard import clipboard, setup
from pii_guard.shell import MENU_KEYS

bundle = Path("dist/pii-guard/pii-guard.exe").resolve()
installed = setup.target_dir() / bundle.name
managed = setup.managed_settings_path()
shell_key = MENU_KEYS[0] + r"\PIIGuard.mask\command"
assert not installed.parent.exists() and not managed.exists()
assert not (Path(os.environ["ProgramData"]) / "pii-guard").exists()


def check_registration(expected):
    for key in setup._NATIVE_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key + "\\" + setup.HOST_NAME) as handle:
                manifest = winreg.QueryValueEx(handle, "")[0]
        except FileNotFoundError:
            assert not expected
        else:
            assert expected and Path(manifest).is_file()


def run(*args):
    print("Testing", args[0], flush=True)
    subprocess.run([installed, *args], check=True, timeout=180)


def test_protection(root, home):
    terms = root / "terms.txt"
    terms.write_text("시험전용별빛", encoding="utf-8")
    run("config", "--strict-protection", "on", "--terms-file", terms)
    blob = (home / "protection.bin").read_bytes()
    assert "시험전용별빛".encode() not in blob
    src = root / "protection.txt"
    src.write_text("시험전용별빛\npassword = syntheticExampleOnly\n", encoding="utf-8-sig")
    run("mask", src)
    out = root / "protection.masked.txt"
    text = out.read_text(encoding="utf-8-sig")
    assert "[기밀_" in text and "[인증정보 삭제됨]" in text
    assert "syntheticExampleOnly" not in text and "시험전용별빛" not in text
    run("restore", out)
    restored = (root / "protection.restored.txt").read_text(encoding="utf-8-sig")
    assert "시험전용별빛" in restored and "syntheticExampleOnly" not in restored
    run("config", "--strict-protection", "off")
    print("Verified encrypted policy, secret deletion and confidential term restoration.", flush=True)


def test_activity(root, home):
    from datetime import datetime

    original = "연락처 공일공 일이삼사 오육칠팔입니다. / 123-하-4567 / 차대번호: kmhe3-41dbn-a123456"
    source = root / "통화 기록.txt"
    source.write_text(original, encoding="utf-8-sig")
    run("mask", source)
    output = root / "통화 기록.masked.txt"
    content = output.read_text(encoding="utf-8-sig")
    for prefix, secret in (("전화", "공일공"), ("차량번호", "123-하"), ("차대번호", "kmhe3")):
        assert f"[{prefix}_" in content and secret not in content
    run("restore", output)
    assert source.read_bytes() == (root / "통화 기록.restored.txt").read_bytes()
    run("log", "--verify")
    summary = root / "집계.csv"
    run("log", "--monthly-report", summary)
    result = summary.read_text(encoding="utf-8-sig")
    assert all(kind in result for kind in ("차대번호", "전화", "차량번호"))
    assert all(secret not in result for secret in ("공일공", "123-하", "kmhe3", "통화 기록", "masked", "복원표"))
    # 별도 시험 프로필의 사본만 손상시켜 검증 실패와 보고서 중단을 확인한다.
    import shutil
    isolated = root / "검증 오류 시험"
    shutil.copytree(home / "activity", isolated / "activity")
    log = isolated / "activity" / f"{datetime.now():%Y-%m}.jsonl"
    log.write_bytes(log.read_bytes()[:-1])
    refused = root / "실패.csv"
    for args in (["--verify"], ["--monthly-report", refused]):
        test = subprocess.run([installed, "log", *args], env={**os.environ, "PII_GUARD_HOME": str(isolated)},
                              capture_output=True, timeout=60)
        assert test.returncode == 1 and not refused.exists()
    print("Verified spoken mobile, rental plate, VIN, private monthly report and damaged audit rejection.", flush=True)


check_registration(False)
with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temp:
    root = Path(temp) / "한글 경로"
    root.mkdir()
    home = root / "사용자"
    os.environ["PII_GUARD_HOME"] = str(home)
    full_path = os.environ["PATH"]
    os.environ["PATH"] = os.path.expandvars(r"%SystemRoot%\System32;%SystemRoot%")
    subprocess.run([bundle, "setup"], check=True, timeout=180)
    try:
        assert managed.is_file()
        check_registration(True)
        run("doctor")
        assert str(installed) in winreg.QueryValue(winreg.HKEY_LOCAL_MACHINE, shell_key)
        run("desktop", "--self-test")
        assert not (home / "tokenmap.bin").exists()
        phone = "010-1234-5678"
        text = f"반납 안내 연락처 {phone}"
        src = root / "시험 문서.md"
        original = (text + "\r\n").encode("utf-8-sig")
        src.write_bytes(original)
        run("mask", src)
        masked = root / "시험 문서.masked.md"
        output = masked.read_text(encoding="utf-8-sig")
        assert phone not in output and "[전화_" in output
        assert phone not in masked.with_suffix(".report.md").read_text(encoding="utf-8")
        token_map = home / "tokenmap.bin"
        assert phone.encode() not in token_map.read_bytes()
        run("restore", masked, "--hwpx")
        assert src.read_bytes() == (root / "시험 문서.restored.md").read_bytes() == original
        run("mask", root / "시험 문서.restored.hwpx")
        converted = (root / "시험 문서.restored.hwpx.masked.md").read_text(encoding="utf-8")
        assert phone not in converted and "[전화_" in converted
        clipboard.set_text(text)
        run("clip")
        masked_clip = clipboard.get_text()
        assert phone not in masked_clip and "[전화_" in masked_clip
        run("clip", "--restore")
        assert clipboard.get_text() == text
        test_activity(root, home)
        test_protection(root, home)
        from PIL import Image, ImageDraw, ImageFont
        page = Image.new("RGB", (1600, 360), "white")
        font = ImageFont.truetype(str(Path(os.environ["SystemRoot"]) / "Fonts" / "arial.ttf"), 106)
        ImageDraw.Draw(page).text((70, 108), "PHONE  010-2345-6789", font=font, fill="black")
        scan = root / "스캔.png"
        page.save(scan)
        run("ocr", scan, "--language", "en")
        recognized = (root / "스캔.png.ocr.masked.md").read_text(encoding="utf-8")
        assert "[전화_" in recognized and "2345-6789" not in recognized
        assert (installed.parent / "THIRD-PARTY-NOTICES.txt").is_file()
        failures = []
        for script, limit in [("korean_ocr_smoke.py", 300), ("browser_smoke.py", 240)]:
            try:
                subprocess.run([sys.executable, str(Path(__file__).with_name(script))],
                               env={**os.environ, "PATH": full_path}, check=True, timeout=limit)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                failures.append(str(exc))
        if failures:
            raise RuntimeError("\n".join(failures))
    finally:
        run("setup", "--uninstall")
        check_registration(False)
        assert not managed.exists()
        try:
            winreg.QueryValue(winreg.HKEY_LOCAL_MACHINE, shell_key)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("Explorer registration remains after uninstall")
    assert token_map.is_file()
    # Install only into an initially absent directory on this disposable runner.
    # Leave Program Files clean for the independent setup/upgrade/uninstall test.
    import shutil
    shutil.move(str(installed.parent), str(root / "completed-smoke"))
    print("Verified installation, doctor, file and clipboard round trips, HWPX and unregistration.")
