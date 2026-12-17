"""The release checks use synthetic indicators only."""
from pathlib import Path

import pytest

from tools import public_check as guard


@pytest.mark.parametrize("raw", [
    "MIXED" + "\u200bCase",
    "m i x e d C a s e",
    "ＭｉｘｅｄＣａｓｅ",
])
def test_local_terms(raw):
    with pytest.raises(guard.Refused):
        guard.scan(raw, ("mixedcase",))


@pytest.mark.parametrize("raw", [
    "172." + "18.2.4", "https://directory." + "internal/", "-----BEGIN " + "PRIVATE KEY-----",
    "C:" + r"\Users\sample\file",
])
def test_private_markers(raw):
    with pytest.raises(guard.Refused):
        guard.scan(raw, ())


def test_public_defaults_and_inventory():
    root = Path(__file__).resolve().parents[1]
    names = (root / guard.MANIFEST).read_text(encoding="utf-8").splitlines()
    files = {name: (root / name).read_bytes() for name in names}
    guard.validate(files)
    manifest = files["extension/manifest.json"]
    for change in ({"extra.txt": b"unreviewed"}, {guard.SETTINGS: b"{}"},
                   {"extension/manifest.json": manifest.replace(b'"version": "', b'"version": "99.')},
                   {"extension/manifest.json": manifest.replace(b'"storage"', b'"tabs"')},
                   {"extension/manifest.json": manifest.replace(b'https://claude.ai/*', b'<all_urls>')},
                   {"extension/icons/icon16.png": b"other image"},
                   {"extension/background.js": b"const HOST = 'alternate';"}):
        with pytest.raises(guard.Refused):
            guard.validate({**files, **change})


def test_local_build_avoids_untracked_files(tmp_path):
    folder = tmp_path / "extension"
    folder.mkdir()
    (folder / "sample.txt").write_text("test", encoding="utf-8")
    with pytest.raises(guard.Refused):
        guard.check_inputs(tmp_path, {})


def test_outgoing_checks_intermediate_commits(monkeypatch):
    def git(*args):
        return {"cat-file": b"commit", "rev-parse": b"last", "rev-list": b"last\nearlier",
                "log": b"private test indicator" if args[-1] == "earlier" else b"ok"}[args[0]]
    monkeypatch.setattr(guard, "git", git)
    monkeypatch.setattr(guard, "snapshot", lambda tree: {})
    monkeypatch.setattr(guard, "validate", lambda *args: None)
    with pytest.raises(guard.Refused):
        guard.outgoing(["refs/heads/main last refs/heads/main first"], ("privatetestindicator",))


def test_store_package(tmp_path, monkeypatch):
    import json
    import zipfile
    from tools import store_package

    monkeypatch.setattr(store_package, "OUT", tmp_path)
    with zipfile.ZipFile(store_package.build()) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert "key" not in manifest
        assert manifest["permissions"] == ["nativeMessaging"]
        sites = {"https://claude.ai/*", "https://chatgpt.com/*", "https://gemini.google.com/*"}
        assert set(manifest["host_permissions"]) == sites
        assert all(set(script["matches"]) == sites for script in manifest["content_scripts"])
        assert set(archive.namelist()) == {
            "manifest.json", "background.js", "content.js", "page.js", "session.js", "session-isolated.js",
            *(f"icons/icon{size}.png" for size in (16, 32, 48, 128)),
        }
