"""Windows 설치 파일을 받거나 실행하지 않고 업데이트 흐름을 시험한다."""

import hashlib
import io
import json
from urllib.error import HTTPError

import pytest

from pii_guard import updates

BODY = b"mock installer x64"
OFFER = "1.10.0"
ASSET = f"PII-Guard-Setup-{OFFER}.exe"
ASSET_URL = f"https://github.com/kindsusu/pii-guard-windows/releases/download/v{OFFER}/{ASSET}"


def release_payload():
    return {
        "tag_name": f"v{OFFER}",
        "draft": False,
        "prerelease": False,
        "published_at": "2026-12-12T00:00:00Z",
        "assets": [{
            "name": ASSET,
            "browser_download_url": ASSET_URL,
            "size": len(BODY),
            "state": "uploaded",
            "digest": f"sha256:{hashlib.sha256(BODY).hexdigest()}",
        }],
    }


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path))
    monkeypatch.setattr(updates, "_available", lambda: True)
    monkeypatch.setattr(updates, "version", lambda name: "1.2.0")
    events = []

    def open_asset(url, *, allow_cdn=False):
        events.append(("open", url, allow_cdn))
        if url == updates._RELEASE_API:
            return io.BytesIO(json.dumps(release_payload()).encode("utf-8"))
        assert url == ASSET_URL and allow_cdn
        return io.BytesIO(BODY)

    def confirm(message):
        events.append(("confirm", message))
        return True

    def launch(path):
        assert path.name == ASSET
        assert path.read_bytes() == BODY
        events.append(("launch", path))

    monkeypatch.setattr(updates, "_open", open_asset)
    monkeypatch.setattr(updates, "_confirm", confirm)
    monkeypatch.setattr(updates, "_launch", launch)
    return events


def test_successful_manual_update_confirms_download_then_launch(app):
    with pytest.raises(updates.UpdateLaunched):
        updates.interactive()
    assert [item[0] for item in app] == ["open", "confirm", "open", "confirm", "launch"]
    assert app[2] == ("open", ASSET_URL, True)
    assert "SHA-256" in app[3][1] and "게시자" in app[3][1] and "UAC" in app[3][1]


def test_automatic_update_is_inactive_until_opted_in_and_throttled(app, monkeypatch):
    clock = [10 * updates._DAY]
    monkeypatch.setattr(updates.time, "time", lambda: clock[0])
    assert not updates.enabled()
    assert updates.automatic() == "" and app == []
    updates.set_enabled(True)
    assert updates.enabled()
    with pytest.raises(updates.UpdateLaunched):
        updates.automatic()
    assert [item[0] for item in app] == ["open", "open", "confirm", "launch"]
    app.clear()
    clock[0] += updates._DAY - 1
    assert updates.automatic() == "" and app == []
    clock[0] += 1
    with pytest.raises(updates.UpdateLaunched):
        updates.automatic()
    app.clear()
    updates.set_enabled(False)
    assert not updates.enabled()
    clock[0] += updates._DAY
    assert updates.automatic() == "" and app == []


@pytest.mark.parametrize("current", ["1.10.0", "1.11.0", "2.0.0"])
def test_downgrades_and_reinstalls_are_not_offered(current):
    assert updates._select_release(release_payload(), current) is None


@pytest.mark.parametrize("flags", [{"draft": True}, {"prerelease": True}, {"published_at": None}])
def test_nonstable_unpublished_releases_are_not_offered(flags):
    assert updates._select_release({**release_payload(), **flags}, "1.2.0") is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("name", "other.exe"),
        ("browser_download_url", ASSET_URL.replace("kindsusu/", "other/")),
        ("browser_download_url", ASSET_URL.replace("https://", "http://")),
        ("browser_download_url", ASSET_URL + "?other=1"),
        ("state", "new"),
        ("size", True),
        ("size", updates._MAX_INSTALLER + 1),
        ("digest", None),
        ("digest", "sha256:" + "x" * 64),
    ],
)
def test_release_requires_exact_official_asset_and_digest(field, value):
    payload = release_payload()
    payload["assets"][0][field] = value
    with pytest.raises(updates._UpdateError):
        updates._select_release(payload, "1.2.0")


@pytest.mark.parametrize("provided", [BODY[1:], BODY + b"surplus", b"X" * len(BODY)])
def test_size_and_digest_mismatch_never_show_install_prompt(app, monkeypatch, provided):
    true_open = updates._open

    def changed_open(url, *, allow_cdn=False):
        if allow_cdn:
            return io.BytesIO(provided)
        return true_open(url)

    monkeypatch.setattr(updates, "_open", changed_open)
    result = updates.interactive()
    assert "크기" in result or "SHA-256" in result
    assert [item[0] for item in app] == ["open", "confirm"]
    assert not list(updates._state_dir().glob("installer-*"))


@pytest.mark.parametrize("download_accepted", [True, False])
def test_cancelled_update_never_runs_and_removes_installer(app, monkeypatch, download_accepted):
    answers = iter([download_accepted, False])
    monkeypatch.setattr(updates, "_confirm", lambda message: next(answers))
    assert "취소" in updates.interactive()
    opened = [item[1] for item in app if item[0] == "open"]
    assert opened == [updates._RELEASE_API] + ([ASSET_URL] if download_accepted else [])
    assert not any(item[0] == "launch" for item in app)
    assert not list(updates._state_dir().glob("installer-*"))


def test_auto_disabled_at_install_prompt_is_not_launched(app, monkeypatch):
    updates.set_enabled(True)

    def disable(message):
        updates.set_enabled(False)
        return True

    monkeypatch.setattr(updates, "_confirm", disable)
    assert updates.automatic() == ""
    assert not any(item[0] == "launch" for item in app)
    assert not list(updates._state_dir().glob("installer-*"))


def test_installer_digest_is_checked_again_after_the_prompt(app, monkeypatch):
    def change_after_download(message):
        pending = list(updates._state_dir().glob(f"installer-*/{ASSET}"))
        if pending:
            pending[0].write_bytes(b"X" * len(BODY))
        return True

    monkeypatch.setattr(updates, "_confirm", change_after_download)
    assert "SHA-256" in updates.interactive()
    assert not any(item[0] == "launch" for item in app)
    assert not list(updates._state_dir().glob("installer-*"))


@pytest.mark.parametrize(
    "location",
    [
        "https://other.example/executable",
        "http://release-assets.githubusercontent.com/path",
        "https://release-assets.githubusercontent.com.other.example/path",
        "https://alternate@release-assets.githubusercontent.com/path",
        "https://objects.githubusercontent.com:8443/path",
        "https://objects.githubusercontent.com/path#fragment",
        "https://objects.githubusercontent.com/pa\nth",
    ],
)
def test_only_trusted_cdn_redirects_are_followed(monkeypatch, location):
    class RejectingOpener:
        def open(self, request, *, timeout):
            assert request.full_url == ASSET_URL
            raise HTTPError(ASSET_URL, 302, "Found", {"Location": location}, io.BytesIO(b"redirect"))

    monkeypatch.setattr(updates, "build_opener", lambda handler: RejectingOpener())
    with pytest.raises(updates._UpdateError, match="공식"):
        updates._open(ASSET_URL, allow_cdn=True)


def test_official_cdn_redirect_streams_asset_and_closes_redirect(monkeypatch):
    cdn = "https://release-assets.githubusercontent.com/path?token=opaque"
    requests = []
    redirect = io.BytesIO(b"redirect")

    class TrustedOpener:
        def open(self, request, *, timeout):
            requests.append(request.full_url)
            if request.full_url == ASSET_URL:
                raise HTTPError(ASSET_URL, 302, "Found", {"Location": cdn}, redirect)
            assert request.full_url == cdn and redirect.closed
            response = io.BytesIO(BODY)
            response.geturl = lambda: cdn
            return response

    monkeypatch.setattr(updates, "build_opener", lambda handler: TrustedOpener())
    with updates._open(ASSET_URL, allow_cdn=True) as response:
        assert response.read() == BODY
    assert requests == [ASSET_URL, cdn]


def test_ci_never_opens_or_launches_updater(monkeypatch, tmp_path):
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path))
    updates.set_enabled(True)
    monkeypatch.setattr(updates, "_latest", lambda: pytest.fail("unexpected network access"))
    assert updates.automatic() == ""
    assert "Windows" in updates.interactive()
    with pytest.raises(updates._UpdateError):
        updates._launch(tmp_path / ASSET)
