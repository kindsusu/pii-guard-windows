"""Windows용 GitHub 릴리스 확인과 설치 파일 검증."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from http.client import HTTPException
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from pii_guard.tokens import home_dir, map_lock

_REPO = "kindsusu/pii-guard-windows"
_RELEASE_API = f"https://api.github.com/repos/{_REPO}/releases/latest"
_RELEASE_CDN = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
_VERSION = r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
_MAX_METADATA = 1024 * 1024
_MAX_INSTALLER = 600 * 1024 * 1024
_CHUNK = 1024 * 1024
_SOCKET_TIMEOUT = 15
_CHECK_TIMEOUT = 30
_DOWNLOAD_TIMEOUT = 300
_DAY = 24 * 60 * 60
_MAX_REDIRECTS = 4
_CHECK_LOCK = threading.Lock()
_INSTALLER_NAME = re.compile(rf"PII-Guard-Setup-{_VERSION}\.exe")


class UpdateLaunched(Exception):
    """확인한 설치 파일이 실행되어 트레이를 종료할 수 있다."""


class _UpdateError(Exception):
    """사용자에게 보여 줄 수 있는 업데이트 오류."""


@dataclass(frozen=True)
class _Release:
    version: str
    filename: str
    url: str
    size: int
    sha256: str


def _state_dir() -> Path:
    return home_dir() / "updates"


def _marker(path: Path) -> bool:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise OSError("업데이트 설정 파일을 확인할 수 없습니다.")
    return True


def enabled() -> bool:
    """설정이 없는 계정은 기본으로 켠다. 명시적으로 끈 선택은 우선한다."""
    folder = _state_dir()
    try:
        if _marker(folder / "disabled"):
            return False
        # 이전 버전은 자동 확인을 켠 경우에만 last-check를 기록했고,
        # 이후 사용자가 껐을 때는 enabled 파일만 지웠다.
        return _marker(folder / "enabled") or not _marker(folder / "last-check")
    except OSError:
        return False


def set_enabled(value: bool) -> None:
    """자동 확인 설정만 저장한다. 이 호출에서는 네트워크에 접속하지 않는다."""
    folder = _state_dir()
    with map_lock(folder / "last-check", timeout=1):
        on, off = folder / "enabled", folder / "disabled"
        selected, other = (on, off) if value else (off, on)
        if not _marker(selected):
            selected.touch(exist_ok=False)
        other.unlink(missing_ok=True)


def _available() -> bool:
    return sys.platform == "win32" and not os.getenv("CI") and not os.getenv("GITHUB_ACTIONS")


def _due(path: Path, now: int) -> bool:
    if not _marker(path):
        return True
    try:
        last = int(path.read_text(encoding="ascii"))
    except (FileNotFoundError, ValueError):
        return True
    return not (last and now - _DAY < last < now + _DAY)


def start_browser_check() -> None:
    """설치판에서만 별도 프로세스로 확인한다. 네이티브 통신을 넘겨주지 않는다."""
    if not getattr(sys, "frozen", False) or not _available() or not enabled():
        return
    if not _due(_state_dir() / "last-check", int(time.time())):
        return
    # 실행 시점에 설정과 일일 제한을 트레이와 같은 잠금 안에서 다시 확인한다.
    subprocess.Popen(
        [sys.executable, "update", "--automatic"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def _claim_daily_check() -> bool:
    """트레이와 브라우저가 동시에 시작해도 계정당 하루 한 번만 확인한다."""
    path = _state_dir() / "last-check"
    with map_lock(path):
        now = int(time.time())
        if not enabled() or not _due(path, now):
            return False
        # 첫 자동 확인 뒤에도 기본값과 구버전의 끄기 기록을 구분한다.
        marker = path.with_name("enabled")
        if not _marker(marker):
            marker.touch(exist_ok=False)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(str(now), encoding="ascii")
        temporary.replace(path)
        return True


def _version_tuple(text: str) -> tuple[int, ...] | None:
    match = re.fullmatch(_VERSION, text)
    return tuple(map(int, match.groups())) if match else None


def _select_release(payload: object, current: str) -> _Release | None:
    installed = _version_tuple(current)
    if installed is None:
        raise _UpdateError("설치된 버전 번호를 확인할 수 없습니다.")
    if not isinstance(payload, dict):
        raise _UpdateError("GitHub 릴리스 응답 형식이 올바르지 않습니다.")
    published = payload.get("published_at")
    if (payload.get("draft") is not False or payload.get("prerelease") is not False
            or not isinstance(published, str) or not published):
        return None
    tag = payload.get("tag_name")
    offered = _version_tuple(tag[1:]) if isinstance(tag, str) and tag.startswith("v") else None
    if offered is None:
        raise _UpdateError("릴리스의 안정 버전 번호를 확인할 수 없습니다.")
    if offered <= installed:
        return None

    number = tag[1:]
    name = f"PII-Guard-Setup-{number}.exe"
    expected_url = f"https://github.com/{_REPO}/releases/download/{tag}/{name}"
    assets = payload.get("assets")
    if not isinstance(assets, list):
        raise _UpdateError("릴리스의 설치 파일 목록을 읽을 수 없습니다.")
    matches = [asset for asset in assets if isinstance(asset, dict) and asset.get("name") == name]
    if len(matches) != 1:
        raise _UpdateError("릴리스에서 버전에 맞는 설치 파일 1개를 찾지 못했습니다.")
    asset = matches[0]
    if asset.get("state") != "uploaded" or asset.get("browser_download_url") != expected_url:
        raise _UpdateError("설치 파일이 공식 저장소에서 게시됐는지 확인할 수 없습니다.")
    size, digest = asset.get("size"), asset.get("digest")
    if type(size) is not int or not 0 < size <= _MAX_INSTALLER:
        raise _UpdateError("릴리스에 기록된 설치 파일 크기가 올바르지 않습니다.")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise _UpdateError("릴리스에 설치 파일의 SHA-256 값이 없습니다.")
    return _Release(number, name, expected_url, size, digest.removeprefix("sha256:"))


def _cdn_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return (
            not any(ord(ch) <= 32 or ord(ch) == 127 for ch in url)
            and parts.scheme == "https" and parts.hostname in _RELEASE_CDN
            and parts.port in (None, 443) and parts.username is None and parts.password is None
            and bool(parts.path.strip("/")) and not parts.fragment
        )
    except ValueError:
        return False


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # 기본 처리기는 이동 응답의 본문까지 제한 없이 읽으므로 이동을 직접 처리한다.
        return None


def _open(url: str, *, allow_cdn: bool = False):
    opener = build_opener(_NoRedirects())
    headers = {
        "Accept": "application/octet-stream" if allow_cdn else "application/vnd.github+json",
        "User-Agent": "PII-Guard-Updater",
    }
    next_url = url
    for _ in range(_MAX_REDIRECTS + 1):
        try:
            response = opener.open(Request(next_url, headers=headers), timeout=_SOCKET_TIMEOUT)
        except HTTPError as exc:
            exc.close()
            if exc.code not in (301, 302, 303, 307, 308):
                raise
            next_url = exc.headers.get("Location", "") if exc.headers else ""
            if not (allow_cdn and _cdn_url(next_url)):
                raise _UpdateError("업데이트 요청이 공식 GitHub 다운로드 주소를 벗어났습니다.") from None
            continue
        if response.geturl() != next_url:
            response.close()
            raise _UpdateError("업데이트 응답이 확인한 GitHub 다운로드 주소에서 오지 않았습니다.")
        return response
    raise _UpdateError("공식 다운로드 주소 이동 횟수가 너무 많습니다.")


def _chunks(response, *, limit: int, timeout: int):
    deadline = time.monotonic() + timeout
    received = 0
    while time.monotonic() < deadline:
        # read1은 지정한 크기가 찰 때까지 여러 소켓 읽기를 반복하지 않는다.
        chunk = response.read1(min(_CHUNK, limit - received + 1))
        if not chunk:
            return
        received += len(chunk)
        if received > limit:
            raise _UpdateError("GitHub에서 받은 데이터가 예상 크기보다 큽니다.")
        yield chunk
    raise _UpdateError("업데이트 다운로드 시간이 초과되었습니다.")


def _latest() -> _Release | None:
    try:
        with _open(_RELEASE_API) as response:
            raw = b"".join(_chunks(response, limit=_MAX_METADATA, timeout=_CHECK_TIMEOUT))
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError):
        raise _UpdateError("GitHub 릴리스 응답을 읽지 못했습니다.") from None
    return _select_release(payload, version("pii-guard"))


def _download(release: _Release, path: Path) -> None:
    with _open(release.url, allow_cdn=True) as response, path.open("xb") as installer:
        for chunk in _chunks(response, limit=release.size, timeout=_DOWNLOAD_TIMEOUT):
            installer.write(chunk)


def _verify(release: _Release, path: Path) -> None:
    with path.open("rb") as installer:
        if os.fstat(installer.fileno()).st_size != release.size:
            raise _UpdateError("설치 파일 크기가 GitHub 릴리스 정보와 다릅니다.")
        digest = hashlib.file_digest(installer, "sha256").hexdigest()
    if not hmac.compare_digest(digest, release.sha256):
        raise _UpdateError("설치 파일의 SHA-256 값이 GitHub 릴리스 정보와 다릅니다.")


def _confirm(message: str) -> bool:
    from ctypes import wintypes

    ask = ctypes.windll.user32.MessageBoxW
    ask.argtypes = (wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT)
    ask.restype = ctypes.c_int
    # 예/아니오, 질문 아이콘, 기본값 아니오, 대화상자를 앞으로 가져온다.
    result = ask(None, message, "PII Guard 업데이트", 0x04 | 0x20 | 0x100 | 0x10000)
    if result == 0:
        raise ctypes.WinError()
    return result == 6


def _launch(path: Path) -> None:
    if not _available():
        raise _UpdateError("이 환경에서는 Windows 설치 프로그램을 실행할 수 없습니다.")
    path = path.resolve()
    os.startfile(str(path), "open", cwd=path.parent)


def _remove_old_installers() -> None:
    """실행 중에는 파일을 남기고 오래된 설치 파일만 나중에 정리한다."""
    cutoff = time.time() - 7 * _DAY
    for folder in _state_dir().glob("installer-*"):
        try:
            if (folder.is_symlink() or folder.is_junction() or not folder.is_dir()
                    or folder.stat().st_mtime >= cutoff):
                continue
        except OSError:
            continue
        for path in folder.glob("PII-Guard-Setup-*.exe"):
            try:
                if (_INSTALLER_NAME.fullmatch(path.name) and not path.is_symlink()
                        and path.is_file() and path.stat().st_mtime < cutoff):
                    path.unlink()
            except OSError:
                pass  # 여전히 쓰는 중이거나 접근할 수 없다면 다음 확인 때 다시 시도한다.
        try:
            folder.rmdir()
        except OSError:
            pass


def _apply(release: _Release, *, manual: bool) -> str:
    if manual and not _confirm(
        f"PII Guard {release.version} 업데이트가 있습니다.\n"
        f"공식 GitHub 릴리스에서 설치 파일({release.size / (1024 * 1024):.1f}MB)을 다운로드할까요?"
    ):
        return "업데이트 다운로드를 취소했습니다."
    if not manual and not enabled():
        return ""
    _state_dir().mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="installer-", dir=_state_dir()))
    path = folder / release.filename
    launched = False
    try:
        _download(release, path)
        _verify(release, path)
        if not manual and not enabled():
            return ""
        if not _confirm(
            f"PII Guard {release.version} 설치 파일의 크기와 SHA-256을 확인했습니다.\n\n"
            "대화 초안을 저장하고 진행 중인 검사를 마친 뒤 설치하세요. 이전 버전에서 파일 사용 중 안내가 뜨면 브라우저를 직접 종료하세요. "
            "Windows의 관리자 권한 확인(UAC)이 나오면 게시자를 확인하고 승인 여부를 선택하세요.\n\n"
            "설치를 시작할까요?"
        ):
            return "업데이트 설치를 취소했습니다."
        if not manual and not enabled():
            return ""
        # 다운로드 완료 안내에서 기다리는 동안 파일이 바뀌었는지 다시 확인한다.
        _verify(release, path)
        _launch(path)
        launched = True
        raise UpdateLaunched()
    finally:
        if not launched:
            shutil.rmtree(folder, ignore_errors=True)


def _run(*, manual: bool) -> str:
    if not _available():
        return "업데이트 설치는 Windows에서 사용할 수 있습니다." if manual else ""
    if not manual and not enabled():
        return ""
    if not _CHECK_LOCK.acquire(blocking=False):
        return "업데이트 확인이 이미 진행 중입니다." if manual else ""
    try:
        if not manual and not _claim_daily_check():
            return ""
        _remove_old_installers()
        release = _latest()
        if release is None:
            return "설치할 새 안정 버전이 없습니다." if manual else ""
        return _apply(release, manual=manual)
    except _UpdateError as exc:
        return str(exc)
    except PackageNotFoundError:
        return "설치된 PII Guard 버전을 확인할 수 없습니다."
    except (HTTPException, URLError, TimeoutError):
        return "GitHub에 연결하지 못해 업데이트를 확인할 수 없습니다."
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1223:
            return "Windows 권한 요청에서 설치를 취소했습니다."
        return "업데이트 파일을 받거나 실행하지 못했습니다."
    finally:
        _CHECK_LOCK.release()


def automatic() -> str:
    """자동 확인이 켜진 Windows에서만 하루 한 번 업데이트를 처리한다."""
    return _run(manual=False)


def interactive() -> str:
    """사용자 요청으로 업데이트를 확인한다."""
    return _run(manual=True)
