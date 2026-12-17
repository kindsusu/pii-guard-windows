"""브라우저 확장 프로그램용 네이티브 연결. 가짜 데이터만 쓴다."""

import base64
import hashlib
import io
import json

import pytest

from pii_guard import Roster, build_analyzer
from pii_guard.hooks import Guard
from pii_guard.native import PIECE, PROTOCOL, Host, read_message, send_response, write_message
from pii_guard.tokens import TOKEN_RE


@pytest.fixture()
def host(tmp_path, monkeypatch):
    home = tmp_path / "pii-home"
    home.mkdir()
    monkeypatch.setenv("PII_GUARD_HOME", str(home))
    monkeypatch.setenv("PII_GUARD_VIEW", str(tmp_path / "view"))
    analyzer = build_analyzer(Roster.from_lists(["홍길동"], ["E2019034"]))
    return Host(Guard(analyzer, {"rosters": [], "strict_names": []}))


def decode(stream: io.BytesIO) -> list[dict]:
    """조각난 응답을 모아 요청별 응답으로 되돌린다(확장 프로그램이 하는 일)."""
    stream.seek(0)
    parts: dict = {}
    done = []
    while (msg := read_message(stream)) is not None:
        parts.setdefault(msg["id"], []).append(msg["piece"])
        if msg["last"]:
            done.append(json.loads(base64.b64decode("".join(parts.pop(msg["id"])))))
    return done


def test_diagnose_uses_fixed_sample(host, tmp_path):
    assert host.handle({"op": "diagnose", "text": "무시"}) == {"ok": True, "detected": True, "protocol": PROTOCOL}
    assert not (tmp_path / "pii-home" / "tokenmap.bin").exists()


def test_mask_and_restore_text(host):
    secret = "홍길동 고객 010-1234-5678, 12하 3456 반납"
    masked = host.handle({"op": "mask_text", "text": secret})
    assert masked["ok"] and masked["total"] == 3
    for value in ("홍길동", "010-1234-5678", "12하 3456"):
        assert value not in masked["text"]
    assert host.handle({"op": "check", "text": masked["text"]})["total"] == 0
    back = host.handle({
        "op": "restore_text", "text": masked["text"], "purpose": "view",
        "approvedTokens": [match[0] for match in TOKEN_RE.finditer(masked["text"])],
    })
    assert back["text"] == secret and back["restored"] == 3


def test_mask_file_text_and_blocked(host):
    raw = "고객 홍길동님 010-2222-3333\n".encode("utf-8")
    out = host.handle({"op": "mask_file", "name": "홍길동_메모.txt", "data": base64.b64encode(raw).decode()})
    assert out["ok"], out
    body = base64.b64decode(out["data"]).decode("utf-8")
    assert "홍길동" not in body and "010-2222-3333" not in body
    assert "홍길동" not in out["name"] and out["name"].endswith(".masked.txt")

    image = host.handle({"op": "mask_file", "name": "사진.png", "data": base64.b64encode(b"\x89PNG").decode()})
    assert not image["ok"] and "그림" in image["error"]


def test_approved_copy_is_bound_to_session_policy_and_time(host, monkeypatch, tmp_path):
    from types import SimpleNamespace
    from pii_guard import native

    now = 100
    monkeypatch.setattr(native, "time", SimpleNamespace(monotonic=lambda: now))
    request = dict(op="mask_file", site="chatgpt.com", name="sample.txt",
                   data=base64.b64encode(b"010-2222-3333").decode())
    out = host.handle(request)
    assert out["ok"]
    data = base64.b64decode(out["data"])
    item = dict(name=out["name"], size=len(data), sha256=hashlib.sha256(data).hexdigest())
    check = dict(op="check", text="", site=request["site"], fileCount=1, files=[item], format="safe-copy-v3")
    assert host.handle(check)["ok"]
    assert host.handle({**check, "files": [{**item, "name": None}]})["ok"]
    for change in (dict(fileCount=True), dict(fileCount=0), dict(fileCount=2), dict(format="other"),
                   dict(files=[]), dict(files=[dict(size=item["size"], sha256=item["sha256"])])):
        assert not host.handle({**check, **change})["ok"]
    for field in ("format", "files", "site", "fileCount"):
        assert not host.handle({k: v for k, v in check.items() if k != field})["ok"]
    assert not host.handle({**request, "format": "unknown", "index": 1})["ok"]
    assert not Host(host.guard).handle(check)["ok"]
    # A previous extension only submits a count. Strict mode always denies files.
    old = dict(op="check", text="", fileCount=1)
    assert host.handle(old)["ok"]
    host.guard.config["strict_protection"] = True
    for message in (request, check, old):
        assert not host.handle(message)["ok"]
    host.guard.config["strict_protection"] = False
    now += 600
    assert not host.handle(check)["ok"]
    assert host.handle(request)["ok"] and host.handle(check)["ok"]
    host._managed = True
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "machine.json"))
    host.refresh()
    assert not host.handle(check)["ok"]


def test_errors_do_not_echo_values(host):
    out = host.handle({"op": "mask_file", "name": "홍길동.txt", "data": "%%%"})
    assert not out["ok"] and "홍길동" not in out["error"]


def test_large_response_is_split_under_browser_limit(host):
    stream = io.BytesIO()
    send_response(stream, 7, {"ok": True, "text": "가" * (PIECE)})
    stream.seek(0)
    sizes = []
    while True:
        header = stream.read(4)
        if not header:
            break
        size = int.from_bytes(header, "little")
        sizes.append(size)
        stream.read(size)
    assert len(sizes) > 1 and max(sizes) < 1024 * 1024
    assert decode(stream)[0]["text"] == "가" * PIECE


@pytest.mark.parametrize("source", ["bundle", "chrome", "edge", "other", "local"])
def test_browser_update_after_first_ping_keeps_native_responsive(host, monkeypatch, source):
    from pii_guard import native, updates

    ids = {"bundle": native.DEFAULT_EXTENSION_ID, "chrome": native.CHROME_STORE_ID, "edge": native.EDGE_STORE_ID}
    origin = None if source == "local" else "chrome-extension://" + ids.get(source, "a" * 32) + "/"
    stdin, stdout = io.BytesIO(), io.BytesIO()
    attempts = []

    def start_check():
        attempts.append(len(decode(io.BytesIO(stdout.getvalue()))))
        raise OSError("simulated update failure")

    monkeypatch.setattr(native, "Host", lambda: host)
    monkeypatch.setattr(updates, "start_browser_check", start_check)
    for i, op in enumerate(("diagnose", "ping", "ping", "diagnose"), 1):
        write_message(stdin, {"id": i, "op": op})
    stdin.seek(0)
    assert native.run(stdin, stdout, origin=origin) == 0
    assert attempts == ([2] if source in ids else [])
    replies = decode(stdout)
    assert len(replies) == 4 and all(reply["ok"] for reply in replies)


def test_run_loop_round_trip(host, monkeypatch):
    import pii_guard.native as native

    monkeypatch.setattr(native, "Host", lambda: host)
    stdin = io.BytesIO()
    write_message(stdin, {"id": 1, "op": "ping"})
    write_message(stdin, {"id": 2, "op": "mask_text", "text": "연락처 010-1234-5678"})
    stdin.seek(0)
    stdout = io.BytesIO()
    assert native.run(stdin, stdout) == 0
    first, second = decode(stdout)
    assert first["ok"] and first["roster"] == "none"
    assert "010-1234-5678" not in second["text"]


def test_pipe_short_reads_and_truncation():
    class SplitPipe(io.BytesIO):
        def read(self, size):
            return super().read(min(size, 2))

    data = io.BytesIO()
    write_message(data, {"id": 1, "op": "ping"})
    write_message(data, {"id": 2, "op": "check", "text": "합성"})
    pipe = SplitPipe(data.getvalue())
    assert read_message(pipe)["id"] == 1
    assert read_message(pipe)["id"] == 2
    assert read_message(pipe) is None
    short = SplitPipe(data.getvalue()[:-1])
    assert read_message(short)["id"] == 1
    with pytest.raises(ValueError):
        read_message(short)
