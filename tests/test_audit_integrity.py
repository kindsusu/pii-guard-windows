"""월별 로그·체크포인트와 기존 JSONL 형식의 호환성을 확인한다."""

from datetime import datetime
import json
import subprocess
import sys

import pytest

from pii_guard import audit, audit_integrity


@pytest.fixture
def current(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "profile"))
    monkeypatch.delenv("PII_GUARD_AUDIT", raising=False)
    month = datetime.now().strftime("%Y-%m")
    return month, audit.log_dir() / f"{month}.jsonl", audit.log_dir() / f"{month}.checkpoint.json"


def record(count=1):
    for i in range(count):
        audit.record("웹", f"처리 {i}", "가명 처리", counts={"전화": 2})


def test_new_rows_are_verified_and_metadata_is_not_displayed(current):
    month, log, checkpoint = current
    assert audit.verify(month) == audit.Verification()
    assert not audit.log_dir().exists()
    record(3)
    result, verified = audit.verified_rows(month)
    assert result == audit.verify() == audit.Verification(checked=3)
    assert verified == audit.read(month)
    assert verified[1]["action"] == "처리 1"
    assert all("_integrity" not in row for row in verified)
    assert "_integrity" in json.loads(log.read_bytes().splitlines()[0])
    assert json.loads(checkpoint.read_text(encoding="utf-8"))["size"] == log.stat().st_size


def test_legacy_bytes_unchanged_and_not_counted_as_verified(current):
    month, log, _ = current
    log.parent.mkdir(parents=True)
    before = b'{"time":"old","surface":"web","action":"mask","result":"ok"}\r\n'
    log.write_bytes(before)
    assert audit.verify(month) == audit.Verification(legacy=1)
    assert audit.verified_rows(month) == (audit.Verification(legacy=1), [])
    assert audit.read(month)[0]["action"] == "mask"
    record()
    assert log.read_bytes().startswith(before)
    result, rows = audit.verified_rows(month)
    assert result == audit.Verification(checked=1, legacy=1)
    assert rows == audit.read(month)[1:]
    log.write_bytes(log.read_bytes().replace(b'"old"', b'"new"', 1))
    assert audit.verify(month).issues


@pytest.mark.parametrize("mutation", ["content", "spaces", "reorder", "first", "middle", "last", "truncated",
                                      "empty", "missing_log", "missing_checkpoint", "invalid_checkpoint"])
def test_month_verification_reports_edits_and_refuses_verified_rows(current, mutation):
    month, log, checkpoint = current
    record(3)
    lines = log.read_bytes().splitlines(keepends=True)
    if mutation == "content":
        lines[0] = lines[0].replace(b":2}", b":3}")
    elif mutation == "spaces":
        lines[-1] = b" " + lines[-1]
    elif mutation == "reorder":
        lines = lines[::-1]
    elif mutation == "first":
        del lines[0]
    elif mutation == "middle":
        del lines[1]
    elif mutation == "last":
        del lines[-1]
    elif mutation == "truncated":
        lines[-1] = lines[-1][:-1]
    elif mutation == "empty":
        lines = []
    if mutation == "missing_log":
        log.unlink()
    else:
        log.write_bytes(b"".join(lines))
    if mutation == "missing_checkpoint":
        checkpoint.unlink()
    elif mutation == "invalid_checkpoint":
        checkpoint.write_bytes(b'{"data": "fake-private-value"}')

    result, rows = audit.verified_rows(month)
    assert result == audit.verify()
    assert result.checked == 0
    assert result.issues and result.issues[0].startswith(month)
    assert "fake-private-value" not in str(result)
    assert str(log.parent) not in str(result)
    assert rows == []


def test_malformed_legacy_rows_are_visible_to_verification_only(current):
    month, log, _ = current
    log.parent.mkdir(parents=True)
    bad = (b'["fake-private-value"]\n'
           b'{"time":3,"surface":"web","action":"mask","result":"ok"}\n'
           b'{"time":"old","surface":"web","action":"mask","result":"ok","counts":{"phone":"invalid"}}\n'
           b'{"time":"old","surface":"web","action":"mask","result":"ok","counts":{"phone":true}}\n')
    log.write_bytes(bad + b'{"time":"old","surface":"web","action":"mask","result":"ok"}\n')
    assert len(audit.read(month)) == 1
    result = audit.verify(month)
    assert "1행" in result.issues[0]
    assert "fake-private-value" not in result.issues[0]


@pytest.mark.parametrize("month", ["", "2026-13", "2026-00", "2026-1", "0000-01", "../2026-12", "2026-12/"])
@pytest.mark.parametrize("entrypoint", [audit.verify, audit.verified_rows, audit.read])
def test_invalid_month_rejected(month, entrypoint):
    with pytest.raises(ValueError, match="YYYY-MM"):
        entrypoint(month)


def test_failed_checkpoint_replacement_preserves_previous_records(current, monkeypatch):
    month, log, checkpoint = current
    record()
    before = (log.read_bytes(), checkpoint.read_bytes())

    def fail(*args):
        raise OSError("synthetic IO error")

    with monkeypatch.context() as patch:
        patch.setattr(audit_integrity, "_save_checkpoint", fail)
        record()
    assert (log.read_bytes(), checkpoint.read_bytes()) == before
    assert audit.verify(month) == audit.Verification(checked=1)
    record()
    assert audit.verify(month) == audit.Verification(checked=2)


def test_checkpoint_loss_is_not_resealed_by_future_writes(current):
    month, log, checkpoint = current
    record(3)
    checkpoint.unlink()
    before = log.read_bytes()
    record()
    assert log.read_bytes() == before
    assert not checkpoint.exists()
    assert audit.verify(month).issues


def test_concurrent_processes_share_one_chain(current):
    month, _, _ = current
    command = (
        "from pii_guard import audit; "
        "audit.write('웹', [audit.entry('파일 검토', '가명 처리') for i in range(10)])"
    )
    workers = [subprocess.Popen([sys.executable, "-B", "-c", command]) for _ in range(6)]
    try:
        assert [worker.wait(timeout=15) for worker in workers] == [0] * 6
    finally:
        for worker in workers:
            if worker.poll() is None:
                worker.kill()
                worker.wait()
    result, rows = audit.verified_rows(month)
    assert result == audit.Verification(checked=60)
    assert len(rows) == 60
