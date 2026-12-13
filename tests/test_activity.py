"""검증한 PC 기록만 집계하고 파일명과 사용자 입력은 화면이나 CSV로 넘기지 않는다."""

import csv
import json

import pytest

from pii_guard import audit, cli, doctor
from pii_guard.activity import month_key, monthly_report


@pytest.fixture(autouse=True)
def profile(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "profile"))
    monkeypatch.setenv("PII_GUARD_AUDIT", "1")


def test_monthly_counts_do_not_mix_tasks_and_values(tmp_path, capsys):
    audit.record("웹", "붙여넣기", "가명 처리", counts={"전화": 3, "이름": 1}, target="테스트고객.xlsx")
    audit.record("명령", "파일 변환", "가명본", counts={"전화": 2, "차량번호": 1})
    audit.record("Windows 트레이", "클립보드", "실명 복원", counts={"토큰": 4})
    audit.record("Codex", "입력", "시간 초과로 차단", counts={"전화": 1})
    audit.record("웹", "요청", "차단", reason="비공개문구")
    audit.record("=테스트고객()", "파일 올리기", "가명 사본", counts={"=가짜수식()": 3})
    report = monthly_report()
    assert report.exportable and report.checked == 6 and not report.legacy
    assert report.results == {"가명 처리": 3, "복원": 1, "차단": 2}
    assert report.categories == {"전화": 5, "이름": 1, "차량번호": 1, "기타": 3}
    assert report.sources == {"웹": 2, "명령": 1, "Windows 트레이": 1, "Codex": 1, "기타": 1}
    assert cli.main(["log", "--verify"]) == 0
    target = tmp_path / "이번달.csv"
    assert cli.main(["log", "--monthly-report", str(target)]) == 0
    assert "검증한 기록 6건" in capsys.readouterr().out
    data = target.read_text(encoding="utf-8-sig")
    assert all(k not in data + repr(report) for k in ("테스트고객", "비공개문구", "가짜수식", "파일 올리기", "토큰"))
    rows = list(csv.reader(data.splitlines()))
    assert [month_key(), "가린 항목", "전화", "5"] in rows
    assert all(len(row) == 4 for row in rows)
    assert cli.main(["log", "--monthly-report", str(target)]) == 1
    assert target.read_text(encoding="utf-8-sig") == data


def test_old_rows_separate_and_report_checks_latest_checkpoint(tmp_path, capsys):
    folder = audit.log_dir()
    folder.mkdir(parents=True)
    path = folder / f"{month_key()}.jsonl"
    legacy = {"time": month_key() + "-01T01:02:03", "surface": "웹", "action": "입력", "result": "차단"}
    path.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
    assert not monthly_report().exportable
    audit.record("웹", "입력", "가명 처리", counts={"차대번호": 1})
    report = monthly_report()
    assert report.legacy == 1 and report.checked == 1
    assert report.results == {"가명 처리": 1}
    assert len(audit.read()) == 2
    assert cli.main(["log", "--verify", "--month", month_key()]) == 0
    assert "이전 형식 1건" in capsys.readouterr().out
    path.write_bytes(path.read_bytes().replace("차대번호".encode(), "기밀자료".encode()))
    assert cli.main(["log", "--verify"]) == 1
    out = tmp_path / "skip.csv"
    assert cli.main(["log", "--monthly-report", str(out)]) == 1
    assert not out.exists()
    assert not monthly_report().exportable and not monthly_report().categories
    check = next(r for r in doctor.check_home() if r.title == "처리 기록")
    assert check.status == doctor.FIX
    captured = capsys.readouterr()
    assert "기밀자료" not in repr(check) + captured.out + captured.err


@pytest.mark.parametrize("value", ["2026-1", "2026-13", "../2026-10", "0000-02", "2026-00", "2026-10.jsonl"])
def test_invalid_month_rejected(value):
    with pytest.raises(ValueError):
        monthly_report(value)
    assert cli.main(["log", "--verify", "--month", value]) == 1


def test_empty_disabled_and_other_month(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PII_GUARD_AUDIT", "0")
    audit.record("웹", "입력", "차단")
    assert not monthly_report().exportable
    assert cli.main(["log", "--verify"]) == 0
    assert "꺼져" in capsys.readouterr().out
    monkeypatch.setenv("PII_GUARD_AUDIT", "1")
    audit.record("웹", "입력", "차단")
    assert monthly_report().exportable
    assert not monthly_report("2001-02").exportable
    with pytest.raises(ValueError):
        monthly_report().save(tmp_path / "report.xlsx")
