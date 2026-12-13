"""인증정보 삭제와 기밀 토큰 복원의 회귀 시험. 합성 값만 사용한다."""

import csv
from io import StringIO
import json

import openpyxl
import pytest

from pii_guard import TokenMap, build_analyzer, detect, mask_text, restore_text
from pii_guard.files import mask_file, mask_pasted_table, restore_file
from pii_guard.tokens import SECRET_REDACTION


@pytest.fixture(scope="module")
def analyzer():
    return build_analyzer()


@pytest.mark.parametrize(("source", "raw"), [
    ('OPENAI_API_KEY="fake env value"', "fake env value"),
    ('{"access_token":"synthetic access example","ok":true}', "synthetic access example"),
    (r"""const dbPassword = "fake\" value";""", r'fake\" value'),
    ("Auth-Token: sample-value", "sample-value"),
    ("비밀번호 = 가짜 예시", "가짜"),
    ("액세스 토큰: sample", "sample"),
    ("ｐａｓｓｗｏｒｄ＝가짜값", "가짜값"),
    ("비밀번호: 010-0000-0150", "010-0000-0150"),
    ("password=ab,cd;ef'gh|ij", "ab,cd;ef'gh|ij"),
    ('password="unfinished secret', "unfinished secret"),
    ("Authorization: Basic ZmFrZTpzYW1wbGU=", "ZmFrZTpzYW1wbGU="),
    ("curl -H 'Authorization: Bearer synthetic-bearer-value'", "synthetic-bearer-value"),
    ("Bearer 012345abcdef012345abcdef", "012345abcdef012345abcdef"),
    ("예시 " + "sk-proj-" + "SyntheticExampleValue_" * 2, "SyntheticExampleValue_" * 2),
    ("예시로" + "sk-proj-" + "SyntheticExampleValue_" * 2 + "값을", "SyntheticExampleValue_" * 2),
])
def test_credentials_are_detected_and_never_mapped(analyzer, source, raw):
    tokens = TokenMap()
    masked, stats = mask_text(analyzer, source, tokens)
    assert stats.replaced == {"인증정보": 1}
    assert SECRET_REDACTION in masked
    assert raw not in masked and raw.encode() not in tokens.to_bytes()
    assert len(tokens) == 0 and restore_text(masked, tokens) == masked
    assert not detect(analyzer, masked)


@pytest.mark.parametrize("value", ["1", "1.5", "-4.5e2", "true", "null"])
def test_json_secret_scalar_keeps_valid_json(analyzer, value):
    source = '{"password":' + value + ',"ok":true}'
    masked, _ = mask_text(analyzer, source, TokenMap())
    assert json.loads(masked) == {"password": SECRET_REDACTION, "ok": True}


def test_secret_has_priority_over_confidential_and_other_pii(analyzer):
    tokens = TokenMap()
    source = "대외비: 내부 메모, 비밀번호=010-0000-0150"
    masked, stats = mask_text(analyzer, source, tokens)
    assert stats.replaced == {"인증정보": 1}
    assert masked == f"대외비: {SECRET_REDACTION}"
    assert len(tokens) == 0 and not detect(analyzer, masked)


def test_confidential_value_and_literal_terms_round_trip():
    engine = build_analyzer(confidential_terms=("Ｐｒｏｊｅｃｔ [R]", "신규 요율-표", "Orbit Program", "Program Delta"))
    source = "Project [r] / 신규 요율－표 / 영업기밀: 곧 계약 확정\nOrbit Program Delta"
    tokens = TokenMap()
    masked, stats = mask_text(engine, source, tokens)
    assert stats.replaced == {"기밀": 4}
    assert all(raw not in masked for raw in ("Project [r]", "신규 요율", "곧 계약 확정", "Orbit", "Delta"))
    assert not detect(engine, masked)
    assert restore_text(masked, tokens) == source
    assert not detect(engine, "Project XR or 신규 분류표")


def test_additional_confidential_text_after_existing_token(analyzer):
    tokens = TokenMap()
    prior = tokens.token_for("CONFIDENTIAL", "합성 내역")
    source = f"기밀: {prior} 새 자료 {SECRET_REDACTION} 보충 자료"
    masked, stats = mask_text(analyzer, source, tokens)
    assert stats.replaced == {"기밀": 2}
    assert prior in masked and SECRET_REDACTION in masked
    assert not detect(analyzer, masked)
    assert restore_text(masked, tokens) == f"기밀: 합성 내역 새 자료 {SECRET_REDACTION} 보충 자료"


def test_additional_secret_after_existing_mask(analyzer):
    tokens = TokenMap()
    prior = tokens.token_for("PERSON", "가상 이름")
    source = f"""password="{SECRET_REDACTION} & {prior}new-synthetic" """
    masked, stats = mask_text(analyzer, source, tokens)
    assert stats.replaced == {"인증정보": 1}
    assert masked == f'password="{SECRET_REDACTION}" '
    assert restore_text(masked, tokens) == masked
    assert b"new-synthetic" not in tokens.to_bytes()


def test_spreadsheet_secret_and_confidential_columns(analyzer, tmp_path):
    source = tmp_path / "example.xlsx"
    output = tmp_path / "example.masked.xlsx"
    restored = tmp_path / "example.restored.xlsx"
    workbook = openpyxl.Workbook()
    workbook.active.append(["비밀번호", "ACCESS_TOKEN", "영업기밀", "메모"])
    workbook.active.append(["sample only", 9, "가짜 계획", "api_key=semicolon;inside"])
    workbook.active.append(['="made-up"', SECRET_REDACTION, 'password="other fake"', "plain text"])
    workbook.save(source)

    tokens = TokenMap()
    report = mask_file(source, output, analyzer, tokens)
    rows = list(openpyxl.load_workbook(output).active.values)
    assert rows[1][:2] == (SECRET_REDACTION, SECRET_REDACTION)
    assert rows[1][2].startswith("[기밀_") and rows[1][3] == f"api_key={SECRET_REDACTION}"
    assert rows[2][:3] == (SECRET_REDACTION,) * 3
    assert report.stats.replaced == {"인증정보": 5, "기밀": 1}
    assert len(tokens) == 1 and all(value not in tokens.to_bytes() for value in (b"sample", b"semicolon", b"other fake"))
    restore_file(output, restored, tokens)
    old_value = list(openpyxl.load_workbook(restored).active.values)[1]
    assert old_value[:2] == (SECRET_REDACTION, SECRET_REDACTION)
    assert old_value[2] == "가짜 계획"


def test_csv_and_pasted_table_apply_new_rules_and_are_idempotent(tmp_path):
    engine = build_analyzer(confidential_terms=("Project Demo",))
    source = tmp_path / "example.csv"
    output = tmp_path / "example.masked.csv"
    source.write_text("client\u200b_secret,comment\nA,Project Demo\n", encoding="utf-8")
    tokens = TokenMap()
    report = mask_file(source, output, engine, tokens)
    values = list(csv.reader(StringIO(output.read_text(encoding="utf-8"))))
    assert values[1][0] == SECRET_REDACTION and values[1][1].startswith("[기밀_")
    assert report.stats.replaced == {"인증정보": 1, "기밀": 1}

    copied = "항목\tClient Secret\t대외비\r\n샘플\tfoo\t설계안\r\n"
    masked, counts = mask_pasted_table(engine, copied, tokens)
    assert counts == {"인증정보": 1, "기밀": 1}
    assert "foo" not in masked and "설계안" not in masked
    remasked, again = mask_pasted_table(engine, masked, tokens)
    assert not again and masked == remasked


def test_normal_prose_and_long_input(analyzer):
    source = ("Collect password and confidential notes. API key rotation meeting.\n" * 7500
              + "password=sample-ending")
    result = detect(analyzer, source)
    assert [(span.entity, source[span.start:span.end]) for span in result] == [("SECRET", "sample-ending")]
