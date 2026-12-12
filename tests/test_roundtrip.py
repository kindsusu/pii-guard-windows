"""변환 → 복원 왕복 시험. 전부 지어낸 값이다."""

import csv

import openpyxl
import pytest

from pii_guard import Roster, build_analyzer
from pii_guard.files import find_header, mask_file, read_names, restore_file
from pii_guard.masking import RestoreStats, mask_text, restore_text
from pii_guard.tokens import TOKEN_RE, TokenMap

SECRETS = [
    "홍길동", "남궁민수", "박서준", "900101-1234567", "010-1234-5678", "01098765432",
    "gildong.hong@example.co.kr", "110-123-456789", "12하 3456", "11-19-123456-70",
    "서울 강남구 테헤란로 123, 101동 1203호", "E2019034", "4111-1111-1111-1111",
]


@pytest.fixture(scope="module")
def analyzer():
    return build_analyzer(Roster.from_lists(["홍길동", "남궁민수"], ["E2019034"]))


def assert_clean(text: str):
    for secret in SECRETS:
        assert secret not in text, f"가려지지 않음: {secret}"


TEXT = (
    "홍길동은 2019년 3월 영업2팀에 입사했다. 연락처는 010-1234-5678이고 "
    "메일은 gildong.hong@example.co.kr입니다.\n"
    "고객 박서준님이 12하 3456 차량을 대여, 면허번호 11-19-123456-70.\n"
    "환불 계좌 110-123-456789, 주소는 서울 강남구 테헤란로 123, 101동 1203호.\n"
    "홍길동(900101-1234567)과 남궁민수 과장이 처리. 카드 4111-1111-1111-1111으로 결제.\n"
)


def test_text_roundtrip(analyzer):
    tokens = TokenMap()
    masked, stats = mask_text(analyzer, TEXT, tokens)
    assert_clean(masked)
    assert stats.total >= 11
    assert restore_text(masked, tokens) == TEXT


def test_same_value_gets_same_token(analyzer):
    tokens = TokenMap()
    first, _ = mask_text(analyzer, "홍길동에게 전달", tokens)
    second, _ = mask_text(analyzer, "담당은 홍길동이다", tokens)
    assert TOKEN_RE.search(first).group(0) == TOKEN_RE.search(second).group(0)


def test_restore_tolerates_reformatted_tokens(analyzer):
    tokens = TokenMap()
    masked, _ = mask_text(analyzer, "홍길동에게 전달", tokens)
    token = TOKEN_RE.search(masked).group(0)
    bare = token.strip("[]")
    assert restore_text(f"{bare}님이 승인함", tokens) == "홍길동님이 승인함"
    assert restore_text(f"[ 이름 _ {tokens.scope} _ 0001 ]", tokens) == "홍길동"


def test_unknown_tokens_are_reported_and_kept(analyzer):
    stats = RestoreStats()
    assert restore_text("[이름_9999] 확인", TokenMap(), stats) == "[이름_9999] 확인"
    assert stats.unknown == ["[이름_9999]"]


def test_tokenmap_is_encrypted_on_disk(tmp_path, analyzer):
    tokens = TokenMap()
    masked, _ = mask_text(analyzer, "홍길동 010-1234-5678", tokens)
    path = tokens.save(tmp_path / "tokenmap.bin")
    raw = path.read_bytes()
    assert "홍길동".encode("utf-8") not in raw and b"010-1234-5678" not in raw
    loaded = TokenMap.load(path)
    assert loaded.scope == tokens.scope
    assert restore_text(masked, loaded) == "홍길동 010-1234-5678"


def make_workbook(path):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "급여"
    ws.append(["2026년 12월 급여대장"])
    ws.append(["사번", "성명", "주민등록번호", "연락처", "이메일", "계좌번호", "주소", "기본급", "비고"])
    ws.append(["E2019034", "홍길동", "900101-1234567", "010-1234-5678", "gildong.hong@example.co.kr",
               "110-123-456789", "서울 강남구 테헤란로 123, 101동 1203호", 3250000, "남궁민수 과장 추천"])
    ws.append(["E2020001", "이수", 9001011234567, 1098765432, "-", "없음", "미정", 2800000, "교육 이수 완료"])
    ws.append(["합계", None, None, None, None, None, None, "=SUM(H3:H4)", None])
    ws2 = wb.create_sheet("메모")
    ws2.append(["고객 박서준님이 12하 3456 차량 반납, 연락처 01098765432"])
    wb.save(path)


def cell_values(path):
    wb = openpyxl.load_workbook(path)
    return {ws.title: [[c.value for c in row] for row in ws.iter_rows()] for ws in wb.worksheets}


def test_xlsx_roundtrip(tmp_path, analyzer):
    src, masked, restored = tmp_path / "a.xlsx", tmp_path / "a.masked.xlsx", tmp_path / "a.restored.xlsx"
    make_workbook(src)
    tokens = TokenMap()
    report = mask_file(src, masked, analyzer, tokens)

    values = cell_values(masked)
    flat = "\n".join(str(v) for rows in values.values() for row in rows for v in row)
    assert_clean(flat)
    assert "9001011234567" not in flat and "1098765432" not in flat  # 숫자로 저장된 칸
    # 가리지 않아야 하는 것: 금액, 수식, 머리글, 빈값 표시, 일반 문장
    assert values["급여"][2][7] == 3250000
    assert values["급여"][4][7] == "=SUM(H3:H4)"
    assert values["급여"][1][1] == "성명"
    assert values["급여"][3][4] == "-" and values["급여"][3][5] == "없음"
    assert values["급여"][3][8] == "교육 이수 완료"
    assert values["급여"][4][0] == "합계"
    assert report.formulas == 1

    restore_file(masked, restored, tokens)
    assert cell_values(restored) == cell_values(src)


def test_csv_roundtrip_cp949(tmp_path, analyzer):
    src = tmp_path / "고객.csv"
    rows = [
        ["고객명", "연락처", "주소", "차량번호", "메모"],
        ["박서준", "010-1234-5678", "서울 강남구 테헤란로 123, 101동 1203호", "12하 3456", "홍길동 대리 담당"],
        ["남궁민수", "01098765432", "부산 해운대구 센텀중앙로 55", "34허1234", "특이사항 없음"],
    ]
    with open(src, "w", encoding="cp949", newline="") as fh:
        csv.writer(fh).writerows(rows)
    masked, restored = tmp_path / "m.csv", tmp_path / "r.csv"
    tokens = TokenMap()
    mask_file(src, masked, analyzer, tokens)
    assert_clean(masked.read_text(encoding="cp949"))
    restore_file(masked, restored, tokens)
    with open(restored, encoding="cp949", newline="") as fh:
        assert list(csv.reader(fh)) == rows


def test_text_file_roundtrip_keeps_bytes(tmp_path, analyzer):
    src, masked, restored = tmp_path / "memo.txt", tmp_path / "memo.masked.txt", tmp_path / "memo.restored.txt"
    src.write_bytes(TEXT.replace("\n", "\r\n").encode("utf-8-sig"))
    tokens = TokenMap()
    mask_file(src, masked, analyzer, tokens)
    assert_clean(masked.read_text(encoding="utf-8-sig"))
    restore_file(masked, restored, tokens)
    assert restored.read_bytes() == src.read_bytes()


def test_header_detection():
    rows = [["급여대장"], ["사번", "성 명", "주민등록번호", "부서명", "연락처(HP)"], ["H1", "홍길동", "x", "y", "z"]]
    idx, colmap = find_header(rows)
    assert idx == 1
    assert colmap == {0: "EMP_ID", 1: "PERSON", 2: "KR_RRN", 4: "KR_PHONE"}  # 부서명은 규칙 밖


def test_read_names_from_roster(tmp_path):
    path = tmp_path / "명부.xlsx"
    wb = openpyxl.Workbook()
    wb.active.append(["사번", "성명", "부서"])
    wb.active.append(["E2019034", "홍길동", "영업2팀"])
    wb.active.append(["E2020001", "남궁민수", "인사팀"])
    wb.save(path)
    assert read_names(path) == (["홍길동", "남궁민수"], ["E2019034", "E2020001"])


def test_text_file_vin_without_digit_runs(tmp_path, analyzer):
    src, masked = tmp_path / "car.txt", tmp_path / "car.masked.txt"
    src.write_text("VIN: WBA1A2C3D4E5F6G7H 반납\n", encoding="utf-8")
    mask_file(src, masked, analyzer, TokenMap())
    assert "WBA1A2C3D4E5F6G7H" not in masked.read_text(encoding="utf-8")


def test_csv_tab_table_with_title_line(tmp_path, analyzer):
    src, masked = tmp_path / "list.csv", tmp_path / "list.masked.csv"
    src.write_text("고객명단\n고객명\t연락처\n박서준\t010-1234-5678\n", encoding="utf-8")
    mask_file(src, masked, analyzer, TokenMap())
    out = masked.read_text(encoding="utf-8")
    assert "박서준" not in out and "010-1234-5678" not in out


def test_markdown_key_value_table(tmp_path, analyzer):
    src, masked, restored = tmp_path / "a.md", tmp_path / "a.masked.md", tmp_path / "a.restored.md"
    text = (
        "# 경위서\n\n| 구분 | 내용 |\n| --- | --- |\n| 운전자 | 김하늘 |\n"
        "| 연락처 | 010-9999-8888 |\n| 주소 | 서울 강남구 테헤란로 123, 101동 1203호 |\n\n본문 홍길동 대리 처리.\n"
    )
    src.write_text(text, encoding="utf-8")
    tokens = TokenMap()
    mask_file(src, masked, analyzer, tokens)
    out = masked.read_text(encoding="utf-8")
    for secret in ["김하늘", "010-9999-8888", "테헤란로", "홍길동"]:
        assert secret not in out
    assert "| 운전자 | [이름_" in out and "| 연락처 | [전화_" in out  # 항목 이름과 표 모양은 그대로
    restore_file(masked, restored, tokens)
    assert restored.read_text(encoding="utf-8") == text


def test_markdown_table_edge_cases(tmp_path, analyzer):
    text = (
        "| 운전자 | 김하늘 |\n| - | - |\n\n"  # 한 줄짜리 서식 표, 짧은 구분선
        "| 성명 | 연락처 |\n|---|---|\n| 박서준 | 010-2222-3333 |\n"
        "| 성명 | 연락처 |\n| 최유리 | 010-4444-5555 |\n\n"  # 쪽마다 되풀이되는 머리글
        "| 메모 | 비고 |\n|---|---|\n| a\\|b | 정우성 010-6666-7777 |\n"  # 칸 안의 \|
    )
    src, masked, restored = tmp_path / "t.md", tmp_path / "t.masked.md", tmp_path / "t.restored.md"
    src.write_text(text, encoding="utf-8")
    tokens = TokenMap()
    mask_file(src, masked, analyzer, tokens)
    out = masked.read_text(encoding="utf-8")
    for secret in ["김하늘", "박서준", "최유리", "010-2222-3333", "010-4444-5555", "010-6666-7777"]:
        assert secret not in out, secret
    assert "| 성명 | 연락처 |" in out and "a\\|b" in out
    restore_file(masked, restored, tokens)
    assert restored.read_text(encoding="utf-8") == text


def test_xlsx_hidden_places_are_masked(tmp_path):
    """수식·메모 작성자·링크·문서 속성·머리글·시트 이름 (모두 지어낸 값)."""
    import openpyxl
    from openpyxl.comments import Comment

    from pii_guard import Roster, build_analyzer
    from pii_guard.files import mask_file, restore_file, workbook_markdown
    from pii_guard.tokens import TokenMap

    analyzer = build_analyzer(Roster.from_lists(["홍길동"], []))
    src, dst, back = tmp_path / "a.xlsx", tmp_path / "a.masked.xlsx", tmp_path / "a.restored.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "홍길동 정산"
    ws["A1"] = "비고"
    ws["A2"] = '="홍길동 "&"님"'
    ws["B2"] = "메일"
    ws["B2"].hyperlink = "mailto:gildong.hong@example.com"
    ws["C2"] = "확인"
    ws["C2"].comment = Comment("확인 필요", "홍길동")
    ws.oddHeader.center.text = "담당 홍길동"
    wb.properties.title = "홍길동 고객 정산"
    wb.save(src)

    tokens = TokenMap()
    mask_file(src, dst, analyzer, tokens)
    md = workbook_markdown(dst)
    out = openpyxl.load_workbook(dst)
    ws2 = out.worksheets[0]
    dumped = "|".join(str(x) for x in (md, ws2.title, ws2["A2"].value, ws2["C2"].comment.author,
                                       ws2["B2"].hyperlink, ws2.oddHeader.center.text, out.properties.title))
    assert "홍길동" not in dumped and "gildong" not in dumped
    assert ws2["A2"].value.startswith("=")
    restore_file(dst, back, tokens)
    assert "홍길동" in openpyxl.load_workbook(back).worksheets[0]["A2"].value


def _mask_csv(tmp_path, text):
    from pii_guard import build_analyzer
    from pii_guard.files import mask_file
    from pii_guard.tokens import TokenMap

    src, dst = tmp_path / "t.csv", tmp_path / "t.masked.csv"
    src.write_text(text, encoding="utf-8")
    mask_file(src, dst, build_analyzer(), TokenMap())  # 명부 없음: 이름은 단서로만 찾을 수 있는 상태
    return dst.read_text(encoding="utf-8")


def test_labeled_columns_are_masked_whole(tmp_path):
    """머리글에 고객·법인명·휴대폰번호·대상자가 있으면 그 열은 값과 상관없이 가린다."""
    out = _mask_csv(tmp_path, "고객,법인명,휴대폰번호,대상자,차종,금액\n가나다,라마바상사,010-1111-2222,사아자,쏘나타,120000\n")
    for secret in ["가나다", "라마바상사", "010-1111-2222", "사아자"]:
        assert secret not in out, secret
    for kept in ["고객,법인명,휴대폰번호,대상자,차종,금액", "쏘나타", "120000"]:
        assert kept in out, kept
    assert "[법인명_" in out


def test_labeled_rows_are_masked_whole(tmp_path):
    """행 머리글 표: 성함·전화번호 줄의 오른쪽 칸은 모두 가린다."""
    out = _mask_csv(tmp_path, "성함,하차카,타파하\n전화번호1,010-3333-4444,010-5555-6666\n차종,쏘나타,아반떼\n")
    for secret in ["하차카", "타파하", "010-3333-4444", "010-5555-6666"]:
        assert secret not in out, secret
    assert "쏘나타" in out and out.startswith("성함,")


def test_single_label_header_row_does_not_mask_other_titles(tmp_path):
    from pii_guard import build_analyzer
    from pii_guard.files import mask_file
    from pii_guard.tokens import TokenMap

    src, dst = tmp_path / "t.csv", tmp_path / "t.masked.csv"
    src.write_text("이름,부서,직급\n가나다,영업팀,과장\n", encoding="utf-8")
    mask_file(src, dst, build_analyzer(), TokenMap())
    out = dst.read_text(encoding="utf-8")
    assert out.startswith("이름,부서,직급") and "영업팀" in out and "가나다" not in out


def test_pasted_excel_table_uses_column_rules():
    from pii_guard import build_analyzer
    from pii_guard.files import mask_pasted_table
    from pii_guard.tokens import TokenMap

    text = "성명\t법인명\t비고\r\n가나다\t라마바\t반납 지연\r\n사아자\t차카타\t정상\r\n"
    masked, counts = mask_pasted_table(build_analyzer(), text, TokenMap())
    for secret in ["가나다", "라마바", "사아자", "차카타"]:
        assert secret not in masked
    assert "반납 지연" in masked and masked.count("\t") == text.count("\t")
    assert counts["이름"] == 2 and counts["법인명"] == 2


def test_pipa_columns_are_masked_whole(tmp_path):
    """생년월일·건강보험번호·IP·민감정보 열 (지어낸 값)."""
    out = _mask_csv(
        tmp_path,
        "생년월일,건강보험번호,접속IP,진단명,혈액형,종교,전과,차종\n"
        "1990-01-01,12345678901,211.234.10.20,당뇨병,A형,불교,없음,쏘나타\n",
    )
    for secret in ["1990-01-01", "12345678901", "211.234.10.20", "당뇨병", "A형", "불교", "없음"]:
        assert secret not in out, secret
    assert "쏘나타" in out and "[민감정보_" in out and "[생년월일_" in out


def test_xlsx_birth_date_cells_are_masked(tmp_path):
    import datetime

    import openpyxl

    from pii_guard import build_analyzer
    from pii_guard.files import mask_file
    from pii_guard.tokens import TokenMap

    src, dst = tmp_path / "b.xlsx", tmp_path / "b.masked.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["성명", "생년월일", "차종"])
    ws.append(["가나다", datetime.datetime(1990, 1, 1), "쏘나타"])
    wb.save(src)
    mask_file(src, dst, build_analyzer(), TokenMap())
    row = [c.value for c in openpyxl.load_workbook(dst).active[2]]
    assert str(row[1]).startswith("[생년월일_") and row[2] == "쏘나타" and "가나다" not in str(row[0])
