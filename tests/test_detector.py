"""탐지기 핵심 동작. 전부 지어낸 값이다."""

import pytest

from pii_guard import Roster, build_analyzer, detect


@pytest.fixture(scope="module")
def analyzer():
    roster = Roster.from_lists(["홍길동", "남궁민수", "이수", "최건"], ["E2019034"])
    return build_analyzer(roster)


def found(analyzer, text):
    return {(text[s.start : s.end], s.entity) for s in detect(analyzer, text)}


def values(analyzer, text):
    return {value for value, _ in found(analyzer, text)}


@pytest.mark.parametrize(
    "text, value",
    [
        # 조사가 붙어도 값만 정확히 잡는다
        ("연락처는 010-1234-5678로 바뀜", "010-1234-5678"),
        ("메일은 gildong.hong@example.co.kr입니다", "gildong.hong@example.co.kr"),
        ("카드 4111-1111-1111-1111으로 결제", "4111-1111-1111-1111"),
        ("주민번호 900101-1234567이다", "900101-1234567"),
        # 검증번호가 맞지 않는 주민번호도 형식만으로 가린다
        ("주민번호 9001011234560", "9001011234560"),
        ("12하 3456 차량 반납", "12하 3456"),
        ("면허번호 11-19-123456-70 확인", "11-19-123456-70"),
        ("여권번호 M12345678, 출장", "M12345678"),
        ("환불 계좌 110-123-456789 (신한)", "110-123-456789"),
        ("계좌 110123456789로 송금", "110123456789"),
        ("주소는 서울 강남구 테헤란로 123, 101동 1203호입니다", "서울 강남구 테헤란로 123, 101동 1203호"),
        ("사번 E2019034 평가 결과", "E2019034"),
        # 차대번호: 연속 숫자가 없어도 잡는다
        ("차대번호 KMHE341DBNA123456 정비 대기", "KMHE341DBNA123456"),
        ("VIN: WBA1A2C3D4E5F6G7H 확인", "WBA1A2C3D4E5F6G7H"),
    ],
)
def test_number_types_are_found(analyzer, text, value):
    assert value in values(analyzer, text)


@pytest.mark.parametrize(
    "text, name",
    [
        ("홍길동은 내일 연차다", "홍길동"),
        ("담당자홍길동에게 문의", "홍길동"),
        ("남궁민수 과장 결재", "남궁민수"),
        ("최건씨와 같은 부서", "최건"),
        ("이수는요 내일 연차래요", "이수"),
    ],
)
def test_roster_names_are_found(analyzer, text, name):
    assert (name, "PERSON") in found(analyzer, text)


@pytest.mark.parametrize(
    "text, name",
    [
        ("고객 박서준님이 대여", "박서준"),
        ("예금주: 김하늘", "김하늘"),
        ("정유진 010-1111-2222", "정유진"),
        ("오민재한테 고지서 발송", "오민재"),
        ("발신 안지민", "안지민"),
        ("수신 장애님", "장애님"),
        ("수신 장애 대리", "장애"),
        ("담당자: 안돼요", "안돼요"),
    ],
)
def test_names_outside_roster_with_cues(analyzer, text, name):
    assert (name, "PERSON") in found(analyzer, text)


def test_call_status_does_not_mask_other_entities():
    roster = Roster.from_lists(["오류"], [])
    analyzer = build_analyzer(roster, confidential_terms=("장애",))
    assert found(analyzer, "수신 장애, 발신 오류 접속 IP 192.0.2.123") == {
        ("장애", "CONFIDENTIAL"),
        ("오류", "PERSON"),
        ("192.0.2.123", "IP_ADDRESS"),
    }


@pytest.mark.parametrize(
    "text",
    [
        "2026-12-05 14:30 회의실 예약.",
        "주문번호 2026120500123 확인 바랍니다.",
        "대표번호 1588-1234로 문의하세요.",
        "매출은 123,456,789원으로 집계됐다.",
        "고객에게 연락해 일정을 다시 잡았다.",
        "이사님과 부장님이 회의에 들어가셨다.",
        "서울 지점과 부산 지점 실적을 비교했다.",
        "주문코드 ABCDEFGHJKLMNPRST 처리",  # 숫자 없는 17자리는 차대번호 아님
        "[이름_0002]님이 [전화_0001]로 연락함",  # 이미 바꾼 토큰은 다시 잡지 않는다
        "한 자리 빼고 발신 안됨",
        "수신 안돼요",
        "발신 오류",
        "발신: 불가",
        "수신 장애",
        "발신：오류가 반복됩니다",
        "수신 안 돼요",
    ],
)
def test_ordinary_sentences_are_left_alone(analyzer, text):
    assert detect(analyzer, text) == []


def test_strict_names_need_a_title_or_a_cell():
    roster = Roster.from_lists(["이수"], strict_names=["이수"])
    analyzer = build_analyzer(roster, use_cue_names=False)
    assert detect(analyzer, "교육 이수 현황을 정리했다.") == []
    assert values(analyzer, "이수 대리가 제출함") == {"이수"}
    assert "이수" in values(analyzer, "H1\t이수\t010-1234-5678")


# ── 검토에서 나온 표기 변형 (모두 지어낸 값) ─────────────────────────
@pytest.mark.parametrize(
    "text, value",
    [
        ("연락처 ０１０－１２３４－５６７８", "０１０－１２３４－５６７８"),
        ("연락처 010–1234–5678", "010–1234–5678"),
        ("연락처 010−1234−5678", "010−1234−5678"),
        ("010/1234/5678로 연락", "010/1234/5678"),
        ("(010)1234-5678", "(010)1234-5678"),
        ("010. 1234. 5678", "010. 1234. 5678"),
        ("010​-1234-5678", "010​-1234-5678"),
        ("HP010-1234-5678", "010-1234-5678"),
        ("차량12가3456이 반납됨", "12가3456"),
        ("차량번호는12가3456", "12가3456"),
        ("차량 12가-3456 회수", "12가-3456"),
        ("주민 900101 1234567", "900101 1234567"),
        ("주민 ９００１０１－１２３４５６７", "９００１０１－１２３４５６７"),
        ("메일 test＠example.com", "test＠example.com"),
        ("카드 1234.5678.9012.3456", "1234.5678.9012.3456"),
    ],
)
def test_notation_variants_are_found(analyzer, text, value):
    assert value in values(analyzer, text)


@pytest.mark.parametrize(
    "text",
    [
        "id 78e51061-7311-48a3-9c2b-1f0e2d3c4b5a",
        "id 66a8d4de-21fb-4e82-bdfb-0ef027832283",
        "id 95051248-692f-4079-a3a1-258971102285",
        "hash 6fb475c12298e50b7405552800034611",
        "hash 9fe8241015742f0dd15609da1eb7b6b7",
        "버전 1.2.3 출시",
        "2026. 12. 11. 회의",
    ],
)
def test_ids_and_versions_are_not_pii(analyzer, text):
    assert detect(analyzer, text) == []


def test_random_uuids_are_not_pii(analyzer):
    import random
    import uuid

    rng = random.Random(20261211)
    hits = [
        u
        for u in (str(uuid.UUID(int=rng.getrandbits(128), version=4)) for _ in range(500))
        if detect(analyzer, f"요청 ID {u} 확인")
    ]
    assert hits == []


# ── 2차 검토(Gemini) 사례와 법인명 (모두 지어낸 값) ─────────────────
@pytest.mark.parametrize(
    "text, name",
    [("이상민님 반납", "이상민"), ("이미영 고객", "이미영"), ("유지민 대리", "유지민"),
     ("조정훈님 연락", "조정훈"), ("이수진 010-1234-5678", "이수진")],
)
def test_common_word_like_names_are_found(text, name):
    assert (name, "PERSON") in found(build_analyzer(), text)


@pytest.mark.parametrize("text", ["이상한 고객", "유지할 대리", "정상인 고객"])
def test_common_words_are_not_names(text):
    assert not any(e == "PERSON" for _, e in found(build_analyzer(), text))


def test_short_emp_id_does_not_hit_inside_token():
    from pii_guard.masking import mask_text
    from pii_guard.tokens import TokenMap

    a = build_analyzer(Roster.from_lists(["홍길동"], ["0001"]))
    masked, _ = mask_text(a, "홍길동님 사번 0001", TokenMap())
    assert detect(a, masked) == []


@pytest.mark.parametrize("text", ["주문 s20261205 처리", "코드 M20261205 확인"])
def test_date_like_ids_are_not_passports(analyzer, text):
    assert not any(e == "KR_PASSPORT" for _, e in found(analyzer, text))


@pytest.mark.parametrize(
    "text, value",
    [
        ("㈜가나다렌트카에서 계약", "㈜가나다렌트카"),
        ("(주) 가나다상사 담당", "(주) 가나다상사"),
        ("주식회사 가나다물산과 협약", "주식회사 가나다물산"),
        ("가나다상사(주) 견적", "가나다상사(주)"),
        ("가나다물산 주식회사 대표", "가나다물산 주식회사"),
        ("상호: 라마바모터스", "라마바모터스"),
        ("（주）가나다물산 입금", "（주）가나다물산"),
        ("Ganada Rent Co., Ltd. 계약", "Ganada Rent Co., Ltd."),
    ],
)
def test_corporation_names_are_found(analyzer, text, value):
    assert (value, "KR_CORP") in found(analyzer, text)


@pytest.mark.parametrize("text", ["주식회사 설립 절차 안내", "법인 설립 방법", "거래처 관리 방법", "주식회사의 정의"])
def test_corporation_words_alone_are_not_names(analyzer, text):
    assert not any(e == "KR_CORP" for _, e in found(analyzer, text))


# ── 개인정보 보호법 기준 규칙 (docs/pii-rules.md, 모두 지어낸 값) ────
@pytest.mark.parametrize(
    "text, value, entity",
    [
        # 고유식별정보 (법 제24조, 시행령 제19조)
        ("여권번호 m12345678", "m12345678", "KR_PASSPORT"),
        ("면허 서울 19-123456-70", "서울 19-123456-70", "KR_DRIVER_LICENSE"),
        ("운전면허 서울-19-123456-70", "서울-19-123456-70", "KR_DRIVER_LICENSE"),
        # 차량·주소·연락처
        ("차대번호 kmhe341dbna123456", "kmhe341dbna123456", "KR_VIN"),
        ("주소: 테헤란로 123, 101동 1001호", "테헤란로 123, 101동 1001호", "KR_ADDRESS"),
        ("우편번호 06236", "06236", "KR_ADDRESS"),
        ("+82-010-1234-5678", "+82-010-1234-5678", "KR_PHONE"),
        # 결합하면 알아볼 수 있는 정보 (법 제2조제1호나목)
        ("생년월일 1990.01.01", "1990.01.01", "KR_BIRTH"),
        ("생년월일: 1990년 1월 1일", "1990년 1월 1일", "KR_BIRTH"),
        ("DOB 1990-01-01", "1990-01-01", "KR_BIRTH"),
        ("주민번호 앞자리 900101", "900101", "KR_BIRTH"),
        ("건강보험증번호 12345678901", "12345678901", "KR_HEALTH_INS"),
        ("접속 IP 211.234.10.20", "211.234.10.20", "IP_ADDRESS"),
        ("MAC 00:1A:2B:3C:4D:5E", "00:1A:2B:3C:4D:5E", "DEVICE_ID"),
        ("사번 A1B2C3", "A1B2C3", "EMP_ID"),
        ("학번 20201234", "20201234", "STUDENT_ID"),
        # 민감정보 (법 제23조, 시행령 제18조)
        ("진단명: 당뇨병, 다음 진료 예정", "당뇨병", "KR_SENSITIVE"),
        ("병명 고혈압", "고혈압", "KR_SENSITIVE"),
        ("장애등급 3급", "3급", "KR_SENSITIVE"),
        ("종교: 불교", "불교", "KR_SENSITIVE"),
        ("전과 2범", "2범", "KR_SENSITIVE"),
        ("혈액형 A형", "A형", "KR_SENSITIVE"),
    ],
)
def test_pipa_identifiers_are_found(analyzer, text, value, entity):
    assert (value, entity) in found(analyzer, text)


@pytest.mark.parametrize(
    "text",
    [
        "진단 결과를 정리해 줘", "종교 관련 휴무 안내", "종교 행사 일정", "IP 차단 정책 설명", "주소 변경 방법",
        "사번 체계 개편", "생일 축하 메시지", "버전 1.2.3.4 배포", "병명 확인 필요", "사상 최대 실적",
        "민족 대명절 설날", "처방 절차 안내", "장애 발생 시 조치", "서버 장애 보고: 디스크 부족", "장애: 디스크 부족",
        "진단명 입력 방법", "보험번호 형식 설명",
    ],
)
def test_pipa_cue_words_in_ordinary_sentences_are_not_pii(analyzer, text):
    assert found(analyzer, text) == set()


def test_extension_knows_every_token_prefix():
    """확장 프로그램(content.js)의 토큰 모양 목록이 PC 프로그램의 토큰 접두어와 같아야 복원·실명 보기가 된다."""
    import re as _re
    from pathlib import Path

    from pii_guard.tokens import DEFAULT_PREFIX, PREFIX

    js = (Path(__file__).resolve().parents[1] / "extension" / "content.js").read_text(encoding="utf-8")
    listed = set(_re.search(r'const PREFIX = "\(\?:([^)]*)\)";', js).group(1).split("|"))
    # 인증정보는 영구 삭제 표식만 쓰므로 복원할 수 있는 토큰 목록에 없어야 한다.
    assert listed == ({*PREFIX.values(), DEFAULT_PREFIX} - {PREFIX["SECRET"]})
