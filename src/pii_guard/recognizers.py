"""한국어 문서용 인식기.

Presidio 내장 한국 인식기(주민·외국인등록·운전면허·여권·사업자번호)에 더해
전화·계좌·차량번호·주소·이메일·카드 패턴과 명부 사전, 호칭 단서 기반 이름 인식기를 둔다.

숫자 패턴의 경계는 `\\b` 대신 숫자 전후방 탐색을 쓴다. 한글 조사는 정규식에서
단어 문자라서 "010-1234-5678로" 같은 문장에서 `\\b`가 성립하지 않기 때문이다.
Presidio 내장 이메일·카드 인식기가 한국어 문장에서 놓치는 것도 같은 이유다
(0단계 실측: 이메일 50.7%, 카드 0%). 그래서 두 유형은 여기서 직접 정의한다.
"""

from __future__ import annotations

import regex as re
from presidio_analyzer import EntityRecognizer, Pattern, PatternRecognizer, RecognizerResult

from pii_guard.roster import Roster
from pii_guard.tokens import SECRET_REDACTION

LANG = "ko"

# 유형 이름
PERSON = "PERSON"
EMP_ID = "EMP_ID"
KR_PHONE = "KR_PHONE"
KR_ACCOUNT = "KR_ACCOUNT"
KR_CAR_PLATE = "KR_CAR_PLATE"
KR_ADDRESS = "KR_ADDRESS"
EMAIL = "EMAIL_ADDRESS"
CARD = "CREDIT_CARD"
KR_PASSPORT = "KR_PASSPORT"
KR_DRIVER_LICENSE = "KR_DRIVER_LICENSE"
KR_VIN = "KR_VIN"
KR_CORP = "KR_CORP"
KR_BIRTH = "KR_BIRTH"
KR_HEALTH_INS = "KR_HEALTH_INS"
IP_ADDRESS = "IP_ADDRESS"
DEVICE_ID = "DEVICE_ID"
STUDENT_ID = "STUDENT_ID"
KR_SENSITIVE = "KR_SENSITIVE"
SECRET = "SECRET"
CONFIDENTIAL = "CONFIDENTIAL"

SECRET_LABEL = (
    r"(?:(?:[a-z][a-z0-9]*+[-_]){0,8}(?:(?-i:[a-z][A-Za-z0-9]{0,23}(?=[A-Z])))?"
    r"(?:api[ _-]?key|access[ _-]?token|refresh[ _-]?token|"
    r"auth(?:entication)?[ _-]?token|client[ _-]?secret|secret[ _-]?key|access[ _-]?key(?:[ _-]?id)?|"
    r"private[ _-]?key|pass(?:word|phrase|wd)|authorization|x-api-key)"
    r"|비밀번호|암호|api[ _-]?키|(?:접근|액세스|갱신|인증)[ _-]?토큰|비밀[ _-]?키)"
)
CONFIDENTIAL_LABEL = r"(?:대외비|영업[ _-]?기밀|사내[ _-]?기밀|기밀[ _-]?정보|기밀|confidential|trade[ _-]?secret)"

# 따옴표를 유지하고 JSON·코드의 이스케이프 문자는 값의 일부로 취급한다.
_QUOTED_VALUES = (
    r'"(?P<double>(?:\\[^\r\n]|[^"\\\r\n])*+)"'
    r"|\x27(?P<single>(?:\\[^\r\n]|[^\x27\\\r\n])*+)\x27"
    r"|\x60(?P<backtick>(?:\\[^\r\n]|[^\x60\\\r\n])*+)\x60"
)
_REDACTED = re.escape(SECRET_REDACTION)
_SECRET_VALUE = (
    rf"{_REDACTED}(?=[ \t]*(?:$|[\r\n\x27\x22\x60]))"
    r"|(?:Bearer|Basic)[ \t]+[^ \t\r\n\x27\x22\x60]+"
    r"|[^ \t\r\n\x27\x22\x60][^\r\n]*"
)
_JSON_SECRET_VALUE = (
    rf"{_REDACTED}(?=$|[ \t\r\n,;|}}<>\x27\x22\x60])"
    r"|(?:Bearer|Basic)[ \t]+[^ \t\r\n,;|}{<>\x27\x22\x60]+"
    r"|[^ \t\r\n,;|}{<>\x27\x22\x60]+"
)
_CONFIDENTIAL_VALUE = r'[^|\r\n\t"\x27\x60][^|\r\n\t]*'


def _assignment(label: str, plain_value: str, structured_value: str | None = None) -> re.Pattern:
    return re.compile(
        rf"""(?<![\w-])\*{{0,2}}(?P<quote>["'\x60])?{label}(?(quote)(?P=quote))\*{{0,2}}[ \t]*[:=](?!=)[ \t]*"""
        rf"(?:{_QUOTED_VALUES}|"
        rf"(?(quote)(?P<structured>{structured_value or plain_value})|(?P<plain>{plain_value}))"
        r"|[\x22\x27\x60](?P<unclosed>[^\r\n]+))",
        re.IGNORECASE,
    )


_ASSIGNMENTS = (
    (SECRET, _assignment(SECRET_LABEL, _SECRET_VALUE, _JSON_SECRET_VALUE)),
    (CONFIDENTIAL, _assignment(CONFIDENTIAL_LABEL, _CONFIDENTIAL_VALUE, _JSON_SECRET_VALUE)),
)
_CREDENTIAL_PATTERNS = (
    re.compile(r"(?i)(?<![a-z0-9_-])Bearer[ \t]+([A-Za-z0-9._~+/-]{12,}=*)(?![a-z0-9_.-])"),
    # 일반 값과 섞이지 않는 접두어가 있는 인증정보를 짧은 목록으로 보완한다.
    re.compile(r"(?<![A-Za-z0-9_-])((?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|"
               r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
               r"xox[baprs]-[A-Za-z0-9-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
               r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}))(?![A-Za-z0-9_-])"),
)


class ProtectionRecognizer(EntityRecognizer):
    """명시한 인증정보·기밀 항목과 자주 쓰이는 인증 문자열 형식을 찾는다."""

    def __init__(self):
        super().__init__(supported_entities=[SECRET, CONFIDENTIAL], supported_language=LANG)

    def load(self) -> None:
        return None

    def analyze(self, text, entities, nlp_artifacts=None):
        results = []
        for entity, rule in _ASSIGNMENTS:
            if entity not in entities:
                continue
            for match in rule.finditer(text):
                group = next(name for name in ("double", "single", "backtick", "plain", "structured", "unclosed")
                             if match[name] is not None)
                value = match[group]
                if group in ("plain", "structured"):
                    value = value.rstrip()
                if value and value != SECRET_REDACTION:
                    results.append(RecognizerResult(entity, match.start(group), match.start(group) + len(value), 0.99))
        if SECRET in entities:
            for rule in _CREDENTIAL_PATTERNS:
                results.extend(RecognizerResult(SECRET, *m.span(1), 1.0) for m in rule.finditer(text))
        return results


class ConfidentialTermRecognizer(EntityRecognizer):
    """사용자가 지정한 기밀 문구와 일치하는 부분을 찾는다."""

    def __init__(self, terms: tuple[str, ...]):
        self._terms = re.compile("|".join(re.escape(term) for term in sorted(set(terms), key=lambda s: (-len(s), s))),
                                 re.IGNORECASE)
        super().__init__(supported_entities=[CONFIDENTIAL], supported_language=LANG)

    def load(self) -> None:
        return None

    def matches(self, text: str) -> bool:
        return self._terms.search(text) is not None

    def analyze(self, text, entities, nlp_artifacts=None):
        if CONFIDENTIAL not in entities:
            return []
        return [RecognizerResult(CONFIDENTIAL, *match.span(), 0.98)
                for match in self._terms.finditer(text, overlapped=True)]

# 구분: 하이픈·점·빗금(앞뒤 공백 1칸 허용) 또는 공백 1~2칸
_SEP = r"(?:\s?[-./]\s?|\s{1,2})"

# ── 전화 ──────────────────────────────────────────────────────────────
# 앞뒤에 16진수 글자(UUID·해시 값)가 붙은 숫자열은 전화로 보지 않는다. HP010-… 같은 표기는 찾는다.
_PHONE_PATTERNS = [
    Pattern(
        "휴대전화",
        rf"(?<![0-9A-Fa-f-])(?:\+?82{_SEP}?(?:\(0\))?0?1[016789]|\(?01[016789]\)?){_SEP}?\d{{3,4}}{_SEP}?\d{{4}}(?![0-9A-Fa-f-])",
        0.75,
    ),
    Pattern(
        "유선·인터넷전화",
        rf"(?<![0-9A-Fa-f-])\(?0(?:2|[3-6][1-5]|70|50\d)\)?{_SEP}?\d{{3,4}}{_SEP}?\d{{4}}(?![0-9A-Fa-f-])",
        0.6,
    ),
]

# 녹취에서 한 자리씩 읽은 휴대전화만 인식한다. 숫자 개수와 01x 접두어를 확인하며
# 문장이나 표의 다음 칸으로 넘어가지 않는다.
_SPOKEN_DIGITS = "공영일이삼사오육칠팔구"
_SPOKEN_DIGIT = rf"[0-9{_SPOKEN_DIGITS}]"
_SPOKEN_SEP = r" {0,4}(?:[-.] {0,4})?"
_SPOKEN_STEP = rf"{_SPOKEN_SEP}{_SPOKEN_DIGIT}"
# 이전 10자리 휴대전화는 묶음 형식이 보이면 그 경계를 우선한다.
_SPOKEN_GROUP_SEP = r"(?: {0,4}[-.] {0,4}| {1,4})"
_SPOKEN_LEGACY = rf"{_SPOKEN_GROUP_SEP}{_SPOKEN_DIGIT}{{3,4}}{_SPOKEN_GROUP_SEP}{_SPOKEN_DIGIT}{{4}}"
_SPOKEN_LEFT = r"(?:(?<![가-힣A-Za-z0-9-])|(?<=(?:전화번호|휴대전화(?:번호)?|휴대폰(?:번호)?|연락처)[은는]?))"
_SPOKEN_PHONE_PATTERN = Pattern(
    "한글 숫자 휴대전화",
    rf"{_SPOKEN_LEFT}[0공영]{_SPOKEN_SEP}[1일]{_SPOKEN_SEP}"
    rf"(?:[0공영](?:{_SPOKEN_STEP}){{8}}|[16789일육칠팔구](?:{_SPOKEN_LEGACY}|(?:{_SPOKEN_STEP}){{7,8}}))"
    rf"(?![-A-Za-z0-9]| {0,4}[-.] {0,4}{_SPOKEN_DIGIT})"
    r"(?:(?![가-힣])|(?=(?:입니다|이에요|이었(?:습니다|어요)|이라고|이라고요|"
    r"이(?:고|며|나|요)|으로|[로은는이가을를의도])(?![가-힣])))",
    0.85,
)


class SpokenPhoneRecognizer(PatternRecognizer):
    def __init__(self):
        super().__init__(supported_entity=KR_PHONE, patterns=[_SPOKEN_PHONE_PATTERN],
                         supported_language=LANG, name="SpokenPhoneRecognizer")

    def invalidate_result(self, pattern_text: str) -> bool:
        return not any(char in _SPOKEN_DIGITS for char in pattern_text)


# ── 계좌 ──────────────────────────────────────────────────────────────
_ACCOUNT_CUE = r"(?:계좌|입금|이체|송금|환불|예금주|은행|뱅크|농협|수협|신협|새마을|우체국|카카오|토스|케이뱅크)"
_ACCOUNT_PATTERNS = [
    # 하이픈으로 묶인 숫자 묶음. 날짜(2026-12-05)는 제외한다.
    # 앞뒤에 영문·숫자·하이픈이 붙어 있으면(UUID·해시 값의 일부) 계좌로 보지 않는다.
    Pattern(
        "계좌(하이픈)",
        r"(?<![0-9A-Za-z-])(?!(?:19|20)\d{2}-\d{1,2}-\d{1,2}(?![\d-]))"
        r"\d{2,6}-\d{2,6}-\d{2,7}(?:-\d{1,3})?(?![0-9A-Za-z-])",
        0.4,
    ),
    # 붙여 쓴 숫자는 계좌 단서가 앞에 있을 때만 잡는다.
    Pattern(
        "계좌(단서+숫자)",
        rf"(?<={_ACCOUNT_CUE}[^\d\n]{{0,15}})\d{{10,14}}(?!\d)",
        0.6,
    ),
]

# ── 차량번호 ──────────────────────────────────────────────────────────
_PLATE_CHARS = "가나다라마거너더러머버서어저고노도로모보소오조구누두루무부수우주아바사자배하허호"
_PLATE_REGION = "서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주"
_VEHICLE_SEP = r" *+(?:- *+)?"
# 줄바꿈이나 탭으로 나뉜 기존 번호판 표기도 계속 인식한다.
_PLATE_PREFIX_SEP = rf"(?:{_VEHICLE_SEP}|\s)"
_PLATE_SUFFIX_SEP = rf"(?:{_VEHICLE_SEP}|\s?-?\s?)"
_PLATE_PATTERNS = [
    Pattern(
        "차량번호",
        rf"(?<!\d)(?:(?:{_PLATE_REGION}){_PLATE_PREFIX_SEP})?\d{{2,3}}{_PLATE_PREFIX_SEP}"
        rf"[{_PLATE_CHARS}]{_PLATE_SUFFIX_SEP}\d{{4}}(?![\d-])",
        0.6,
    ),
]

# ── 주소 ──────────────────────────────────────────────────────────────
_SIDO = (
    r"(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주|"
    r"충청북|충청남|전라북|전라남|경상북|경상남)"
    r"(?:특별자치시|특별자치도|특별시|광역시|도|시)?"
)
_SIGUNGU = r"[가-힣]{1,5}(?:시|군|구)"
_DETAIL = (
    r"(?:(?:,\s*|\s+)(?:[가-힣A-Za-z0-9]{1,12}\s?)?(?:\d{1,4}동\s?)?\d{1,4}호"
    r"|(?:,\s*|\s+)(?:지하\s?)?\d{1,3}층)?"
)
_ADDRESS_PATTERNS = [
    Pattern(
        "도로명주소",
        rf"(?<![가-힣])(?:{_SIDO}\s?)?(?:{_SIGUNGU}\s?){{1,2}}(?:[가-힣]{{1,5}}(?:읍|면|동)\s?)?"
        rf"[가-힣0-9]{{1,12}}(?:로|길)\s?\d{{1,4}}(?:-\d{{1,4}})?(?:번길\s?\d{{1,4}}(?:-\d{{1,4}})?)?{_DETAIL}",
        0.6,
    ),
    Pattern(
        "지번주소",
        rf"(?<![가-힣])(?:{_SIDO}\s?)?(?:{_SIGUNGU}\s?){{1,2}}[가-힣0-9]{{1,6}}(?:동|리|가)\s?"
        rf"(?:산\s?)?\d{{1,4}}(?:-\d{{1,4}})?(?:번지)?{_DETAIL}",
        0.5,
    ),
]

# ── 이메일·카드·여권·면허 ─────────────────────────────────────────────
_EMAIL_PATTERNS = [
    Pattern(
        "이메일",
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}",
        0.9,
    ),
]
_CARD_PATTERNS = [
    # 검증번호(Luhn)는 요구하지 않는다. 국내 전용 카드처럼 형식만 맞는 번호도 가린다.
    Pattern("카드 16자리", r"(?<![\d-])\d{4}([- .]?)\d{4}\1\d{4}\1\d{4}(?![\d-])", 0.6),
    Pattern("카드 15자리", r"(?<![\d-])3[47]\d{2}[- ]?\d{6}[- ]?\d{5}(?![\d-])", 0.6),
]
_PASSPORT_PATTERNS = [
    # 내장 여권 인식기는 기본 점수가 0.1이라 문맥 보정에 실패하면 버려진다.
    # 영문 대문자로 시작하는 것만 받는다(s20261205 같은 소문자 ID 제외). 구형의 숫자 8자리가 날짜면 제외
    Pattern("여권", r"(?-i:(?<![A-Za-z0-9])[MSROD]\d{3}[A-Z]\d{4}(?![A-Za-z0-9]))", 0.5),
    Pattern(
        "여권(구형)",
        r"(?-i:(?<![A-Za-z0-9])[MSROD](?!(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?!\d))\d{8}(?![A-Za-z0-9]))",
        0.5,
    ),
]
# 주민번호를 띄어 쓴 표기(900101 1234567). 붙여 쓰거나 하이픈 표기는 내장 인식기가 찾는다.
_RRN_PATTERNS = [
    Pattern(
        "주민번호(띄어쓰기)",
        r"(?<![\d-])\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\s{1,2}-?\s?[1-8]\d{6}(?![\d-])",
        0.6,
    ),
]
_LICENSE_PATTERNS = [
    # 내장 면허 인식기는 지역코드가 유효할 때만 인정한다. 단서가 있으면 형식만으로도 가린다.
    Pattern("면허(단서+숫자)", r"(?<=면허[^\d\n]{0,10})\d{2}[- ]?\d{2}[- ]?\d{6}[- ]?\d{2}(?!\d)", 0.6),
]


# ── 차대번호(VIN) ────────────────────────────────────────────────────
# 17자리 영문 대문자·숫자(I·O·Q 제외). 영문과 숫자가 모두 섞여 있어야 한다.
# Presidio는 기본으로 대소문자를 무시하므로 (?-i:…)로 대문자만 인정한다.
# 소스코드·로그의 소문자 식별자가 차대번호로 잡히는 것을 막기 위해서다.
_VIN_CHARS = "A-HJ-NPR-Z0-9"
_VIN_STEP = rf"{_VEHICLE_SEP}[{_VIN_CHARS}]"
_LABELED_VIN = (
    rf"(?a:(?=(?:{_VIN_STEP}){{0,16}}{_VEHICLE_SEP}[0-9])"
    rf"(?=(?:{_VIN_STEP}){{0,16}}{_VEHICLE_SEP}[A-HJ-NPR-Z])"
    rf"[{_VIN_CHARS}](?:{_VIN_STEP}){{16}}(?! *- *[A-Za-z0-9]))"
)
_VIN_PATTERNS = [
    Pattern(
        "차대번호",
        rf"(?-i:(?<![A-Za-z0-9])(?=[{_VIN_CHARS}]{{0,16}}\d)(?=[{_VIN_CHARS}]{{0,16}}[A-HJ-NPR-Z])"
        rf"[{_VIN_CHARS}]{{17}}(?![A-Za-z0-9]))",
        0.6,
    ),
]


def pattern_recognizers() -> list[PatternRecognizer]:
    """직접 정의한 패턴 인식기 목록."""
    specs = [
        ("KR_RRN", _RRN_PATTERNS, ["주민", "주민번호", "주민등록번호"]),
        (KR_PHONE, _PHONE_PATTERNS, ["전화", "연락처", "휴대폰", "핸드폰", "번호"]),
        (KR_ACCOUNT, _ACCOUNT_PATTERNS, ["계좌", "입금", "이체", "예금주", "은행"]),
        (KR_CAR_PLATE, _PLATE_PATTERNS, ["차량", "차량번호", "번호판"]),
        (KR_ADDRESS, _ADDRESS_PATTERNS, ["주소", "거주지", "소재지"]),
        (EMAIL, _EMAIL_PATTERNS, ["이메일", "메일"]),
        (CARD, _CARD_PATTERNS, ["카드", "카드번호", "결제"]),
        (KR_PASSPORT, _PASSPORT_PATTERNS, ["여권", "여권번호"]),
        (KR_DRIVER_LICENSE, _LICENSE_PATTERNS, ["면허", "운전면허"]),
        (KR_VIN, _VIN_PATTERNS, ["차대", "차대번호", "VIN"]),
    ]
    return [
        PatternRecognizer(
            supported_entity=entity,
            patterns=patterns,
            context=context,
            supported_language=LANG,
            name=f"{entity}_Custom",
        )
        for entity, patterns, context in specs
    ] + [SpokenPhoneRecognizer()]


# ── 이름 주변 표현 ────────────────────────────────────────────────────
_JOSA = (
    r"(?:에게서|에게|께서|께|한테|이랑|랑|으로|로|에서|부터|까지|처럼|보다|이며|이고|이나|"
    r"입니다|이다|은|는|이|가|을|를|의|도|만|과|와|에|나|야)"
)
_TITLES = (
    r"(?:팀장|파트장|실장|본부장|센터장|지점장|과장|차장|부장|대리|주임|사원|선임|책임|수석|"
    r"이사|상무|전무|대표|사장|매니저|프로|고객|회원|기사)"
)
_PHONE_OR_RRN_AHEAD = r"(?:\+?82|01[016789][-.\s]?\d{3,4}|0\d{1,2}[-)]\d{3,4}|\d{6}-?[1-8]\d{6})"

# 두 글자 이름 뒤에 올 수 있는 것: (호칭)(조사)(요) 뒤 한글 아님, 또는 직함
_RIGHT_LOOSE = re.compile(rf"(?:(?:님|씨|군|양)?{_JOSA}?요?(?![가-힣])|\s?{_TITLES})")
# 일반 단어와 겹치는 이름은 호칭·직함이 붙었거나 표의 칸처럼 따로 떨어져 있을 때만 인정
_RIGHT_STRICT = re.compile(
    rf"(?:(?:님|씨){_JOSA}?요?(?![가-힣])|\s?{_TITLES}|\s*(?:[\t,/()<>\[\]|;]|$|\n)"
    rf"|\s*[(/]?\s*{_PHONE_OR_RRN_AHEAD})"
)


def _is_hangul(ch: str) -> bool:
    return "가" <= ch <= "힣"


class RosterRecognizer(EntityRecognizer):
    """명부에 있는 이름과 사번을 그대로 찾는다.

    이름은 본문의 각 위치에서 길이별 부분 문자열을 집합에서 찾는 방식이라
    명부가 수만 건이어도 속도가 본문 길이에만 비례한다.
    """

    def __init__(self, roster: Roster):
        self._names = roster.names
        self._strict = roster.strict_names
        self._first_chars = frozenset(n[0] for n in roster.names)
        self._lengths = sorted({len(n) for n in roster.names}, reverse=True)
        ids = sorted(roster.emp_ids, key=len, reverse=True)
        self._id_re = (
            re.compile(rf"(?<![A-Za-z0-9])(?:{'|'.join(map(re.escape, ids))})(?![A-Za-z0-9])")
            if ids
            else None
        )
        super().__init__(
            supported_entities=[PERSON, EMP_ID], name="RosterRecognizer", supported_language=LANG
        )

    def load(self) -> None:  # 사전은 생성자에서 이미 준비됨
        return None

    def _accept(self, text: str, start: int, end: int, name: str) -> bool:
        strict = name in self._strict
        if len(name) >= 3 and not strict:
            return True
        if start > 0 and _is_hangul(text[start - 1]):
            return False
        return bool((_RIGHT_STRICT if strict else _RIGHT_LOOSE).match(text, end))

    def _find_names(self, text: str):
        i, n = 0, len(text)
        while i < n:
            if text[i] in self._first_chars:
                for length in self._lengths:
                    cand = text[i : i + length]
                    if len(cand) == length and cand in self._names and self._accept(text, i, i + length, cand):
                        yield i, i + length
                        i += length
                        break
                else:
                    i += 1
            else:
                i += 1

    def analyze(self, text, entities, nlp_artifacts=None):
        results: list[RecognizerResult] = []
        if PERSON in entities:
            results += [RecognizerResult(PERSON, s, e, 0.95) for s, e in self._find_names(text)]
        if EMP_ID in entities and self._id_re is not None:
            results += [
                RecognizerResult(EMP_ID, m.start(), m.end(), 0.95) for m in self._id_re.finditer(text)
            ]
        return results


# ── 호칭 단서 기반 이름 ───────────────────────────────────────────────
# 명부에 없는 사람 이름은 사전으로 못 찾는다. 성씨로 시작하는 2~3글자가
# 호칭·역할 단어, 전화·주민번호와 붙어 있을 때 이름으로 본다.
SURNAMES = (
    "남궁|선우|황보|제갈|사공|서문|독고|"
    "김|이|박|최|정|강|조|윤|장|임|한|오|서|신|권|황|안|송|전|홍|유|고|문|양|손|배|백|허|남|심|노|하|"
    "곽|성|차|주|우|구|민|류|나|진|지|엄|채|원|천|방|공|현|함|변|염|여|추|도|소|석|선|설|마|길|연|위|"
    "표|명|기|반|라|왕|금|옥|육|인|맹|제|모|탁|국|어|은|편|용|예|봉|경|사|부|가|복|태|목|형|피|두|감|"
    "음|빈|동|온|호|범|좌|팽|승|간|상|갈|단|견|당|화|창"
)
_NAME = rf"(?:{SURNAMES})[가-힣]{{1,2}}"
_ROLE_BEFORE = (
    r"(?:고객|임차인|임대인|계약자|운전자|예금주|담당자|신청자|신청인|지원자|보증인|대리인|성명|이름|"
    r"수신|발신|보낸사람|받는사람|작성자|피보험자|가입자|회원|명의자|차주|소유자|배우자|보호자|상대방|"
    r"수령인|수취인|탑승자|동승자|예약자|대여자|구매자|판매자|채무자|피해자|가해자|환자|참석자|결재자)"
)
# 성씨로 시작하지만 이름이 아닌 흔한 낱말
_NOT_NAMES = frozenset(
    """
    고객 고객님 회원 명단 이랑 정보 번호 이름 성명 주소 연락 연락처 계좌 차량 관리 담당 문의 안내 예약 상담
    이용 이용자 신청 신청자 신청인 지원 지원자 가입 가입자 이사 이사님 부장 차장 전무 상무 사장 주임 선임 기사
    지점 지점장 선생 선생님 원장 변호사 정비 정비사 조합 조합원 유저 직원 사원 임원 임직원 대표 대리 인사 인사팀
    재무 재무팀 영업 영업팀 정산 계약 계약자 운전 운전자 보험 보험사 은행 한국 서울 부산 제주 경기 강원 전화 문자
    이메일 주민 여권 면허 사업 사업자 공지 공문 기타 이하 이상 이후 이전 이번 이미 이제 이것 이런 이거 이쪽 고지
    고지서 과태료 반납 대여 정상 전환 유지 조정 성과 주차 한도 고민 이수 하나 우리 국민 신한 농협 기업 모두 전체
    각자 본인 상대 상대방 당사 당사자 양측 누구 아무 여러 여러분 모든 어느 어떤 무슨 오늘 내일 어제 모레 지금
    방금 나중 이따 오전 오후 주말 평일 금일 명일 당일 전일 익일 최근 최종 최초 최대 최소 정도 정말 진짜 사실 현재
    한번 한편 한참 원래 우선 일단 결국 마침 물론 가장 가끔 자주 제발 부디 설마 혹시 도대체 하지만 그리고 그러나
    우체국 새마을 카카오 토스 지정 추가 변경 확인 요청 접수 처리 완료 진행 예정 가능 필요 관련 해당
    부서 부서장 팀원 구성원 관리자 책임자 결재 결재자 수신자 발신자 참석 참석자 탑승 탑승자 구매 구매자 판매 판매자
    """.split()
)


# 흔한 낱말(이상·이미·유지·조정 …) 뒤에 이 글자가 오면 이름이 아니라 낱말의 활용으로 본다.
# "이상한·유지할·정상인"은 거르고 "이상민·유지민·조정훈"은 이름으로 받는다.
_WORD_ENDINGS = frozenset("한할함히된될적인은는이가을를의도만에과와로중후전상")

# 발신·수신 뒤의 통화 상태만 제외한다. 다른 이름 단서나 명부·기밀어 탐지에는 적용하지 않는다.
_CALL_STATUS = re.compile(
    r"(?<![가-힣])(?:발신|수신)(?:[ \t]*:[ \t]*|[ \t]+)"
    r"(안[ \t]*(?:됨|돼요?|됩니다|되는|되네요|되고|되다가)|오류|장애|불가|실패|정상|가능)"
    r"(?:입니다|이다|이거나|이며|이고|가|는|은|이|로|도|만|와|과)?(?![가-힣])"
    rf"(?![ \t]+(?:님|씨|{_TITLES}(?:님)?)(?![가-힣]))"
)


def _looks_like_name(name: str) -> bool:
    if name in _NOT_NAMES or name.endswith("팀"):
        return False
    if len(name) == 3 and name[:2] in _NOT_NAMES and name[2] in _WORD_ENDINGS:
        return False
    return True


# 문장 안의 정해진 업무 표현만 이름 후보에서 뺀다. 실명 필드·명부·다른 탐지는 그대로 둔다.
_POLICY_PHRASE = (
    r"(?:운전자[ \t]+사용[ \t]+시(?:에는|에도|에|는|의)?"
    r"|운전자[ \t]+범위[ \t]+(?:변경|확대|축소|제한|설정)"
    r"|고객[ \t]+동의[ \t]+(?:없이|후|전|시|절차|여부|필요|받기))(?![가-힣])"
)


class CueNameRecognizer(EntityRecognizer):
    """호칭·역할 단어나 연락처 옆에 있는 이름을 찾는다. 명부 밖 이름용 보조 수단."""

    def __init__(self):
        self._patterns = [
            # 홍길동님, 홍길동씨, 홍길동 고객, 홍길동 과장님
            re.compile(rf"(?<![가-힣])({_NAME})(?=\s?(?:님|씨)(?![가-힣]{{2}})|\s?{_TITLES}(?:님)?(?![가-힣]{{2}}))"),
            # 고객 홍길동, 예금주: 홍길동 (역할 단어와 이름 사이에 공백이나 쌍점이 있어야 함)
            re.compile(rf"(?!{_POLICY_PHRASE}){_ROLE_BEFORE}(?:명)?(?:\s*[:：]\s*|\s+)({_NAME})(?={_JOSA}?(?![가-힣]))"),
            # 홍길동 010-1234-5678, 홍길동(900101-1234567)
            re.compile(rf"(?<![가-힣])({_NAME})(?=\s*[(/:\t,<]?\s*{_PHONE_OR_RRN_AHEAD})"),
            # 홍길동한테, 홍길동에게, 홍길동께서
            re.compile(rf"(?<![가-힣])({_NAME})(?=(?:한테|에게|께서)(?![가-힣]))"),
            # 홍길동 외 2명
            re.compile(rf"(?<![가-힣])({_NAME})(?=\s*외\s*\d+\s*(?:명|인|분))"),
        ]
        super().__init__(
            supported_entities=[PERSON], name="CueNameRecognizer", supported_language=LANG
        )

    def load(self) -> None:
        return None

    def analyze(self, text, entities, nlp_artifacts=None):
        if PERSON not in entities:
            return []
        call_status_ends = {m.start(1): m.end() for m in _CALL_STATUS.finditer(text)}
        results = []
        for rx in self._patterns:
            for m in rx.finditer(text):
                name = m.group(1)
                # 연락처가 이어질 때도 상태 문구 자체는 이름 후보에서만 뺀다.
                if m.end(1) <= call_status_ends.get(m.start(1), -1):
                    continue
                # 조직 이름(정비팀)과 흔한 낱말은 이름이 아니다
                if _looks_like_name(name):
                    results.append(RecognizerResult(PERSON, m.start(1), m.end(1), 0.7))
        return results


# ── 법인명 ───────────────────────────────────────────────────────────
# ㈜가나다렌트카, (주) 가나다렌트카, 주식회사 가나다렌트카, 가나다렌트카(주), 가나다렌트카 주식회사,
# 상호: 가나다렌트카, Ganada Rent Co., Ltd. 처럼 법인 표시나 '상호·법인명' 항목과 붙은 이름을 찾는다.
_CORP_MARK = r"(?:㈜|㈔|㈕|\(\s?(?:주|유|재|사|합)\s?\))"
_CORP_WORD = (
    r"(?:주식회사|유한책임회사|유한회사|합자회사|합명회사|사단법인|재단법인|사회복지법인|의료법인|학교법인|"
    r"농업회사법인|영농조합법인|협동조합)"
)
_CORP_NAME = r"[가-힣A-Za-z0-9&][가-힣A-Za-z0-9&·.\-]{0,24}"
_CORP_CUE = r"(?:법인명|법인|상호명?|회사명|업체명|거래처명?|고객사명?|협력사명?|임차법인|계약법인)"
# 이름 뒤에 붙은 조사·호칭은 법인명에서 뺀다
_CORP_TAIL = re.compile(r"(?:에서는|에서|에게|으로|로부터|로|와의|과의|은|는|이|가|을|를|의|와|과|도|만|에|측|님|께)$")
# 법인 표시 뒤에 흔히 오는 일반 낱말 ("주식회사 설립", "(주) 대표")은 회사 이름이 아니다
_NOT_CORPS = frozenset(
    """없음 해당없음 미정 기타 개인 법인 법인명 상호 회사 업체 설립 등기 정관 해산 청산 형태 전환 관련 기준
    명의 소속 직원 임원 주주 주식 이사 이사회 대표 대표이사 본사 지점 담당 견적 계약 설립절차 등록 변경""".split()
)


class CorpRecognizer(EntityRecognizer):
    """법인 표시(㈜·주식회사 등)나 상호·법인명 항목 옆의 회사 이름."""

    def __init__(self):
        self._patterns = [
            # ㈜가나다렌트카, 주식회사 가나다렌트카
            re.compile(rf"(?:{_CORP_MARK}|{_CORP_WORD})\s?({_CORP_NAME})"),
            # 가나다렌트카㈜, 가나다렌트카 (주), 가나다렌트카 주식회사
            re.compile(
                rf"(?<![가-힣A-Za-z0-9&·.\-])(?<!(?:{_CORP_MARK}|{_CORP_WORD})\s?)"
                rf"({_CORP_NAME}?[가-힣A-Za-z0-9&])\s?(?:{_CORP_MARK}|{_CORP_WORD})"
            ),
            # 상호: 가나다렌트카 (항목 이름 뒤에 쌍점이 있을 때만)
            re.compile(rf"{_CORP_CUE}\s*[:：]\s*({_CORP_NAME})"),
            # Ganada Rent Co., Ltd. / Ganada Inc.
            re.compile(
                r"(?-i:(?<![A-Za-z0-9])((?:[A-Z][A-Za-z0-9&.\-]*\s){0,4}[A-Z][A-Za-z0-9&\-]*,?\s?"
                r"(?:Co\.,?\s?Ltd\.?|Co\.|Inc\.?|Corp\.?|Corporation|LLC|Ltd\.?)))(?![A-Za-z])"
            ),
        ]
        super().__init__(supported_entities=[KR_CORP], name="CorpRecognizer", supported_language=LANG)

    def load(self) -> None:
        return None

    def analyze(self, text, entities, nlp_artifacts=None):
        if KR_CORP not in entities:
            return []
        results = []
        # "가나다렌트카(주) 견적"에서 (주)를 다음 낱말의 앞 표시로 다시 읽지 않도록, 뒤 표시로 쓰인 자리를 기억한다
        suffix_marks = [
            m.span() for m in self._patterns[1].finditer(text)
            if _CORP_TAIL.sub("", m.group(1)) not in _NOT_CORPS
        ]
        for i, rx in enumerate(self._patterns):
            for m in rx.finditer(text):
                if i == 0 and any(s <= m.start() < e for s, e in suffix_marks):
                    continue
                start, end = (m.start(), m.end()) if i in (0, 1) else m.span(1)
                core_start, core_end = m.span(1)
                core = text[core_start:core_end]
                trimmed = _CORP_TAIL.sub("", core) if i != 3 else core
                if len(trimmed) >= 2:
                    cut = len(core) - len(trimmed)
                    if core_end == end:
                        end -= cut
                    core = trimmed
                if len(core) < 2 or core in _NOT_CORPS:
                    continue
                results.append(RecognizerResult(KR_CORP, start, end, 0.7))
        return results


# ── 항목 이름 옆 값 ───────────────────────────────────────────────────
# 개인정보 보호법 제2조(개인정보), 제23조·시행령 제18조(민감정보), 제24조·시행령 제19조(고유식별정보)를
# 기준으로, 값 모양만으로는 가려내기 어려운 정보를 "항목 이름 + 값" 형태로 찾는다.
# (예: 생년월일 1990.01.01, 여권번호 m12345678, 진단명: 당뇨병). 찾는 것은 값 부분뿐이다.
_DATE = (
    r"(?:(?:19|20)\d{2}\s?[.\-/년]\s?(?:0?[1-9]|1[0-2])\s?[.\-/월]\s?(?:0?[1-9]|[12]\d|3[01])(?:[ \t]?일)?"
    r"|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"|\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))"
)
_SEP_CUE = r"(?:\s*[:：=]\s*|\s+)"
_REGION = r"(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주)"
# 민감정보 항목: 쌍점이 있으면 구분자(, ; 줄바꿈 |)까지, 없으면 다음 낱말 하나
_SENSITIVE_CUE = (
    r"(?:진단명|진단|병명|상병명?|질병명?|질환명?|병력|장애(?:등급|유형|정도|종류)|복용약|처방(?:약|내역)?|"
    r"종교|정당|가입정당|노조|노동조합|정치(?:적)?\s?성향|사상|신념|전과|범죄경력|혈액형|인종|민족|"
    r"유전(?:자|정보)|성적\s?지향|성생활)"
)
_NOT_VALUES = frozenset(
    """없음 해당없음 무 미상 확인 여부 정보 관련 내역 기록 사항 등급 유형 및 또는 등 - 결과 필요 발생 보고 절차 정책
    안내 방법 기준 내용 현황 대상 변경 입력 조회 작성 관리 체계 형식 코드 목록""".split()
)

_CUE_SPECS = [
    # (유형, 항목 이름, 값, 쌍점 필수)
    (KR_PASSPORT, r"여권(?:번호)?", r"[A-Za-z]\d{8}|[A-Za-z]\d{3}[A-Za-z]\d{4}", False),
    (KR_DRIVER_LICENSE, r"(?:운전)?면허(?:증)?(?:번호)?",
     rf"{_REGION}\s?-?\s?\d{{2}}\s?-?\s?\d{{6}}\s?-?\s?\d{{2}}", False),
    (KR_VIN, r"(?:차대(?:\s?번호)?|VIN(?:\s?번호)?)", _LABELED_VIN, False),
    (KR_BIRTH, r"(?:생년월일|생일|출생(?:일|년월일)?|DOB|Date\s?of\s?Birth|주민(?:등록)?번호\s?앞(?:자리|6자리)?)", _DATE, False),
    (KR_HEALTH_INS, r"(?:건강)?보험증?\s?번호|건보\s?번호|의료보험\s?번호", r"\d[\d\-]{9,12}\d", False),
    (IP_ADDRESS, r"(?:IP(?:\s?주소)?|아이피|접속\s?IP|접속지)",
     r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}", False),
    (DEVICE_ID, r"(?:MAC(?:\s?주소)?|맥\s?주소|IMEI|기기\s?번호|단말기?\s?번호)",
     r"(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}|\d{15}", False),
    (EMP_ID, r"(?:사번|사원\s?번호|직원\s?번호)", r"(?=[A-Za-z0-9\-]*\d)[A-Za-z0-9][A-Za-z0-9\-]{2,14}", False),
    (STUDENT_ID, r"학번", r"\d{6,10}", False),
    (KR_ADDRESS, r"우편\s?번호", r"\d{5}(?!\d)|\d{3}-\d{3}", False),
    # 시·군·구 없이 쓴 주소: 항목 이름(주소·거주지 …) 뒤의 도로명·번지 + 상세주소
    (KR_ADDRESS, r"(?:주소|자택|거주지|소재지|배송지|실거주지|주소지)",
     r"[가-힣0-9]{1,12}(?:로|길)\s?\d{1,4}(?:-\d{1,4})?(?:번길\s?\d{1,4})?"
     r"(?:(?:,\s*|\s+)(?:[가-힣A-Za-z0-9]{1,12}\s?)?(?:\d{1,4}동\s?)?\d{1,4}호|(?:,\s*|\s+)(?:지하\s?)?\d{1,3}층)?", False),
    # 쌍점이 있으면 항목 이름이 분명하다: 구분자까지 값으로 본다
    (KR_SENSITIVE, _SENSITIVE_CUE, r"[^,;\n|\t]{1,40}", True),
    # 쌍점 없이 띄어 쓴 경우는 값 모양이 뚜렷하거나 항목 이름이 분명한 것만 (진단 결과·장애 발생 같은 일반 문장 제외)
    (KR_SENSITIVE, r"혈액형", r"(?:RH\s?[+-]\s?)?(?:AB|A|B|O)형?(?:\s?RH\s?[+-])?", False),
    (KR_SENSITIVE, r"전과", r"\d+\s?(?:범|회|건)", False),
    (KR_SENSITIVE, r"장애(?:등급|정도)", r"\d\s?급|중증|경증", False),
    (KR_SENSITIVE, r"(?:진단명|병명|상병명|질병명|질환명|장애유형|복용약)", r"[가-힣A-Za-z0-9+\-]{1,15}", False),
]


class CueValueRecognizer(EntityRecognizer):
    """항목 이름 바로 뒤의 값(생년월일·여권번호·민감정보 등)을 찾는다."""

    def __init__(self):
        self._rules = []
        for entity, cue, value, colon in _CUE_SPECS:
            sep = r"\s*[:：=]\s*" if colon else _SEP_CUE
            rx = re.compile(rf"(?<![가-힣A-Za-z])(?:{cue}){sep}({value})(?![0-9A-Za-z])", re.IGNORECASE)
            self._rules.append((entity, rx))
        super().__init__(
            supported_entities=sorted({e for e, _ in self._rules}), name="CueValueRecognizer", supported_language=LANG
        )

    def load(self) -> None:
        return None

    def analyze(self, text, entities, nlp_artifacts=None):
        results = []
        for entity, rx in self._rules:
            if entity not in entities:
                continue
            for m in rx.finditer(text):
                value = (m.group(1) or "").rstrip(" .")
                first = re.split(r"[\s을를이가은는의도]", value.strip(), maxsplit=1)[0] if value.strip() else ""
                if not value.strip() or value.strip() in _NOT_VALUES or first in _NOT_VALUES:
                    continue
                if entity == KR_SENSITIVE and _JOSA_ONLY.fullmatch(value.strip()):
                    continue
                results.append(RecognizerResult(entity, m.start(1), m.start(1) + len(value), 0.65))
        return results


_JOSA_ONLY = re.compile(rf"{_JOSA}|(?:이|가|은|는|을|를)\s.*")
