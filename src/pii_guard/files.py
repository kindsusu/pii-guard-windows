"""파일 단위 변환·복원 (xlsx, csv, 텍스트)."""

from __future__ import annotations

import codecs
import csv
import io
from collections import Counter
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any

import regex as re
from presidio_analyzer import AnalyzerEngine

from pii_guard import streaming
from pii_guard.detector import detect, normalize_for_detection
from pii_guard.documents import DOC_SUFFIXES
from pii_guard.masking import (
    MaskStats,
    RestoreStats,
    mask_text,
    merge_spans,
    restore_text,
    single_token_entry,
    text_chunks,
)
from pii_guard.recognizers import CONFIDENTIAL, CONFIDENTIAL_LABEL, SECRET, SECRET_LABEL, ConfidentialTermRecognizer
from pii_guard.tokens import SECRET_REDACTION, TOKEN_RE, TokenMap

TEXT_SUFFIXES = {".txt", ".md", ".log", ".json", ".yaml", ".yml", ".xml", ".html", ".htm", ".sql"}
TABLE_SUFFIXES = {".csv", ".tsv"}
EXCEL_SUFFIXES = {".xlsx"}
RESTORABLE = TEXT_SUFFIXES | TABLE_SUFFIXES | EXCEL_SUFFIXES
# 한글·워드·PDF 등은 kordoc으로 글을 읽어 가명본을 Markdown으로 만든다 (documents.py)
SUPPORTED = RESTORABLE | DOC_SUFFIXES


def masked_name(src: Path, stem: str | None = None) -> str:
    """가명본 파일 이름. 한글·워드·PDF는 Markdown으로 만든다."""
    stem = stem if stem is not None else src.stem
    if src.suffix.lower() in DOC_SUFFIXES:  # 같은 이름의 hwp·hwpx·pdf가 서로 덮어쓰지 않게 원래 형식을 남긴다
        return f"{stem}{src.suffix.lower()}.masked.md"
    return f"{stem}.masked{src.suffix}"

FORMULA = object()  # 수식 칸 표시. 건드리지 않는다.

# 머리글 → 그 열 전체에 적용할 유형
_HEADER_RULES = [
    (SECRET_LABEL, SECRET),
    (CONFIDENTIAL_LABEL, CONFIDENTIAL),
    (r"(성명|이름|성함|사원명|직원명|고객|고객명|고객성명|계약자명?|예금주명?|담당자명?|임차인명?|운전자명?|대표자명?|대표|"
     r"수령인|수취인|신청자명?|신청인|작성자|명의자|입금자명?|대상자명?|대상|피보험자명?|보험계약자명?|보호자명?|보증인명?|"
     r"수신자|발신자|참석자|탑승자|동승자|예약자명?|대여자|차주|소유자명?|채무자명?|피해자명?|가해자명?|상대방|"
     r"주운전자|추가운전자|제2운전자|성명\(한글\)|성명\(영문\)|영문성명|영문이름)", "PERSON"),
    (r"(법인명?|상호명?|회사명?|업체명?|거래처명?|고객사명?|협력사명?|임차법인|계약법인|소속회사|소속법인|기관명|단체명)", "KR_CORP"),
    (r"(주민(등록)?번호|주민번호)", "KR_RRN"),
    (r"외국인(등록)?번호", "KR_FRN"),
    (r"(연락처|전화(번호)?|휴대폰(번호)?|핸드폰(번호)?|휴대전화(번호)?|H\.?P\.?|모바일|TEL|비상연락처|긴급연락처|자택전화|회사전화|팩스(번호)?|FAX)", "KR_PHONE"),
    (r"(이메일(주소)?|메일(주소)?|E-?MAIL)", "EMAIL_ADDRESS"),
    (r"(계좌(번호)?|환불계좌|급여계좌)", "KR_ACCOUNT"),
    (r"(주소|자택주소|거주지|상세주소|도로명주소|지번주소)", "KR_ADDRESS"),
    (r"(차량(?:등록)?번호|자동차등록번호|차번|번호판)", "KR_CAR_PLATE"),
    (r"(차대번호|차대|VIN|VIN번호)", "KR_VIN"),
    (r"(운전)?면허(증)?(번호)?", "KR_DRIVER_LICENSE"),
    (r"카드번호", "CREDIT_CARD"),
    (r"(사번|사원번호|직원번호)", "EMP_ID"),
    (r"여권번호", "KR_PASSPORT"),
    (r"사업자(등록)?번호", "KR_BRN"),
    # 개인정보 보호법 제2조: 다른 정보와 결합해 개인을 알아볼 수 있는 정보
    (r"(생년월일|생일|출생일|출생년월일|DOB|주민번호앞자리)", "KR_BIRTH"),
    (r"(건강보험(증)?번호|보험증번호|건보번호|의료보험번호)", "KR_HEALTH_INS"),
    (r"(IP|IP주소|아이피|접속IP|접속지IP)", "IP_ADDRESS"),
    (r"(MAC|MAC주소|맥주소|IMEI|기기번호|단말기번호)", "DEVICE_ID"),
    (r"학번", "STUDENT_ID"),
    (r"(우편번호|배송지|자택|주소지|실거주지|소재지)", "KR_ADDRESS"),
    # 제23조·시행령 제18조: 민감정보
    (r"(진단명|병명|상병명?|질병명?|질환명?|병력|진료내역|치료내역|장애등급|장애유형|장애정도|복용약|처방약|처방내역|"
     r"건강상태|종교|정당|가입정당|노조|노동조합|노조가입여부|정치성향|사상|신념|전과|범죄경력|혈액형|인종|민족|"
     r"유전정보|유전자검사결과|성적지향|생체정보|지문|홍채|얼굴사진)", "KR_SENSITIVE"),
]
# "연락처(HP)"처럼 같은 뜻의 낱말이 겹친 머리글도 받도록 반복을 허용한다
_HEADER_RULES = [(re.compile(rf"^(?:{rx})+$", re.IGNORECASE), entity) for rx, entity in _HEADER_RULES]
_NUMBER_ENTITIES = {
    "KR_RRN", "KR_FRN", "KR_PHONE", "KR_ACCOUNT", "KR_CAR_PLATE", "KR_VIN", "KR_DRIVER_LICENSE",
    "CREDIT_CARD", "KR_PASSPORT", "KR_BRN", "KR_HEALTH_INS",
}
# 숫자가 띄엄띄엄 섞인 차대번호와 VIN 라벨이 붙은 값도 검사한다.
_PROTECTION_HINT = re.compile(
    r"[:=：＝]|(?i:\bbearer\b)|\b(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-|AKIA|ASIA|eyJ)|[\u00ad\u200b-\u200d\u2060\ufeff\uff01-\uff5e]"
)
_MAYBE_PII = re.compile(r"[가-힣]|\d{2,}|@|[A-HJ-NPR-Z0-9]{17}|(?i:\bVIN\b)")
_LONG_NUMBER = re.compile(r"(?<![\w\[])\d[\d\- ]{8,}\d(?![\w\]])")


def header_entity(value: Any) -> str | None:
    """머리글 칸이면 그 열의 유형."""
    if not isinstance(value, str):
        return None
    text = re.sub(r"[\s()\[\]:：*]", "", normalize_for_detection(value)[0])
    text = re.sub(r"(?<=[가-힣A-Za-z])\d{1,2}$", "", text)  # 연락처1·연락처2 같은 번호 붙은 머리글
    if not 1 < len(text) <= 80:
        return None
    for rx, entity in _HEADER_RULES:
        if (len(text) <= 12 or entity in (SECRET, CONFIDENTIAL)) and rx.match(text):
            return entity
    return None


def _is_column_header(rows: list[list[Any]], idx: int) -> bool:
    """이 줄이 가로 머리글인지: 항목 이름 칸 바로 아래(다음 값 있는 줄)에 항목 이름이 아닌 값이 있으면 머리글이다.

    "운전자 | 김하늘 / 연락처 | 010-…"처럼 항목 이름이 세로로 늘어선 서식 표는 아래 칸도 항목 이름이라 머리글이 아니다.
    """
    labels = [c for c, v in enumerate(rows[idx]) if header_entity(v)]
    if not labels:
        return False
    for below in rows[idx + 1 :]:
        if any(v not in (None, "") for v in below):
            return any(c < len(below) and below[c] not in (None, "") and not header_entity(below[c]) for c in labels)
    return False


def find_header(rows: list[list[Any]], max_scan: int = 20) -> tuple[int | None, dict[int, str]]:
    """앞쪽 줄에서 가로 머리글 줄을 찾는다. 머리글로 읽히는 줄 중 항목 이름 칸이 가장 많은 줄."""
    best_idx, best_map = None, {}
    for idx, row in enumerate(rows[:max_scan]):
        if not _is_column_header(rows, idx):
            continue
        colmap = {c: e for c, v in enumerate(row) if (e := header_entity(v))}
        if len(colmap) > len(best_map):
            best_idx, best_map = idx, colmap
    return best_idx, best_map


def _qualifies(entity: str, text: str) -> bool:
    """열 규칙으로 칸 전체를 바꿀 만한 값인지. 빈칸·"-"·"없음" 같은 값은 건너뛴다."""
    if entity in (SECRET, CONFIDENTIAL):
        return bool(text)
    if entity in _NUMBER_ENTITIES:
        return sum(ch.isdigit() for ch in text) >= 4
    if entity == "EMAIL_ADDRESS":
        return "@" in text
    if entity == "KR_ADDRESS":
        return len(text) >= 5
    if entity == "EMP_ID":
        return any(ch.isdigit() for ch in text)
    if entity == "KR_BIRTH":
        return sum(ch.isdigit() for ch in text) >= 4
    if entity in ("IP_ADDRESS", "DEVICE_ID", "STUDENT_ID"):
        return any(ch.isdigit() for ch in text)
    if entity == "KR_SENSITIVE":  # "없음"·"해당없음"도 그 자체로 건강·전과 등의 정보라 가린다
        return text not in {"", "-"}
    if entity in ("PERSON", "KR_CORP"):
        return len(text) >= 2 and text not in {"없음", "해당없음", "미정", "공석", "개인", "-"}
    return len(text) >= 2


def _row_labels(row: list[Any]) -> dict[int, str]:
    """행 방향 항목: 항목 이름 칸(성명·연락처 …) 오른쪽의 값 칸들은 다음 항목 이름 칸 전까지 그 항목으로 본다.

    "성명 | 홍길동 | 김민지 | 이수진"(행 머리글 표)과 "운전자 | 김하늘 | 연락처 | 010-…"(서식 표)를 함께 처리한다.
    """
    out: dict[int, str] = {}
    current: str | None = None
    for c, v in enumerate(row):
        label = header_entity(v)
        if label:
            current = label
            continue
        if current and v not in (None, ""):
            out[c] = current
    return out


@dataclass
class FileReport:
    source_kind: str
    stats: MaskStats = field(default_factory=MaskStats)
    formulas: int = 0
    leftovers: list[str] = field(default_factory=list)  # 남은 긴 숫자의 위치
    notes: list[str] = field(default_factory=list)


class _Masker:
    """칸 값 변환기. 같은 값은 한 번만 분석한다."""

    def __init__(self, analyzer: AnalyzerEngine, tokens: TokenMap, report: FileReport, *, cache: bool = True):
        self.analyzer, self.tokens, self.report = analyzer, tokens, report
        self._use_cache = cache
        self._cache: dict[str, tuple[str, MaskStats]] = {}
        self._term_rule = next(
            (r for r in analyzer.registry.recognizers if isinstance(r, ConfidentialTermRecognizer)), None
        ) if analyzer is not None else None

    def text(self, value: str, where: str) -> str:
        if not (_MAYBE_PII.search(value) or _PROTECTION_HINT.search(value)
                or (self._term_rule and self._term_rule.matches(normalize_for_detection(value)[0]))):
            return value
        hit = self._cache.get(value)
        if hit is None:
            hit = mask_text(self.analyzer, value, self.tokens, where=where)
            if self._use_cache:
                self._cache[value] = hit
        masked, stats = hit
        self.report.stats.add(stats)
        if _LONG_NUMBER.search(masked):
            self.report.leftovers.append(where)
        return masked

    def whole(self, entity: str, value: str, *, numeric: bool = False) -> str:
        from pii_guard.tokens import PREFIX

        self.report.stats.replaced[PREFIX.get(entity, "정보")] += 1
        return self.tokens.token_for(entity, value, numeric=numeric)

    def rows(self, rows: list[list[Any]], sheet: str = "") -> list[list[Any]]:
        header_idx, colmap = find_header(rows)
        header_row = rows[header_idx] if header_idx is not None else None
        out = []
        for r, row in enumerate(rows):
            # 항목 이름 칸 오른쪽 칸은 그 항목의 값으로 본다 (서식 표·행 머리글 표).
            # 가로 머리글 줄에는 쓰지 않고, 가로 표 안에서는 바로 옆 칸만 본다(구분 칸의 "고객" 같은 값이 줄 전체를 가리지 않게)
            if row == header_row or _is_column_header(rows, r):
                beside = {}
            elif header_idx is not None and r > header_idx:
                beside = {c + 1: e for c, v in enumerate(row[:-1]) if (e := header_entity(v)) and not header_entity(row[c + 1])}
            else:
                beside = _row_labels(row)
            new_row = []
            for c, value in enumerate(row):
                where = f"{sheet + ' ' if sheet else ''}{r + 1}행 {c + 1}열"
                entity = colmap.get(c) if header_idx is not None and r > header_idx else None
                side_entity = beside.get(c)
                selected = SECRET if side_entity == SECRET else entity or side_entity
                new_row.append(self._cell(value, selected, where))
            out.append(new_row)
        return out

    def _cell(self, value: Any, entity: str | None, where: str) -> Any:  # noqa: C901
        if entity in (SECRET, CONFIDENTIAL) and value is FORMULA:
            # 비밀로 지정한 수식은 참조에서 어떤 값을 읽는지 확인할 수 없으므로 제거한다.
            return self.whole(SECRET, "")
        if entity in (SECRET, CONFIDENTIAL) and isinstance(value, bool):
            return self.whole(entity, str(value))
        if value is FORMULA or value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            text = str(int(value)) if float(value).is_integer() else str(value)
            if entity and _qualifies(entity, text):
                return self.whole(entity, text, numeric=True)
            if len(text) >= 9:  # 표시 없는 열의 긴 숫자: 통째로 개인정보로 읽힐 때만 바꾼다
                spans = merge_spans(detect(self.analyzer, text))
                if len(spans) == 1 and (spans[0].start, spans[0].end) == (0, len(text)):
                    return self.whole(spans[0].entity, text, numeric=True)
            return value
        if not isinstance(value, str):
            if entity in (SECRET, CONFIDENTIAL):
                return self.whole(entity, str(value))
            if entity == "KR_BIRTH" and hasattr(value, "strftime"):  # 엑셀 날짜 칸의 생년월일
                return self.whole(entity, value.strftime("%Y-%m-%d"))
            return value  # 그 밖의 날짜 등
        # 이미 가린 칸은 다른 매핑표에서 만든 토큰도 그대로 유지한다.
        if TOKEN_RE.fullmatch(value.strip()) or value.strip() == SECRET_REDACTION:
            return value
        if entity and _qualifies(entity, value.strip()):
            if (entity != SECRET and _PROTECTION_HINT.search(value)
                    and any(span.entity == SECRET for span in detect(self.analyzer, value))):
                entity = SECRET
            return self.whole(entity, value)
        return self.text(value, where)


# ── 인코딩 ────────────────────────────────────────────────────────────
def read_text(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw.startswith(codecs.BOM_UTF8):
        return raw[3:].decode("utf-8"), "utf-8-sig"
    if raw.startswith(codecs.BOM_UTF16_BE):
        return raw[len(codecs.BOM_UTF16_BE):].decode("utf-16-be"), "utf-16-be"
    if raw.startswith(codecs.BOM_UTF16_LE):  # 메모장·PowerShell의 UTF-16
        return raw.decode("utf-16"), "utf-16"
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    raise ValueError(f"글자 인코딩을 알 수 없는 파일: {path.name}")


def write_text(path: Path, text: str, encoding: str) -> None:
    with open(path, "w", encoding=encoding, newline="") as fh:
        if encoding == "utf-16-be":
            fh.write("\ufeff")
        fh.write(text)


def _csv_delimiter(text: str, suffix: str) -> str:
    if suffix == ".tsv":
        return "\t"
    if suffix == ".txt":  # 텍스트 명부에는 기존 구분자 규칙을 유지한다.
        head = text.split("\n", 10)[:10]
        tabs, commas = sum(line.count("\t") for line in head), sum(line.count(",") for line in head)
        return "\t" if tabs > commas else ","
    if "\t" not in text:
        return ","

    def evidence(delimiter: str) -> tuple[int, int, int]:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
        sample = []
        try:
            for row in islice(reader, 10):
                if len(row) > 1:
                    sample.append(row)
        except csv.Error:
            pass  # 이미 읽은 행만 구분자 판단에 사용하고 전체 검사는 선택한 형식으로 한다.
        widths = Counter(map(len, sample))
        labeled = max((sum(header_entity(cell) is not None for cell in row) for row in sample), default=0)
        return labeled, max(widths.values(), default=0), len(sample)

    # .csv 확장자로 저장한 탭 표도 지원하되 인용된 칸 안의 탭은 후보 행 수에 넣지 않는다.
    return "\t" if evidence("\t") > evidence(",") else ","


def _csv_records(text: str, delimiter: str, *, strict: bool = True) -> tuple[list[list[str]], list[str]]:
    stream = io.StringIO(text, newline="")
    reader = csv.reader(stream, delimiter=delimiter, strict=strict)
    rows, endings = [], []
    try:
        for row in reader:
            stop = stream.tell()
            ending = ""
            if text[stop - 2:stop] == "\r\n":
                ending = "\r\n"
            elif text[stop - 1] in "\r\n":
                ending = text[stop - 1]
            rows.append(row)
            endings.append(ending)
    except csv.Error:
        raise ValueError("표의 인용부호 또는 셀 길이를 확인하세요. 표를 변환하지 않았습니다.") from None
    return rows, endings


def _csv_rows(text: str, suffix: str) -> tuple[list[list[str]], str, list[str]]:
    delimiter = _csv_delimiter(text, suffix)
    rows, endings = _csv_records(text, delimiter, strict=suffix != ".txt")
    return rows, delimiter, endings


def _csv_text(
    original: list[list[str]], rows: list[list[str]], delimiter: str, endings: list[str], *, suffix: str,
) -> str:
    if len(rows) != len(original) or any(len(before) != len(after) for before, after in zip(original, rows)):
        raise ValueError("변환 중 표의 행과 열 구조가 바뀌었습니다. 표를 저장하지 않았습니다.")

    # writer는 줄바꿈 문자에 포함된 기호만 인용하므로 CR과 LF가 모두 있는 규칙으로 쓴다.
    # 기록별 줄바꿈은 작성 후 바꿔 셀 내부 줄바꿈은 그대로 둔다.
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, delimiter=delimiter, lineterminator="\r\n")
    parts = []
    for row, ending in zip(rows, endings, strict=True):
        writer.writerow(row)
        parts.append(buffer.getvalue()[:-2] + ending)
        buffer.seek(0)
        buffer.truncate()
    text = "".join(parts)
    parsed, parsed_delimiter, parsed_endings = _csv_rows(text, suffix)
    if parsed_delimiter != delimiter or parsed != rows or parsed_endings != endings:
        raise ValueError("변환 후 표의 행과 열 또는 셀 값이 달라졌습니다. 표를 저장하지 않았습니다.")
    return text


def has_labeled_table(text: str, suffix: str, max_rows: int = 30) -> bool:
    """표(csv·tsv·Markdown 표)에 성명·연락처·법인명 같은 항목 이름 칸이 있는지.

    있으면 개별 값이 개인정보로 읽히지 않아도(명부 밖 이름 등) 그 열·행을 통째로 가려야 하므로 가명본을 만든다.
    """
    suffix = suffix.lower()
    if suffix in TABLE_SUFFIXES:
        rows = _csv_rows(text, suffix)[0][:max_rows]
    elif suffix == ".md":
        rows = [_MD_PIPE.split(line.strip().strip("|")) for line in text.splitlines() if line.lstrip().startswith("|")][:max_rows]
    else:
        return False
    return any(header_entity(v) for row in rows for v in row)


def checked_pasted_table(before: str, after: str) -> str:
    """재검사에서 탭·줄바꿈을 가명에 포함해 서로 다른 열이나 행이 합쳐지지 않게 한다."""
    if before != after:
        rows, delimiter, endings = _csv_rows(before, ".tsv")
        output, sep, final_endings = _csv_rows(after, ".tsv")
        if (delimiter != sep or endings != final_endings
                or [len(row) for row in rows] != [len(row) for row in output]):
            raise ValueError("추가 검사 중 표의 행과 열이 달라졌습니다. 파일로 확인하세요.")
    return after


def mask_pasted_table(analyzer: AnalyzerEngine, text: str, tokens: TokenMap) -> tuple[str, Counter] | None:
    """엑셀에서 복사한 것처럼 탭으로 나뉜 표 글이면 열·행 규칙으로 가린다. 표가 아니면 None."""
    if text.count("\t") < 2 or sum("\t" in line for line in text.splitlines()) < 2:
        return None
    try:
        rows, delimiter, endings = _csv_rows(text, ".tsv")
    except ValueError:
        # 일반 문장 속 탭·따옴표는 유지하고, 표 항목이 있는 입력만 구조 오류로 중단한다.
        sample = csv.reader(io.StringIO(text, newline=""), delimiter="\t")
        try:
            labeled = any(header_entity(cell) for row in islice(sample, 30) for cell in row)
        except csv.Error:
            labeled = True
        if labeled:
            raise
        return None
    if not any(len(row) > 1 for row in rows) or not any(header_entity(cell) for row in rows[:30] for cell in row):
        return None
    report = FileReport("붙여넣은 표")
    masked_rows = _Masker(analyzer, tokens, report).rows(rows)
    return _csv_text(rows, masked_rows, delimiter, endings, suffix=".tsv"), report.stats.replaced


# ── 변환 ──────────────────────────────────────────────────────────────
def mask_file(src: Path, dst: Path, analyzer: AnalyzerEngine, tokens: TokenMap) -> FileReport:
    suffix = src.suffix.lower()
    if suffix not in SUPPORTED:
        raise ValueError(f"지원하지 않는 형식: {suffix or '(확장자 없음)'}")
    if suffix in EXCEL_SUFFIXES:
        return _mask_xlsx(src, dst, analyzer, tokens)
    if suffix in DOC_SUFFIXES:
        return _mask_document(src, dst, analyzer, tokens)
    if streaming.supported(src):
        return _mask_large_text(src, dst, analyzer, tokens)
    text, encoding = read_text(src)
    if suffix in TABLE_SUFFIXES:
        report = FileReport("표(csv)")
        rows, delimiter, endings = _csv_rows(text, suffix)
        masked = _csv_text(rows, _Masker(analyzer, tokens, report).rows(rows), delimiter, endings, suffix=suffix)
    elif suffix == ".md":
        report = FileReport("Markdown")
        masked = mask_markdown(text, _Masker(analyzer, tokens, report))
    else:
        report = FileReport("텍스트")
        masker = _Masker(analyzer, tokens, report)
        masked = "".join(masker.text(chunk, f"{n}행~") for n, chunk in text_chunks(text))
    write_text(dst, masked, encoding)
    return report


def _mask_large_text(src: Path, dst: Path, analyzer: AnalyzerEngine, tokens: TokenMap) -> FileReport:
    report = FileReport("대용량 텍스트")
    masker = _Masker(analyzer, tokens, report, cache=False)
    limits = [(report.stats.review, 50), (report.leftovers, 30)]
    omitted = [0, 0]

    def transform(chunk: str, where: str) -> str:
        masked = masker.text(chunk, where)
        for index, (items, limit) in enumerate(limits):
            if len(items) > limit:
                omitted[index] += len(items) - limit
                del items[limit:]
        return masked

    streaming.mask_stream(src, dst, transform)
    for label, count in zip(("검토 항목", "긴 숫자 위치"), omitted):
        if count:
            report.notes.append(f"{label} {count}건은 리포트 분량을 줄이기 위해 생략함")
    return report


def _mask_document(
    src: Path, dst: Path, analyzer: AnalyzerEngine, tokens: TokenMap, text: str | None = None
) -> FileReport:
    """한글·워드·PDF: kordoc으로 글과 표를 읽어 가명본 Markdown을 만든다. text를 주면 그 글을 쓴다."""
    from pii_guard.documents import to_markdown

    kind = {".hwp": "한글(hwp)", ".hwpx": "한글(hwpx)", ".docx": "워드(docx)", ".pdf": "PDF"}.get(
        src.suffix.lower(), src.suffix.lstrip(".")
    )
    report = FileReport(f"{kind} → Markdown")
    if text is None:
        text = to_markdown(src)
    if not text.strip():
        report.notes.append("글자를 읽지 못함. 스캔본·그림으로 된 문서일 수 있음")
    write_text(dst, mask_markdown(text, _Masker(analyzer, tokens, report)), "utf-8")
    report.notes.append("서식·그림은 빼고 글과 표만 Markdown으로 옮김. 그림 속 글자는 처리하지 않음")
    report.notes.append("복원 결과를 한글로 받으려면: pii-guard restore 결과.md --hwpx")
    return report


# ── Markdown 표 ───────────────────────────────────────────────────────
_MD_SEPARATOR = re.compile(r"^\s*:?-+:?\s*$")
_MD_PIPE = re.compile(r"(?<!\\)\|")  # \| 는 칸 안의 글자


def mask_markdown(text: str, masker: _Masker) -> str:
    """Markdown을 가명 처리한다. 표(| 로 시작하는 줄)는 칸 단위로 열 규칙·항목 규칙을 쓴다."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        is_table = lines[i].lstrip().startswith("|")
        j = i
        while j < len(lines) and lines[j].lstrip().startswith("|") == is_table:
            j += 1
        if is_table:
            out.append(_mask_md_table(lines[i:j], masker, i + 1))
        else:
            block = "".join(lines[i:j])
            out += [masker.text(chunk, f"{i + n}행~") for n, chunk in text_chunks(block)]
        i = j
    return "".join(out)


def _mask_md_table(lines: list[str], masker: _Masker, first_line: int) -> str:
    parsed = []  # (앞부분, 칸 원문 목록, 끝 | 여부, 줄바꿈)
    rows: list[list[Any]] = []
    for line in lines:
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        lead, rest = _MD_PIPE.split(body, 1)
        closed = rest.rstrip().endswith("|")
        inner = rest.rstrip()[:-1] if closed else rest
        cells = _MD_PIPE.split(inner)
        parsed.append((lead, cells, closed, rest[len(rest.rstrip()):] if closed else "", ending))
        stripped = [c.strip() for c in cells]
        rows.append([None] * len(cells) if all(_MD_SEPARATOR.match(c) for c in stripped) else stripped)
    masked_rows = masker.rows(rows, sheet=f"표({first_line}행)")
    out = []
    for (lead, cells, closed, tail, ending), old, new in zip(parsed, rows, masked_rows):
        new_cells = [
            raw.replace(o, str(n), 1) if o and n is not None and n != o else raw
            for raw, o, n in zip(cells, old, new)
        ]
        out.append(lead + "|" + "|".join(new_cells) + ("|" + tail if closed else "") + ending)
    return "".join(out)


def workbook_markdown(path: Path) -> str:
    """엑셀을 시트별 Markdown 표로 옮긴다. Claude Code가 엑셀을 글로 읽게 할 때 쓴다(수식은 값 대신 식)."""
    import openpyxl

    wb = openpyxl.load_workbook(path, read_only=True)
    parts = []
    for ws in wb.worksheets:
        rows = [["" if v is None else str(v).replace("|", "\\|").replace("\n", " ") for v in row]
                for row in ws.iter_rows(values_only=True)]
        rows = [r for r in rows if any(r)]
        parts.append(f"## 시트: {ws.title}\n")
        if not rows:
            parts.append("(빈 시트)\n")
            continue
        width = max(len(r) for r in rows)
        rows = [r + [""] * (width - len(r)) for r in rows]
        parts.append("| " + " | ".join(rows[0]) + " |\n")
        parts.append("|" + " --- |" * width + "\n")
        parts += ["| " + " | ".join(r) + " |\n" for r in rows[1:]]
        parts.append("\n")
    wb.close()
    return "".join(parts)


def _mask_header_footer(ws, masker: "_Masker") -> None:
    """인쇄용 머리글·바닥글의 글자를 가린다."""
    hf = getattr(ws, "HeaderFooter", None)
    if hf is None:
        return
    for part in ("oddHeader", "oddFooter", "evenHeader", "evenFooter", "firstHeader", "firstFooter"):
        block = getattr(hf, part, None)
        for side in ("left", "center", "right"):
            item = getattr(block, side, None) if block is not None else None
            if item is not None and getattr(item, "text", None):
                item.text = masker.text(item.text, f"{ws.title} 머리글·바닥글")


def _mask_xlsx(src: Path, dst: Path, analyzer: AnalyzerEngine, tokens: TokenMap) -> FileReport:
    import openpyxl

    report = FileReport("엑셀(xlsx)")
    masker = _Masker(analyzer, tokens, report)
    wb = openpyxl.load_workbook(src)
    for ws in wb.worksheets:
        cells = [list(row) for row in ws.iter_rows()]
        rows = [[FORMULA if c.data_type == "f" else c.value for c in row] for row in cells]
        report.formulas += sum(v is FORMULA for row in rows for v in row)
        for row_cells, new_row in zip(cells, masker.rows(rows, ws.title)):
            for cell, new in zip(row_cells, new_row):
                if new is not FORMULA and new is not cell.value and new != cell.value:
                    cell.value = new
                if cell.data_type == "f" and isinstance(cell.value, str):
                    # 수식 안의 글자(="홍길동"&B2, HYPERLINK("mailto:…"))도 가린다. 식은 그대로 둔다
                    masked = masker.text(cell.value, f"{ws.title} {cell.coordinate} 수식")
                    if masked != cell.value:
                        cell.value = masked
                if cell.comment is not None:
                    if cell.comment.text:
                        cell.comment.text = masker.text(cell.comment.text, f"{ws.title} {cell.coordinate} 메모")
                    cell.comment.author = ""
                link = cell.hyperlink
                if link is not None and (link.target or link.location or link.display):
                    joined = " ".join(str(x) for x in (link.target, link.location, link.display) if x)
                    if masker.text(joined, f"{ws.title} {cell.coordinate} 링크") != joined:
                        cell.hyperlink = None  # 링크 주소(mailto: 등)에 개인정보가 있으면 링크를 뗀다
                        report.notes.append("개인정보가 든 하이퍼링크를 뗌")
        _mask_header_footer(ws, masker)
        masked_title = masker.text(ws.title, "시트 이름")
        if masked_title != ws.title:
            report.notes.append("시트 이름에 개인정보가 있어 바꿈. 복원 시 시트 이름은 되돌리지 않음")
            # 시트 이름에는 [ ] 등을 쓸 수 없다
            ws.title = re.sub(r"[\[\]:*?/\\]", lambda m: {"[": "(", "]": ")"}.get(m.group(0), "_"), masked_title)[:31]
    props = wb.properties
    props.creator = ""
    props.lastModifiedBy = ""
    for attr in ("title", "subject", "description", "keywords", "category"):
        value = getattr(props, attr, None)
        if isinstance(value, str) and value:
            setattr(props, attr, masker.text(value, f"문서 속성({attr})"))
    report.notes.append("문서 속성의 작성자·수정자·메모 작성자 이름을 지움")
    report.notes.append("그림·도형·차트 안의 글자는 처리하지 않음. 저장 과정에서 일부 그림·차트는 빠질 수 있음")
    wb.save(dst)
    return report


# ── 복원 ──────────────────────────────────────────────────────────────
def restore_file(src: Path, dst: Path, tokens: TokenMap) -> RestoreStats:
    suffix = src.suffix.lower()
    if suffix in DOC_SUFFIXES:
        raise ValueError("한글·워드·PDF는 가명본 Markdown(.md)을 복원하십시오")
    if suffix not in RESTORABLE:
        raise ValueError(f"지원하지 않는 형식: {suffix or '(확장자 없음)'}")
    stats = RestoreStats()
    if suffix in EXCEL_SUFFIXES:
        import openpyxl

        wb = openpyxl.load_workbook(src)
        for ws in wb.worksheets:
            for row in ws.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and cell.data_type == "f":
                        cell.value = restore_text(cell.value, tokens, stats)
                    elif isinstance(cell.value, str):
                        cell.value = _restore_cell(cell.value, tokens, stats)
                    if cell.comment is not None and cell.comment.text:
                        cell.comment.text = restore_text(cell.comment.text, tokens, stats)
        wb.save(dst)
        return stats
    if streaming.supported(src):
        return streaming.restore_stream(src, dst, tokens)
    text, encoding = read_text(src)
    if suffix in TABLE_SUFFIXES:
        rows, delimiter, endings = _csv_rows(text, suffix)
        restored_rows = [[restore_text(v, tokens, stats) for v in row] for row in rows]
        restored = _csv_text(rows, restored_rows, delimiter, endings, suffix=suffix)
    else:
        restored = restore_text(text, tokens, stats)
    write_text(dst, restored, encoding)
    return stats


def _restore_cell(value: str, tokens: TokenMap, stats: RestoreStats) -> Any:
    entry = single_token_entry(value, tokens)
    if entry and entry["n"]:  # 원래 숫자 칸이었으면 숫자로 되돌린다
        stats.restored += 1
        original = entry["v"]
        return int(original) if original.lstrip("-").isdigit() else float(original)
    return restore_text(value, tokens, stats)


# ── 명부 읽기 ─────────────────────────────────────────────────────────
_HANGUL_NAME = re.compile(r"^[가-힣]{2,5}$")


def read_names(path: Path) -> tuple[list[str], list[str]]:
    """명부 파일에서 이름과 사번을 읽는다. 머리글이 없으면 첫 열을 이름으로 본다."""
    suffix = path.suffix.lower()
    if suffix in EXCEL_SUFFIXES:
        import openpyxl

        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        sheets = [[list(row) for row in ws.iter_rows(values_only=True)] for ws in wb.worksheets]
        wb.close()
    elif suffix in TABLE_SUFFIXES | {".txt"}:
        text, _ = read_text(path)
        sheets = [_csv_rows(text, suffix)[0]]
    else:
        raise ValueError(f"명부로 읽을 수 없는 형식: {suffix}")
    names: list[str] = []
    ids: list[str] = []
    for rows in sheets:
        header_idx, colmap = find_header(rows)
        name_cols = [c for c, e in colmap.items() if e == "PERSON"]
        id_cols = [c for c, e in colmap.items() if e == "EMP_ID"]
        start = 0 if header_idx is None else header_idx + 1
        if not name_cols:
            name_cols, start = [0], 0
        for row in rows[start:]:
            for c in name_cols:
                if c < len(row) and isinstance(row[c], str) and _HANGUL_NAME.match(row[c].strip()):
                    names.append(row[c].strip())
            for c in id_cols:
                if c < len(row) and row[c] not in (None, ""):
                    ids.append(str(row[c]).strip())
    return names, ids
