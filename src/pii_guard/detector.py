"""Presidio 분석기 조립."""

from __future__ import annotations

import re
from dataclasses import dataclass

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider, NoOpNlpEngine
from presidio_analyzer.predefined_recognizers import (
    KrBrnRecognizer,
    KrDriverLicenseRecognizer,
    KrFrnRecognizer,
    KrPassportRecognizer,
    KrRrnRecognizer,
    SpacyRecognizer,
)

from pii_guard.recognizers import (
    LANG,
    CorpRecognizer,
    CueValueRecognizer,
    CueNameRecognizer,
    RosterRecognizer,
    pattern_recognizers,
)
from pii_guard.roster import Roster

DEFAULT_MODEL = "ko_core_news_sm"

# spaCy 한국어 모델의 개체 라벨 → Presidio 유형
# 지명(LC)은 "서울 지점" 같은 일반 표현까지 잡아서 쓰지 않는다. 주소는 패턴으로 찾는다.
_NER_MAPPING = {"PS": "PERSON"}
_NER_IGNORE = ["LC", "OG", "DT", "TI", "QT"]


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    entity: str
    score: float


def build_analyzer(
    roster: Roster | None = None,
    *,
    model: str = DEFAULT_MODEL,
    use_cue_names: bool = True,
    use_ner: bool = False,
) -> AnalyzerEngine:
    """한국어 분석기를 만든다.

    :param roster: 명부 사전(직원·고객 등 보호할 이름). 없으면 이름은 단서·모델로만 찾는다.
    :param use_cue_names: 호칭·역할 단어 옆 이름 인식기를 켠다.
    :param use_ner: spaCy 개체명 인식 결과(PERSON)를 함께 쓴다.
    """
    if use_ner:
        nlp_engine = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": LANG, "model_name": model}],
                "ner_model_configuration": {
                    "model_to_presidio_entity_mapping": _NER_MAPPING,
                    "labels_to_ignore": _NER_IGNORE,
                },
            }
        ).create_engine()
    else:
        # 개체명 모델을 안 쓰면 spaCy 한국어 모델을 읽지 않는다 (훅 응답 속도).
        # 모든 인식기가 정규식·사전이라 결과는 같고, 문맥 단어 가점만 빠진다.
        nlp_engine = NoOpNlpEngine(models=[{"lang_code": LANG, "model_name": "none"}])
        nlp_engine.load()

    registry = RecognizerRegistry(supported_languages=[LANG])
    for recognizer in (
        KrRrnRecognizer(supported_language=LANG),
        KrFrnRecognizer(supported_language=LANG),
        KrDriverLicenseRecognizer(supported_language=LANG),
        KrPassportRecognizer(supported_language=LANG),
        KrBrnRecognizer(supported_language=LANG),
        *pattern_recognizers(),
        CorpRecognizer(),
        CueValueRecognizer(),
    ):
        registry.add_recognizer(recognizer)
    if roster is not None:
        registry.add_recognizer(RosterRecognizer(roster))
    if use_cue_names:
        registry.add_recognizer(CueNameRecognizer())
    if use_ner:
        registry.add_recognizer(
            SpacyRecognizer(supported_language=LANG, supported_entities=["PERSON"])
        )

    return AnalyzerEngine(nlp_engine=nlp_engine, registry=registry, supported_languages=[LANG])


# 탐지 전에 표기를 통일한다. 전각 숫자·기호, 여러 종류의 줄표, 특수 공백,
# 보이지 않는 문자(제로폭)를 일반 문자로 바꾸거나 지운 뒤 찾고, 찾은 위치는 원문 위치로 되돌린다.
_DASHES = "‐‑‒–—―−﹘﹣－"
_SPACES = "              　"
_INVISIBLE = "​‌‍⁠﻿­"


def _normal_char(ch: str) -> str:
    if ch in _INVISIBLE:
        return ""
    if ch in _DASHES:
        return "-"
    if ch in _SPACES:
        return " "
    code = ord(ch)
    if 0xFF01 <= code <= 0xFF5E:  # 전각 ASCII → 반각
        return chr(code - 0xFEE0)
    return ch


def normalize_for_detection(text: str) -> tuple[str, list[int]]:
    """정규화한 본문과, 정규화 본문의 각 글자가 원문 몇 번째 글자인지의 목록을 돌려준다."""
    out: list[str] = []
    origin: list[int] = []
    for i, ch in enumerate(text):
        n = _normal_char(ch)
        if n:
            out.append(n)
            origin.append(i)
    return "".join(out), origin


# UUID와 긴 16진수 값(해시·토큰 ID). 이 안에서 잡힌 숫자열은 개인정보가 아니라 식별자의 일부다.
_ID_LIKE = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|(?=[0-9a-fA-F]*[a-fA-F])(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{24,})(?![0-9A-Za-z])"
)


def _inside_id(ranges: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(s <= start and end <= e for s, e in ranges)


def detect(analyzer: AnalyzerEngine, text: str, *, score_threshold: float = 0.3) -> list[Span]:
    """본문에서 개인정보 구간을 찾아 시작 위치 순으로 돌려준다. 위치는 원문 기준이다."""
    norm, origin = normalize_for_detection(text)
    results = analyzer.analyze(text=norm, language=LANG, score_threshold=score_threshold)
    ids = [m.span() for m in _ID_LIKE.finditer(norm)]
    # 이미 가명 토큰인 부분은 다시 잡지 않는다 (4자리 사번이 토큰 번호와 겹치는 경우 등)
    from pii_guard.tokens import TOKEN_RE

    tokens = [m.span() for m in TOKEN_RE.finditer(norm)]
    spans = (
        Span(origin[r.start], origin[r.end - 1] + 1, r.entity_type, r.score)
        for r in results
        if r.end > r.start and not _inside_id(ids, r.start, r.end)
        and not any(s < r.end and r.start < e for s, e in tokens)
    )
    return sorted(spans, key=lambda s: (s.start, -s.end))
