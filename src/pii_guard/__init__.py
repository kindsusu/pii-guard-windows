"""AI에 보내기 전 개인정보를 PC에서 가명 토큰으로 바꾸고 결과를 복원하는 도구."""

from importlib import import_module

# 처리 기록을 조회할 때는 문서 분석기를 불러오지 않는다.
_EXPORTS = {
    "Roster": "roster", "TokenMap": "tokens", "build_analyzer": "detector",
    "detect": "detector", "mask_text": "masking", "restore_text": "masking",
}
__all__ = list(_EXPORTS)


def __getattr__(name):
    if name not in _EXPORTS:
        raise AttributeError(name)
    value = getattr(import_module(f".{_EXPORTS[name]}", __name__), name)
    globals()[name] = value
    return value
