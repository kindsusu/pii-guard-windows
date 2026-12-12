"""명부 사전. 이름과 사번을 사전으로 써서 본문에서 정확히 찾는다.

명부 원본은 각 PC의 로컬 경로에만 두고 저장소·클라우드에 올리지 않는다.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Roster:
    """탐지에 쓰는 명부 사전.

    :param names: 그대로 찾을 이름(직원, 필요하면 고객).
    :param emp_ids: 그대로 찾을 사번.
    :param strict_names: 일반 단어와 겹쳐서 엄격하게만 인정할 이름. 호칭·직함이 붙었거나
        표의 칸처럼 따로 떨어져 있을 때만 이름으로 본다.
    """

    names: frozenset[str] = field(default_factory=frozenset)
    emp_ids: frozenset[str] = field(default_factory=frozenset)
    strict_names: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_lists(
        cls,
        names: list[str],
        emp_ids: list[str] | None = None,
        strict_names: list[str] | None = None,
    ) -> Roster:
        clean_names = frozenset(n.strip() for n in names if n and len(n.strip()) >= 2)
        clean_ids = frozenset(i.strip() for i in (emp_ids or []) if i and i.strip())
        return cls(
            names=clean_names,
            emp_ids=clean_ids,
            strict_names=frozenset(strict_names or []) & clean_names,
        )
