"""파일·폴더 선택과 출력 파일 이름 관리."""

from pathlib import Path

from pii_guard.files import RESTORABLE, SUPPORTED


def expand(paths, *, restore=False, out=None):
    """먼저 입력 목록을 확정한다. 이전 출력이나 다른 폴더로 연결된 경로는 건너뛴다."""
    paths_out, seen = [], set()
    dest = Path(out).resolve() if out else None
    for path in map(Path, paths):
        if not path.is_dir():
            paths_out.append(path)
            continue
        for folder, subdirs, files in path.walk():
            subdirs[:] = sorted(
                name for name in subdirs if not name.startswith(".")
                and not (folder / name).is_junction() and (folder / name).resolve() != dest
            )
            for name in sorted(files):
                src = folder / name
                if src.is_symlink() or name.startswith(("~$", ".")):
                    continue
                if src.suffix.lower() not in (RESTORABLE if restore else SUPPORTED):
                    continue
                if restore and not src.stem.endswith(".masked"):
                    continue
                if not restore and any(marker in name for marker in (".masked.", ".restored.", ".report.")):
                    continue
                resolved = src.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    paths_out.append(src)
    return paths_out


def available(path: Path, *, report=False, hwpx=False) -> Path:
    """중복 이름은 변환 표지 앞에 번호를 붙여 복원·폴더 처리 규칙을 유지한다."""
    base, dot, marker = path.stem.rpartition(".")
    if marker not in {"masked", "restored"} or not dot:
        raise ValueError("결과 파일 이름 형식 오류")
    number = 1
    candidate = path
    while (candidate.exists() or (report and candidate.with_suffix(".report.md").exists())
           or (hwpx and candidate.with_suffix(".hwpx").exists())):
        number += 1
        candidate = path.with_name(f"{base} ({number}).{marker}{path.suffix}")
    return candidate
