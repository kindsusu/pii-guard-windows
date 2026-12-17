"""로컬 암호화 백업과 선택한 이동용 파일만 사용한다. 원문은 파일이나 로그에 쓰지 않는다."""
from __future__ import annotations

from functools import wraps
import hashlib
import os
from pathlib import Path
import re

from pii_guard import tokens
from pii_guard.portable_backup import MAX_BLOB_BYTES, export_blob, import_blob

_KEYS = ("latest", "bak", "bak2")


class RecoveryError(ValueError):
    """보호 정보와 경로가 없는 고정 안내."""


def _guarded(fn):
    @wraps(fn)
    def run(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except RecoveryError:
            raise
        except Exception:
            raise RecoveryError("백업 파일, 암호, 계정 또는 접근 권한을 확인하세요.") from None
    return run


def _context():
    return tokens.default_map_path(), "personal"


def _unchanged(context):
    if _context() != context:
        raise RecoveryError("계정이 변경됐습니다. 다시 열어 주세요.")


def _validate(table):
    # Only restore known token forms. Never let imported counters overwrite older keys.
    for legacy, entries in ((False, table._reverse), (True, table._legacy)):
        for code, entry in entries.items():
            if (not tokens.TOKEN_RE.fullmatch(code) or not re.fullmatch(
                    r"\[[^_\s\]]+_" + ("" if legacy else r"[A-Z]{12}_") + r"[0-9]{4,}\]", code)
                    or not isinstance(entry["v"], str) or type(entry["n"]) is not bool):
                raise RecoveryError("올바른 매핑표 형식이 아닙니다.")
    for key, code in table._forward.items():
        row = table._reverse[code]
        if key != code[1:].split("_", 1)[0] + "\0" + row["v"] + "\0" + str(int(row["n"])):
            raise RecoveryError("가명과 원래 값의 연결이 올바르지 않습니다.")
    return table


def _load(path: Path):
    if path.is_symlink() or not path.is_file():
        raise RecoveryError("선택한 매핑표가 없습니다.")
    return _validate(tokens.TokenMap.load(path))


@_guarded
def list_backups() -> list[tuple[str, int, int]]:
    context = _context()
    path, _ = context
    output = []
    with tokens.map_lock(path):
        for key, backup in zip(_KEYS, tokens.backup_paths(path), strict=True):
            if not backup.is_file():
                continue
            try:
                stamp = hashlib.sha256(backup.read_bytes()).hexdigest()
                output.append((key + ":" + stamp, int(backup.stat().st_mtime), len(_load(backup))))
            except (OSError, ValueError, TypeError, AttributeError, KeyError):
                continue
        _unchanged(context)
    return output


def _merge(context, incoming) -> int:
    path, _ = context
    if not len(incoming):
        raise RecoveryError("복원할 가명이 없습니다.")
    if path.is_symlink():
        raise RecoveryError("현재 매핑표 경로를 확인하세요.")
    current = None
    if path.exists():
        try:
            current = _load(path)
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            # Preserve the old encrypted bytes for diagnosis. Never rotate damaged data into backups.
            damaged = path.with_name(path.name + ".damaged")
            if damaged.exists() or damaged.is_symlink():
                raise RecoveryError("이전 손상본이 있습니다. 기존 손상본을 먼저 안전하게 보관하세요.")
            with damaged.open("xb") as dst:
                dst.write(path.read_bytes())
    # After rollback, new tokens must never reuse a lost token number in the old scope.
    merged = tokens.TokenMap()
    latest = None
    if current is None:
        # Recovering an older slot must not discard newer, valid token mappings.
        try:
            latest = _load(tokens.backup_paths(path)[0])
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            pass
    for table in (current, latest, incoming):
        if table is None:
            continue
        for target, source in ((merged._reverse, table._reverse), (merged._legacy, table._legacy)):
            for key, item in source.items():
                if key in target and target[key] != item:
                    raise RecoveryError("같은 가명이 다른 값에 연결되어 있어 복구를 중단했습니다.")
                target[key] = item
        for key, code in table._forward.items():
            merged._forward.setdefault(key, code)
    _unchanged(context)
    merged.save(path, recovering=current is None)
    return len(incoming)


@_guarded
def recover(key: str) -> int:
    context = _context()
    path, _ = context
    with tokens.map_lock(path):
        slot, _, expected = key.partition(":")
        backup = tokens.backup_paths(path)[_KEYS.index(slot)]
        if not expected or hashlib.sha256(backup.read_bytes()).hexdigest() != expected:
            raise RecoveryError("백업이 변경됐습니다. 목록을 새로 고친 뒤 다시 선택하세요.")
        return _merge(context, _load(backup))


def _check_file(path: Path):
    if path.suffix.lower() != ".pgbackup" or path.is_symlink():
        raise RecoveryError("이동용 파일은 .pgbackup 형식으로 선택하세요.")


@_guarded
def export_backup(path: Path, password: str) -> int:
    _check_file(path)
    context = _context()
    primary, owner = context
    with tokens.map_lock(primary):
        table = _load(primary)
        if not len(table):
            raise RecoveryError("백업할 가명이 없습니다.")
        blob = export_blob(table.to_bytes(), password, owner)
        _unchanged(context)
        try:
            handle = path.open("xb")
        except FileExistsError:
            raise RecoveryError("기존 파일을 덮어쓰지 않습니다. 새 이름을 선택하세요.") from None
        with handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        return len(table)


@_guarded
def import_backup(path: Path, password: str) -> int:
    _check_file(path)
    context = _context()
    primary, owner = context
    if not path.is_file() or path.stat().st_size > MAX_BLOB_BYTES:
        raise RecoveryError("이동용 백업 파일이나 크기를 확인하세요.")
    with path.open("rb") as handle:
        raw = import_blob(handle.read(MAX_BLOB_BYTES + 1), password, owner)
    incoming = _validate(tokens.TokenMap.from_bytes(raw))
    with tokens.map_lock(primary):
        _unchanged(context)
        return _merge(context, incoming)
