"""로컬 매핑표 유실·손상과 기기 이전을 합성 값으로 확인한다."""
import os
import sys

import pytest

from pii_guard import recovery, tokens


@pytest.fixture
def profile(monkeypatch, tmp_path):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "profile"))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "synthetic.json"))
    if sys.platform != "win32":
        def fake(raw, *, protect):
            if protect:
                return b"fixture" + raw[::-1]
            if not raw.startswith(b"fixture"):
                raise ValueError("invalid")
            return raw[7:][::-1]
        monkeypatch.setattr(tokens, "_dpapi", fake)
    return tokens.default_map_path()


def save_items():
    mapping = tokens.TokenMap()
    keys = []
    for name in ("가상첫째", "가상둘째", "가상셋째"):
        keys.append(mapping.token_for("PERSON", name))
        mapping.save()
    return keys


def select(slot):
    return next(key for key, _, _ in recovery.list_backups() if key.startswith(slot + ":"))


def test_latest_and_older_generations(profile):
    keys = save_items()
    assert [(key.split(":")[0], count) for key, _, count in recovery.list_backups()] == [
        ("latest", 3), ("bak", 2), ("bak2", 1)]
    assert all("가상".encode() not in p.read_bytes() for p in tokens.backup_paths(profile))
    profile.unlink()
    with pytest.raises(OSError):
        tokens.TokenMap.load()
    assert recovery.recover(select("latest")) == 3
    current = tokens.TokenMap.load()
    assert all(current.lookup(key) for key in keys)
    assert recovery.recover(select("bak2")) == 1 and len(tokens.TokenMap.load()) == 3


def test_damaged_primary_and_latest_keep_prior_and_avoid_token_reuse(profile):
    keys = save_items()
    profile.write_bytes(b"damaged")
    tokens.backup_paths(profile)[0].write_bytes(b"damaged")
    with pytest.raises(recovery.RecoveryError):
        recovery.recover("latest")
    assert profile.read_bytes() == b"damaged"
    assert recovery.recover(select("bak")) == 2
    table = tokens.TokenMap.load()
    assert table.lookup(keys[0]) and not table.lookup(keys[-1])
    assert table.token_for("PERSON", "가상넷째") not in keys
    assert profile.with_name(profile.name + ".damaged").read_bytes() == b"damaged"


def test_portable_merge_to_another_profile(profile, tmp_path, monkeypatch):
    keys = save_items()
    path = tmp_path / "portable.pgbackup"
    password = "sample-only-passphrase"
    assert recovery.export_backup(path, password) == 3
    assert "가상".encode() not in path.read_bytes()
    with pytest.raises(recovery.RecoveryError):
        recovery.export_backup(path, password)
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "fresh"))
    fresh = tokens.TokenMap()
    other = fresh.token_for("PERSON", "가상다른이")
    current = fresh.save()
    before = current.read_bytes()
    with pytest.raises(recovery.RecoveryError):
        recovery.import_backup(path, "invalid-password")
    assert current.read_bytes() == before
    assert recovery.import_backup(path, password) == 3
    table = tokens.TokenMap.load()
    assert table.lookup(other) and all(table.lookup(key) for key in keys)


def test_conflicting_values_cannot_replace_a_working_mapping(profile):
    keys = save_items()
    before = profile.read_bytes()
    changed = tokens.TokenMap.load()
    changed._reverse[keys[0]]["v"] = "다른값"
    changed._forward.clear()
    with pytest.raises(recovery.RecoveryError):
        recovery._merge(recovery._context(), changed)
    assert profile.read_bytes() == before


def test_older_slot_preserves_newest_and_stale_selection_fails(profile):
    keys = save_items()
    selected = select("latest")
    profile.unlink()
    assert recovery.recover(select("bak")) == 2
    assert tokens.TokenMap.load().lookup(keys[-1])
    with pytest.raises(recovery.RecoveryError):
        recovery.recover(selected)


def test_rotating_backups_keeps_the_saved_times(profile):
    mapping = tokens.TokenMap()
    for idx in range(3):
        mapping.token_for("PERSON", f"가상{idx}")
        mapping.save()
        timestamp = 1700000000 + 60 * idx
        os.utime(profile, (timestamp, timestamp))
    assert [stamp for _, stamp, _ in recovery.list_backups()[1:]] == [1700000060, 1700000000]


def test_no_recovery_after_account_change(profile, monkeypatch):
    save_items()
    previous = profile.read_bytes()
    context = recovery._context()
    monkeypatch.setattr(recovery, "_context", lambda: (profile, "changed"))
    with pytest.raises(recovery.RecoveryError):
        recovery._merge(context, tokens.TokenMap.load())
    assert profile.read_bytes() == previous
