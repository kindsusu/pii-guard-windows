import pytest

from pii_guard import portable_backup
from pii_guard.portable_backup import export_blob, import_blob

_RAW = b'{"sample":"private"}'
_PASSWORD = "long-test-password"
_OWNER = "opaque-test-scope"

# v1 fixture derived with hashlib.scrypt, salt bytes 0..15 and nonce bytes 16..27.
_V1 = bytes.fromhex(
    "50494947554152442d4241434b55500001000102030405060708090a0b0c0d0e0f101112131415161718191a1b"
    "ec0229b56f707a1e6af7bc188b13e8ce916e7e9a08cc4b3c31b25b25f551b06c5986231e"
)


def test_v1_can_be_read():
    assert import_blob(_V1, _PASSWORD, _OWNER) == _RAW


def test_round_trip_uses_fresh_salt_and_nonce_and_hides_values():
    password = "예시 비밀번호-여러 단어 조합"
    first = export_blob(_RAW, password, _OWNER)
    second = export_blob(_RAW, password, _OWNER)
    salt_start = len(portable_backup._MAGIC)
    salt_end = portable_backup._SALT_END
    header_end = portable_backup._HEADER_SIZE
    assert first[salt_start:salt_end] != second[salt_start:salt_end]
    assert first[salt_end:header_end] != second[salt_end:header_end]
    for blob in (first, second):
        assert all(value not in blob for value in (_RAW, password.encode(), _OWNER.encode()))
        assert import_blob(blob, password, _OWNER) == _RAW


@pytest.mark.parametrize(
    "password,owner",
    [("different-test-password", _OWNER), (_PASSWORD, "another-opaque-scope"), (_PASSWORD, _OWNER.upper())],
)
def test_wrong_password_or_scope_fails_authentication(password, owner):
    with pytest.raises(ValueError, match="백업을 열 수 없습니다") as error:
        import_blob(_V1, password, owner)
    assert password not in str(error.value) and owner not in str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.parametrize(
    "offset", [len(portable_backup._MAGIC), portable_backup._SALT_END, portable_backup._HEADER_SIZE, -1],
)
def test_tampered_salt_nonce_ciphertext_or_tag_fails_authentication(offset):
    changed = bytearray(_V1)
    changed[offset] ^= 1
    with pytest.raises(ValueError, match="백업을 열 수 없습니다"):
        import_blob(bytes(changed), _PASSWORD, _OWNER)


@pytest.mark.parametrize("blob", [_V1[:-1], _V1 + b"?"])
def test_truncated_or_extended_ciphertext_fails_authentication(blob):
    with pytest.raises(ValueError, match="백업을 열 수 없습니다"):
        import_blob(blob, _PASSWORD, _OWNER)


@pytest.mark.parametrize(
    "blob", [b"", _V1[:portable_backup._HEADER_SIZE], b"?", _V1[:15] + b"\x02" + _V1[16:]],
)
def test_invalid_format_rejected_before_key_derivation(blob, monkeypatch):
    monkeypatch.setattr(portable_backup, "_cipher", lambda *args: pytest.fail("unexpected key derivation"))
    with pytest.raises(ValueError, match="형식 또는 크기"):
        import_blob(blob, _PASSWORD, _OWNER)


@pytest.mark.parametrize("password", ["short", " " * 12, "p" * 1025, "a" * 12 + "\ud800"])
def test_invalid_passwords_are_rejected(password):
    with pytest.raises(ValueError, match="12자 이상"):
        export_blob(_RAW, password, _OWNER)
    with pytest.raises(ValueError, match="12자 이상"):
        import_blob(_V1, password, _OWNER)


@pytest.mark.parametrize("owner", ["", " ", "invalid\x00scope", "a" * 257, "\ud800"])
def test_invalid_scopes_are_rejected(owner):
    with pytest.raises(ValueError, match="소유 범위"):
        export_blob(_RAW, _PASSWORD, owner)
    with pytest.raises(ValueError, match="소유 범위"):
        import_blob(_V1, _PASSWORD, owner)


def test_payload_size_bounds(monkeypatch):
    overhead = portable_backup.MAX_BLOB_BYTES - portable_backup._MAX_RAW_BYTES
    monkeypatch.setattr(portable_backup, "_MAX_RAW_BYTES", 8)
    monkeypatch.setattr(portable_backup, "MAX_BLOB_BYTES", overhead + 8)
    raw = b"abcdefgh"
    blob = export_blob(raw, _PASSWORD, "personal")
    assert len(blob) == portable_backup.MAX_BLOB_BYTES
    assert import_blob(blob, _PASSWORD, "personal") == raw
    monkeypatch.setattr(portable_backup, "_cipher", lambda *args: pytest.fail("unexpected key derivation"))
    for invalid in (b"", raw + b"!"):
        with pytest.raises(ValueError, match="형식 또는 크기"):
            export_blob(invalid, _PASSWORD, "personal")
    with pytest.raises(ValueError, match="형식 또는 크기"):
        import_blob(blob + b"!", _PASSWORD, "personal")
