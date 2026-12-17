"""암호화된 이동용 백업의 바이너리 형식. 파일 입출력은 호출부가 맡는다."""
from __future__ import annotations

from secrets import token_bytes

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

_MAGIC = b"PIIGUARD-BACKUP\x00\x01"
_SALT_SIZE = 16
_NONCE_SIZE = 12
_SALT_END = len(_MAGIC) + _SALT_SIZE
_HEADER_SIZE = _SALT_END + _NONCE_SIZE
_TAG_SIZE = 16
_MIN_BLOB_BYTES = _HEADER_SIZE + _TAG_SIZE + 1
_MAX_RAW_BYTES = 32 * 1024 * 1024
MAX_BLOB_BYTES = _HEADER_SIZE + _TAG_SIZE + _MAX_RAW_BYTES

_BAD_PASSWORD = "백업 비밀번호는 12자 이상 1024자 이하로 입력하세요."
_BAD_OWNER = "백업의 소유 범위를 확인할 수 없습니다."
_BAD_FILE = "이동용 백업의 형식 또는 크기가 올바르지 않습니다."
_UNVERIFIED = "백업을 열 수 없습니다. 비밀번호와 소유 범위, 파일 상태를 확인하세요."
_CRYPTO_ERROR = "이 기기에서 이동용 백업을 암호화하거나 해독할 수 없습니다."


def _credentials(password: str, owner: str) -> tuple[bytes, bytes]:
    if not isinstance(password, str) or not 12 <= len(password) <= 1024 or not password.strip():
        raise ValueError(_BAD_PASSWORD)
    if not isinstance(owner, str) or not 1 <= len(owner) <= 256 or not owner.isprintable() or not owner.strip():
        raise ValueError(_BAD_OWNER)
    try:
        key_material = password.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(_BAD_PASSWORD) from None
    return key_material, owner.encode("utf-8")


def _cipher(password: bytes, salt: bytes) -> AESGCM:
    # v1 fixes scrypt parameters. The ROMix array uses 128 * r * n bytes (64 MiB).
    try:
        key = Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password)
        return AESGCM(key)
    except (UnsupportedAlgorithm, MemoryError, ValueError):
        raise ValueError(_CRYPTO_ERROR) from None


def export_blob(raw: bytes, password: str, owner: str) -> bytes:
    """Seal a nonempty payload and bind it to the caller's exact owner scope."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_RAW_BYTES:
        raise ValueError(_BAD_FILE)
    password_bytes, scope = _credentials(password, owner)
    try:
        salt, nonce = token_bytes(_SALT_SIZE), token_bytes(_NONCE_SIZE)
        header = _MAGIC + salt + nonce
        encrypted = _cipher(password_bytes, salt).encrypt(nonce, raw, header + scope)
        return header + encrypted
    except (OSError, UnsupportedAlgorithm, MemoryError):
        raise ValueError(_CRYPTO_ERROR) from None


def import_blob(blob: bytes, password: str, owner: str) -> bytes:
    """Authenticate the versioned header, owner scope and payload before returning plaintext."""
    if (not isinstance(blob, bytes) or not _MIN_BLOB_BYTES <= len(blob) <= MAX_BLOB_BYTES
            or not blob.startswith(_MAGIC)):
        raise ValueError(_BAD_FILE)
    password_bytes, scope = _credentials(password, owner)
    salt = blob[len(_MAGIC):_SALT_END]
    nonce = blob[_SALT_END:_HEADER_SIZE]
    try:
        return _cipher(password_bytes, salt).decrypt(nonce, blob[_HEADER_SIZE:], blob[:_HEADER_SIZE] + scope)
    except InvalidTag:
        raise ValueError(_UNVERIFIED) from None
    except (UnsupportedAlgorithm, MemoryError):
        raise ValueError(_CRYPTO_ERROR) from None
