"""대용량 로컬 텍스트의 인코딩, 문단 경계와 복원 동작을 확인한다."""

import codecs

import pytest

from pii_guard import Roster, build_analyzer, files, streaming
from pii_guard.masking import RestoreStats, restore_text, text_chunks
from pii_guard.tokens import TokenMap


@pytest.fixture(scope="module")
def analyzer():
    return build_analyzer(Roster.from_lists(["라마바"]))


def test_real_large_log_round_trip_without_reading_whole_file(tmp_path, analyzer, monkeypatch):
    src, masked, restored = [tmp_path / name for name in ("대용량.log", "가명.log", "복원.log")]
    mostly_clean = b"operation completed normally and continued on schedule\r\n" * 105_000
    header = "고객:\r\n라마바님, 연락처 010-2345-6789\n".encode("cp949")
    tail = "연락처 010-5555-6666".encode("cp949")
    original = header + mostly_clean + tail
    assert len(original) >= streaming.MIN_BYTES
    src.write_bytes(original)
    monkeypatch.setattr(files, "read_text", lambda _: pytest.fail("대용량 파일을 한꺼번에 읽었습니다."))

    mapping = TokenMap()
    report = files.mask_file(src, masked, analyzer, mapping)
    assert report.source_kind == "대용량 텍스트"
    assert report.stats.replaced == {"이름": 1, "전화": 2}
    safe = masked.read_bytes()
    assert "라마바".encode("cp949") not in safe
    assert b"010-2345-6789" not in safe and b"010-5555-6666" not in safe
    stats = files.restore_file(masked, restored, mapping)
    assert stats.restored == 3 and not stats.unknown
    assert restored.read_bytes() == original


@pytest.mark.parametrize(("encoding", "bom"), [
    ("utf-8", b""),
    ("utf-8", codecs.BOM_UTF8),
    ("cp949", b""),
    ("utf-16-le", codecs.BOM_UTF16_LE),
    ("utf-16-be", codecs.BOM_UTF16_BE),
])
def test_encoding_and_line_boundaries(tmp_path, analyzer, monkeypatch, encoding, bom):
    monkeypatch.setattr(streaming, "_BLOCK_BYTES", 3)
    monkeypatch.setattr(streaming, "MIN_BYTES", 1)
    src, masked, restored = [tmp_path / name for name in ("원본.txt", "가명.txt", "복원.txt")]
    original = bom + "고객:\r\n라마바님\n\r연락처 010-2345-6789\r\n\r\n처리 중".encode(encoding)
    src.write_bytes(original)
    mapping = TokenMap()
    report = files.mask_file(src, masked, analyzer, mapping)
    assert report.stats.replaced == {"이름": 1, "전화": 1}
    safe = masked.read_bytes()
    assert safe.startswith(bom)
    assert "라마바" not in safe[len(bom):].decode(encoding)

    stats = files.restore_file(masked, restored, mapping)
    assert stats.restored == 2 and not stats.unknown
    assert restored.read_bytes() == original


def test_utf16_be_round_trip_when_only_one_side_streams(tmp_path, analyzer, monkeypatch):
    src, masked, restored = [tmp_path / name for name in ("원본.log", "가명.log", "복원.log")]
    original = codecs.BOM_UTF16_BE + "고객 라마바님".encode("utf-16-be")
    src.write_bytes(original)
    monkeypatch.setattr(streaming, "MIN_BYTES", len(original) + 1)
    mapping = TokenMap()
    assert files.mask_file(src, masked, analyzer, mapping).source_kind == "텍스트"
    assert masked.stat().st_size >= streaming.MIN_BYTES
    assert files.restore_file(masked, restored, mapping).restored == 1
    assert restored.read_bytes() == original


def test_chunks_match_existing_splitlines_for_every_block_width():
    body = "가\r\n반납\r확인\n\n계약\v\f\x1c\x1d\x1e\x85종료\u2028\u2029\n마지막 줄\r"
    for width in range(1, len(body) + 1):
        pieces = (body[pos:pos + width] for pos in range(0, len(body), width))
        assert list(streaming._chunks(pieces, max_chars=8)) == text_chunks(body, max_chars=8)


def test_restore_keeps_tokens_split_between_blocks_and_lines():
    mapping = TokenMap()
    token = mapping.token_for("PERSON", "라마바")
    bare = token[1:-1]
    spaced = token.replace("_", " \n_\r\n ")
    foreign = TokenMap().token_for("PERSON", "하마차")
    text = f"확인 {spaced} 전송\n함께{bare}, {bare}4, {bare}], \n새 {bare}님, {foreign} {token}"
    expected_stats = RestoreStats()
    expected = restore_text(text, mapping, expected_stats)
    for width in range(1, len(text) + 1):
        stats = RestoreStats()
        pieces = (text[pos:pos + width] for pos in range(0, len(text), width))
        assert "".join(streaming._restore(pieces, mapping, stats)) == expected
        assert stats == expected_stats


def test_aborted_write_preserves_destination_and_cleans_temporary_file(tmp_path, monkeypatch):
    monkeypatch.setattr(streaming, "_BLOCK_BYTES", 2)
    origin, output = tmp_path / "원본.txt", tmp_path / "가명.txt"
    origin.write_bytes(b"example\n\nsecond paragraph")
    output.write_bytes(b"previous output")

    def fail_after_first_block(text, where):
        if where == "1행~":
            return text
        raise RuntimeError("synthetic processing failure")

    with pytest.raises(RuntimeError, match="synthetic processing failure"):
        streaming.mask_stream(origin, output, fail_after_first_block)
    assert output.read_bytes() == b"previous output"
    assert sorted(tmp_path.iterdir()) == sorted([origin, output])


def test_invalid_encoded_input_fails_before_masking(tmp_path, monkeypatch):
    monkeypatch.setattr(streaming, "MIN_BYTES", 1)
    origin, output = tmp_path / "원본.log", tmp_path / "가명.log"
    origin.write_bytes(codecs.BOM_UTF8 + b"sensitive fixture\n\xff")
    monkeypatch.setattr(files, "mask_text", lambda *args, **kwargs: pytest.fail("손상 파일의 일부를 가렸습니다."))
    with pytest.raises(ValueError) as exc:
        files.mask_file(origin, output, None, TokenMap())
    assert "인코딩" in str(exc.value)
    assert "sensitive fixture" not in str(exc.value)
    assert list(tmp_path.iterdir()) == [origin]
