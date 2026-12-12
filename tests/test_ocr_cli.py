from pii_guard import cli, ocr, tokens
from pii_guard.masking import restore_text


def test_ocr_writes_only_masked_text(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PII_GUARD_MACHINE_CONFIG", str(tmp_path / "no-machine.json"))
    monkeypatch.setattr(tokens, "_dpapi", lambda data, *, protect: data)
    source = tmp_path / "스캔.pdf"
    source.write_bytes(b"synthetic")
    text = "연락처 010-2345-6789"
    monkeypatch.setattr(ocr, "extract", lambda src, language: text)
    out = tmp_path / "가명본"
    assert cli.main(["ocr", str(source), "-o", str(out)]) == 0
    masked = (out / "스캔.pdf.ocr.masked.md").read_text(encoding="utf-8")
    assert "[전화_" in masked
    assert restore_text(masked, tokens.TokenMap.load()) == text
    assert all("010-2345-6789" not in p.read_text(encoding="utf-8") for p in out.iterdir())
    assert source.read_bytes() == b"synthetic"
