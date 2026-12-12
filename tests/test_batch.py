from pii_guard.batch import available, expand


def test_folder_inputs_and_collisions(tmp_path):
    out = tmp_path / "가명본"
    out.mkdir()
    (out / "old.txt").touch()
    child = tmp_path / "하위 폴더"
    child.mkdir()
    src = child / "문서.txt"
    src.touch()
    (child / "문서.masked.report.md").touch()
    (child / "문서.restored.txt").touch()
    masked = child / "문서.masked.txt"
    masked.touch()
    assert expand([tmp_path], out=out) == [src]
    assert expand([tmp_path], restore=True, out=out) == [masked]
    assert available(masked, report=True).name == "문서 (2).masked.txt"
    assert available(out / "결과.masked.md", report=True).name == "결과.masked.md"
    (out / "결과.masked.report.md").touch()
    assert available(out / "결과.masked.md", report=True).name == "결과 (2).masked.md"
