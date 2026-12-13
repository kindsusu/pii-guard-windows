"""차량번호와 차대번호의 표기를 유지하며 가리고 복원한다."""

import pytest
from openpyxl import Workbook, load_workbook

from pii_guard import TokenMap, build_analyzer, mask_text, restore_text
from pii_guard.files import mask_file, restore_file


@pytest.fixture(scope="module")
def analyzer():
    return build_analyzer()


@pytest.mark.parametrize(
    ("original", "expected"),
    [
        ("12하 3456 / KMHE341DBNA123456", {"차량번호": 1, "차대번호": 1}),
        ("경기\n12하\t- 3456", {"차량번호": 1}),
        ("123-하-4567 / 경기   12 - 허 3456 / １２－호－４５６７", {"차량번호": 3}),
        ("차대번호: kmhe3-41dbn-a123456 / VIN 번호: a1b2 c3d4 e5f6 g7h8j", {"차대번호": 2}),
    ],
)
def test_vehicle_formats_mask_and_restore(analyzer, original, expected):
    tokens = TokenMap()
    masked, stats = mask_text(analyzer, original, tokens)
    assert stats.replaced == expected
    assert original != masked
    assert restore_text(masked, tokens) == original


@pytest.mark.parametrize("value", [
    "작업 로그 kmhe3-41dbn-a123456",
    "VIN: kmhe3-41dbn-a1234567",
    "VIN: kmhe3-41dbn-a123456-8",
    "VIN: kmhe3-41dbn\na123456",
    "VIN: kmheI-41dbn-a123456",
    "VIN: 12345678901234567",
])
def test_invalid_or_unlabeled_vin_remains_unchanged(analyzer, value):
    masked, stats = mask_text(analyzer, value, TokenMap())
    assert masked == value and not stats.replaced


@pytest.mark.parametrize("header", ["차량등록번호", "자동차등록번호"])
def test_vehicle_labels_and_sparse_vin_in_spreadsheet(analyzer, tmp_path, header):
    labeled_plate = "12-허-3456"
    labeled_vin = "VIN: a1b2 c3d4 e5f6 g7h8j"
    original = tmp_path / "vehicles.xlsx"
    masked = tmp_path / "vehicles.masked.xlsx"
    restored = tmp_path / "vehicles.restored.xlsx"
    workbook = Workbook()
    sheet = workbook.active
    sheet.append([header, "메모"])
    sheet.append([labeled_plate, labeled_vin])
    workbook.save(original)
    tokens = TokenMap()

    report = mask_file(original, masked, analyzer, tokens)
    assert report.stats.replaced == {"차량번호": 1, "차대번호": 1}
    masked_wb = load_workbook(masked)
    assert masked_wb.active["A2"].value.startswith("[차량번호_")
    assert masked_wb.active["B2"].value.startswith("VIN: [차대번호_")
    masked_wb.close()

    restore_file(masked, restored, tokens)
    restored_wb = load_workbook(restored)
    assert restored_wb.active["A2"].value == labeled_plate
    assert restored_wb.active["B2"].value == labeled_vin
    restored_wb.close()
