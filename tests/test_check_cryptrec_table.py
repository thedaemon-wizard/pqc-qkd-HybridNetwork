"""scripts/check_cryptrec_table.py reads a table's rows from pdftotext's words and names each difference from the page's
(checklist row 4.4h.125). The PDF itself is read by the CI job cryptrec-list: it is not in this repository."""
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_cryptrec_table", ROOT / "scripts" / "check_cryptrec_table.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

PAGE = json.loads(check.DATA.read_text(encoding="utf-8"))["rows"]


def words(*placed):
    """`pdftotext -bbox`'s lines for (column's left edge, height, text)."""
    return "\n".join(f'<word xMin="{x}" yMin="{y}" xMax="{x + 20}" yMax="{y + 10}">{t}</word>' for x, y, t in placed)


# Table 2's page as pdftotext places it, its Japanese left out: a word above the table, the names with their footnotes and
# categories, the dash of the empty row, the footnotes of the shared cells, part of the shared category cell, the page number.
NAMES = [171, 195, 211, 228, 244, 261, 277, 293, 310, 327, 343, 359, 376, 423, 440, 456, 472, 496, 520, 536, 553, 569, 586, 602,
         625, 647, 671, 694]
OWN = {"ML-DSA-44": "2-3", "SHAKE256": "2-5", "XTS": "2-7", "GCM": "2-9", "HMAC": "2-10"}
SHARED = [(234, 187, "(n2-2)"), (239, 252, "(n2-2)"), (87, 596, "(n2-6)"), (130, 630, "(n2-8)"), (87, 669, "(n2-6)")]


def page():
    placed = [(272, 50, "Heading"), (272, 399, "\N{FULLWIDTH HYPHEN-MINUS}"), (420, 583, "\N{HORIZONTAL ELLIPSIS}"), (294, 801, "3"), *SHARED]
    for y, row in zip(NAMES, PAGE):
        placed.append((272, y, row["name"]))
        if row["name"] in OWN:
            placed.append((321, y - 1, f"(n{OWN[row['name']]})"))
        two = len(row["categories"]) == 2
        for k, category in enumerate(row["categories"]):
            at = y + (14 * k - 7 if two else 0)
            placed += [(420, at, "Category"), (470, at, str(category))]
            if two:
                placed.append((475, at - 1, "(n2-4)" if row["name"] == "ML-DSA-44" else f"(n{OWN[row['name']]})"))
    return placed


def test_a_word_belongs_to_the_nearest_row_and_a_shared_cells_footnote_to_each_of_its_rows():
    assert check.table2(words(*page())) == PAGE
    assert check.table2(words(*page()[::-1])) == PAGE


def test_a_footnote_missing_from_or_added_to_the_shared_cells_stops_it():
    with pytest.raises(SystemExit, match="column 1 has 1 footnotes, not 2"):
        check.table2(words(*(w for w in page() if w != SHARED[2])))


def test_each_kind_of_difference_is_named():
    assert check.differences(PAGE, PAGE) == []
    planted = [{**PAGE[0], "categories": [2]}, *PAGE[1:]]
    assert len(check.differences(PAGE, planted)) == 1 and check.differences(PAGE, planted)[0].startswith("ML-DSA-44: ")
    assert check.differences(PAGE, PAGE[1:]) == [f"ML-DSA-44: the PDF has {PAGE[0]}, the page no such row"]
    assert check.differences(PAGE, [*PAGE, {"name": "ML-KEM-512", "categories": [1], "notes": []}]) == \
        ["ML-KEM-512: not in the PDF's table"]
    assert len(check.differences(PAGE, PAGE[::-1])) == len(check.differences(PAGE, [*PAGE, PAGE[0]])) == 1
