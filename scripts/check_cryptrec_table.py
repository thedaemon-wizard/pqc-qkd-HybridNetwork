#!/usr/bin/env python3
"""Is the page's copy of Table 2 of the CRYPTREC Ciphers List the one in the list's PDF?

    python3 -I scripts/check_cryptrec_table.py <the list's PDF> [<another copy of the page's data>]

The PDF must have the SHA-256 the page's data names, and its first page that document number and date. pdftotext gives
the words of page 3 with their places: a word is in the column it starts in, and belongs to the algorithm nearest in
height. The PDF is in Japanese and this repository in English, so the script goes by numbers, places and the names of
algorithms: a footnote printed in a cell that several rows share is given to the rows SPANS names for it. Every row must
then be the page's, in the same order: name, categories, footnotes. Exit 1, naming what differs, if one is not. The PDF
is not in this repository; the CI job cryptrec-list fetches it. Checklist row 4.4h.125.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import unicodedata
from bisect import bisect
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "services/webui-frontend/src/lib/pki/cryptrecTable2.json"
#: The height at which the table's rows begin and end, and where its columns after the first begin, in points.
TOP, BOTTOM = 160, 790
COLUMNS = (125, 198, 270, 420)
ALGORITHM, CATEGORY = 3, 4
WORD = re.compile(r'<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="[\d.]+" yMax="([\d.]+)">([^<]*)</word>')
#: A footnote's number, after the one character the PDF writes for "note".
NOTE = re.compile(r"\(\D(2-\d+)\)")
#: The rows spanned by each cell that has a footnote and several rows, column by column and from top to bottom: the modes
#: of operation and the message authentication codes; the authenticated modes; ML-DSA and SLH-DSA. Read from the PDF by eye.
SPANS = (
    (("CBC", "CFB", "CTR", "OFB", "XTS", "CCM", "GCM"), ("CMAC", "HMAC")),
    (("CCM", "GCM"),),
    (("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
     tuple(f"SLH-DSA-{h}-{n}[s/f]" for n in (192, 256) for h in ("SHA2", "SHAKE"))),
)


def table2(bbox: str) -> list[dict]:
    """The rows of Table 2, from what `pdftotext -bbox` writes for its page."""
    words = sorted((bisect(COLUMNS, float(x)), (float(top) + float(bottom)) / 2, text)
                   for x, top, bottom, text in WORD.findall(bbox) if TOP < float(top) < BOTTOM)
    # The one name that is not ASCII is the dash of the row for stream ciphers: the table lists none.
    height = {text: y for c, y, text in words if c == ALGORITHM and text.isascii() and not NOTE.fullmatch(text)}
    rows = {name: {"name": name, "categories": [], "notes": []} for name in height}
    for column, spans in enumerate(SPANS):
        notes = [NOTE.fullmatch(text)[1] for c, _, text in words if c == column and NOTE.fullmatch(text)]
        if len(notes) != len(spans):
            raise SystemExit(f"column {column + 1} has {len(notes)} footnotes, not {len(spans)}: {notes}")
        for note, names in zip(notes, spans):
            for name in names:
                rows[name]["notes"].append(note)
    for column, y, text in words:
        if column < ALGORITHM:
            continue
        row = rows[min(height, key=lambda name: abs(height[name] - y))]
        note = NOTE.fullmatch(text)
        if note and note[1] not in row["notes"]:
            row["notes"].append(note[1])
        elif column == CATEGORY and re.fullmatch("[1-5]", text):
            row["categories"].append(int(text))
    # A row left without a category stands beside the cell that says its category is that of the algorithm it is used with.
    return [{**r, "notes": sorted(r["notes"], key=lambda n: int(n[2:]))} for r in rows.values()]


def differences(printed: list[dict], page: list[dict]) -> list[str]:
    ours = {r["name"]: r for r in page}
    found = [f"{r['name']}: the PDF has {r}, the page {ours.get(r['name'], 'no such row')}"
             for r in printed if ours.get(r["name"]) != r]
    found += [f"{name}: not in the PDF's table" for name in ours if name not in {r["name"] for r in printed}]
    if not found and printed != page:
        found.append("the same rows, but not in the PDF's order, or one of them twice")
    return found


def pdftotext(pdf: str, page: int, *options: str) -> str:
    return subprocess.run(["pdftotext", *options, "-f", str(page), "-l", str(page), pdf, "-"], check=True,
                          capture_output=True, text=True).stdout


def main(pdf: str, data: str = str(DATA)) -> int:
    page = json.loads(Path(data).read_text(encoding="utf-8"))
    sha256 = hashlib.sha256(Path(pdf).read_bytes()).hexdigest()
    if sha256 != page["sha256"]:
        print(f"{pdf} has the SHA-256 {sha256}, not {page['sha256']}")
        return 1
    day = dt.date.fromisoformat(page["date"])
    first = unicodedata.normalize("NFKC", pdftotext(pdf, 1))
    # The date is written in the Reiwa era, whose first year was 2019, with one character after each number.
    found = [f"the PDF's first page does not give {what}" for what, pattern in (
        (page["document"], re.escape(page["document"])),
        (f"the date {day}", rf"\D{day.year - 2018}\D{day.month}\D{day.day}\D")) if not re.search(pattern, first)]
    printed = table2(pdftotext(pdf, 3, "-bbox"))
    found += differences(printed, page["rows"])
    print("\n".join(found) or f"{page['document']}, Table 2: the {len(printed)} rows are the page's")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
