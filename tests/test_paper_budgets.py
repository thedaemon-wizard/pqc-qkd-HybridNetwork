"""Pin the packet budgets quoted from arXiv:2604.05599 Table 1.

These numbers are the project's claim about what the paper says, and
`/api/verify/paper-budgets` serves them as verification evidence. Nothing
guarded them before: they lived inside a backend orchestrator that the UI
stopped calling when the pages moved client-side, so an edit would have
changed what the project asserts the literature reports with no test failing.

The point of these assertions is that they should fail if someone "fixes" the
constants to match whatever the simulator currently produces. That is exactly
backwards -- the simulator is compared against the paper, not the reverse.
"""
from __future__ import annotations

import importlib

import pytest
from conftest import load_service_app

# Same helper the other webui-backend test uses. Importing `app` directly via
# sys.path collides with it: two tests would register different packages under
# the same top-level name and collection fails.
load_service_app("webui-backend", "webui_backend_app")
paper_budgets = importlib.import_module("webui_backend_app.paper_budgets")


def test_per_phase_values_match_table_iii():
    """Phase-by-phase handshake cost, Table 1."""
    expected = {
        1: (0, 0),        # quantum plane: no IP-layer traffic
        2: (2, 78),       # arnika key_ID exchange
        3: (3, 398),      # WireGuard hop handshake
        4: (4, 4772),     # Rosenpass PQC handshake
        5: (0, 0),        # data tunnel: application-defined, not a fixed budget
    }
    actual = {k: (v["packets"], v["bytes"]) for k, v in paper_budgets.PHASE_BUDGETS.items()}
    assert actual == expected


def test_totals_are_the_sum_of_the_table_1_rows():
    """9 packets / 5248 bytes for one full multi-hop handshake cycle.

    Sums of Table 1's three rows (3+2+4, 398+78+4772). The paper prints the
    rows, not a total; this test used to call the sums "the published figures".
    """
    assert paper_budgets.TOTAL_HANDSHAKE_PACKETS == 9
    assert paper_budgets.TOTAL_HANDSHAKE_BYTES == 5248


def test_totals_are_derived_not_typed_twice():
    """The totals must be the sum of the phases, not independently maintained.

    If someone edits a phase and hand-edits the total to match, this still
    passes -- but if they edit only one of the two, it catches it.
    """
    assert paper_budgets.TOTAL_HANDSHAKE_PACKETS == sum(
        p["packets"] for p in paper_budgets.PHASE_BUDGETS.values())
    assert paper_budgets.TOTAL_HANDSHAKE_BYTES == sum(
        p["bytes"] for p in paper_budgets.PHASE_BUDGETS.values())


def test_mean_setup_times():
    """Section VI: 10- and 100-hop chains differ by well under a second.

    Setup is dominated by per-hop handshakes running concurrently rather than
    by chain length, so a large gap between these two would mean the figures
    had been transcribed wrongly.
    """
    assert paper_budgets.MEAN_10_HOP_SETUP_S == pytest.approx(10.27)
    assert paper_budgets.MEAN_100_HOP_SETUP_S == pytest.approx(10.62)
    assert abs(paper_budgets.MEAN_100_HOP_SETUP_S
               - paper_budgets.MEAN_10_HOP_SETUP_S) < 1.0


def test_as_dict_shape_matches_the_endpoint_contract():
    """`/api/verify/paper-budgets` and the WebUI depend on these exact keys."""
    d = paper_budgets.as_dict()
    assert set(d) == {"phases", "table1_rows",
                      "total_handshake_packets", "total_handshake_bytes",
                      "paper_total_packets", "paper_total_bytes",
                      "mean_10_hop_setup_s", "mean_100_hop_setup_s"}
    assert [r["component"] for r in d["table1_rows"]] == ["WireGuard", "Arnika", "Rosenpass"]
    assert [p["phase"] for p in d["phases"]] == [1, 2, 3, 4, 5]
    for p in d["phases"]:
        assert {"phase", "name", "packets", "bytes",
                "period_s", "grace_s", "description"} <= set(p)


def test_the_table_1_rows_are_transcribed_independently_of_the_phases():
    """`packets_match` on /verify must be able to fail, row by row.

    It first compared `sum(PHASE_BUDGETS)` with a total defined as
    `sum(PHASE_BUDGETS)` -- true by construction. Then with literal totals
    9 / 5248 described as "printed in the paper", which Table 1 does not print,
    and which two compensating per-phase edits leave untouched. The independent
    side is now Table 1's three rows, as literals that do not reference
    PHASE_BUDGETS; the totals are computed from those rows.
    """
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(paper_budgets))
    assigns = {}
    for node in ast.walk(tree):
        target = None
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            target = node.targets[0].id
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target = node.target.id
        if target:
            assigns[target] = node.value

    rows = assigns["TABLE_1_ROWS"]
    assert isinstance(rows, ast.Dict)
    for row in rows.values:
        assert isinstance(row, ast.Dict)
        assert all(isinstance(v, ast.Constant) for v in row.values), (
            "a Table 1 row is computed rather than transcribed; it would then "
            "move with the phase it is meant to check")
    for name in ("PAPER_TOTAL_PACKETS", "PAPER_TOTAL_BYTES"):
        src = ast.unparse(assigns[name])
        assert "TABLE_1_ROWS" in src and "PHASE_BUDGETS" not in src, (
            f"{name} must be the sum of the Table 1 rows, not of the phases")

    assert paper_budgets.PAPER_TOTAL_PACKETS == paper_budgets.TOTAL_HANDSHAKE_PACKETS == 9
    assert paper_budgets.PAPER_TOTAL_BYTES == paper_budgets.TOTAL_HANDSHAKE_BYTES == 5248
    assert "no total" in paper_budgets.PAPER_TOTALS_SOURCE


def test_compensating_edits_fail_the_endpoint(monkeypatch):
    """The case the totals-only check could not see: one phase up, another down."""
    import asyncio
    import copy

    main = importlib.import_module("webui_backend_app.main")
    ok = asyncio.run(main.verify_paper_budgets())
    assert ok["packets_match"] is True and ok["bytes_match"] is True
    assert all(r["packets_match"] and r["bytes_match"] for r in ok["table1_rows"])
    assert "no total" in ok["paper_totals_source"]

    edited = copy.deepcopy(paper_budgets.PHASE_BUDGETS)
    edited[3]["packets"] += 1
    edited[4]["packets"] -= 1
    monkeypatch.setattr(paper_budgets, "PHASE_BUDGETS", edited)
    out = asyncio.run(main.verify_paper_budgets())
    assert out["computed_total_packets"] == out["paper_total_packets"], (
        "precondition: the edits compensate, so the totals still agree")
    assert out["packets_match"] is False, (
        "two compensating per-phase edits passed as a match with the paper")
    bad = {r["component"] for r in out["table1_rows"] if not r["packets_match"]}
    assert bad == {"WireGuard", "Rosenpass"}


def test_the_grace_window_is_the_papers_60_s():
    """Fail-Safe Mechanism: refresh every 120 s, "with a 60s grace window".

    Arnika and Rosenpass read 180 here, which is period + grace -- the time
    until a missed refresh bites -- in a field named for the window.
    """
    for phase in (2, 3, 4, 5):
        assert paper_budgets.PHASE_BUDGETS[phase]["period_s"] == 120
        assert paper_budgets.PHASE_BUDGETS[phase]["grace_s"] == 60, phase


def test_a_per_phase_edit_breaks_the_paper_match():
    """The failure mode the flag exists to catch."""
    original = paper_budgets.PHASE_BUDGETS[3]["packets"]
    try:
        paper_budgets.PHASE_BUDGETS[3]["packets"] = original + 1
        recomputed = sum(p["packets"] for p in paper_budgets.PHASE_BUDGETS.values())
        assert recomputed != paper_budgets.PAPER_TOTAL_PACKETS
    finally:
        paper_budgets.PHASE_BUDGETS[3]["packets"] = original


# ---------------------------------------------------------------------------
# The citation itself, not just the numbers.
#
# Every file in this repository cited these budgets as "arXiv:2604.05599 §IV-B
# Table III", and two files cited "section VI" for the setup times. The paper
# has no Roman-numeral sections at all and exactly ONE table. The numbers were
# right the whole time -- 3+2+4 packets and 398+78+4772 bytes -- but a reader
# following the citation had nowhere to go.
#
# The paper is redistributed in this repository under CC BY 4.0, so the check
# can read the actual source rather than trusting a transcription.
# ---------------------------------------------------------------------------
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAPER_PDF = ROOT / "references" / "PQC-Enhanced_QKD_Networks_A_Layered_Approach.pdf"

# Section names as the arXiv (LNCS-style) full version actually prints them.
REAL_SECTIONS = ["Introduction", "Related Work", "Implementation",
                 "Evaluation", "Conclusion"]
WRONG_CITATIONS = ["Table III", "§IV-B", "IV-B", "section VI"]

# The four literals above are the strings a 2026-08-22 sweep replaced. They are
# kept so those exact regressions stay caught -- but a substring blocklist can
# only ever catch what someone already thought to list, and fourteen further
# sites survived it untouched: "II.A".."II.D", "III", "IV.A", "IV.B" in
# docs/paper_mapping.md, and "§III"/"§VI" in README.md, docs/phases.md,
# docker-compose.multihop.yml, animations/multi_hop_network.py and TWO React
# components whose strings ship as visible page titles on the public demo.
# `pytest tests/test_paper_budgets.py` was green with every one of them present.
#
# So: a grammar check, not a longer list. The paper has NO Roman-numeral
# headings at all -- `pdftotext -layout` over the redistributed PDF returns zero
# matches for one -- so any Roman-numeral section reference near a citation of
# it is wrong by construction.
#
# Why this is not a bare `[IVX]+` scan: "VI" occurs inside VICI, "V" and "X"
# occur constantly, and `if bad in body` is a naive substring test. The pattern
# therefore requires either a section sign or a subsection separator, and the
# LINE must also mention the paper.
# Two patterns, checked with different strictness, because they carry different
# false-positive risk.
#
# A section sign followed by a Roman numeral is checked EVERYWHERE, with no
# requirement that the line mention the paper. Surveyed the whole tree: every
# legitimate section citation here uses Arabic numerals (RFC 8784 Sec. 2.15,
# SP 800-227 Sec. 4.6.2, and so on), and the only Roman ones left are inside the
# three files that document this very correction. Gating this on a paper mention
# is what let `| Failure model | ... | **240-720 s layer cascade** per §VI |` in
# docs/phases.md survive -- a comparison-table row that cites the paper by
# context, never by name.
SECTION_SIGN_ROMAN_RE = re.compile(r"§\s*[IVX]{1,4}\b")
# The bare subsection form (II.A, IV-B) IS gated on a paper mention: "V.A" or
# "X.B" could plausibly appear in unrelated text, and `if bad in body` taught us
# what a too-eager substring match costs.
SUBSECTION_ROMAN_RE = re.compile(r"\b[IVX]{1,4}[.-][A-F]\b")
# A line only counts if it is talking about THIS paper.
#
# `\bpaper\b`, not `\bthe paper\b`. The narrower form missed
# `# Adds Charlie relay (paper III)` in README.md and the identical comment in
# docker-compose.multihop.yml -- two of the sites this widening exists to catch.
# Measured: reverting those two files' citations left the guard green.
# The false-positive risk is small because the pattern below ALSO requires a
# section sign or a subsection separator on the same line.
CITES_THE_PAPER_RE = re.compile(r"2604\.05599|Spooren|\bpaper\b", re.IGNORECASE)

# docs/paper_mapping.md's QuLore table is deliberately out of scope: that is
# arXiv:2511.22416, CC BY-NC-ND, which this repository does NOT redistribute
# (see docs/references.md). Its numbering cannot be checked against a local
# copy, so "correcting" it would be a guess dressed as a fix. The exclusion is
# by explicit marker rather than by line number so it cannot drift.
QULORE_TABLE_MARKER = "## QuLore"

# Files that RECORD the correction, and so have to quote the wrong citation in
# order to say what was wrong. Every one of them must also name the right
# anchor, checked below -- otherwise the exemption becomes the place a bad
# citation hides. Keep this small; a source file has no business being here.
#
# This list exists because the first version of this guard failed on the very
# commit that introduced it: the checklist row describing the fix quotes the
# string the row forbids. The same trap caught the SeQUeNCe backend guard
# (`depolarizing_rate`) and the log-export guard (`logService`).
DOCUMENTS_THE_CORRECTION = {
    "tests/test_paper_budgets.py",
    "VERIFICATION_CHECKLIST.md",
    "docs/decisions.md",
}
RIGHT_ANCHOR = "Table 1"


def _paper_text() -> str:
    if not PAPER_PDF.exists():
        pytest.skip(f"{PAPER_PDF.name} not present")
    if not shutil.which("pdftotext"):
        pytest.skip("pdftotext (poppler-utils) not installed")
    return subprocess.run(
        ["pdftotext", str(PAPER_PDF), "-"],
        capture_output=True, text=True, check=True,
    ).stdout


def test_the_paper_has_one_table_and_it_is_table_1():
    """Read the shipped PDF: no Roman numerals, one table, named sections."""
    text = _paper_text()

    captions = re.findall(r"^\s*Table\s+(\S+)\.", text, re.MULTILINE)
    assert captions, "no table caption found; has the PDF been replaced?"
    assert set(captions) == {"1"}, (
        f"expected exactly one table numbered 1, found captions {captions}. "
        "Citations across this repository say 'Table III'."
    )
    assert not re.search(r"^\s*(?:II|III|IV|V|VI)\.\s", text, re.MULTILINE), (
        "the paper appears to use Roman-numeral sections after all; the "
        "citations in this repository were changed on the basis that it does not"
    )
    for heading in REAL_SECTIONS:
        assert re.search(rf"^{re.escape(heading)}$", text, re.MULTILINE), (
            f"expected a section headed {heading!r}"
        )


def test_the_budgets_are_the_numbers_printed_in_table_1():
    """Derive the totals from the paper instead of trusting the transcription.

    Table 1 lists three components; this repository splits the same traffic
    across phases, so the per-component rows are what can be compared.
    """
    text = _paper_text()
    rows = {}
    for comp in ("WireGuard", "Arnika", "Rosenpass"):
        m = re.search(rf"^{comp}\s*\n\s*(\d+)\s*\n\s*(\d+)\s*$", text, re.MULTILINE)
        assert m, f"could not read the {comp} row of Table 1"
        rows[comp] = (int(m.group(1)), int(m.group(2)))

    assert rows == {"WireGuard": (3, 398), "Arnika": (2, 78), "Rosenpass": (4, 4772)}
    assert sum(p for p, _ in rows.values()) == paper_budgets.PAPER_TOTAL_PACKETS
    assert sum(b for _, b in rows.values()) == paper_budgets.PAPER_TOTAL_BYTES


def test_no_tracked_file_cites_a_section_the_paper_does_not_have():
    """Text guard, so this holds even where pdftotext is unavailable."""
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split()

    offenders = []
    for rel in tracked:
        p = ROOT / rel
        if not p.is_file() or p.suffix in {".pdf", ".png", ".jpg", ".gif", ".webm"}:
            continue
        try:
            body = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if rel in DOCUMENTS_THE_CORRECTION:
            if any(bad in body for bad in WRONG_CITATIONS):
                assert RIGHT_ANCHOR in body, (
                    f"{rel} is exempt because it documents the correction, but "
                    f"it quotes a wrong citation without naming {RIGHT_ANCHOR!r}. "
                    "The exemption is for explaining the fix, not for carrying "
                    "the defect."
                )
            continue
        for bad in WRONG_CITATIONS:
            if bad in body:
                offenders.append(f"{rel}: {bad!r}")

        # Grammar pass. Scoped per LINE so a file may legitimately discuss
        # another paper's Roman numbering elsewhere.
        haystack = body.split(QULORE_TABLE_MARKER)[0] if rel == "docs/paper_mapping.md" else body
        for line_no, line in enumerate(haystack.splitlines(), 1):
            m = SECTION_SIGN_ROMAN_RE.search(line)
            if m:
                offenders.append(f"{rel}:{line_no}: Roman section {m.group(0)!r}")
                continue
            if CITES_THE_PAPER_RE.search(line):
                m = SUBSECTION_ROMAN_RE.search(line)
                if m:
                    offenders.append(f"{rel}:{line_no}: Roman subsection {m.group(0)!r}")

    # The Spooren table's rows do not each name the paper, so its section column
    # is checked unconditionally -- that column exists to cite it.
    mapping = ROOT / "docs" / "paper_mapping.md"
    if mapping.is_file():
        text = mapping.read_text(encoding="utf-8").split(QULORE_TABLE_MARKER)[0]
        for line_no, line in enumerate(text.splitlines(), 1):
            if not line.startswith("|") or line.startswith("|---"):
                continue
            first_cell = line.split("|")[1] if line.count("|") >= 2 else ""
            m = SUBSECTION_ROMAN_RE.search(first_cell) or re.match(
                r"\s*[IVX]{1,4}(\.[A-F])?\s*$", first_cell)
            if m:
                offenders.append(
                    f"docs/paper_mapping.md:{line_no}: section column reads "
                    f"{first_cell.strip()!r}, a numbering the paper does not use")

    assert not offenders, (
        "arXiv:2604.05599 has no Roman-numeral sections and exactly one table "
        "(Table 1, in Evaluation / Test 1 - Prototype Validation). The setup "
        "times 10.27 s and 10.62 s are in Test 2 - Long Distance, and the "
        "240-720 s cascade is in the Fail-Safe Mechanism subsection of "
        "Implementation. Wrong citations:\n  " + "\n  ".join(offenders)
    )
