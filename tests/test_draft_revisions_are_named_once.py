"""
The Internet-Draft revisions that /ca's Merkle Tree Certificates section and alternateCerts.ts follow are named once,
in services/webui-frontend/src/lib/pki/drafts.ts, and every file of this repository that names one of the drafts by its
full name names that revision (VERIFICATION_CHECKLIST row 7.28). A new revision is then taken up everywhere, or this test
lists each place it was not. CHANGELOG.md is left out: each entry records what a change followed when it was made.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DRAFTS = ROOT / "services" / "webui-frontend" / "src" / "lib" / "pki" / "drafts.ts"
NAMES = {"MTC_DRAFT": "draft-ietf-plants-merkle-tree-certs", "TAI_DRAFT": "draft-ietf-tls-trust-anchor-ids",
         "LDP_DRAFT": "draft-ietf-plants-mtc-ldp", "ALTERNATES_DRAFT": "draft-davidben-lamps-turducken-certs"}
SKIP_DIRS = {".git", "node_modules", "submodules", "dist", ".venv", "venv", "__pycache__", ".pytest_cache"}
SKIP_FILES = {"CHANGELOG.md"}
TEXT_SUFFIXES = {
    ".ts",
    ".tsx",
    ".md",
    ".py",
    ".java",
    ".yml",
    ".yaml",
    ".go",
    ".mjs",
    ".js",
    ".sh",
    ".json",
    ".txt",
    "",
}


def pinned() -> dict[str, str]:
    text = DRAFTS.read_text(encoding="utf-8")
    pins = {}
    for const, base in NAMES.items():
        m = re.search(rf'export const {const} = "({re.escape(base)}-\d\d)";', text)
        assert m, f"drafts.ts does not declare {const} as {base}-NN"
        pins[base] = m.group(1)
    return pins


def stale(text: str, pins: dict[str, str]) -> list[tuple[int, str, str]]:
    """Each full name of one of the drafts in `text` that is not the pinned revision, with its line."""
    found = []
    for base, pin in pins.items():
        for m in re.finditer(rf"{re.escape(base)}-\d\d(?!\d)", text):
            if m.group(0) != pin:
                found.append((text.count("\n", 0, m.start()) + 1, m.group(0), pin))
    return found


def repository_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if (
            any(part in SKIP_DIRS for part in rel.parts)
            or path.name in SKIP_FILES
            or path.suffix not in TEXT_SUFFIXES
        ):
            continue
        try:
            yield rel, path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue


def test_drafts_ts_names_one_revision_of_each_draft():
    pins = pinned()
    assert set(pins) == set(NAMES.values())


def test_every_full_name_in_the_repository_is_the_pinned_revision():
    pins = pinned()
    wrong = [
        f"{rel}:{line}: {name}, but drafts.ts names {pin}"
        for rel, text in repository_files()
        for line, name, pin in stale(text, pins)
    ]
    assert not wrong, "\n".join(wrong)


def test_the_page_and_the_cbom_read_the_revisions_from_drafts_ts():
    section = (ROOT / "services/webui-frontend/src/components/MtcSection.tsx").read_text(encoding="utf-8")
    cbom = (ROOT / "services/webui-frontend/src/lib/cbom/cbom.ts").read_text(encoding="utf-8")
    assert "This follows {MTC_DRAFT} and {TAI_DRAFT}, Internet-Drafts of {DRAFTS_DATE}" in section
    assert 'from "../pki/drafts"' in cbom and "${MTC_DRAFT}" in cbom


def test_the_check_finds_an_older_revision_and_passes_the_pinned_one():
    # Built from parts, so that this file does not itself name an older revision.
    base = NAMES["MTC_DRAFT"]
    pin, older = f"{base}-{9:02d}", f"{base}-{8:02d}"
    pins = {base: pin}
    assert stale(f"follows {pin}.", pins) == []
    assert stale(f"x\nfollows {older} section 4", pins) == [(2, older, pin)]
    assert stale(f"{pin}0", pins) == []
