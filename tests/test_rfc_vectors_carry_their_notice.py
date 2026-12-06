"""Vectors copied from RFCs carry their notice, are listed, and stay out of the page.

`services/webui-frontend/src/lib/*/vectors/` hold examples copied from RFCs as
test vectors for the PKI and TLS lab libraries. The IETF Trust Legal Provisions 5.0
license an RFC's Code Components under the Revised BSD License, whose text a
copied component must carry (sections 4.c and 4.e), and ask that it name the
RFC it came from (section 4.d). This holds every file there to that, holds
NOTICE and docs/THIRD_PARTY_NOTICES.md to listing it, and holds the page's own
code to never importing one, so no vector is bundled into the site.

An Internet-Draft is an IETF Document under the same provisions; a file copied
from one names the draft with its version where section 4.d's note names an RFC
(this project's reading), since a draft's text changes from one version to the next.

A file copied from a C2SP specification (c2sp.org), which C2SP licenses under
CC BY 4.0, names the specification and its version, says so with the licence's
link instead of the Revised BSD text, and is named after both.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FRONTEND_SRC = ROOT / "services" / "webui-frontend" / "src"
VECTOR_DIRS = sorted(FRONTEND_SRC.glob("lib/*/vectors"))
NOTICE = ROOT / "NOTICE"
THIRD_PARTY = ROOT / "docs" / "THIRD_PARTY_NOTICES.md"

BSD_CLAUSES = (
    "Redistribution and use in source and binary forms, with or without",
    "Redistributions of source code must retain the above copyright notice",
    "Redistributions in binary form must reproduce the above copyright notice",
    "Neither the name of Internet Society, IETF or IETF Trust, nor the names of",
    'THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"',
)


C2SP_LICENCE = "C2SP specifications are licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0"
CC_BY_4 = "https://creativecommons.org/licenses/by/4.0/"


def _vector_files() -> list[Path]:
    return sorted(p for d in VECTOR_DIRS for p in d.glob("*.ts"))


def _flat(text: str) -> str:
    """The comment text with its leading ` * ` and line breaks folded away."""
    return re.sub(r"\s+", " ", re.sub(r"(?m)^\s*\*\s?", "", text))


def test_there_are_vectors_to_check():
    assert {d.parent.name for d in VECTOR_DIRS} >= {"pki", "tls"}, f"vector directories: {VECTOR_DIRS}"
    assert _vector_files(), "no vector files under src/lib/*/vectors"


@pytest.mark.parametrize("path", _vector_files(), ids=lambda p: p.name)
def test_each_file_names_its_rfc_and_carries_the_licence(path: Path):
    text = _flat(path.read_text(encoding="utf-8"))
    c2sp = re.search(r"\(c2sp\.org/([a-z0-9-]+)\), version v(\d+)\.(\d+)\.(\d+)", text)
    if c2sp:
        assert C2SP_LICENCE in text and CC_BY_4 in text, f"{path.name} lacks C2SP's CC BY 4.0 statement or the licence's link"
        stem = path.stem.lower()
        assert "c2sp" in stem and c2sp.group(1).replace("-", "") in stem, f"{path.name} is from c2sp.org/{c2sp.group(1)}; name the file after it"
        assert f"v{c2sp.group(2)}{c2sp.group(3)}{c2sp.group(4)}" in stem, f"{path.name} says it is from version v{'.'.join(c2sp.groups()[1:])}; name the file after it"
        return
    m = re.search(r"This code was derived from IETF (?:RFC (\d+)|Internet-Draft (draft-[a-z0-9-]+-(\d{2})))\.", text)
    assert m, f"{path.name} does not say which RFC or Internet-Draft it was derived from (TLP 5.0 section 4.d)"
    assert re.search(r"Copyright \(c\) \d{4} IETF Trust and the persons identified as authors of the code\.", text), \
        f"{path.name} lacks the IETF Trust copyright line of the Revised BSD License"
    missing = [c for c in BSD_CLAUSES if _flat(c) not in text]
    assert not missing, f"{path.name} lacks part of the Revised BSD License text: {missing}"
    if m.group(1):
        assert f"rfc{m.group(1)}" in path.stem.lower(), f"{path.name} says it is from RFC {m.group(1)}; name the file after it"
    else:
        assert f"draft{m.group(3)}" in path.stem.lower(), f"{path.name} says it is from {m.group(2)}; name the file after its version"


@pytest.mark.parametrize("path", _vector_files(), ids=lambda p: p.name)
def test_each_file_is_listed_in_notice_and_third_party_notices(path: Path):
    rel = path.relative_to(ROOT).as_posix()
    assert rel in NOTICE.read_text(encoding="utf-8"), f"NOTICE does not list {rel}"
    assert rel in THIRD_PARTY.read_text(encoding="utf-8"), f"docs/THIRD_PARTY_NOTICES.md does not list {rel}"


def test_only_tests_import_a_vector():
    importers = []
    for p in FRONTEND_SRC.rglob("*"):
        if p.suffix not in {".ts", ".tsx"} or re.search(r"\.test\.tsx?$", p.name) or any(d in p.parents for d in VECTOR_DIRS):
            continue
        if re.search(r"""from\s+["'][^"']*/vectors/""", p.read_text(encoding="utf-8")):
            importers.append(p.relative_to(ROOT).as_posix())
    assert not importers, f"page code imports RFC test vectors, which would bundle them: {importers}"
