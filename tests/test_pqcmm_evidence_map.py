"""docs/pqcmm-evidence-map.md cites only questions of the pinned PQCMM model and rows of the checklist,
and claims no level (checklist row 7.27).

The map tells a reader of the PKI Consortium's PQC Maturity Model which of this repository's checks are the
kind of evidence five of its questions name. A map that cited a question the model does not have, a checklist
row that does not exist, or a model file other than the release it names would send that reader to nothing;
one that stated a PQCMM level would claim an assessment no one made.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAP = (ROOT / "docs/pqcmm-evidence-map.md").read_text(encoding="utf-8")
MODEL_PATH = ROOT / "docs/pqcmm/pqcmm-model-1.1.0.yaml"
MODEL = MODEL_PATH.read_text(encoding="utf-8")
CHECKLIST = (ROOT / "VERIFICATION_CHECKLIST.md").read_text(encoding="utf-8")
#: The release v1.1.0's SHA256SUMS line for the model, checked on 2026-12-03.
PINNED = "c1fa85dd27b50a4a069da67bdfac2681a296d62c315f4aca62de6282284ed8c9"


def test_the_model_is_the_release_file_the_map_names():
    assert hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest() == PINNED
    assert PINNED in MAP
    assert re.search(r"^  version: ['\"]?1\.1\.0['\"]?$", MODEL, re.M), "the model's own version is not 1.1.0"


def test_every_question_the_map_names_is_in_the_model():
    named = re.findall(r"^\| (\d+\.\d+\.\d+) \|", MAP, re.M)
    in_model = set(re.findall(r"\bid: ['\"]?(\d+\.\d+\.\d+)['\"]?", MODEL))
    assert named == ["1.5.1", "1.5.2", "2.3.1", "2.3.2", "2.3.3"]
    assert len(in_model) == 98
    assert set(named) <= in_model


def test_every_checklist_row_the_map_names_exists():
    cited = set(re.findall(r"\b(4\.4[a-z]\.\d+)\b", MAP))
    rows = set(re.findall(r"^\| (4\.4[a-z]\.\d+) \|", CHECKLIST, re.M))
    assert len(cited) >= 30
    assert cited <= rows, sorted(cited - rows)


def test_it_says_what_it_is_not_and_claims_no_level():
    assert "It is not an assessment under PQCMM, states no level, and has not been reviewed by the PKI Consortium." in MAP
    assert not re.search(r"\bLevel [0-5]\b", MAP)
    assert not re.search(r"\b(certified|compliant|validated)\b", MAP, re.I)


def test_the_model_keeps_its_licence():
    licence = (ROOT / "docs/pqcmm/LICENSE").read_text(encoding="utf-8")
    assert licence.startswith("MIT License")
    assert "Copyright (c) 2022 PKI Consortium" in licence
