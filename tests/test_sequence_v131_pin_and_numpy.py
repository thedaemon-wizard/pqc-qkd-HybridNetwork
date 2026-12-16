"""SeQUeNCe is pinned at v1.3.1 (2026-10-17), and its numpy range holds against the KME's numpy pin.

The bump is checked against the index and the submodule's pyproject: version 1.3.1, numpy>=2.3.5, and
services/bb84-kme/requirements.txt pins numpy==2.5.3, which satisfies that range. The licence file is
Argonne's OPEN SOURCE LICENSE (BSD-3-Clause-equivalent terms). The sequence backend's before/after run
is tests/test_sequence_backend_actually_uses_sequence.py, run in CI inside the bb84-kme image.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUB = ROOT / "submodules" / "SeQUeNCe"
PIN = "6e54894351d745570b31da07a9337636d02d7481"


def _gitlink(path: str) -> str:
    out = subprocess.run(["git", "ls-files", "-s", path], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    parts = out.split()
    assert parts and parts[0] == "160000", f"{path} is not a gitlink: {out!r}"
    return parts[1]


def test_the_pin_is_v131():
    assert _gitlink("submodules/SeQUeNCe") == PIN
    pyproject = (SUB / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "1.3.1"' in pyproject


def test_the_numpy_range_holds_against_the_kme_pin():
    pyproject = (SUB / "pyproject.toml").read_text(encoding="utf-8")
    assert '"numpy>=2.3.5"' in pyproject
    req = (ROOT / "services" / "bb84-kme" / "requirements.txt").read_text(encoding="utf-8")
    m = re.search(r"^numpy==(\d+)\.(\d+)\.(\d+)$", req, re.M)
    assert m, "requirements.txt has no numpy==x.y.z pin"
    version = tuple(int(x) for x in m.groups())
    assert version >= (2, 3, 5), f"numpy pin {version} is below SeQUeNCe's numpy>=2.3.5"
    assert version == (2, 5, 3)


def test_the_license_is_argonne_open_source():
    licence = (SUB / "LICENSE").read_text(encoding="utf-8")
    assert "OPEN SOURCE LICENSE" in licence
    assert "UChicago Argonne, LLC" in licence
    assert "Redistributions of source code must retain" in licence
    assert "Neither the name of the copyright holder" in licence


def test_the_version_is_named_in_the_notices():
    notices = (ROOT / "docs" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "pinned to `6e548943`" in notices
    assert "**v1.3.1**" in notices
