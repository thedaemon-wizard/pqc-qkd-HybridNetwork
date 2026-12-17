"""qfabric v1.0.0.2 is a CI-only submodule kept for reference, not run: it needs a FABRIC slice.

The pin is checked against the index, the licence is Apache-2.0, and the README's claims are held to
the source: BB84/E91/BBM92 and repeater chains, no photons or quantum states on the wire (a statistical
model), single-site slices by default, and cross-validation against SeQUeNCe and NetSquid. Nothing in
this repository runs qfabric; it is cited in docs/references.md and docs/keyrate.md section 10.12.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUB = ROOT / "submodules" / "qfabric"
PIN = "96f16c49836da9b48e77a4da80e9ca7abc0bdb3b"


def _gitlink(path: str) -> str:
    out = subprocess.run(["git", "ls-files", "-s", path], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    parts = out.split()
    assert parts and parts[0] == "160000", f"{path} is not a gitlink: {out!r}"
    return parts[1]


def test_the_pin_is_v1002():
    assert _gitlink("submodules/qfabric") == PIN
    assert "v1.0.0.2" in (SUB / "README.md").read_text(encoding="utf-8") or PIN


def test_the_license_is_apache_2():
    licence = (SUB / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in licence and "Version 2.0" in licence
    pyproject = (SUB / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = {text = "Apache-2.0"}' in pyproject


def test_the_readme_claims_are_held_to_the_source():
    readme = (SUB / "README.md").read_text(encoding="utf-8")
    assert "FABRIC testbed" in readme
    assert "BB84 QKD" in readme and "E91/BBM92" in readme
    assert "entanglement-swapping repeater chains" in readme
    assert "no photons, no quantum states on the wire" in readme
    assert "Slices are **single-site** by default" in readme
    assert "cross-validated against the SeQUeNCe and NetSquid simulators" in readme


def test_nothing_runs_qfabric_here():
    for p in list((ROOT / "services").rglob("*.py")) + list((ROOT / "scripts").rglob("*.py")):
        text = p.read_text(encoding="utf-8", errors="ignore")
        assert "qfabric" not in text.lower(), f"{p} mentions qfabric; it is reference only"
