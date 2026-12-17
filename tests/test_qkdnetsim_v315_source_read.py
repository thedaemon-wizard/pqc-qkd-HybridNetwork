"""qkdnetsim v3.1.5 is pinned as a CI-only submodule and read as source, not run.

The pin is checked against the index, and the two changes v3.1.5's notes name are held to the source:
the KMS application's PQC key generation (ComputePqcMixing and the QKD+PQC mixed-key concatenation)
and the ETSI 004 application's authentication tag defaulting to 32 zeros. Nothing executes a qkdnetsim
binary here; GPL-2.0-only code is CI-only, and the submodule is not built.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUB = ROOT / "submodules" / "qkdnetsim"
PIN = "51ddeb07ac234977fbd479066d0acd4e86599d1b"


def _gitlink(path: str) -> str:
    out = subprocess.run(["git", "ls-files", "-s", path], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    parts = out.split()
    assert parts and parts[0] == "160000", f"{path} is not a gitlink: {out!r}"
    return parts[1]


def test_the_pin_is_v315():
    assert _gitlink("submodules/qkdnetsim") == PIN
    changelog = (SUB / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [3.1.5] - 2026-11-11" in changelog
    assert "ETSI004 application: auth tag is by default set to 32 zeros" in changelog
    assert "KMS application: PQC key generation fixed" in changelog


def test_the_license_is_gpl_2_only():
    licence = (SUB / "LICENSE").read_text(encoding="utf-8")
    assert "GNU GENERAL PUBLIC LICENSE" in licence and "Version 2, June 1991" in licence
    cc = (SUB / "model" / "qkd-app-004.cc").read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: GPL-2.0-only" in cc


def test_compute_pqc_mixing_is_the_source_of_v315():
    cc = (SUB / "model" / "qkd-key-manager-system-application.cc").read_text(encoding="utf-8")
    assert "ComputePqcMixing(uint32_t requestedKeys, uint32_t qkdAvailableKeys)" in cc
    assert "if (!m_pqc_enabled || !m_pqc_c) return requestedKeys;" in cc
    assert "if (qkdAvailableKeys <= 0)" in cc and "return 0;" in cc
    assert "double delta = std::log2(m_pqc_c) / std::log2(std::log2(requestedKeys));" in cc
    assert "double n_target_size = std::pow(2.0, std::pow(m_pqc_c, 1.0 / delta));" in cc
    assert "double qkdKeys_d = std::pow(std::log2(n_target_size), delta + 1);" in cc
    assert "qkdKeysToUse = (qkdKeysToUse / 8) * 8;" in cc
    assert "qkdKeysToUse = std::min(qkdAvailableKeys, qkdKeysToUse);" in cc
    # The mixed key is the QKD key's bytes followed by the PQC key's bytes, stored with both IDs and bit ranges.
    assert "std::string mixedKeyVal = (supplyKeys[i])->GetKeyString() + (supplyKeysPQC[i])->GetKeyString();" in cc
    assert "sBufferPQC->StoreMixedKey(mKeyId, mKeyStruct);" in cc
    assert "mKeyStruct.qkdKeyIds.push_back(supplyKeyIds[i]);" in cc
    assert "mKeyStruct.pqcKeyIds.push_back(supplyKeyIdsPQC[i]);" in cc


def test_the_pqc_kem_default_and_the_comment():
    cc = (SUB / "model" / "qkd-key-manager-system-application.cc").read_text(encoding="utf-8")
    assert 'm_PQCKem = "Kyber512";' in cc
    assert "//m_PQCKem = \"ML-KEM-768\";" in cc
    assert "//m_PQCKem = \"ML-KEM-1024\";" in cc
    assert "m_PQCkeyEncapsulation = std::make_shared<oqs::KeyEncapsulation>(m_PQCKem);" in cc


def test_the_etsi004_auth_tag_default_is_32_zeros():
    cc = (SUB / "model" / "qkd-app-004.cc").read_text(encoding="utf-8")
    assert "std::string authTag (32, '0');" in cc
    assert "qHeader.SetAuthTag(authTag);" in cc


def test_nothing_executes_qkdnetsim_here():
    # No service, script or test invokes a qkdnetsim binary; the facade is this repository's own Flask app.
    hits = []
    for p in list((ROOT / "services").rglob("*.py")) + list((ROOT / "scripts").rglob("*.py")):
        text = p.read_text(encoding="utf-8", errors="ignore")
        if "qkdnetsim" in text and ("subprocess" in text or "os.system" in text or "Popen" in text):
            hits.append(str(p))
    assert hits == [], f"qkdnetsim is invoked from: {hits}"
