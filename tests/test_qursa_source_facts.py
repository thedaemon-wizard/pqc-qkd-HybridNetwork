"""qursa-uc3m's provider and wrapper are pinned as source-only submodules.

The pins are the provider's tag 0.3.0 and the wrapper's commit 666ecd47, past its
tag 0.1.1: the pair the provider README's compatibility table names. The guards
here read metadata, names, the wire format and source constants. Nothing builds
or executes either upstream, no key is requested or supplied, and the strongSwan
plugin is not a submodule.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVIDER = ROOT / "submodules" / "qkd-kem-provider"
WRAPPER = ROOT / "submodules" / "qkd-etsi-api-c-wrapper"
PROVIDER_PIN = "b49d9c23529959175b82545de5044760c29f3499"
WRAPPER_PIN = "666ecd471284e5e18bf906afbf3e9f67c6aef929"


def _gitlink(path: str) -> str:
    out = subprocess.run(["git", "ls-files", "-s", path], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    parts = out.split()
    assert parts and parts[0] == "160000", f"{path} is not a gitlink: {out!r}"
    return parts[1]


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


def test_the_pins_and_the_compatibility_pair():
    assert _gitlink("submodules/qkd-kem-provider") == PROVIDER_PIN
    assert _gitlink("submodules/qkd-etsi-api-c-wrapper") == WRAPPER_PIN
    readme = _flat(PROVIDER / "README.md")
    assert "| 0.3.0 | `666ecd4` | provider-to-provider EVP delegation |" in readme
    provider_cmake = (PROVIDER / "CMakeLists.txt").read_text(encoding="utf-8")
    assert "project(qkd-kem-provider VERSION 0.3.0 LANGUAGES C)" in provider_cmake
    wrapper_cmake = _flat(WRAPPER / "CMakeLists.txt")
    assert "project(qkd-etsi-api-c-wrapper VERSION 1.0 LANGUAGES C)" in wrapper_cmake
    gitmodules = (ROOT / ".gitmodules").read_text(encoding="utf-8")
    for path in ("submodules/qkd-kem-provider", "submodules/qkd-etsi-api-c-wrapper"):
        block = gitmodules.split(f'[submodule "{path}"]', 1)[1].split("[submodule", 1)[0]
        assert "shallow = true" in block and "update = none" in block


def test_the_licences_are_mit_as_the_licence_files_say():
    provider = (PROVIDER / "LICENSE.txt").read_text(encoding="utf-8")
    assert "MIT License" in provider
    assert "Copyright (C) 2024-2026 Javier Blanco-Romero (UC3M, QURSA project)" in provider
    assert "Copyright (c) 2016-2024 The Open Quantum Safe project authors" in provider
    wrapper = (WRAPPER / "LICENSE.txt").read_text(encoding="utf-8")
    assert "MIT License" in wrapper and "QURSA Project" in wrapper and "Universidade de Vigo" in wrapper
    header = (WRAPPER / "include" / "qkd_etsi_api.h").read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: MIT" in header
    notices = (ROOT / "docs" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "pinned to `b49d9c23`" in notices and "the tag **0.3.0**" in notices
    assert "pinned to `666ecd47`" in notices and "16 commits past its latest release 0.1.1" in notices
    assert "GitHub's detector reports NOASSERTION" in notices
    assert "CI-only source read, not built or run" in notices


def test_the_provider_build_options_and_subject():
    readme = _flat(PROVIDER / "README.md")
    assert "OpenSSL 3.x or 4.x" in readme
    assert "There is no liboqs build dependency" in readme
    assert "provider-to-provider" in readme and "composition: the QKD half is implemented here" in readme
    assert "-DETSI_014_API=ON" in readme and "-DETSI_004_API=OFF" in readme and "-DQKD_BACKEND=simulated" in readme
    assert "ETSI 004 requires `QKD_KEY_ID_CH=ON`" in readme
    cmake = (PROVIDER / "CMakeLists.txt").read_text(encoding="utf-8")
    assert 'option(QKD_KEY_ID_CH "Carry the QKD key identifier in the TLS key share" OFF)' in cmake
    assert 'option(ETSI_004_API "Use the ETSI GS QKD 004 API" OFF)' in cmake
    assert 'option(ETSI_014_API "Use the ETSI GS QKD 014 API" ON)' in cmake
    assert "find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto SSL)" in cmake
    assert "ETSI 004 requires QKD_KEY_ID_CH=ON so both peers can join the stream before GET_KEY" in cmake


def test_the_provider_names_and_codepoints():
    readme = _flat(PROVIDER / "README.md")
    assert "`qkd_mlkem512`, `qkd_mlkem768`, and `qkd_mlkem1024`" in readme
    algorithms = _flat(PROVIDER / "qkdkem" / "algorithms.h")
    assert 'X(mlkem512, "qkd_mlkem512", 0x304a, 128, "ML-KEM-512", "mlkem512", NULL,' in algorithms
    assert '"MLKEM512")' in algorithms
    assert 'X(mlkem768, "qkd_mlkem768", 0x3768, 192, "ML-KEM-768", "mlkem768", NULL,' in algorithms
    assert '"MLKEM768")' in algorithms
    assert 'X(mlkem1024, "qkd_mlkem1024", 0x3024, 256, "ML-KEM-1024", "mlkem1024",' in algorithms
    assert '"MLKEM1024")' in algorithms
    assert 'X(efrodo640aes, "qkd_efrodo640aes", 0x3006,' in algorithms
    assert 'X(efrodo1344shake, "qkd_efrodo1344shake", 0x300b,' in algorithms
    assert "Existing qkd_* names and code points retain their v1 values." in algorithms
    assert "QKDKEM_CODEPOINT_<ALGORITHM>" in readme
    tls_model = (ROOT / "services" / "webui-frontend" / "src" / "lib" / "tls" / "hybrid.ts").read_text(encoding="utf-8")
    assert "X25519MLKEM768: 0x11ec" in tls_model
    assert "qkd_" not in tls_model


def test_the_wire_format_and_failure_notes():
    protocol = _flat(PROVIDER / "docs" / "protocol.md")
    raw = (PROVIDER / "docs" / "protocol.md").read_text(encoding="utf-8")
    assert "key_share  = pq_public     || qkd_key_id" in raw
    assert "ciphertext = pq_ciphertext || qkd_key_id" in raw
    assert "secret     = pq_secret     || qkd_key" in raw
    assert "`qkd_key_id` is always 16 bytes and `qkd_key` is 32 bytes." in protocol
    assert "For `qkd_mlkem768` the share is 1200 bytes, the ciphertext 1104 bytes and the shared secret 64 bytes." in protocol
    assert "Version 0.2.0 deliberately keeps direct concatenation." in protocol
    assert "`QKD_KEY_ID_CH=OFF`" in protocol and "`QKD_KEY_ID_CH=ON`" in protocol
    assert "ETSI 004 requires this mode" in protocol
    assert "Failures are fail-closed" in protocol
    assert "QKD identifiers in ClientHello are unauthenticated" in protocol
    assert "an abandoned HelloRetryRequest share cannot be returned through ETSI 014" in protocol
    assert "The provider compares the ciphertext identifier with the original key-share identifier before decapsulation" in protocol
    assert "does not implement certificate keys, PEM/DER encoding, signatures, or direct liboqs calls" in _flat(PROVIDER / "README.md")


def test_the_wrapper_key_constants_and_simulated_backend():
    header = (WRAPPER / "include" / "qkd_etsi_api.h").read_text(encoding="utf-8")
    assert "#define QKD_KEY_SIZE 32" in header
    assert "#define QKD_KEY_SIZE_BITS (QKD_KEY_SIZE * QKD_BITS_PER_BYTE)" in header
    assert "#define QKD_KSID_SIZE 16" in header
    simulated = _flat(WRAPPER / "src" / "etsi014" / "backends" / "simulated.c")
    assert "#define MAX_KEYS 16" in simulated
    assert "#define KEY_SIZE_BYTES 32" in simulated
    assert "RAND_bytes(material, sizeof(material))" in simulated
    assert "uuid_generate_random(uuid)" in simulated
    assert "size != QKD_KEY_SIZE_BITS" in simulated
    assert "sim_get_key(" in simulated and "sim_get_key_with_ids(" in simulated
    assert "OPENSSL_cleanse(&key_store[matched_indices[i]]" in simulated
    readme = _flat(WRAPPER / "README.md")
    assert "`simulated` backend is intended for same-process tests" in readme
    assert "not shared by separate client and server processes" in readme
    assert "Multi-process integration tests shall use a shared KME backend" in readme
    assert "ETSI 014 key request and status sizes are expressed in bits" in readme
    assert "use `QKD_KEY_SIZE_BITS`" in readme
    cmake = (WRAPPER / "CMakeLists.txt").read_text(encoding="utf-8")
    assert 'set(QKD_BACKEND "simulated" CACHE STRING' in cmake
    assert "find_package(OpenSSL REQUIRED)" in cmake


def test_the_page_side_still_models_its_own_flow_and_requires_a_256_bit_key():
    delivery = (ROOT / "services" / "webui-frontend" / "src" / "lib" / "sim" / "keyDelivery.ts").read_text(encoding="utf-8")
    assert "export const SENTINEL_BYTES = 16;" in delivery
    assert 'export const SENTINEL_TEXT = "sentinel: 16 zero bytes";' in delivery
    assert "key.bits === 256" in delivery
    assert "in-band" in delivery
    keylab = (ROOT / "services" / "webui-frontend" / "src" / "lib" / "sim" / "keyLab.ts").read_text(encoding="utf-8")
    assert '{ id: "etsi014-256", label: "ETSI GS QKD 014: a 256-bit key' in keylab
    assert "keyBits: 256" in keylab
    keyrate = _flat(ROOT / "docs" / "keyrate.md")
    assert "Qursa provider and wrapper, source facts only (2026-12-24)." in keyrate
    assert "compared by source facts, not built or run" in _flat(ROOT / "docs" / "references.md")
    assert "16-byte binary ID to the share/ciphertext" in keyrate
    assert "strongSwan plugin's string Key ID in-band and its 16-zero-byte sentinel" in keyrate


def test_nothing_in_this_repository_builds_or_runs_qursa():
    names = ("qursa", "qkd-kem-provider", "qkd-etsi-api-c-wrapper", "qkd_mlkem")
    roots = ("services", "scripts", "tools", "nodes", "deploy")
    hits = []
    for root in roots:
        for path in (ROOT / root).rglob("*"):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore").lower()
            except OSError:
                continue
            if any(name in text for name in names):
                hits.append(str(path.relative_to(ROOT)))
    assert hits == [], f"runtime files mention qursa: {sorted(hits)}"
    workflows = []
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        for line in path.read_text(encoding="utf-8").splitlines():
            low = line.lower()
            if any(name in low for name in names) and any(cmd in low for cmd in ("cmake", "ctest", "openssl", "pytest", "pip ")):
                workflows.append(f"{path.name}: {line.strip()[:120]}")
    assert workflows == [], "a CI workflow builds, tests or runs qursa: " + "\n".join(workflows)
