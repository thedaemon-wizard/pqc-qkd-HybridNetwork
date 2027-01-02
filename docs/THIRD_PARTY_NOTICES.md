# Third-Party Notices

This repository incorporates the following open-source software: its git
submodules first, then the packages and images its services and WebUI are
built from. Each retains its original copyright notice and licence terms. Rows
are kept short; the longer history of a pin is under
[Notes per dependency](#notes-per-dependency).

| Submodule | License | Project | Phase | Activity (verified 2026-12-27) |
|---|---|---|---|---|
| `arnika` | Apache-2.0 | [arnika-project/arnika](https://github.com/arnika-project/arnika) — initial prototype and v1.x developed at CANCOM Converged Services GmbH under EU EUROQCI / QCI-CAT (DIGITAL-2021-QCI-01, No. 101091642, co-funded by Austria's National Foundation for Research, Technology and Development; the project ran from 2023-01-01 to 2026-03-31); maintained at XBC Digital GmbH since Q2 2026 | 0–7, 9 | pinned to `6210bd8` (2026-12-07), the tag **v2.0.0**, arnika's first release since `v1.0.1`, tagged on `main`. It carries PR #60 (merged on 2026-12-01 as `cd11bea`), which makes the PRIMARY a fixed role chosen by the configuration (`SERVER_ADDRESS` on the PRIMARY, `LISTEN_ADDRESS` on the BACKUP; `ARNIKA_ID` is no longer read) and changes the HMAC direction labels and the ACK payload, so the two peers of a pair move to it together; after #60 it raises the Go toolchain to 1.27.4 and adds an optional FIPS 140-3 build. Before #60, `main` took PR #51 (`pqc-hpke`), merged as `c850db6`, and the four pull requests #54 to #57, which harden its key_id exchange. Post-v1.x work, not the `v1.x` branch. The previous pin was `0bb8401`, `main` after #57, and before it `f4cf9ba`, #51's head from 2026-09-24 to 2026-09-30, at which the before/after measurement was made. Three fixes reported from this project are in it (#42, #44, #49). Checked 2026-12-28. See [arnika](#arnika). |
| `liboqs` | MIT (LICENSE text; GitHub auto-detector shows NOASSERTION) | Open Quantum Safe project | 0–7 | pinned to `53cad902` (2026-12-09), the tag **0.17.0**, built into the `pqc-validator` and `pqc-tls-demo` images. It is not the liboqs in the Rosenpass exchange (see `oqs-sys` below), and arnika uses none. It fixes the four advisories read against the previous pin, 0.16.0 (`5a1a854b`), none of them reached here. See [liboqs](#liboqs). |
| `oqs-provider` | **MIT** | Open Quantum Safe project | 0–7 | pinned to `0997910` (2026-12-17), a `main` commit and not a release: the latest release, 0.12.0 (`7e9d095a`), does not compile against liboqs 0.17.0. The pin holds all of 0.12.0's provider code, the four memory-safety fixes `5fd81fb` lacked among it, and the 32 commits `main` gained after 0.12.0 branched off, among them the hybrid KEM buffer-capacity checks of open-quantum-safe/oqs-provider#866; reached only through `make pqc-tls-demo-both`. See [oqs-provider](#oqs-provider). |
| `rosenpass` | MIT / Apache-2.0 (dual) | Rosenpass project contributors | 0–7 | pinned to `512fe426`, the tag **v0.2.3** (2026-08-03); built from source into the `node-alice` image, where it performs the real post-quantum key exchange that keys the `wg1` data tunnel (since release 0.2.0; it no longer feeds arnika). Its KEM code is liboqs 0.8.0, statically linked through `oqs-sys` 0.8.0, not the liboqs pin. See [rosenpass](#rosenpass). |
| `SimQN` | GPL-3.0 (upstream: "GPLv3") | QNLab, USTC (Cui et al.) | 8 | pinned to `29a94689`, the tag **v0.2.3**, the latest release. `main` is 47 commits ahead (2026-12-27): its README, the topology builders, a decoherence channel that `qns.entity` now also imports, and a corrected coefficient in the swapping of mixed entangled states. The `simqn` backend uses none of these. The installed distribution reports version 0.2.1, from upstream's own `setup.py`. Imported in-process by `bb84-kme`; see the licence notes below. |
| `SeQUeNCe` | custom Argonne "OPEN SOURCE LICENSE" (BSD-3-Clause-equivalent terms; GitHub shows NOASSERTION) — commercial use permitted with attribution | Argonne National Laboratory | 8 | pinned to `6e548943`, the tag **v1.3.1** (2026-10-17), bumped from `ffd7c837` (v1.0.0, 2026-06-17) on 2026-12-16; v1.3.1's pyproject declares `numpy>=2.3.5`, satisfied by the `bb84-kme` image's `numpy==2.5.3` pin (`services/bb84-kme/requirements.txt`), and the `sequence` backend's before/after run is CI's `test_sequence_backend_actually_uses_sequence.py` inside the image. Brings the LGPL `gmpy2` into the `bb84-kme` process. See [SeQUeNCe](#sequence). |
| `qkdnetsim` | GPL-2.0-only (SPDX headers; `LICENSE` is the GPL v2 text) | QKDNetSim project (Mehic et al.) | 8 | pinned to `51ddeb07`, the tag **v3.1.5** (2026-11-11), bumped from `1cda34cb` (2026-05-03) on 2026-12-16. CI-only submodule, read as source and not built or run: `tests/test_qkdnetsim_v315_source_read.py` holds the pin, the KMS application's PQC key generation (`ComputePqcMixing`, the QKD+PQC mixed-key concatenation) and the ETSI 004 application's authentication tag defaulting to 32 zeros; no qkdnetsim binary is executed here. Until 2026-12-27 `services/qkdnetsim-kme/Dockerfile` also compiled it, with ns-3, into an image that never ran it. See [qkdnetsim](#qkdnetsim). |
| `HDirac` | MIT (`LICENSE`: "MIT License", Copyright (c) 2026 Exail - Sorbonne Université); its two submodules, AFF3CT (MIT, `LICENSE`: Copyright (c) 2017-2026 aff3ct) and Eigen (MPL-2.0, its `COPYING.README`: "primarily MPL2", some files under BSD or other MPL2-compatible terms) | [aff3ct/HDirac](https://github.com/aff3ct/HDirac), a simulator of CV-QKD's multidimensional reconciliation (L. Martial *et al.*, arXiv:2606.02323) | 12 | pinned to `8e3b2148` (2026-11-06), the head of its `main` on 2026-12-18, 20 commits after its only tag, v1.0.0 (2026-05-07), which has no regression to run (its `ci/` came on 2026-06-15); its own pins are AFF3CT's tag v4.2.1 (`9c4c8ea1`, 2026-04-15; AFF3CT's latest release is v4.8.0, 2026-12-11) and Eigen's 5.0.1 (`bc3b3987`, 2025-11-08). Built only by the CI job `cv-reconciliation`, from its source with those two and AFF3CT's own submodules (MIPP, cli, date and StreamPU, with rang, cpptrace and nlohmann/json under them: MIT, but rang, which is public domain by the Unlicense; AFF3CT's configuration files and error-rate references are not fetched), with its authors' build script and flags, a static binary that only that job runs. It runs HDirac's own regression, `ci/test-regression.py`, whose points `tools/cvqkd-reconciliation/hdirac_points.py` writes to and checks against `services/webui-frontend/src/lib/sim/cvqkdReconciliation.json`, the numbers `/cv-qkd`'s reconciliation table shows (VERIFICATION_CHECKLIST rows 4.4l.47 and 4.4l.48). The parity-check matrix it decodes, `ci/test_matrices/input/n204800_r0p09765625_cil_RA_SPPCOM_2.bsparse`, is in HDirac's repository; HDirac's documentation says the codes of its examples are those of Çil and Schmalen's [IR_for_CVQKD](https://github.com/erdemeray/IR_for_CVQKD) (GPL-3.0), converted to its format, and asks its users to review that repository's licence; the job checks it edge for edge against the matrix in that repository's PyPI package (row 4.4l.64). It is read only in that job, and no copy of it is made. Its source is not changed; nothing of it is built into an image or the bundle. |
| `qfabric` | Apache-2.0 (`LICENSE` is the Apache 2.0 text; `pyproject.toml` declares Apache-2.0) | kthare10/qfabric (Komal Thareja) | 8 | pinned to `96f16c49`, the tag **v1.0.0.2** (2026-11-24), added as a CI-only submodule on 2026-12-16 for reference and not run: it needs a FABRIC testbed slice, and its README says it carries no photons or quantum states on the wire (a statistical model of loss and depolarizing noise), slices are single-site by default, and it is cross-validated against SeQUeNCe and NetSquid. `tests/test_qfabric_reference_v1002.py` holds the pin, licence and README claims; nothing in this repository runs it. Cited in [`references.md`](references.md) and [`keyrate.md`](keyrate.md) section 10.12. |
| `openQKDsecurity` | MIT | Lütkenhaus group / U. Waterloo | 8 (offline) | pinned to `f952c355`, the tag **v2.2.0** (2026-06-17). Vendored for reference; nothing shipped is produced from it. |
| `strawberryfields` | Apache-2.0 | Xanadu | 8 | pinned to `162125d8`, the final `master` commit, 8 commits past the last tag `v0.23.0-post1`. **Archived on GitHub** (read-only; last push 2026-01-16) and the Xanadu cloud is decommissioned. Local simulation still runs and backs the `cvqkd` backend. |
| `tno-qkd-key-rate` | Apache-2.0 | TNO (Netherlands Org. for Applied Scientific Research) | 8 | pinned to `7266c35e`, the tag **v2.0.5** (2026-11-18); `tno` backend and key-rate cross-check, and the values `/physics`'s TNO copy was made from ([below](#values-computed-with-a-dependency)). v2.0.5 fixes two errors in `BB84FiniteKeyRateEstimate` that overestimated finite BB84 rates; nothing here calls that class (`tno_backend.py` uses `BB84AsymptoticKeyRateEstimate`, then `BB84FullyAsymptoticKeyRateEstimate`), and on the shipped configuration the backend's rates and optimal intensities at 13 distances from 0 to 300 km are identical under v2.0.4 and v2.0.5 (compared 2026-11-25 in the `bb84-kme` image). |
| `strongswan` | **GPL-2.0-or-later** (+ OpenSSL/LGPL linking exception; des/md4/md5 plugins differ) | strongSwan project | 9 | pinned to `c9ee45a6`, the annotated tag **6.2.0** (released 2026-12-07), moved up from 6.1.0 (whose `50177b40` still enforces `ppk_required` on the initiator, see [`vici-ppk.md`](vici-ppk.md)). 6.2.0 is now this lane's **security floor**: its release notes list CVE-2026-132811 to CVE-2026-132821, and it keeps 6.1.0's CVE-2026-78133 and CVE-2026-78127 fixes. It also adds ML-DSA for X.509 and IKEv2 and RFC 10073 composites (`compsigs`); this lane's own proposals are unchanged. Built into the `alice-ipsec` / `bob-ipsec` image only; in CI (job `images`) the same image's `pki` and two charon daemons with a configuration of their own also check `/ca`'s ML-DSA and composite certificates (rows 4.4h.98 and 4.4h.99). See [strongswan](#strongswan). |
| `qkd-pqc-paper-supplementary` | **NONE — no licence file of any kind** | aparcar / Spooren et al. | 9 | pinned to `712e4b36`. Reference only: not redistributed, not built into any image, and not to be vendored into a derived work without the authors' permission. |
| `wgephemeralpeer` | GPL-3.0 | Mullvad VPN | 11 | pinned to `d2b724fc` (2026-12-16), the tag **v1.0.7**, whose changelog's Security section, dated 2026-12-15, moves it to Go 1.26.12 and updates its x/net, CIRCL and gRPC dependencies; the pin before it, `0080bf8d` (2026-05-08), is its ancestor. Vendored as a benchmark reference; not built or integrated. |
| `qkd_kme_server` | MIT (`LICENSE`: "MIT License, Copyright (c) 2025 Thomas Prévost") | Thomas Prévost (`thomasarmel`) | 14 | pinned to `4d53a3dc` (2026-04-01), upstream HEAD, 80 commits past its only tag, the pre-release `v0.0.1-alpha`. Upstream has 10 commits since (to `3fcd7931`, 2026-11-11), not taken: the pin stays where it was read, since the KME is not built. Rust ETSI GS QKD 014 v1.1.1 KME, **vendored for reference and not built**: no Dockerfile, compose file or Makefile target compiles or runs it (checked 2026-12-27). |
| `cyclonedx-specification` | Apache-2.0 ("Copyright (c) OWASP Foundation", README) | OWASP CycloneDX | 12 | pinned to `349314a9`, the tag **1.7.2** (2026-09-17), the latest release (checked 2026-11-29). Read by the WebUI's unit tests only: `src/lib/cbom/cbom.test.ts` validates the CBOMs `/pki` and `/tls` save against its `schema/bom-1.7.schema.json` (with `spdx.schema.json`, `jsf-0.82.schema.json` and `cryptography-defs.schema.json`) and names their algorithms by its Cryptography Registry (`schema/cryptography-defs.json`), after its own 1.7 examples under `tools/src/test/resources/1.7/` have shown the validator accepts the valid and refuses the invalid. Nothing of it is built into an image or the bundle. |
| `bc-java` | MIT (`LICENSE.md`: "MIT License", Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc.) | Legion of the Bouncy Castle Inc. | 12 | pinned to `dd1e61c2` (2026-11-12), the commit of the tag `r1rv87`, release 1.87 (its release notes date it 2026-11-11), the latest (checked 2026-11-29). Built only by the CI job `enterprise-pki`, with JDK 25 and the Gradle 9.1.0 its wrapper fetches, and only its provider, utility, PKIX and OpenPGP jars, without running its tests: `tools/enterprise-pki/CaAgrees.java` checks with them the hierarchies and requests `/ca` makes (`src/lib/pki/enterprisePkiExport.test.ts` writes them) and the 21 samples of RFC 10073 Appendix E, `CmpAgrees.java` and `CmpMakes.java` the CMP exchanges, `CmpMacAgrees.java` and `CmpMacMakes.java` the CMP exchanges protected with PBMAC1 (`src/lib/pki/cmpMacExport.test.ts` writes `/ca`'s, and `src/lib/pki/cmpMacFromBouncyCastle.test.ts` reads Bouncy Castle's), `MtcAgrees.java` the Merkle Tree certificates of `/ca`'s model (`src/lib/pki/mtcExport.test.ts` writes them), `PgpAgrees.java` the keys, message and signatures of `/pgp`'s code (`src/lib/pgp/pgpExport.test.ts` writes them), making a key, a message and a signature of its own that `src/lib/pgp/pgpFromBouncyCastle.test.ts` reads, and `OcspAgrees.java` the OCSP requests and answers of `/ca` (`src/lib/pki/ocspExport.test.ts` writes them), answering two as the CA's delegate, which `src/lib/pki/ocspFromBc.test.ts` reads. Nothing of it is built into an image or the bundle. |
| `pkilint` | MIT (`LICENSE`: "MIT License", Copyright (c) 2020-2026 DigiCert, Inc.) | [digicert/pkilint](https://github.com/digicert/pkilint), DigiCert | 12 | pinned to `1e057c22` (2026-11-30), the tag **v0.13.5**, the latest release (checked 2026-12-01). Installed only by the CI job `enterprise-pki`, from the submodule into a virtual environment, with its dependencies from PyPI: `tools/enterprise-pki/pkilint_agrees.py` runs its `lint_pkix_cert`, `lint_crl` and `lint_pkix_signer_signee_cert_chain` over the certificates, CRLs and issuer-subject pairs `/ca` makes (`src/lib/pki/enterprisePkiExport.test.ts` writes them). It supports neither the composites of RFC 10073 as keys nor post-quantum signatures, and says so. Nothing of it is built into an image or the bundle. |
| `cfssl` | BSD-2-Clause (`LICENSE`: "Copyright (c) 2014 CloudFlare Inc.") | [cloudflare/cfssl](https://github.com/cloudflare/cfssl), Cloudflare | 12 | pinned to `e67926cc` (2026-11-18), the tag **v1.7.2**, the latest release (checked 2026-12-01). Built only by the CI job `enterprise-pki` with Go 1.27, which it needs for ML-DSA (its 1.7.0 added ML-DSA-44, -65 and -87 through Go's `crypto/mldsa`): `tools/enterprise-pki/cfssl_hierarchy.sh` makes with it an ML-DSA hierarchy of `/ca`'s shape and two CRLs of its issuing CA, which `src/lib/pki/cfsslInterop.test.ts` reads with `/ca`'s checks. Nothing of it is built into an image or the bundle. |
| `pebble` | MPL-2.0 (`LICENSE`: the Mozilla Public License, version 2.0) | [letsencrypt/pebble](https://github.com/letsencrypt/pebble), Let's Encrypt | 12 | pinned to `5caaab38` (2026-11-10), the tag **v2.10.3**, the latest release (checked 2026-12-02). Built only by the CI job `enterprise-pki` with Go 1.27, from its source and its vendored Go modules, unchanged: Go 1.27's crypto/mldsa gives it ML-DSA account keys and an ML-DSA-65 CA (`keyAlgorithm` `mldsa`, `tools/enterprise-pki/pebble-config.json`); `src/lib/pki/acmePebble.test.ts` has `/ca`'s ACME client get certificates from it. Nothing of it is built into an image or the bundle. |
| `lego` | MIT (`LICENSE`: "The MIT License (MIT)", Copyright (c) 2017-2024 Ludovic Fernandez, Copyright (c) 2015-2017 Sebastian Erhart) | [go-acme/lego](https://github.com/go-acme/lego), go-acme | 12 | pinned to `5a36ab24` (2026-12-14), the tag **v5.10.3**, the latest release (checked 2026-12-18; v5.10.3 retries a POST up to 20 times where it tried 6, 250 ms apart where it was 200, takes a negative Retry-After as none, opens webroot files under an `os.Root`, finds accounts that share an ID before `accounts unregister` and fixes ZeroSSL's access-key header and DNS providers' error messages; v5.10.1 rewrote its retries, saves the account's key type after a key rollover and fixes `accounts unregister`, one DNS provider and its JSON schema, and v5.10.2 skips a nil HTTP response; v5.10.0 added commands to unregister an account and to validate, a stateless http-01 provider and key types in the CLI's listing, none of which the CI uses; its CLI's default key type is EC384, which the CI never uses, passing `--key-type` each time). Built only by the CI job `enterprise-pki` with Go 1.27, from its source with its Go modules (from the Go module proxy, checked against its `go.sum`), unchanged: Go 1.27's crypto/mldsa gives it ML-DSA account and certificate keys (`--key-type` `MLDSA44`, `MLDSA65`, `MLDSA87`); `src/lib/pki/acmeLego.test.ts` has it get certificates from `/ca`'s ACME server model. Nothing of it is built into an image or the bundle. |
| `kryoptic` | Apache-2.0 (`LICENSE.txt`: the Apache License 2.0; the source files' headers name Simo Sorce, Jakub Jelen and others) | [latchset/kryoptic](https://github.com/latchset/kryoptic), latchset | 12 | pinned to `ac719d56` (2026-11-23), the tag **v1.5.5**, the latest release (checked 2026-12-02). Built only by the CI job `enterprise-pki`, from its source with `--features pqc,ossl400`, linked to the OpenSSL 4.1.1 the job builds; Kryoptic commits no `Cargo.lock`, so its crates are pinned by `tools/enterprise-pki/kryoptic/Cargo.lock` and built `--locked`; its source is not changed. `tools/enterprise-pki/pkcs11_token.py` calls it through its PKCS#11 3.2 interface for `src/lib/pki/pkcs11Kryoptic.test.ts`; the `pkcs11.h` it carries, which the tool reads, is in the public domain. Nothing of it is built into an image or the bundle. |
| `mlkem-native` | Apache-2.0 OR ISC OR MIT for the library (`LICENSE`: the code in `mlkem/` and `dev/` under the choice of the three, each reproduced in it; files outside the library state their own SPDX identifiers) | [pq-code-package/mlkem-native](https://github.com/pq-code-package/mlkem-native), the PQ Code Package of the Post-Quantum Cryptography Alliance | 12 | pinned to `4d69d6b0` (2026-11-26), the tag **v2.1.0**, the latest release (checked 2026-12-03). Built only by the CI job `enterprise-pki`, by `tools/mlkem-native/build.sh`, from its `examples/monolithic_build_multilevel` with the randomized API compiled out, so none of its random number generators is linked; its source is not changed. `tools/mlkem-native/harness.c` calls its deterministic functions for `src/lib/pki/mlkemNative.test.ts`. Nothing of it is built into an image or the bundle. |
| `mldsa-native` | Apache-2.0 OR ISC OR MIT for the library (`LICENSE`: the code in `mldsa/` under the choice of the three, each reproduced in it; files outside the library state their own SPDX identifiers) | [pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native), the PQ Code Package of the Post-Quantum Cryptography Alliance | 12 | pinned to `c9999d77` (2026-11-26), the tag **v2.1.0**, the latest release (checked 2026-12-03). Built only by the CI job `enterprise-pki`, by `tools/mldsa-native/build.sh`, from its `examples/monolithic_build_multilevel` with the randomized API compiled out, so none of its random number generators is linked; its source is not changed. `tools/mldsa-native/harness.c` calls its deterministic functions for `src/lib/pki/mldsaNative.test.ts`. Nothing of it is built into an image or the bundle. |
| `rpgp` | MIT OR Apache-2.0 (`LICENSE-MIT` and `LICENSE-APACHE`, which name no copyright holder; `Cargo.toml`: `license = "MIT OR Apache-2.0"`) | [rpgp/rpgp](https://github.com/rpgp/rpgp), rPGP, an OpenPGP implementation in Rust | 12 | pinned to `f6819bde` (2026-12-23), the tag **v0.23.1**, the latest release (checked 2026-12-24). Built only by the CI job `enterprise-pki`, as the one dependency of the checker `tools/rpgp`, with its `pqc` feature and without its default `bzip2`; the checker's `Cargo.lock` is rPGP's own pruned to the 158 crates it uses, built `--locked`, and its source is not changed. 0.23.0 is the first release with rPGP's move to the RustCrypto crates of 2026 (rpgp/rpgp#970, which replaced #916): `ml-dsa` 0.1.3, `ml-kem` 0.3.8, `slh-dsa` 0.2.0, `rsa` 0.10.0, `curve25519-dalek` 5.1.0 and `crypto-bigint` 0.7.12 in place of 0.22.1's `ml-dsa` 0.0.4, `ml-kem` 0.2.1, `rsa` 0.9.10, `curve25519-dalek` 4.1.3 and `crypto-bigint` 0.5.5, so the advisories 0.22.1's lock carried are past: RUSTSEC-2025-0144, GHSA-5x2r-hc65-25f9 and GHSA-h37v-hp6w-2pp8 in `ml-dsa` 0.0.4, RUSTSEC-2026-0620 in `curve25519-dalek` 4.1.3, RUSTSEC-2023-0071 in `rsa` 0.9.10 (fixed in 0.10.0) and RUSTSEC-2026-0387 in `crypto-bigint` 0.5.5; OSV lists no advisory against any crate of the lock (checked 2026-12-24). 0.23.0's breaking changes are in ECDH and ECDSA over Brainpool curves, forwarding decryption (draft-wussler-openpgp-forwarding, a feature the checker does not build) and the message parser, which resumed parsing inside an ESK, Signature or One-Pass Signature packet longer than its 8 KiB buffer and now ends each packet at its declared length; the checker builds against it with rand 0.10's `rand::rng()` in place of rand 0.8's `thread_rng()`, its one change, and its 51 checks give the lines 0.22.1 gave. 0.23.1 skips an RSA session key that does not fit the message's cipher, writes the RSA keys it generates with p < q, and zeroizes secret values in more places; the checker, which uses no RSA key, gives the same lines. Nothing of it is built into an image or the bundle. |
| `botan` | BSD-2-Clause (`license.txt`: "Copyright (C) 1999-2026 The Botan Authors") | [randombit/botan](https://github.com/randombit/botan), Botan, a C++ cryptography library | 12 | pinned to `01af88c0` (2026-11-06), the tag **3.14.1**, the latest release (checked 2026-12-04). Built only by the CI job `enterprise-pki`, as a minimized static library of its TLS 1.3 with the post-quantum hybrids (`tls13_pqc`), ML-KEM, X25519, P-256 and P-384, to which `tools/tls/botan_keylog_server.cpp` is linked; its source is not changed. Nothing of it is built into an image or the bundle. The same job also builds Botan's master at `db695112`, ahead of 3.15.0, from a separate fetch, and does not move this submodule (below, and row 4.4g.17). |
| `go-crypto` | BSD-3-Clause (`LICENSE`: "Copyright (c) 2009 The Go Authors") | [ProtonMail/go-crypto](https://github.com/ProtonMail/go-crypto), Proton | 12 | pinned to `7537b30f` (2026-09-25), the tag **v1.5.2**, the latest release (checked 2026-12-03). Built only by the CI job `enterprise-pki`, as the module the checker `tools/go-crypto` imports through a `replace` to the submodule, with the Go 1.27 of that job; its own dependencies (`cloudflare/circl` v1.6.3, `golang.org/x/crypto` and `golang.org/x/sys`) are pinned by `tools/go-crypto/go.sum`. Its post-quantum OpenPGP is marked experimental upstream. Its source is not changed; nothing of it is built into an image or the bundle. |
| `softhsmv2` | BSD-2-Clause (`LICENSE`: "Copyright (c) 2010 .SE, The Internet Infrastructure Foundation" and "Copyright (c) 2010 SURFnet bv") | [softhsm/SoftHSMv2](https://github.com/softhsm/SoftHSMv2), the OpenDNSSEC project's PKCS#11 software token | 12 | pinned to `f3f1a8c3` (2026-12-24), the head of its `main` (checked 2026-12-25): its latest release, 2.7.0 (2026-01-20), has none of the PKCS#11 3.2 ML-DSA and ML-KEM that `main` added from 2026-03 to 2026-06. The 22 commits since the pin before it, `ad79831a` (2026-12-09), include softhsm/SoftHSMv2#967 and #968, which change the three return values and the ML-KEM key sizes this repository had reported (softhsm/SoftHSMv2#955 and #963), and stop logging the ML-KEM shared secret; the others add ChaCha20-Poly1305, AES-CCM and HashSLH-DSA and fix the object store. With it `/ca`'s token steps all give PKCS#11 3.2's answers. Built only by the CI job `enterprise-pki`, with CMake, ML-DSA and ML-KEM on, and linked to the OpenSSL 4.1.1 the job builds, with no flag for OpenSSL 4 (the job defined the configure script's own `WITHOUT_OPENSSL_ENGINES` until 2026-12-18); its source is not changed. `tools/enterprise-pki/pkcs11_token.py` calls it through its PKCS#11 3.2 interface for `src/lib/pki/pkcs11SoftHsm.test.ts` (row 4.4h.50), the second software token `/ca`'s model of an issuing CA's key is held to. It does not implement the HSM backup use case `docs/threat-model.md` section 7 describes: it backs no key up and nothing crosses a QKD link. Nothing of it is built into an image or the bundle. |
| `pkcs11-provider` | Apache-2.0 (`COPYING`: the Apache License 2.0 notice, copyright 2022 its author, Simo Sorce; `LICENSES/` holds the Apache-2.0 text and the public-domain notice of the PKCS#11 headers it carries; the source files' SPDX headers say Apache-2.0; GitHub's detector shows NOASSERTION) | [openssl-projects/pkcs11-provider](https://github.com/openssl-projects/pkcs11-provider), formerly latchset/pkcs11-provider, the provider through which OpenSSL uses a PKCS#11 token | 12 | pinned to `b55b9434` (2026-09-22), the tag **v1.3.0**, the latest release (checked 2026-12-04). Built only by the CI job `enterprise-pki`, with meson, against the OpenSSL 4.1.1 the job builds, and loaded by that OpenSSL alone: `src/lib/pki/pkcs11Provider.test.ts` has OpenSSL sign and decapsulate through it with `/ca`'s token in Kryoptic (rows 4.4h.62 to 4.4h.64). Its own submodules (tlsfuzzer, tlslite-ng and python-ecdsa, for its tests) are not fetched; its source is not changed; nothing of it is built into an image or the bundle. |
| `wycheproof` | Apache-2.0 (`LICENSE`: the Apache License 2.0; the repository names no copyright holder) | [C2SP/wycheproof](https://github.com/C2SP/wycheproof), Project Wycheproof, community-managed by C2SP | 12 | pinned to `c0cfeee0` (2026-11-29), the head of `main` (checked 2026-12-01); it publishes no release tags (its two tags, `wycheproof-v0-vectors` and `google-wycheproof/v0.9`, are not of the form trap 1 below counts). Read by the WebUI's unit tests only: `src/lib/tls/wycheproof.test.ts` runs every case of seven of its `testvectors_v1/` files -- `ecdh_secp256r1_ecpoint_test.json`, `ecdh_secp384r1_ecpoint_test.json`, `x25519_test.json`, `mlkem_768_encaps_test.json`, `mlkem_1024_encaps_test.json`, `mlkem_768_test.json` and `mlkem_1024_test.json` -- through the functions `/tls` runs for each key-share step; `src/lib/pki/wycheproof.test.ts` runs every case of 34, four of them the ML-KEM-768 and -1024 files above -- the `verify`, `sign_seed` and `sign_noseed` files of ML-DSA-44, -65 and -87, the `keygen_seed`, `encaps`, decapsulation and `semi_expanded_decaps` files of ML-KEM-512, -768 and -1024, `ed25519_test.json`, `ed448_test.json`, `ecdsa_secp256r1_sha256_test.json`, `ecdsa_secp384r1_sha384_test.json`, `ecdsa_secp521r1_sha512_test.json`, `ecdsa_brainpoolP256r1_sha256_test.json`, `ecdsa_brainpoolP384r1_sha384_test.json`, `rsa_pss_2048_sha256_mgf1_32_test.json`, `rsa_pss_3072_sha256_mgf1_32_test.json`, `rsa_pss_4096_sha384_mgf1_48_test.json`, `rsa_signature_2048_sha256_test.json`, `rsa_signature_3072_sha256_test.json` and `rsa_signature_4096_sha384_test.json` -- through the functions `/pki` and `/ca` run. Nothing of it is built into an image or the bundle. |
| `zlint` | Apache-2.0 (`LICENSE`: the Apache License 2.0, its appendix filled in as "Copyright 2026 Regents of the University of Michigan") | [zmap/zlint](https://github.com/zmap/zlint), ZMap | 12 | pinned to `8ee844c3` (2026-12-05), the tag **v3.7.4** (released 2026-12-13), the latest release and the first zlint with RFC 9881's ML-DSA lints; it tags the commit of its release candidate v3.7.4-rc1 (2026-12-05), which the pin named from 2026-12-06 (checked 2026-12-14). Built only by the CI job `enterprise-pki` with Go 1.27, from its source with its Go modules (from the Go module proxy, checked against its `go.sum`): `tools/enterprise-pki/zlint_agrees.py` lints what `/ca` makes with the lints of RFC 5280 and RFC 9881 (VERIFICATION_CHECKLIST row 4.4h.86). Not built into any image. |
| `s2n-tls` | Apache-2.0 (`LICENSE`: the Apache License 2.0; `NOTICE`: "s2n", "Copyright 2014-2015 Amazon.com, Inc. or its affiliates. All Rights Reserved.") | [aws/s2n-tls](https://github.com/aws/s2n-tls), AWS's C implementation of TLS | 12 | pinned to `64cc836e` (2026-12-21), the tag **v1.7.17** (released 2026-12-23), the latest release (checked 2026-12-24). Built only by the CI job `tls-demo`, with CMake, `tools/s2n-tls/build.sh` building its `s2nc`, `s2nd` and `policy` and none of its tests, linked statically to the libcrypto of AWS-LC 5.15.0, which the job fetches by its commit id (below, "A tool CI installs without a submodule"). s2nc's ClientHellos are read by the page's code against `/tls`'s group-choice model (row 4.4g.25); the page's TLS code completes handshakes with s2nd authenticated with ML-DSA-65 (row 4.4g.26), and sends it the ClientHellos of row 4.4g.24. Its source is not changed; nothing of it is built into an image or the bundle. |
| `boulder` | MPL-2.0 (`LICENSE.txt`: the Mozilla Public License, version 2.0, under ISRG's copyright line of 2016) | [letsencrypt/boulder](https://github.com/letsencrypt/boulder), Let's Encrypt (ISRG), the software of its certificate authority | 12 | pinned to `68d322b2` (2026-12-14), the tag **v0.20261214.0**, the latest release (checked 2026-12-18; this release's test PKI makes two Merkle Tree CAs, mtca-1 and mtca-2, where v0.20261207.0's made one, their ML-DSA-44 keys in a PKCS#11 software token its build image now builds from source, and its RA still gives mtca-1 the profile mtcshortlived; its VA needs five remote perspectives, and its test configuration has a fifth; and an MTC CA needs no issuer URL). Checked out only by the CI job `boulder`, which runs it as Boulder runs its own integration tests: its `docker-compose.yml` with `docker-compose.next.yml`, which selects its test/config-next configuration (a test configuration of Boulder's, not what Let's Encrypt runs in production), and `tools/boulder-acme/compose.ci.yml`, which pins by digest the ten images they name (Boulder's build image, Vitess, MariaDB, ProxySQL, Redis, Consul, Jaeger, pkimetal, SeaweedFS and Sunlight, each under its own licence; the build image and Vitess under the new tags v0.20261214.0's CI names) and publishes its challenge test server's management API to the runner; Boulder is built inside its own build image from the submodule and its vendored Go modules. `tools/boulder-acme` gets certificates from it with an ML-DSA-44 ACME account and holds its refusals to their problem types, `src/lib/pki/mtcFromBoulder.test.ts` verifies its Merkle Tree certificate with `/ca`'s relying party (VERIFICATION_CHECKLIST row 4.4h.91), and `src/lib/pki/acmeBoulder.test.ts` has the page's own ACME client get one under the profile mtcshortlived and verify it (row 4.4h.92). Its source is not changed; nothing of it is built into an image or the bundle. The Go module `tools/boulder-mtc` builds against is the same release, v0.20261214.0 ([below](#a-tool-ci-installs-without-a-submodule)). |
| `sequoia-sq` | LGPL-2.0-or-later (`LICENSE.txt`: "Sequoia PGP sq is free software" under the GNU Library General Public License, version 2 or any later version; `Cargo.toml`: `license = "LGPL-2.0-or-later"`) | [sequoia-pgp/sequoia-sq](https://gitlab.com/sequoia-pgp/sequoia-sq), sq, the command-line tool of Sequoia PGP | 12 | pinned to `863e7aec` (2026-11-26), the commit of the tag `sequoia-sq/v1.5.1`, release 1.5.1, the latest (checked 2026-12-12; its tags carry the crate's name, so the filter of trap 1 below does not count them). Built only by the CI job `sequoia`, `--locked` with its own committed `Cargo.lock`, which pins sequoia-openpgp 2.5.0 (LGPL-2.0-or-later, from crates.io), with no default features and the OpenSSL backend (`crypto-openssl`), linked to the OpenSSL 4.1.1 that job builds: sequoia-openpgp has RFC 9980's algorithms in its OpenSSL and RustCrypto backends only, not in the Nettle backend sq builds by default nor in the image Sequoia publishes. `tools/sequoia/sq_agrees.py` has it read what `/pgp` makes and refuse what it breaks, and make keys, messages and signatures that `src/lib/pgp/pgpFromSequoia.test.ts` reads (VERIFICATION_CHECKLIST row 4.4i.11). Its source is not changed; nothing of it is built into an image or the bundle. |
| `step-ca` | Apache-2.0 (`LICENSE`: the Apache License 2.0, its appendix filled in as "Copyright 2020 Smallstep Labs, Inc."; no NOTICE file) | [smallstep/certificates](https://github.com/smallstep/certificates), Smallstep Labs, step-ca, an open-source certificate authority with an ACME server | 12 | pinned to `ea547ee1` (2026-12-15), the tag **v0.31.0**, the latest release (published 2026-12-16; checked 2026-12-18; v0.31.1-rc1 of 2026-12-17 is a pre-release). Built only by the CI job `step-ca` with Go 1.27, from its source with its Go modules (from the Go module proxy, checked against its `go.sum`, each module under its own licence), unchanged: 0.31.0 supports ML-DSA keys when built with Go 1.27 or later (smallstep/certificates#2785; its JOSE flows other than ACME account keys have none yet) and accepts ML-DSA-44, -65 and -87 ACME account keys (smallstep/certificates#2882). `tools/stepca`, this repository's own code, builds its `pki` package from the same submodule through its go.mod's replace and has it make the CA step-ca serves, an ML-DSA-65 root and intermediate; `src/lib/pki/acmeStepCa.test.ts` has `/ca`'s ACME client get certificates there, revoke them and ask for a key change (VERIFICATION_CHECKLIST rows 4.4h.106 and 4.4h.107). Its source is not changed; nothing of it is built into an image or the bundle. |
| `SymCrypt` | MIT (`LICENSE.txt`: "Copyright (c) Microsoft Corporation. All rights reserved." and the MIT License; its `NOTICE.txt` says it uses FreeBSD's elfdefinitions.h, "Copyright (c) 2010 Joseph Koshy", under the BSD-2-Clause terms it reproduces) | [microsoft/SymCrypt](https://github.com/microsoft/SymCrypt), Microsoft's core cryptographic library | 12 | pinned to `4862cabd` (2026-12-08), the tag **v103.13.1** (the annotated tag of 2026-12-08, its latest; its latest GitHub release is v103.13.0, 2026-09-04; checked 2026-12-18). Its source at the tag has ML-KEM, ML-DSA (with HashML-DSA and an external mu), composite ML-KEM, the four composite ML-DSA of RFC 10073 with ECDSA P-256 and P-384, XMSS and LMS. Checked out only by the CI job `symcrypt` (`update = none`; its jitterentropy submodule is not fetched) and built there by `tools/symcrypt/build.sh` with CMake, unchanged: its generic Linux module with FIPS off, so neither jitterentropy nor its FIPS post-processing, nor its unit tests. Loaded only through SymCrypt-OpenSSL, below (VERIFICATION_CHECKLIST rows 4.4f.30, 4.4g.41 and 4.4g.42); nothing of it is built into an image or the bundle. |
| `SymCrypt-OpenSSL` | MIT (`LICENSE`: "MIT License", "Copyright (c) Microsoft Corporation."; its `NOTICE` reproduces OpenSSL's licence for the OpenSSL material it describes) | [microsoft/SymCrypt-OpenSSL](https://github.com/microsoft/SymCrypt-OpenSSL), the SymCrypt engine for OpenSSL 1.1.1 and provider for OpenSSL 3 | 12 | pinned to `dd18fffe` (2026-11-17), the tag **v1.11.3** (a lightweight tag on that commit, 2026-11-18 UTC, its latest; the repository publishes no GitHub releases; checked 2026-12-18). Its provider has ML-KEM-512, -768 and -1024, ML-DSA-44, -65 and -87 and SymCrypt's four composite ML-DSA, and offers RFC 10024's three hybrids and pure ML-KEM as TLS groups and mldsa44, mldsa65 and mldsa87 as TLS signature schemes. Checked out only by the CI job `symcrypt` (`update = none`) and built there by `tools/symcrypt/build.sh` with CMake, unchanged, against the OpenSSL 3.5.10 the job builds: its provider alone, `symcryptprovider.so` (its engine is for OpenSSL 1.1.1); 1.11.3 does not build against OpenSSL 4.x, whose ASN1_STRING is opaque. OpenSSL loads it with its base provider and no other, for rows 4.4f.30, 4.4g.41 and 4.4g.42. Nothing of it is built into an image or the bundle. |
| `oqs-sys` (crate) | MIT OR Apache-2.0; the liboqs 0.8.0 it bundles is MIT with per-component terms (see [rosenpass](#rosenpass)) | Open Quantum Safe project | 0–7 | 0.8.0, from Rosenpass's `Cargo.lock`. Vendors liboqs **0.8.0** (2023) and compiles it statically into `rosenpass` in the `node-alice` image; that image redistributes it. |
| `govici` (Go module) | MIT | strongSwan project | 9 | v0.8.2 (2026-02-27, still the latest tag on 2026-11-10), the official VICI client; compiled into the `arnika` binary of the strongSwan node image by `services/arnika-vici/build.sh`. |
| arnika's Go dependencies | BSD-3-Clause, MIT or Apache-2.0, per module | various | 0–7, 9 | what each `arnika` binary links, read from the module list it embeds (`go version -m`, at the pin v2.0.0 with Go 1.27.5, 2026-12-12): the `node-alice` binary links nine modules, `containernetworking/plugins` v1.10.0 (Apache-2.0), `mdlayher/genetlink` v1.3.2, `mdlayher/netlink` v1.11.2 and `mdlayher/socket` v0.6.1 (MIT), `golang.org/x/crypto` v0.57.0, `x/net` v0.59.0, `x/sync` v0.24.0 and `x/sys` v0.49.0 (BSD-3-Clause, with Google's patent grant) and `wgctrl` (MIT); the strongSwan node's links three, `govici` v0.8.2 (next row), `x/crypto` and `x/sys`, because its writer replaces the netlink one. `google/uuid`, `go-cmp` and `golang.zx2c4.com/wireguard` are in `submodules/arnika/go.mod` but are linked into neither, and `josharian/native`, which an earlier `mdlayher/netlink` imported, is no longer in the build. Both images carry these modules' licence files, and the Go standard library's (BSD-3-Clause, like the PQC-HPKE key agreement's `crypto/hpke` and `crypto/mlkem`, which add no module), under `/usr/share/licenses/arnika/go-modules/` ([Licence files in the images](#licence-files-in-the-images)). |
| `antlr4-python3-runtime` (PyPI) | BSD-3-Clause | The ANTLR Project | 8 | 4.9.2 in the `bb84-kme` image, which `quantum-blackbird` pins and Strawberry Fields requires. Its PyPI distribution (an sdist) carries no licence file; its sources name "the LICENSE.txt file in the project root", so the image copies that file, upstream's at the tag 4.9.2, from [`licenses/`](../licenses/README.md) to `/usr/share/licenses/antlr4-python3-runtime/`. It is the only one of the 185 distributions installed in that image without a licence file of its own (counted in the built image on 2026-12-12). |
| `gmpy2` (PyPI) | **LGPL-3.0-or-later** | gmpy2 developers; GMP, MPFR and MPC projects | 8 | 2.3.1 in the `bb84-kme` image, required by SeQUeNCe and imported into the service process. Its wheel bundles GMP (LGPL-3.0-or-later or GPL-2.0-or-later), MPFR and MPC (both LGPL-3.0-or-later) as shared objects. |
| `certifi`, `tqdm`, `fqdn` (PyPI) | MPL-2.0 (`tqdm`: MPL-2.0 AND MIT) | respective authors | 0–12 | none pinned, so each image build resolves the current release: certifi in `bb84-kme`, `webui-backend` and `stack-status` (in the last through the Docker SDK's `requests`), tqdm and fqdn in `bb84-kme`. The images rebuilt on 2026-11-09 carry certifi 2026.10.23, tqdm 4.70.1 and fqdn 1.6.0 (read from the running containers on 2026-11-10). Transitive and unmodified. |
| `caddy` (container image) | Apache-2.0 | Caddy project | deploy | `caddy:2-alpine`, pulled at deploy time by `deploy/docker-compose.cloud.yml` as the public TLS front end; not built or redistributed by this repository. A check on 2026-09-25 found it negotiating the hybrid TLS group X25519MLKEM768. |
| `fastapi` (PyPI) | MIT | Sebastián Ramírez and contributors | 0–12 | v0.168.4 in `bb84-kme`, `pqc-validator` and `webui-backend`. Moved from 0.115.6 on 2026-09-25 because that release capped Starlette below 0.42 (next row). It now requires `opentelemetry-api` (Apache-2.0, the OpenTelemetry Authors), which is therefore in the three images; without that project's SDK, which none of them has, its calls do nothing. |
| `starlette` (PyPI) | BSD-3-Clause | Encode OSS and contributors | 0–12 | v1.11.2, pinned next to fastapi in all three services. 0.41.3 carried seven published advisories on 2026-09-25, three HIGH, one of them an O(n^2) Range-header DoS in `FileResponse` that the public demo exposed through `/api/exports/download`. |
| `liboqs-python` (PyPI) | MIT | Open Quantum Safe project | 0–7 | v0.17.0 (2026-12-12, built for liboqs 0.17.0); see the `liboqs` row for the version coupling. |
| `html-to-image` (npm) | MIT | bubkoo et al. | 12 | v1.11.13; capture DOM to PNG for ExportToolbar PNG / Animation |
| `modern-gif` (npm) | MIT | qq15725 | 12 | v2.1.0 (2026-04-16); encodes animated GIF exports in a worker. Replaced `gifshot`, which had not been released since 2017-12-18. |
| `@noble/post-quantum` (npm) | MIT | Paul Miller | 12 | v0.8.1 (2026-12-22; 0.8.0 made ML-KEM, ML-DSA and SLH-DSA several times faster, with the same signatures byte for byte, and its `verify()` throws on a signature of the wrong length, which the labs' one check per family turns into a "no"); in-browser ML-KEM, ML-DSA and SLH-DSA for the client-side PQC validator. Self-audited; makes no constant-time claim. |
| `@noble/hashes` (npm) | MIT | Paul Miller | 12 | v2.5.1; SHA-3 and HKDF. This is the package that actually performs the HKDF-SHA3-256 the README headlines for the client-side lane. |
| `@noble/ciphers` (npm) | MIT | Paul Miller | 12 | v2.5.0; ChaCha20-Poly1305 for the in-browser AEAD. |
| `@noble/curves` (npm) | MIT | Paul Miller | 12 | v2.5.2, pinned exactly; a direct dependency since 2026-11-29, installed before that through `@noble/post-quantum`. ECDSA over P-256, P-384, P-521, brainpoolP256r1 and brainpoolP384r1, and Ed25519 and Ed448, for the traditional halves of `/pki`'s composite ML-DSA (RFC 10073). Its README lists independent audits, the latest of 2.3.0 in August 2026, and says its field operations are not constant-time. |
| `react` / `react-dom` (npm) | MIT | Meta and contributors | 12 | v19.3.1; WebUI runtime. |
| `react-router` (npm) | MIT | Remix Software Inc. | 12 | v8.5.5; until 2026-12-27 `react-router-dom` 7, a package that version 8 no longer has; client-side routing in declarative mode (`<BrowserRouter>` in `main.tsx`). 7.18.0 fixed two moderate advisories that no 6.x release fixes: GHSA-wrjc-x8rr-h8h6, an open redirect through a backslash in a path passed to `<Link>` or `useNavigate` (`react-router` >= 6.0.0, < 7.18.0; a bypass of the earlier CVE-2025-68470 fix), and GHSA-337j-9hxr-rhxg, constructor injection through `deserializeErrors()` during SSR hydration (>= 6.4.0, < 7.18.0; framework and data modes only). Neither was reachable here: every navigation target is a string literal (the `nav` list in `App.tsx` and five `<Link to="...">` constants), nothing calls `useNavigate`, and there is no SSR. The upgrade retires both rather than relying on that reading. The older open-redirect advisories GHSA-jjmj-jmhj-qwj2 and GHSA-2j2x-hqr9-3h42 are fixed in earlier 7.x releases too. |
| `plotly.js` (npm) | MIT | Plotly | 12 | v4.4.0; charting. **This row named `plotly.js-dist-min` 2.35.3 until 2026-09-25, which the site never shipped**: nothing imported it, and `react-plotly.js` loads `plotly.js/dist/plotly`, so npm resolved the undeclared peer to plotly.js 3.5.1 -- whose bundle embedded maplibre-gl 4.7.1 (GHSA-jrc7-96c5-q579, CRITICAL, fixed 6.4.1). plotly.js is now declared directly and the unused package removed; 4.1.1 bundles maplibre-gl 6.9.0 (BSD-3-Clause). **4.0.0 turned on a "send to cloud" modebar button by default** that uploads chart data to cloud.plotly.com; every chart here passes `PLOT_CONFIG` (`src/lib/plotConfig.ts`), which turns it off, and a test fails if one does not. **Since 2026-12-29 the site is built from the library's parts, not from its prebuilt bundle** (`vite.config.ts`): the core, which draws lines and points, and the contour, surface and Sankey charts. A prebuilt bundle can hold older parts than the lockfile names, and `npm audit` reads only the lockfile; now what ships is what the lockfile names, and the build copies the licence file of each package in it (three publish none and are listed with what they declare). Before that, the 4.1.1 bundle held probe-image-size 7.3.0 (GHSA-gjj5-9665-rwrc and GHSA-gvwc-5hr5-44p8, both HIGH, fixed in 7.4.0 and 7.5.0), which only image traces use and no chart here has. The *library* is MIT; Plotly's commercial offerings are separate and not used. |
| `react-plotly.js` (npm) | MIT | Plotly | 12 | v4.1.0; React bindings for the above, with its own TypeScript types (the local `declare module` stub was removed). |
| `three` (npm) | MIT | three.js authors | 12 | v0.187.0; WebGL drawing, in simple shapes, of `/cv-qkd` tab C's 3D sketch and `/protocol-lab`'s network in layers, when the reader asks for them, and of `/qkd-protocols`' experiment with eight users, when its section comes near the screen; a separate chunk. |
| `vite` (npm) | MIT | Evan You and contributors | 12 | v8.4.6; build tool (dev dependency; the bundle has its preload helper and the runtime of its bundler, Rolldown, MIT). |
| `esbuild` (npm) | MIT | Evan Wallace | 12 | v0.28.2; bundles the test harnesses of `scripts/bb84_shader_replay_check.py` and `tools/` (dev dependency, not shipped in the bundle; it came with Vite until Vite 8). |
| `typescript` (npm) | Apache-2.0 | Microsoft | 12 | v7.1.2; type checker (dev dependency, not shipped in the bundle). |
| `ajv`, `ajv-formats` (npm) | MIT | Evgeny Poberezkin and contributors; ajv-validator | 12 | v8.21.0 and v3.0.1; JSON Schema validation in the unit tests only, of the CBOMs `/pki` and `/tls` save against the CycloneDX 1.7.2 schema, configured as the specification's own tests configure it (dev dependencies, not shipped in the bundle). ajv brings `fast-uri` (BSD-3-Clause), `fast-deep-equal` and `json-schema-traverse` (MIT). |
| `jose` (npm) | MIT | Filip Skokan (panva) | 12 | v6.3.1 (2026-12-08; v6.3.0 until 2026-12-18), pinned exactly; a dev dependency for one CI step only (`src/lib/pki/joseFromPanva.test.ts`, job `enterprise-pki`, on Node 24), which checks `/ca`'s ACME account keys and JWS (RFC 9964) against its own, whose ML-DSA is the runtime's Web Cryptography API. Not imported by any page; not in the bundle. |
| `cyclonedx-cli` (release binary) | Apache-2.0 | OWASP CycloneDX | 12 | v0.33.1 (2026-07-23), `cyclonedx-linux-x64`, downloaded by the CI `frontend` job and checked against its SHA-256 before it runs; it validates the CBOMs the unit tests write out, as a second implementation of the 1.7 schema beside ajv. Not committed, not built into an image, not shipped. |
| `pq-wireguard` (Kudelski Security) | — | — | rejected | **archived 2024-09-03** ("not actively maintained anymore"); kept only as historical reference, NOT integrated |
| `qkd-kem-provider` | MIT (`LICENSE.txt`: "MIT License", Copyright (C) 2024-2026 Javier Blanco-Romero (UC3M, QURSA project); Copyright (c) 2016-2024 The Open Quantum Safe project authors) | [qursa-uc3m/qkd-kem-provider](https://github.com/qursa-uc3m/qkd-kem-provider), UC3M / Vigo (QURSA) | 12 | pinned to `b49d9c23` (2026-12-23), the tag **0.3.0**, the latest release (checked 2026-12-24). CI-only source read, not built or run: `tests/test_qursa_source_facts.py` holds its README compatibility pair (0.3.0 with wrapper revision `666ecd4`), OpenSSL 3.x/4.x requirement, no liboqs dependency, `qkd_mlkem512`/`qkd_mlkem768`/`qkd_mlkem1024` code points and the direct-concatenation wire format (`docs/keyrate.md` section 10.11); nothing here builds or executes it. |
| `qkd-etsi-api-c-wrapper` | MIT (`LICENSE.txt`: "MIT License", Copyright (c) 2024 QURSA Project, Universidad Carlos III de Madrid and Universidade de Vigo; GitHub's detector reports NOASSERTION) | [qursa-uc3m/qkd-etsi-api-c-wrapper](https://github.com/qursa-uc3m/qkd-etsi-api-c-wrapper), UC3M / Vigo (QURSA) | 12 | pinned to `666ecd47` (2026-12-08), the head of its `main` (checked 2026-12-24), 16 commits past its latest release 0.1.1 (2026-07-15), the revision paired with provider 0.3.0 in its compatibility table. CI-only source read, not built or run: `tests/test_qursa_source_facts.py` holds its key-size constants (32 bytes / 16-byte Key ID) and same-process simulated backend (16 keys, not shared across processes; ETSI 014 sizes in bits); nothing here builds or executes it. |

**PQClean was a submodule until 2026-09-25 and has been removed.** Upstream
archived the repository, nothing in this repository built from it, and no
compose file mounted it.

## Notes per dependency

### arnika

**Three fixes reported from this project are upstream**, and all three were
carried as local patches until they merged: **#42** (multi-peer `SetPSK`
lookup), **#44** (a non-OK status on the final attempt left a CLOSED response
body in `res`, so `io.ReadAll` failed with "http: read on closed response
body"), and **#49** (clearing `res` also discarded the STATUS, so an exhausted
retry loop reported 503 and 403 identically -- requested in review on #44 and
taken rather than left to the maintainer). The patch files and their
`git apply` steps are deleted. What remains is a build-time assertion for each
fix that the image actually compiles: `nodes/alice/Dockerfile` asserts both
(`found := false` for #42, the KMS sentinel for #44/#49), and
`nodes/strongswan/Dockerfile` asserts the sentinel only, because the netlink
peer lookup #42 fixed is not compiled into the VICI build. A future bump to a
revision lacking either fix fails the build rather than shipping silently.
Since the `f4cf9ba` pin, and still at `6210bd8` (v2.0.0), the checks read
`repositories/wgnetlink/netlink.go` and `repositories/kms/kms.go`, where #51
moved them, and the sentinel is
`ErrUnavailable` in package `kms`: #51 renamed `ErrKMSUnavailable` when it gave
the reader its own package, with the message text unchanged. The assertion
targets the sentinel rather than the message because
`errors.Is(err, kms.ErrUnavailable)` is what a caller branches on; the rename
means each bump has to re-check the name as well.

**The build tag the local build narrows kept its first line.** #51 renamed
`wireguardnetlink.go` to `wire_wireguard_netlink.go`, and its first line is
byte-identical to the one `services/arnika-vici/build.sh` rewrites. The shape is
unchanged -- the default writer is selected by a trailing negation, so every new
adapter must be enumerated or it collides -- and `strongswan_vici` is still not
enumerated upstream, so the local narrowing is still required. `build.sh` now
also stops if upstream ever ships a `wire_strongswan_vici.go` or a
`repositories/swanvici/` of its own.

**#51 is merged, and the pin is on `main`.** The pin moved on 2026-09-26 from
`3a8cc13` to `f4cf9ba`, the head of the then-open PR #51 from 2026-09-24 to 2026-09-30
(`pqc-hpke`; 55 commits past the merge base, +10,721/-1,264 across 68 files),
ahead of its merge. The PR's next commit, `da00e6d` (2026-09-30, *simplify
comments update documentation*), removes comments; refactors
some non-test code (an `errAuth` sentinel, `43` written as `1+8+2+32`, variable
renames, a `pqcInWindow` helper, a log-message constant with the same string);
updates documentation (`KEYCONTROL.md`, `CONTRIBUTING.md`) and tests; and adds
`lint` and `fmt` targets to the Makefile. It is behaviour-identical by our
reading of its diff, compared as syntax trees with the comments stripped. The
PR's last head, `e37d043` (2026-11-05), was five commits past `f4cf9ba`:
`ce0ad48` changes documentation only and `e37d043` the CI runner, but
`a2d1734` (2026-10-02) adds a runtime `PqcOnly` mode and `000a72d`
(2026-11-05) numbers the QKD intervals by the system clock instead of
per-node tickers (file lists read with `gh api` on 2026-11-10). On
2026-11-20 #51 was merged as the squash commit `c850db6`, whose code is that
of `e37d043` (only the README differs), and four pull requests by its author
were merged after it in the same minute, each hardening the key_id exchange:
#54 against spoofed and replayed packets, #55 closing the ICMP send and
`key_id` replay gaps, #56 answering copies of a datagram without processing
them twice, and #57 closing the ACK budget, empty `key_id`, deadline overrun
and ACK crowd-out gaps; #57 also makes a PRIMARY skip an interval when the
KMS answer leaves less than `ARNIKA_PEER_TIMEOUT` of it. The pin moved on
2026-11-21 from `f4cf9ba` to `0bb8401`, `main` after #57. Between the two
pins the environment variables arnika reads, its log format, the KDF and the
key-writer port are unchanged. The PR removes the file-based PQC source, `PQC_PSK_FILE`, which is how Rosenpass's
output used to reach arnika: arnika now agrees its PQC key with its peer over
HPKE, and Rosenpass keys the separate `wg1` data tunnel instead. It also
replaced the two-method key-writer port with
`SetPSK(psk []byte) error`, which is why the VICI adapter moved to its own
package. The 168 h after-arm of the before/after measurement, which the move
to `f4cf9ba` had to wait for, was reported on #51 on 2026-10-12; that
measurement is of `f4cf9ba`, not of `0bb8401`. See [`decisions.md`](decisions.md).

**#60 fixes the roles.** #60 (opened 2026-11-20,
merged on 2026-12-01 as `cd11bea`) replaces the per-interval election of the
PRIMARY, an HMAC of the interval number XORed with `ARNIKA_ID`, by a role
fixed in the configuration: a node given `SERVER_ADDRESS` is the PRIMARY,
opens no fixed port and starts every key_id exchange and every PQC-HPKE
round; a node given `LISTEN_ADDRESS` is the BACKUP and only answers; arnika
refuses both or neither, and ignores `ARNIKA_ID` with a warning. The HMAC
direction labels are now the two roles, and the ACK carries the PQC-HPKE
round the BACKUP derived its PSK from, from which the PRIMARY then derives
its own; so the two peers of a pair are upgraded together. It also caps a
KMS request with its retries at `INTERVAL`, and rejects a non-positive
`RATE_WINDOW` or `KMS_HTTP_TIMEOUT`, a `MAX_CLOCK_SKEW` below 1 s, a negative
`KMS_BACKOFF_MAX_RETRIES` and a partial set of KMS certificates. #59, merged
before it, bumps the Go modules of arnika's end-to-end test only. Unchanged
from `0bb8401`: the KDF, the key-writer port, the layout
`services/arnika-vici/build.sh` relies on, and every message
`scripts/ppk_race_report.py` reads; every record now carries the node's role
instead of its `ARNIKA_ID`. This repository gives the PRIMARY role to `alice`,
`alice-ipsec` and alice's second instance on the charlie leg, and the BACKUP
role to `bob`, `bob-ipsec` and `charlie`
(`tests/test_arnika_peers_have_fixed_roles.py`).

**v2.0.0 releases it, and the pin is `6210bd8`.** The tag v2.0.0 (2026-12-07)
is `main` after #60 and #62 to #70, arnika's first release since `v1.0.1`.
#66 sets Go 1.27.4 as the minimum toolchain (`go 1.27.4` in its go.mod; both
node images build arnika with `golang:1.27-trixie`). #67 adds a FIPS 140-3
build (`GOFIPS140=v1.0.0`, the CMVP-validated Go Cryptographic Module v1.0.0,
which this repository does not use: its builds keep Go's default,
`GOFIPS140=off`) with a `FIPS 140-3 Mode:` line in the start-up banner, has
`auth/auth.go` seal and open with Go's random-nonce AES-GCM
(`cipher.NewGCMWithRandomNonce`, the nonce still in front of the ciphertext
and tag), and parses `-version`, `-v` and `-help` again. #62 to #65 move
arnika's own CI to the doronicum KMS simulator and update its Go modules,
GitHub Actions and CI images; the rest is documentation, the project's web
site and its release workflow. Unchanged from `cd11bea`: the key_id exchange,
the roles, the PQC-HPKE rounds, the KDF, the key-writer port, the layout
`services/arnika-vici/build.sh` relies on, and every log message
`scripts/ppk_race_report.py` and the CI job `ipsec` read. The pin moved on
2026-12-11 from `0bb8401` to `6210bd8`; `cd11bea` was never pinned on this
repository's `main`. At v2.0.0, in the 168 hours from 2026-12-11 02:35 UTC, the
public demo's IPsec pair made 20,135 rotations of its pre-shared key, with no
interval mismatch between the two ends and one authentication failure, at
start-up; both ends are on one host.

**NOT post-v1.0.1.** `v1.0.1` (`ef5a5c6`) lives only on the `v1.x` branch and
the two have **diverged**: the pin is the latest release, v2.0.0, but it does
not contain `v1.0.1`, and neither ref is a superset of the other. `v1.0.1`'s
advisory, GHSA-rc6v-5rmx-w5mv, named three areas; at the pin,
`repositories/kms/kms.go` sets no `InsecureSkipVerify` and its comment there
names the advisory, the ACK path in `transport/server.go` checks the timestamp
window, and the PQC key file the third area concerned no longer exists,
because #51 removed it. (`3a8cc13`, the pin before `f4cf9ba`, handled that
third area by rejecting a PSK file looser than 0600.) No security gap from not
taking `v1.0.1`. Upstream `arnika` remains preferred over the
`Veriqloud/arnika-vq` fork, which has no releases or tags and whose only
original commit adds a Dockerfile this project does not use.

### liboqs

**The pin is the 0.17.0 release** (`53cad90`, 2026-12-09) since 2026-12-10;
before that it was 0.16.0 (`5a1a854`, 2026-07-09). 0.17.0 fixes the four
advisories below, all read against 0.16.0 and none reached here, and its
release notes list six more security fixes (SNOVA's AVX2 verification, two in
XMSS, SHA-256 `inc_blocks`, an AES key schedule and `OQS_MEM_aligned_alloc`).
What else it changes, as this repository uses it:

- **Classic McEliece is off by default** (`OQS_ENABLE_KEM_CLASSIC_MCELIECE`;
  0.17.0 is the last release to support it), so `pqc-validator` enables 31
  KEMs where it enabled 41. Nothing here ran it: it was never on the agility
  matrix, and the Classic McEliece in the Rosenpass exchange is liboqs 0.8.0's
  (see [rosenpass](#rosenpass)).
- **More signatures**: 293 enabled where there were 221. SQIsign, SDitH,
  QR-UOV and FAEST are added, MQOM v3 replaces v2, SNOVA, UOV and MAYO move to
  NIST's round 3 (their keys and signatures differ from 0.16.0's, and SNOVA's
  parameter sets are renamed), and `ML-DSA-44-extmu`, `-65-extmu` and
  `-87-extmu` expose FIPS 204's External-μ signing. `/api/algorithms` lists
  them; the agility matrix is unchanged.
- **HQC is v5.1.0**, with the sizes HQC-1, -3 and -5 had. oqs-provider reads
  v5.1 as not interoperable with v5.0 and gave its HQC groups new code points
  (see [oqs-provider](#oqs-provider)).
- The libjade Kyber and its `OQS_LIBJADE_BUILD` option are gone, and OpenSSL
  1.1.1 is no longer supported; nothing here set the one or builds against the
  other.

`pqc-validator` was built from each pin and compared on 2026-12-10: the
agility matrix's 13 rows pass with the same key, ciphertext and signature
sizes, the ML-KEM-768 round trip and the interop route answer as before, and
CI's three in-image tests pass (28 tests). The `oqsconfig.h` that both 0.17.0
builds install leaves LMS off.

**Version coupling with `liboqs-python`.** The bindings never refuse a library
they find and only warn when major.minor differ, so any other mismatch appears
as a missing ctypes symbol rather than a clear error; that is why the two were
bumped together. Since 2026-12-18 they are on one minor version again: the
`liboqs-python` pin in `services/pqc-validator/requirements.txt` is 0.17.0
(2026-12-12), the first release of the bindings built for liboqs 0.17.0. From
2026-12-10 to 2026-12-18 the pin was 0.16.0.2, a maintenance release of 0.16.0
that is "still built for liboqs 0.16.0" (0.16.0.1 fixed GHSA-pw23-r5gj-42g8,
command injection in the automatic liboqs install, a path this image never
takes; 0.16.0.2 fixed GHSA-w696-4vrr-x6x3, a short public key zero-padded to
the algorithm's length, which the validator's one route that takes a client key
checks first). That pair was read and run: the `OQS_KEM` and `OQS_SIG` structs
are laid out as in 0.16.0, all 39 liboqs functions the bindings call are
exported by 0.17.0, and the image's build-time check and the three in-image
tests passed, with `import oqs` warning that 0.17.0 differed.

**GHSA-wh5q-mpc8-67wf** (published 2026-09-22, medium): a heap out-of-bounds
read in LMS/HSS signature verification, affecting liboqs 0.11.0 through 0.16.0
and fixed in 0.17.0 (open-quantum-safe/liboqs#2507).
**GHSA-xv6c-h66p-6mfq** (CVE-2026-104255, published 2026-10-06, medium): the
LMS signing, signature-counting and key-serialisation paths call the
application's lock callbacks directly and ignore their return values, so
signing goes ahead and consumes a one-time key when the lock fails; reusing an
LM-OTS key breaks unforgeability (the advisory forges a signature from eight
made at one leaf), and verification accepts a signature and public key of
another LMS parameter set. It covers liboqs up to 0.16.0 and is fixed in 0.17.0
(open-quantum-safe/liboqs#2608). The previous pin was inside both ranges, but
nothing built here compiled the affected code, and nothing does now:
`OQS_ENABLE_SIG_STFL_LMS` defaults to OFF, and neither
`services/pqc-validator/Dockerfile` nor
`services/pqc-tls-demo/Dockerfile.oqs-provider` passes any stateful-signature
option to CMake. Each build still fails if its installed `oqsconfig.h` turns LMS
on (`tests/test_lms_stays_out_of_every_liboqs_build.py`), because that rests on
a default and the next LMS advisory would reach a build that compiled it.

**GHSA-4v62-6gqr-8xw7** (published 2026-11-25, medium, no CVE yet): SLH-DSA
verification reads the randomizer, the first 16, 24 or 32 bytes of the
signature, before it checks the signature's length, so a signature shorter than
that is read past its end and an application that verifies untrusted SLH-DSA
signatures can crash. No verification bypass is claimed. It covers every liboqs
that vendors slhdsa-c (`src/sig/slh_dsa/slh_dsa_c/`), 0.16.0 among them, and is
fixed in 0.17.0 (open-quantum-safe/liboqs#2587, `98e0db3`), the pin since
2026-12-10. Unlike LMS, this code is compiled here: `OQS_ENABLE_SIG_SLH_DSA`
defaults to ON, and `pqc-validator` runs four SLH-DSA sets in its agility
matrix. Under 0.16.0 it was read as not reached: the matrix verifies only a
signature it has just made with the same set, so the signature always has its
full length and the short read is not reached, and no endpoint takes a
signature from the caller (`/api/interop/mlkem` takes an ML-KEM key;
`/api/agility` takes names from an allow-list). `pqc-tls-demo` is not
deployed; at the time it was built only by hand (`make pqc-tls-demo-both`) and
had no compose service, and CI's `tls-demo` job built its OpenSSL 3.5 image
(not the oqs-provider one) to run one handshake. Since 2026-12-12
`docker-compose.tls.yml` runs either lane, outside the public demo, and that job
builds both; neither lane's server asks a client for a certificate, so neither
verifies a signature it is sent.
That was a reading of the code (checked 2026-11-29), not a test; the bump to
0.17.0 closed it.

**GHSA-454p-339c-wp9p** (published 2026-11-25, high, no CVE yet): CROSS
signature verification does not check the signature's length, so a signature
shorter than the set's is read past its end. The advisory gives the range as up
to 0.15.0 and `main` of 2026-03-30; the fix, a length check in CROSS's
`crypto_sign_verify` (open-quantum-safe/liboqs#2555), is listed under the
security issues of 0.17.0-rc1 (2026-12-01) and of 0.17.0, so 0.16.0 was read
as inside it and the pin now carries the fix. CROSS is compiled here
(`OQS_ENABLE_SIG_CROSS` defaults to ON), but nothing runs it: `pqc-validator`'s
signature allow-list (`DEFAULT_SIG_ALGOS`)
names ML-DSA and SLH-DSA sets only, and, as for GHSA-4v62-6gqr-8xw7 above, no
endpoint takes a signature from the caller. Both readings rest on the
validator's routes, request fields and allow-list, which
`tests/test_validator_takes_no_signature_from_a_caller.py` checks (checklist
row 1.32; checked 2026-12-06). The bump to 0.17.0 closed it, and the test
stays: it is what keeps a caller's signature away from the verification code
when the next advisory of this shape is published.

This pin reaches neither VPN lane: Rosenpass compiles its own liboqs 0.8.0
(see [rosenpass](#rosenpass)), and arnika's PQC-HPKE half uses the Go standard
library.

### oqs-provider

The licence is MIT, verified against `submodules/oqs-provider/LICENSE.txt`;
this table said Apache-2.0 until 2026-08. **The pin is a `main` commit, not a
release**: `0997910` (2026-12-17, "fix: reset all owned pointers in
oqs_sig_dupctx() error paths", #891), since 2026-12-18. `git describe --tags`
gives `0.12.0-rc1-35-g0997910`, because the 0.12.0 tag sits on its release
branch. From 2026-12-10 to 2026-12-18 it was `976b509` (2026-12-08, "Clear
private key copies before freeing them", #861), six commits behind: the
current pin adds the buffer-capacity checks of hybrid KEM encapsulation and
decapsulation (#866), an `OQS_CEDE_HYBRIDS` environment variable that
withdraws every hybrid algorithm, off unless set and not set here (#892), the
reset of the pointers a failed signature-context copy leaves (#891), two fixes
to the provider's own tests (#885, #886) and a release note (#896).
From 2026-11-10 to 2026-12-10 the pin was the 0.12.0 release (`7e9d095`,
2026-10-08), 37 commits past `5fd81fb`, in a straight line; before that it was
`5fd81fb`, a `main` commit 37 past 0.10.0 that held 23 commits the 0.11.0
release branch did not and lacked 2 it did.

**Why a `main` commit.** `pqc-tls-demo` builds liboqs and oqs-provider from
the vendored submodules, so the provider has to build against the liboqs pin,
and 0.12.0 does not build against liboqs 0.17.0 (tried 2026-12-10): 0.17.0
renamed SNOVA's parameter sets and replaced MQOM v2 with v3, and 0.12.0's
`oqsprov/oqsprov_keys.c`, `oqsprov/oqs_kmgmt.c` and tests still name the old
identifiers (`OQS_SIG_alg_snova_SNOVA_24_5_4`, the `mqom2` sets and others). No
oqs-provider release is newer than 0.12.0 (checked 2026-12-10), and upstream's
`main` no longer supports building against earlier liboqs releases (its
RELEASE.md). The 0.12.0 release branch was cut from `c174ed7` (#829) and
changed CI workflows, version strings, release notes and code-generator
templates, but no file under `oqsprov/`, so the pin holds every provider change
in 0.12.0, the four fixes below among them, and the 32 commits `main` gained
after it. Those include round-3 MAYO, MQOM,
SNOVA and UOV and the added SDitH, FAEST, SQIsign and QR-UOV (#830, #877),
libjade removed (#883), HQC v5.1 with new TLS code points (#884), private key
copies cleared before they are freed (#861), concurrent provider loads made
safe (#837), allocation results checked (#839), context reuse in signature
operations fixed (#857) and the six commits above. Move to the first release
that builds against the liboqs pin when it is tagged; 0.13.0 has no date (no
release is newer than 0.12.0, checked 2026-12-18), and `main`'s RELEASE.md now
says 0.13.0 is to be used with liboqs 0.17.0.

**Built on 2026-12-10** against liboqs 0.17.0 on Debian trixie's OpenSSL
3.5.10: the provider's own 12 tests pass, it lists 75 TLS groups (19 without
it), 8 of them HQC, and the image's build-time check negotiated all six groups
in `TLS_GROUPS`. **Built again on 2026-12-18** at the current pin, the same
way: its own 13 tests pass (#892 added `oqs_cede_hybrids`), the same 75, 19
and 8 groups, all six negotiated, and `scripts/check_pqc_provider_switch.sh`
passed with both lanes. `hqc1` negotiates between two ends of this pin; with HQC v5.1's
code points it no longer negotiates with a peer on 0.12.0, and the lane is for
a local handshake anyway. The same build of 0.12.0 with liboqs 0.16.0 that day
listed 72 groups, not the 75 counted on 2026-11-10 on OpenSSL 3.5.7 (below):
next to the current pin it lacks the three BIKE-L1 groups. That difference was
not looked into.

**Version pairing to watch.** `pqc-tls-demo` builds liboqs and oqs-provider from
the vendored submodules (`pqc-validator` builds liboqs only). Upstream
documented oqs-provider 0.11.0 against **liboqs 0.15.0**, while this repository
pinned liboqs **0.16.0**; 0.12.0 named HQC as liboqs 0.16.0 does (`hqc1`, `hqc3`,
`hqc5`; its release notes, #787). That span includes the removal of SPHINCS+ and a rename
in which `KEM_frodokem_*` came to mean the salted variant -- the same identifier
for a different algorithm. `sphincs` appears nowhere outside the submodules,
but `frodo` does: `services/pqc-tls-demo/Dockerfile.oqs-provider` puts
`frodo640aes` in `TLS_GROUPS` and passes it to `openssl s_server -groups`.
**Checked 2026-12-28: the pinned pair agrees**, `0997910` with liboqs 0.17.0,
as the pair pinned on 2026-09-25 did. The pin contains `3cd5b688`
("Add support for both FrodoKEM variants", #749), so in its `generate.yml`
`frodo640aes` is the salted FrodoKEM-640-AES (TLS group 65059) and
`efrodo640aes` the ephemeral one (65024, the codepoint `frodo640aes` had at
0.10.0). A handshake on this group with a pre-#749 peer fails rather than
silently substituting.

**Bumped to 0.12.0 on 2026-11-10**, which carries the four fixes the previous
pin lacked -- #810 (heap overflow), #816 (double free), #814 (length checks on
hybrid KEM public keys) and #829 (use-after-free). Built locally on OpenSSL
3.5.7: the provider lists 75 TLS groups (19 without it), 8 of them HQC, and the
image's build-time check negotiated all six groups in `TLS_GROUPS`, `hqc1`
included. No CI job builds this image and no compose service runs it.

### rosenpass

**Check the pin with `git -C submodules/rosenpass describe --tags
--exact-match`, not with `git submodule status`.** `v0.2.2` is an *annotated*
tag and `v0.2.3` a *lightweight* one, and `git submodule status` runs
`git describe` without `--tags`, which considers only annotated tags. In a full
clone that prints `(v0.2.2-43-g512fe426)` -- a 2024 tag for a 2026 pin, which
this row once recorded; in the shallow checkout a normal working tree has, it
prints `(v0.2.3)`. Both are the same commit. Rosenpass requires Rust 1.85 or
later, because a dependency (`clap_lex` 1.1.0) declares edition 2024, so
`nodes/alice/Dockerfile` builds it with `rust:1.100`.

**The KEMs come from liboqs 0.8.0.** Rosenpass depends on `oqs-sys` 0.8 with the
`classic_mceliece` and `kyber` features; `oqs-sys` 0.8.0 vendors liboqs 0.8.0
(released 2023) and its build script always compiles that copy, statically,
into the `rosenpass` binary. So the post-quantum key exchange that keys `wg1`
does not use the liboqs pin above and does not get its fixes. In particular
0.8.0 predates liboqs 0.9.1, 0.9.2 and 0.10.1, each a security release for
potential non-constant-time behaviour in Kyber (KyberSlash). Two things limit
the exposure: Rosenpass's Kyber keys are per-handshake ephemerals, and a
disassembly of this x86-64 build found no hardware division in the affected
reference functions ([`threat-model.md`](threat-model.md) section 4). Neither is
a fix. Upgrading is an upstream change, not a local bump: liboqs 0.9.0 changed
Classic McEliece in a way that breaks Rosenpass wire compatibility
(rosenpass#880, open; #1068). The newest crate that still ships round-3 Kyber is
`oqs-sys` 0.11.0 (liboqs 0.13.0).

The liboqs 0.8.0 code compiled for those two features carries, per its own
README: Classic McEliece (`pqclean_*`) public domain; Kyber (`pqcrystals-*`)
CC0 or Apache-2.0; SHA-3 (XKCP) CC0, except `brg_endian.h` (BSD-3-Clause) and
`KeccakP-1600-AVX2.s` (the BSD-like CRYPTOGAMS licence); the AES and SHA-2
implementations public domain; `src/common/common.c` partly Apache-2.0; and
liboqs itself MIT. The node image carries them, under
`/usr/share/licenses/rosenpass/crates/oqs-sys-0.8.0/liboqs/`: liboqs's
LICENSE.txt, each subfolder's licence, the README with that list, and the
header notices of the three kinds of file that state their own terms
(`brg_endian.h`, `KeccakP-1600-AVX2`, `rand_nist.c`). oqs-sys 0.8.0 publishes no
licence file of its own; its `Cargo.toml` says "MIT OR Apache-2.0", so it is
taken under Apache-2.0, whose text is beside it.

**RustSec advisories in Rosenpass's `Cargo.lock`** (OSV, 2026-09-25):
RUSTSEC-2026-0190 (`anyhow` 1.0.102), RUSTSEC-2026-0204 (`crossbeam-epoch`
0.9.18), RUSTSEC-2024-0436 (`paste` 1.0.15) and RUSTSEC-2026-0173
(`proc-macro-error2` 2.0.1). The last two are "unmaintained" notices for
build-time procedural-macro crates. The image builds with the committed lock,
which Cargo honours as long as it matches `Cargo.toml`; adding `--locked` would
harden that, not change what is built.

### SeQUeNCe

Bumped to v1.0.0 from `d135e9f8`, which was v0.8.5 plus 10 commits and 276
behind master while this table claimed the release outright. The bump is
behaviour-neutral for the `sequence` backend, and the reason is worth
recording: that backend read `Noise().depolarizing_rate`, an attribute absent
from both versions, so it silently used a fallback. See
`tests/test_sequence_backend_actually_uses_sequence.py`. Both v1.0.0 and v1.2.0
declared `numpy>=2.3.5` and `qutip>=5.2.2`, which is why
`services/bb84-kme/requirements.txt`'s old `numpy<2.3` and `qutip==5.1.1` never
described the image: this editable install upgraded both past them. Measured in
the built image on 2026-09-25 -- numpy 2.5.3, qutip 5.3.1 -- and now pinned to
those in `requirements.txt` and `constraints.txt`.

SeQUeNCe requires `gmpy2`, and its detector and optical-channel modules import
it, so the LGPL library runs inside the `bb84-kme` process (licence notes
below). The pin moved from v1.0.0 to v1.3.1 on 2026-12-16;
v1.1.0 was passed over because its tag still reported version 1.0.0.

### qkdnetsim

This row was wrong on three counts until 2026-09-16, all pointing the same way,
at "nothing is happening upstream": it said the pin "is upstream HEAD", that
"the project publishes no releases or tags", and that there were "no upstream
commits since". Tag `v3.1.3` exists at `1f11f559` (2026-09-03), and `v3.1.4`
followed, whose notes list NS-3 v3.48 compatibility. One of the commits the pin lacks matters here:
**`7a99fc17` (2026-08-24), "Adding QKDNetSim key mixing (QKD+PQC) on key
management layer"** -- the subject of this repository, arrived at independently
upstream. The others are `525e9bf7` (2026-08-27, NS-3 v3.48 compatibility) and
`1f11f559` (docs). **Not bumped, deliberately:** no qkdnetsim binary is invoked
by anything here (see the licence notes below), so moving the pin changes no
behaviour and only the comparison value is of interest. Read `7a99fc17` before
the next architecture pass rather than treating the pin as evidence the field
is static.

### strongswan

**6.2.0 (2026-12-07) is the pin, moved up from 6.1.0 on 2026-12-08.** Its
release notes list eleven CVEs (CVE-2026-132811 to CVE-2026-132821), and they
also fix the two that made 6.1.0 the floor below: CVE-2026-78133 and
CVE-2026-78127. The lane came up on it unchanged -- the same
`AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_256/KE1_ML_KEM_768/PPK` on both ends,
and the PA-120 pair 3 of 3 -- checked locally on 2026-12-08. Since
2026-12-24 the CI job `ipsec` also builds 6.1.0 from its tag, only to run it
against the pin (checklist row 2.20); no image the repository deploys carries
it. The earlier
paragraph below, written for the 6.1.0 bump, is kept as history.

**6.1.0 was a security floor for this lane, not only a behaviour fix.** Its
release notes list eleven CVEs. Read against this lane's configuration:
CVE-2026-78133 (a use-after-free in rekey collisions that involve multiple key
exchanges, potentially remote code execution by an authenticated peer; every
release since 6.0.0, including the previous pin 6.0.7) applies, because the
advisory exempts only servers that do not accept multiple key exchanges and
this lane negotiates `ke1_mlkem768`. The lane seldom exercises that path --
the IKE SA is reauthenticated rather than rekeyed -- but it is reachable.
CVE-2026-78127 (memory exhaustion through the logging of IKE messages; every
release since 4.1.2, except builds compiled with `DEBUG_LEVEL=0`, which
`nodes/strongswan/Dockerfile` does not set) applies too. CVE-2026-78135 (a
usable Child SA from `CREATE_CHILD_SA` before authentication completes) is
fixed in 6.1.0 but does not apply: its advisory exempts servers that do not
accept EAP, and this lane authenticates with `auth = psk`. Do not move the pin
below 6.2.0. Checked against strongSwan's advisories and its release notes on
2026-09-26, and again on 2026-12-08 for 6.2.0.

**`blowfish` was dropped from the licence cell with the 6.1.0 bump**: 6.1.0
removes that plugin -- `src/libstrongswan/plugins/blowfish` is gone and
`configure.ac` no longer references it -- so nothing built here can carry its
licence. `des`, `md4` and `md5` remain. Upstream's own `LICENSE` at tag 6.1.0
**still names Blowfish** at lines 39-40, because that file was not updated with
the removal; the cell follows what is in the tree. strongSwan runs only in the
`alice-ipsec` and `bob-ipsec` containers, started by the `ipsec` compose
profile.

## A tool CI installs without a submodule

rustls 0.23.49 ([rustls/rustls](https://github.com/rustls/rustls), Apache-2.0 OR ISC OR MIT; released 2026-12-11; 0.23.48 until 2026-12-13, no other crate of the lock changing; aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0 until 2026-12-19, when the lock took 1.20.0 and 0.48.0, which dropped aws-lc-sys's fs_extra) is built only by the CI job `tls-demo`, from crates.io, as a dependency of `tools/rustls-hello`, this repository's own code, with its default features (its aws-lc-rs provider, aws-lc-rs 1.20.0 and aws-lc-sys 0.48.0, ISC AND Apache-2.0 with the other terms their crates state) and its ring provider (ring 0.17.14, Apache-2.0 AND ISC). Every crate is pinned by `tools/rustls-hello/Cargo.lock` and built `--locked`; the build-time crates `cc` 1.11.2 and `find-msvc-tools` 0.1.15 are held at releases at least two weeks old. Nothing of it is copied into this repository, built into an image or the bundle: the tool writes the ClientHello rustls makes with each provider's defaults, and one with the aws-lc-rs provider's defaults and a key-share selector of the tool's, and the page's own code reads them (rows 4.4g.20 and 4.4g.22). The same crates build the tool's second binary, `rustls-server` (`tools/rustls-hello/src/bin/rustls-server.rs`), a TLS 1.3 server with the aws-lc-rs provider's default groups and a self-signed ECDSA P-256 test certificate the job makes, which the page's code sends the ClientHellos of row 4.4g.24.

Go 1.27.5 ([golang/go](https://github.com/golang/go), BSD-3-Clause, its `LICENSE`, with the Go project's `PATENTS` grant; released 2026-12-08) runs only in the CI job `tls-demo`, in the official image `golang:1.27.5` pinned by its digest `sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb` (its base Debian with the packages it carries, each under its own licence). Nothing of it is copied into this repository, built into an image or the bundle: `tools/go-hello` is this repository's own code, built in the container with Go's standard library alone and run there with no network; it writes the ClientHello Go's crypto/tls client sends with a default configuration, and the one it sends under `GODEBUG=tlsdemote256ecc=0`, for the page's own code to read (row 4.4g.43). The same image runs `tools/traefik/goclient`, this repository's own code, in the CI job `traefik`, on the runner's network so that it reaches that job's Traefik servers on the loopback address: a default crypto/tls client with only its roots set, which makes one request to each (row 4.4g.48). It also builds `tools/go-skew`, this repository's own code, with its own toolchain and with Go 1.23.12 and 1.24.13 (the same licence), which its go command fetches from Go's module proxy and checks against Go's checksum database; the four programs run on the runner's loopback address and are discarded with it (row 4.4g.53). And it builds `tools/go-client-auth`, this repository's own code on Go's standard library alone, with no network: a crypto/tls server that asks for a client certificate and a client that has one, which run on the runner's loopback address and are discarded with it (row 4.4g.55).

rustls-webpki 0.103.17 ([rustls/webpki](https://github.com/rustls/webpki), ISC, its `LICENSE`; released 2026-11-12) and rcgen 0.14.12 ([rustls/rcgen](https://github.com/rustls/rcgen), MIT OR Apache-2.0, its `LICENSE`; released 2026-12-07) are built only by the CI job `tls-demo`, from crates.io, as dependencies of `tools/webpki-rcgen`, this repository's own code: webpki with its `aws-lc-rs` feature and rcgen with `aws_lc_rs`, `pem` and `x509-parser`, with the crates they bring (among them aws-lc-rs 1.20.0 and aws-lc-sys 0.48.0, as above; x509-parser 0.18.1, MIT OR Apache-2.0; yasna 0.6.0, MIT OR Apache-2.0), each under its own licence. Every crate is pinned by `tools/webpki-rcgen/Cargo.lock` and built `--locked`, in the target directory of `tools/rustls-hello`, whose aws-lc-rs build it shares (its build-time `cc` 1.11.2 and `find-msvc-tools` 0.1.15 are held at the releases that tool's lock names, and `memchr` at 2.8.3, of 2026-07-08, rather than 2.8.4, of 2026-12-06). Nothing of it is copied into this repository, built into an image or the bundle: the tool validates the ML-DSA hierarchies `/ca` makes with webpki and makes, with rcgen, the hierarchy, requests, CRLs and keys `src/lib/pki/webpkiRcgenInterop.test.ts` reads, and end entities under RFC 9881 Appendix C's certificates with its keys; `src/lib/pki/fixtures/rcgen-0.14.12/` keeps one such set, made on 2026-12-12 (the certificates, requests and CRLs rcgen output; no keys) (row 4.4h.96).

mtcs 0.4.0 ([canokeys/mtcs](https://github.com/canokeys/mtcs), Apache-2.0, its `LICENSE`; released on crates.io 2026-12-15, its latest) is built only by the CI job `pki-upstream`, from crates.io, as a dependency of `tools/mtcs`, this repository's own code, with its default feature `verify` and the crates it brings, each under its own licence: RustCrypto's ml-dsa 0.1.3, module-lattice 0.2.7, p256 0.14.0, p384 0.14.0, ecdsa 0.17.1, elliptic-curve 0.14.3, hybrid-array 0.4.16, sha2 0.11.3 and signature 3.0.0 (Apache-2.0 OR MIT, or MIT OR Apache-2.0), ed25519-dalek 3.0.0 and curve25519-dalek 5.1.0 (BSD-3-Clause), and thiserror 2.0.21 (MIT OR Apache-2.0), among the 62 packages its lock names. Every crate is pinned by `tools/mtcs/Cargo.lock`, by version and checksum, and built `--locked`. Nothing of it is copied into this repository, built into an image or the bundle: the tool verifies the Merkle Tree certificates `/ca`'s model makes (`src/lib/pki/mtcExport.test.ts` writes them) and prints a verdict for each, which `tools/mtcs/verify_agrees.py` compares with `/ca`'s (row 4.4h.109).

Bouncy Castle's main ([bcgit/bc-java](https://github.com/bcgit/bc-java), MIT, as the `bc-java` submodule above) is built only by the CI job `pki-upstream`, from one commit, `bf18de6ecbe984779609e940abcda8617a58854f` (2026-12-12, after 7b6d1e7783 of the same day; its version 1.88-SNAPSHOT, in no release), fetched by its id alone and checked to be it, into the job's temporary directory: its provider, utility and PKIX jars, without its tests, with the JDK 25 and the Gradle its wrapper fetches, as the CI job `enterprise-pki` builds 1.87 from the submodule. Nothing of it is copied into this repository, built into an image or the bundle: `tools/enterprise-pki/CaAgrees.java` and `tools/enterprise-pki/CompositeKeyForms.java` check with its jars what `/ca` makes and RFC 10073's samples (row 4.4h.110).

The PLANTS working group's Merkle Tree Certificates demo, `github.com/ietf-plants-wg/merkle-tree-certs/demo`, is installed only by the CI job `enterprise-pki`, with `go install` at the fixed pseudo-version `v0.0.0-20261129172406-da9221d8339f` (the repository's `main` at `da9221d8339f`, 2026-11-29), from the Go module proxy, whose module hash `h1:a+l1KvGTmH3aK8xRuHPjfq7dq+Mw5ha47eDl9PPpquY=` sum.golang.org records. Its repository's `LICENSE.md` points to its `CONTRIBUTING.md`, under which contributions are IETF Contributions (BCP 78 and BCP 79). Nothing of it is copied into this repository, built into an image or the bundle: `tools/enterprise-pki/mtc_demo_agrees.py` runs its `verify` on what `/ca`'s model makes, and `src/lib/pki/mtcTree.test.ts` reads its two large-proof files from the module cache (row 4.4h.28).

The LAMPS working group's reference code for composite ML-DSA, `src/generate_test_vectors.py` of [lamps-wg/draft-composite-sigs](https://github.com/lamps-wg/draft-composite-sigs), the code that made RFC 10073's Appendix E, is fetched only by the CI job `enterprise-pki`, from the commit `7b2bf64dc4a7df710c19ca330adc15a4163100bb` (2026-11-23), and checked against its SHA-256 `42e8b096fef27c5aa3fc24d73e0901c11bcbad1bca6a75c5c0a0b9f757ad784f` before it runs. GitHub reports no licence for the repository, and there is no licence file at its root; a `LICENSE.md` under its `.github/workflows/` says the project is in the public domain. Being part of an IETF draft's repository, it is treated here as an IETF Contribution (BCP 78 and BCP 79). It runs with the packages `tools/enterprise-pki/lamps-requirements.txt` pins with their hashes, each under its own licence (cryptography, Apache-2.0 or BSD-3-Clause; dilithium-py, MIT; pyasn1, BSD-2-Clause; pyasn1-alt-modules, BSD; cffi, MIT-0; pycparser, BSD-3-Clause). Nothing of it is copied into this repository, built into an image or the bundle: `tools/enterprise-pki/lamps_composite_agrees.py` imports the fetched file (row 4.4h.31). The same cryptography wheel (51.0.1, whose own OpenSSL is 4.1.1, since 2026-12-18; 50.0.2, with OpenSSL 4.0.3, before) also checks `/ca` itself: its X.509 verifier and CRL API read `/ca`'s ML-DSA hierarchies in `tools/enterprise-pki/pyca_x509_agrees.py`, and `tools/enterprise-pki/pyca_hierarchy.py` makes the ML-DSA hierarchy, requests and CRLs `src/lib/pki/pycaInterop.test.ts` reads; `src/lib/pki/fixtures/pyca-50.0.2/` keeps one such set, made on 2026-12-03 with 50.0.2 (the certificates, requests and CRLs pyca output; no keys) (row 4.4h.49).

OpenSSL 4.1.1 ([openssl/openssl](https://github.com/openssl/openssl), Apache-2.0) is built only by the CI job `enterprise-pki`, from its release tarball `openssl-4.1.1.tar.gz` (2026-12-01), checked against the SHA-256 the release publishes, `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`, and cached by that hash. Nothing of it is copied into this repository, built into an image or the bundle: `tools/enterprise-pki/openssl41_cms_agrees.py` runs its cms on what `/ca` makes (row 4.4h.32). The TLS demo's image keeps the OpenSSL 3.5 of its Debian base.

OpenSSL's and wolfSSL's master branches ([openssl/openssl](https://github.com/openssl/openssl), Apache-2.0; [wolfSSL/wolfssl](https://github.com/wolfSSL/wolfssl), wolfSSL Inc., under the GPL version 3 or later, or its commercial licence, as for 5.9.6 below) are built only by the CI job `mlkem1024x448`, since neither had MLKEM1024X448 in a release when they were pinned (wolfSSL 5.9.6 has it since): each from one commit, fetched by its id alone and checked to be it, OpenSSL's `3288865622d88a81e97c387b3e2a8d9223969c37` (2026-12-18, after openssl/openssl#33433 of 2026-12-08, its version `4.2.0-dev`) and wolfSSL's `dedb56f87ed907d8a94c340ab3d269d7f8b0acf3` (2026-12-17, after wolfSSL/wolfssl#12420 of 2026-12-14, its version string still 5.9.4), both named in `tools/mlkem1024x448/build.sh`, which builds them from that source, unchanged, in the job's temporary directory, and `tools/tls/wolfssl_keylog.c`, this repository's own code, against the second; the builds are cached by the runner's system and those two files. GPL code runs here in CI only. Nothing of either is copied into this repository, built into an image or the bundle: the page's TLS code meets each, and the two meet each other, on the runner's loopback address (rows 4.4g.44 to 4.4g.46).

OpenSSL 3.5.10 ([openssl/openssl](https://github.com/openssl/openssl), Apache-2.0) is built only by the CI job `symcrypt`, from its release tarball `openssl-3.5.10.tar.gz` (2026-12-01), checked against the SHA-256 the release publishes beside it, `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`, and cached by that hash: SymCrypt-OpenSSL 1.11.3 builds against OpenSSL 3.5 and not 4.x. Its command line and `tools/symcrypt/symcrypt_tls_server.c`, this repository's own code linked to its libssl, run there with the SymCrypt provider and its own base provider alone. The CI job `traefik` builds it the same way, under the same cache key, for its `s_client` to make requests to Traefik with each group list of row 4.4g.48. Nothing of it is copied into this repository, built into an image or the bundle.

BoringSSL's crypto library ([google/boringssl](https://github.com/google/boringssl), Apache-2.0, the repository's `LICENSE`) is built only by the CI job `enterprise-pki`, from the commit of its test data below, `206085077de9c59ee63cfa957e20ccd5d630299c` (`28b35f3b3e55ea27a855a513bfe68bace2d56d66` until 2026-12-19): `tools/boringssl-mtc/build.sh` fetches that commit alone, checks that the checkout is that commit, builds only its `crypto` target with CMake, and links `tools/boringssl-mtc/verify_mtc.c`, this repository's own code, against it. The verifier is cached by the runner's system, the commit and those two files (row 4.4h.69). The CI job `mlkem1024x448` has the same script build, at the same commit, BoringSSL's `bssl` tool, its TLS library with it, cached the same way, and runs its client against a listener of its own on the runner (row 4.4g.47). Nothing of it is copied into this repository, built into an image or the bundle.

Boulder ([letsencrypt/boulder](https://github.com/letsencrypt/boulder), MPL-2.0, its `LICENSE.txt` the Mozilla Public License 2.0), the code of Let's Encrypt's certificate authority, is built by the CI job `enterprise-pki` as a Go module dependency of `tools/boulder-mtc`, this repository's own code: its release v0.20261214.0 (2026-12-14), fetched from the Go module proxy and pinned with every module it brings by the tool's `go.mod` and `go.sum` (each module under its own licence). Nothing of it is copied into this repository, built into an image or the bundle: the tool calls its `trees/mtx509.VerifyStandalone` on the Merkle Tree certificates `/ca` makes (row 4.4h.70); `trees/mtx509` is as it was at v0.20261201.0, the release the tool built against until 2026-12-18. The same release is the submodule `boulder` in the table above, which the CI job `boulder` runs from Boulder's own compose file (row 4.4h.91).

golang.org/x/mod ([golang/mod](https://github.com/golang/mod), BSD-3-Clause, its `LICENSE`) and filippo.io/torchwood ([FiloSottile/torchwood](https://github.com/FiloSottile/torchwood), BSD-3-Clause, its `LICENSE`) are built only by the CI job `enterprise-pki`, as Go module dependencies of `tools/c2sp-note`, this repository's own code: x/mod at v0.43.1-0.20261203225801-dd05bf97a6a5 (its commit dd05bf97a6a5 of 2026-12-03, whose `sumdb/note` verifies and signs ML-DSA-44 checkpoint cosignatures) and torchwood at its release v0.11.0 (2026-12-06; v0.10.0 until 2026-12-18), with golang.org/x/crypto and golang.org/x/sync (BSD-3-Clause) they bring, fetched from the Go module proxy and pinned by the tool's `go.mod` and `go.sum`. Nothing of them is copied into this repository, built into an image or the bundle: the tool opens, and signs, `/ca`'s checkpoint notes (row 4.4h.73), and opens the copy of sum.golang.org's checkpoint below (row 4.4h.126).

The Go source ([golang/go](https://github.com/golang/go), BSD-3-Clause, its `LICENSE`, "Copyright 2009 The Go Authors.") gives `/ca` the two verifier keys of sum.golang.org: `services/webui-frontend/src/lib/pki/goSumDb.ts` copies the two strings unchanged from `src/cmd/go/internal/modfetch/key.go` at the commit `f5502b774a978526436e7e00b1ddcdd37467d183` (tag go1.27.5) and carries the licence's text; they are in the page's bundle. The CI job `enterprise-pki` fetches that one file, checked against the SHA-256 `2fc30beaa4115e3468f5d7917622be5c64b7562b626ab7a588b9dc8e2981fb64`, to hold the copy to it. The same source file of this repository holds the checkpoint https://sum.golang.org/latest served at 2026-12-25 13:53:23 UTC: a public record, a log name, a size, a root hash and two signatures, for which the service states no licence (that such facts are not protected by copyright is this project's reading, not legal advice).

github.com/eggsampler/acme/v3 ([eggsampler/acme](https://github.com/eggsampler/acme), MIT, its `LICENSE`) is built only by the CI job `enterprise-pki`, as the one Go module dependency of `tools/eggsampler-acme`, this repository's own code: v3.9.0 (2026-12-03), the release that added ML-DSA account keys, fetched from the Go module proxy and pinned by the tool's `go.mod` and `go.sum`, built with Go 1.27. Nothing of it is copied into this repository, built into an image or the bundle: the tool gets certificates from `/ca`'s ACME server model (row 4.4h.87).

github.com/go-jose/go-jose/v4 ([go-jose/go-jose](https://github.com/go-jose/go-jose), Apache-2.0, its `LICENSE`; it has no `NOTICE` file) is built only by the CI job `enterprise-pki`, as the one Go module dependency of `tools/go-jose`, this repository's own checker: v4.1.9 (2026-11-05), the latest release, after v4.1.8 added ML-DSA (RFC 9964) through Go 1.27's crypto/mldsa, fetched from the Go module proxy and pinned by the tool's `go.mod` and `go.sum`, built with Go 1.27. Nothing of it is copied into this repository, built into an image or the bundle: the checker reads and makes `/ca`'s ACME keys and JWS (row 4.4h.89).

github.com/tink-crypto/tink-go/v2 ([tink-crypto/tink-go](https://github.com/tink-crypto/tink-go), Apache-2.0, its `LICENSE`; it has no `NOTICE` file), Tink for Go, is built only by the CI job `enterprise-pki`, as the Go module dependency of `tools/tink`, this repository's own checker on Tink's public API: v2.9.0 (2026-10-16), the latest release, whose ML-DSA and SLH-DSA are its own pure-Go code and whose compositemldsa package makes thirteen of RFC 10073's composites, fetched from the Go module proxy (its v2.9.0 is the tag's commit `991d2dc`) and pinned by the tool's `go.mod` and `go.sum`, with Tink's own dependencies golang.org/x/crypto v0.53.0, golang.org/x/sys v0.46.0 and google.golang.org/protobuf v1.36.11 (each BSD-3-Clause, its `LICENSE`), built with Go 1.27. Nothing of it is copied into this repository, built into an image or the bundle: the checker signs and verifies what `/pki` verifies and signs, and Tink's JWTs are read by the page's JOSE, go-jose and panva/jose (row 4.4f.28).

.NET 11 ([dotnet/runtime](https://github.com/dotnet/runtime), MIT; 11.0.1, released 2026-12-08) runs only in the CI job `enterprise-pki`, in the SDK container `mcr.microsoft.com/dotnet/sdk:11.0` pinned by its digest `sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d` (SDK 11.0.101, its base Ubuntu 26.04.1 with OpenSSL 3.5.5, each package under its own licence), with System.Security.Cryptography.Pkcs 11.0.0 (MIT) restored from NuGet in locked mode by `tools/dotnet-cms/packages.lock.json`. Nothing of it is copied into this repository, built into an image or the bundle: `tools/dotnet-cms` is this repository's own code, built and run in the container on what `/ca` makes (row 4.4h.51).

Erlang/OTP 29 ([erlang/otp](https://github.com/erlang/otp), Apache-2.0; OTP 29.2, released 2026-12-09, with its ssl application 11.8 and public_key 1.21.10) runs only in the CI job `enterprise-pki`, in the official image `erlang:29-slim` pinned by its digest `sha256:de31fab1ce58d55ab242276b97be0f116589e8ad3bb394556e436990670e6cb6` (its base Debian 13 with OpenSSL 3.5.10, which Erlang's crypto application links, each package under its own licence). Nothing of it is copied into this repository, built into an image or the bundle: `tools/tls/erlang_keylog_server.escript` and `tools/enterprise-pki/erlang_x509_agrees.escript` are this repository's own code, run in the container: the first as a TLS 1.3 server on 127.0.0.1 for the page's TLS code to reach, with an ML-DSA-65 certificate the job's OpenSSL 4.1.1 makes for the run (row 4.4g.15), the second on the hierarchies `/ca` makes, with no network (row 4.4h.53).

GnuTLS 3.8.14 ([gnutls/gnutls](https://gitlab.com/gnutls/gnutls)) runs only in the CI job `enterprise-pki`, from Fedora's own build of it: the job builds a local image from Fedora's official image `fedora:44`, pinned by its digest `sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e`, into which dnf installs exactly `gnutls-3.8.14-1.fc44`, `gnutls-utils-3.8.14-1.fc44` and `gnutls-dane-3.8.14-1.fc44`, signed by Fedora (in Fedora 44's updates repository since 2026-12-06, update FEDORA-2026-93612be914; it was in updates-testing before), with their dependencies from Fedora's fedora and updates repositories, each under its own licence. The library is LGPL-2.1-or-later and the tools the job runs, gnutls-serv and gnutls-cli, are GPL-3.0-or-later, as Fedora's packages declare them (`gnutls`: "GPL-3.0-or-later AND LGPL-2.1-or-later", `gnutls-utils`: "GPL-3.0-or-later"). Fedora's libgnutls carries leancrypto 1.6.0 ([smuellerDD/leancrypto](https://github.com/smuellerDD/leancrypto)), built into it (the package provides `bundled(leancrypto) = 1.6.0`; Fedora 44 has no separate leancrypto package), whose ML-KEM and ML-DSA GnuTLS uses. leancrypto has its own licence: its `LICENSE` says "See LICENSE.* for the applicable license", and its two such files at the v1.6.0 tag are `LICENSE.bsd`, the BSD 3-Clause licence, and `LICENSE.gplv2`, the GNU GPL version 2; its code derived from the CRYSTALS reference code also carries that code's terms (CC0 or Apache-2.0), as its file headers say. Fedora's package does not declare that licence: its License tag is the one above, and it ships only GnuTLS's `COPYING` and `COPYING.LESSERv2`. Nothing of it is copied into this repository, built into one of its images or the page's bundle: `tools/tls/gnutls_keylog_server.sh` is this repository's own code, run in that image as the runner's user as a TLS 1.3 server for the page's TLS code to reach, with an ML-DSA-65 certificate the job's OpenSSL 4.1.1 makes for the run (row 4.4g.16).

OpenBao 2.7.4 ([openbao/openbao](https://github.com/openbao/openbao), MPL-2.0, its `LICENSE` the Mozilla Public License 2.0 with "Copyright (c) 2015 HashiCorp, Inc."; released 2026-12-17), whose 2.7.0 added ML-DSA to its PKI secrets engine (openbao/openbao#3903) and its Transit secrets engine (openbao/openbao#3909), runs only in the CI job `openbao`, from its own image `ghcr.io/openbao/openbao:2.7.4` pinned by the digest of its image index, `sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908` (the same index in each of the three registries its install page lists; its revision label names `d4c90227aed1b223f313500d5aaccef7c39fdc3f`, the commit of the tag v2.7.4, and its licence label MPL-2.0; its base is Alpine Linux 3.24, each package under its own licence), as `bao server -dev`, with in-memory storage, on the runner's loopback address. Nothing of it is copied into this repository, built into an image or the bundle: `tools/enterprise-pki/openbao_hierarchy.py` and `src/lib/pki/openbaoTransit.test.ts` are this repository's own code, which drive its HTTP API. The first makes the ML-DSA hierarchy, requests and CRLs `src/lib/pki/openbaoInterop.test.ts` reads, and `src/lib/pki/fixtures/openbao-2.7.3/` keeps one such set, made on 2026-12-04 with the same image (the certificates, requests and CRLs OpenBao returned; its keys stayed in it) (row 4.4h.65); the second has its Transit engine and the page's ML-DSA verify each other's signatures (row 4.4h.66).

NSS 3.135 ([NSS](https://hg.mozilla.org/projects/nss), Mozilla's Network Security Services, released 2026-12-04; 3.134 of 2026-11-18 until 2026-12-18), with NSPR 4.41 (Netscape Portable Runtime), is built only by the CI job `nss`, from the release tarball `nss-3.135-with-nspr-4.41.tar.gz` that ftp.mozilla.org publishes under `NSS_3_135_RTM/src/`, checked against the `SHA256SUMS` beside it and against the SHA-256 pinned in the job, `3662ca88eb5e9a8190e56e85a2894ad2c6bf16b5fbb7a4e75f860fd2cfaf6181`, and cached by that hash and its version. Both are MPL-2.0: NSS's `COPYING` says "NSS is available under the Mozilla Public License, version 2", and NSPR's `LICENSE` is the MPL 2.0. NSS carries code under other terms, each in its own files: its ML-KEM and ML-DSA are libcrux's, whose files say `SPDX-License-Identifier: MIT or Apache-2.0`, and the build also compiles the SQLite and zlib it bundles. The job builds them with NSS's legacy make build, its source not changed, and keeps certutil, crlutil, pk12util, selfserv and vfychain, the shared libraries, the static mozilla::pkix library and the public headers; nothing of it is copied into this repository, built into an image or the bundle. selfserv serves the TLS demo's ML-DSA chain for the page's TLS code to reach (row 4.4g.18); vfychain, crlutil and `tools/enterprise-pki/nss_x509_reads.cpp`, this repository's own code linked to NSS's libraries and mozilla::pkix, read the hierarchies `/ca` makes (row 4.4h.67).

dnspython 2.9.2 ([rthalley/dnspython](https://github.com/rthalley/dnspython), ISC; released 2026-11-04 JST), whose DNSSEC has ML-DSA-44 (`dns/dnssecalgs/mldsa.py`, through cryptography's ML-DSA), is installed only by the CI job `dnssec`, into a virtual environment, from `tools/dnssec/requirements.txt`, which pins it and cryptography 51.0.1 (Apache-2.0 OR BSD-3-Clause, with cffi 2.1.1, MIT, and pycparser 3.12, BSD-3-Clause) with their hashes. Nothing of it is copied into this repository, built into an image or the bundle: `tools/dnssec/dnspython_agrees.py` is this repository's own code, run on the zones `/dnssec`'s code makes, with the socket module disabled before dnspython is imported (row 4.4j.5).

The zone checkers of the CI job `dnssec` run only there, in an image `tools/dnssec/Dockerfile` builds for the job and runs with no network (row 4.4j.6): BIND 9.21.28's dnssec-verify, from ISC's own image `internetsystemsconsortium/bind9:9.21` pinned by its digest `sha256:0fb42b0e9fd017d396d77ad5a9302dcf1087601a4792681906e8e0897df127b2` (BIND is MPL-2.0; the image's base is Alpine Linux 3.24 with OpenSSL 3.5, each package under its own licence); ldns 1.9.2 ([NLnetLabs/ldns](https://github.com/NLnetLabs/ldns), BSD-3-Clause, "Copyright (c) 2005,2006, NLnetLabs"), built in the image from its release tarball `ldns-1.9.2.tar.gz` (2026-06-10), which the job checks against the SHA-256 its publisher lists, `b524fa21994b6e834200ceb8c27f1b84bda5982fe35706f058196c079db94d5d`, with Alpine's build-base and openssl-dev; and jdnssec-tools 0.22.2 ([dblacka/jdnssec-tools](https://github.com/dblacka/jdnssec-tools); LGPL-2.1, "jDNSSECtools Copyright (c) 2002 VeriSign, Inc."; released 2026-12-07), its release jar `jdnssec-tools-0.22.2.jar`, checked against the SHA-256 GitHub records for the asset, `764f5dc25f3b9dbbd82d7f5b1f4528732101d5249fd477b4b777db9a78d08c84`, which bundles Bouncy Castle 1.86 (MIT), dnsjava 3.7.1 (BSD), Apache Commons CLI 1.11.0 (Apache-2.0) and SLF4J 1.7.36 (MIT), as its `lib/` and `licenses/` directories at the tag have them, run with Alpine's openjdk25-jre-headless. Nothing of them is copied into this repository, built into an image the stack runs or the bundle: `tools/dnssec/check_zones.sh` and `tools/dnssec/zone_tools_agree.py` are this repository's own code, and each tool runs as a separate program on the zones `/dnssec`'s code makes.

Botan's master at `db6951125517cbec24f853fa4194f0479e87911f` ([randombit/botan](https://github.com/randombit/botan), BSD-2-Clause, the same `license.txt` as the submodule's: "Copyright (C) 1999-2026 The Botan Authors"), the merge of randombit/botan#4723 on 2026-12-04, which adds ML-DSA to Botan's TLS 1.3 ahead of its 3.15.0 release, is fetched only by the CI job `enterprise-pki`, by that commit id alone with `git fetch --depth 1`, into a directory of the runner; `submodules/botan` is not moved and stays on 3.14.1. It is built there as the submodule is, a minimized static library, with `ml_dsa` added, to which `tools/tls/botan_keylog_server.cpp` is linked; its source is not changed. It is a pre-release check (row 4.4g.17), to be moved to Botan's 3.15.0 tag once that is released. Nothing of it is copied into this repository, built into an image or the bundle.

miekg/dns v0.6.153 ([codeberg.org/miekg/dns](https://codeberg.org/miekg/dns), BSD-3-Clause, its `LICENSE` "Copyright (c) 2009, The Go Authors. Extensions copyright (c) 2011, Miek Gieben."; released 2026-12-02), the maintained version 2 of the Go DNS library (the README of `github.com/miekg/dns`, version 1, at v1.1.74 says that version "will only see specific fixes and nothing else" and will be archived), is built only by the CI job `dnssec`, with Go 1.27, into the checker `tools/dnssec/miekg`, whose `go.mod` and `go.sum` pin it (module hash `h1:CNL6Ib5UPHcRIhKXiTWXbN7q8W9FLtQRaabFDx8Pgg0=`, as sum.golang.org records it) and the modules it needs, `golang.org/x/crypto` v0.60.0, `golang.org/x/net` v0.64.0 and `golang.org/x/sys` v0.50.0 (BSD-3-Clause), fetched from the Go module proxy. Its algorithm 18 is Go 1.27's `crypto/mldsa`. Nothing of it is copied into this repository, built into an image or the bundle: `tools/dnssec/miekg/main.go` is this repository's own code, run in the zone checkers' image with no network on the zones `/dnssec`'s code makes (row 4.4j.9).

Knot DNS 3.6.3 ([CZ.NIC's Knot DNS](https://gitlab.nic.cz/knot/knot-dns), GPL-2.0-or-later, its `COPYING` the GNU General Public License version 2 under "Valid-License-Identifier: GPL-2.0-or-later"; released 2026-12-09, its tag `v3.6.3` the tag object `dddad2ddc2b52f1bc761589198f6c1abc0185774` on the commit `ffe6e46a77b33879e4b47645eea843542b8e3e7d`), whose 3.6.3 adds the DNSKEY algorithm ML-DSA-44 to knotd and libknot (its `NEWS`), is built only by the CI job `knot-dnssec`, in an image `tools/dnssec/knot/Dockerfile` builds for the job and runs with no network (rows 4.4j.10 and 4.4j.11): from its release tarball `knot-3.6.3.tar.xz`, which must be the one CZ.NIC's `knot-3.6.3.tar.xz.sha256` names and have the SHA-256 the job pins, `f757bdb6fe77c9818c503b7bdd6f7e11618cd26b4bcc00dbadb314b3b5fbfcdd` (its detached signature, `knot-3.6.3.tar.xz.asc`, was checked on 2026-12-18 with the key the Knot DNS download page links, `knot-keyblock.asc`: Daniel Salzman's, fingerprint 742FA4E95829B6C5EAC6B85710BB7AF6FEBBD6AB), against Fedora's `gnutls-3.8.14-1.fc44` and `gnutls-devel-3.8.14-1.fc44` (GnuTLS, LGPL-2.1-or-later; the package bundles leancrypto 1.6.0, whose ML-DSA Knot's algorithm 18 uses), userspace-rcu, libedit and lmdb, which dnf installs from Fedora's own repositories into Fedora's official image `fedora:44` pinned by its digest `sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e` (each package under its own licence). The image carries Knot's `COPYING` under `/usr/share/licenses/knot/`. Nothing of Knot is copied into this repository, built into an image the stack runs or the bundle: `tools/dnssec/knot/sign_zones.sh`, `tools/dnssec/knot/check_zones.sh` and `tools/dnssec/knot/kzonecheck_agrees.py` are this repository's own code, and kzonesign, keymgr and kzonecheck run as separate programs, on a zone the page's code wrote unsigned and on the zones `/dnssec`'s code makes.

AWS-LC 5.15.0 ([aws/aws-lc](https://github.com/aws/aws-lc); its `LICENSE` says new files from AWS-LC are Apache-2.0 OR ISC, "Copyright Amazon.com, Inc. or its affiliates", and that content from BoringSSL, OpenSSL and its other sources keeps its original licensing, which the same file reproduces; its `NOTICE` names AWS-LC), the release commit `4378134b6206a0a0fa62f31367d0729ca0780e4c` (2026-11-16, the tag v5.15.0), is fetched only by the CI job `tls-demo`, by that commit id alone with `git fetch --depth 1`, into a directory of the runner, and only when the cached build misses; it is not a submodule, so no checkout of this repository's submodules carries its 300 MB. `tools/s2n-tls/build.sh` builds its libcrypto alone (no libssl, tool or tests; `ENABLE_SOURCE_MODIFICATION` off, so nothing is written into its tree), to which `submodules/s2n-tls` links statically. Nothing of it is copied into this repository, built into an image or the bundle.

XiPKI 6.7.2 ([xipki/xipki](https://github.com/xipki/xipki), Apache-2.0, its `LICENSE` the Apache License 2.0 notice, "Copyright (c) 2014-2026 Lijun Liao (xipki)", with a request to tell the author of use that it says is voluntary and not a condition of the licence; GitHub's detector shows NOASSERTION; released 2026-12-19, its latest release on 2026-12-19), an open-source CA, runs only in the CI job `enterprise-pki`, from its release tarball `xipki-setup-6.7.2.tar.gz`, checked against the SHA-256 `c2dfb9f48c0fe91ace3ce422e55d36f9f35341cb0c4a434521d9d9e7f76e5e03`, the digest GitHub shows for the release asset and the `.sha256` Maven Central publishes beside it. The tarball's own jars (its CA engine, its management library, H2 and Bouncy Castle's LTS line; of the management CLI's lib, the release jars and not the -SNAPSHOT copies the tarball also carries) are loaded by `tools/enterprise-pki/xipki/XipkiHierarchy.java`, this repository's own code, on the job's Temurin 25, with no network; the tarball is not changed and nothing of it is copied into this repository, built into an image or the bundle. `src/lib/pki/fixtures/xipki-6.7.2/` holds certificates and CRLs XiPKI made on 2026-12-19, no key (row 4.4h.88).

EJBCA Community Edition 9.6.3 ([Keyfactor/ejbca-ce](https://github.com/Keyfactor/ejbca-ce), LGPL-2.1, its `LICENSE` the GNU Lesser General Public License version 2.1; released 2026-09-15, its latest release on 2026-12-12; its README says the Community Edition is "not intended for production use"), an open-source CA, runs only in the CI job `enterprise-pki`, from Keyfactor's own image on Docker Hub pinned by digest, `keyfactor/ejbca-ce@sha256:ef574ed81c1e2bb335902f1097b09f9408fe32f2c3abbccfe80999d1c9b50164` (the tag `9.6.3`). `tools/enterprise-pki/ejbca/ejbca_hierarchy.sh`, this repository's own code, starts it with no network and drives its command-line interface; the image is not changed, and nothing of it is copied into this repository, built into an image or the bundle. `src/lib/pki/fixtures/ejbca-ce-9.6.3/` holds certificates and CRLs EJBCA made on 2026-12-12, no key (row 4.4h.95).

github.com/cert-manager/cert-manager ([cert-manager/cert-manager](https://github.com/cert-manager/cert-manager), Apache-2.0, its `LICENSE` the Apache License 2.0) is built only by the CI job `enterprise-pki`, as a Go module dependency of `tools/cert-manager-mldsa`, this repository's own code: v1.22.0 (released 2026-12-17, the latest release on 2026-12-18; its tag's commit `33474b711d73750e9b912e0a4f5daf22cb9aff4d`, the commit the Go module proxy's origin record names), whose ML-DSA private keys are alpha, behind its `MLDSAPrivateKeys` feature gate, off by default (cert-manager/cert-manager#9469), fetched from the Go module proxy and pinned with every module it brings by the tool's `go.mod` and `go.sum` (each module under its own licence; its `h1:` hash is the one the Go checksum database, sum.golang.org, holds for v1.22.0), built with Go 1.27. Until 2026-12-18 the pin was the pre-release v1.22.0-beta.0 (released 2026-12-10; its tag's commit `e0a74e91047d764f52a5f58309df4c9b2914283c`); moving to v1.22.0 changed no other module of the tool's `go.sum`. Nothing of it is copied into this repository, built into an image or the bundle: the tool calls its public package `pkg/util/pki` as cert-manager's controllers call it, making ML-DSA certificates for `/ca`'s checks to read and reading what `/ca` makes (row 4.4h.90).

wolfSSL 5.9.6 ([wolfSSL/wolfssl](https://github.com/wolfSSL/wolfssl), wolfSSL Inc.; released 2026-12-20) is built only by the CI job `wolfssl`, from the archive GitHub makes of its release tag `v5.9.6-stable`, `wolfssl-5.9.6-stable.tar.gz`, which the release's `wolfssl-5.9.6-stable.tar.gz.asc` signs with wolfSSL's key (`secure@wolfssl.com`, fingerprint A2A48E7BCB96C5BECB987314EBC80E415CA29677; the signature was checked on 2026-12-24), checked against the SHA-256 pinned in the job, `e22c032dd03c637f27907b56284d5f17cd3d811ec149fe25cefc6909179a56a2`, and cached by that hash. Its `LICENSING` makes it available under the GNU GPL version 3, with an exception that lets a few programs it lists take it under version 2, its `COPYING` is the GPL version 3 and its source files say "version 3 of the License, or (at your option) any later version"; wolfSSL Inc. also sells a commercial licence. GPL code runs here in CI only, never in an image, the bundle or anything the public site serves (the rule of 2026-12-03): `tools/wolfssl/build.sh` builds it from that source, unchanged, as a static library in the job's temporary directory, and `tools/tls/wolfssl_keylog.c` and `tools/enterprise-pki/wolfssl_pki.c`, this repository's own code, are linked to it there and run there alone; the binaries are neither kept nor distributed. Its TLS 1.3 server serves a chain `/pki` makes for the page's TLS code to reach (row 4.4g.30), its TLS 1.3 client completes handshakes with the page's TLS code as the server (row 4.4g.31), its PKCS #7 verifies `/pki`'s SignedData with ML-DSA alone and makes its own, which the page checks (row 4.4f.27), and it signs CRLs of `/ca`'s issuing CA with that CA's ML-DSA-65 key, which `/ca`'s checks read (row 4.4h.93). Nothing of wolfSSL is copied into this repository, built into an image or the bundle.

wolfPKCS11 2.2.0 ([wolfSSL/wolfPKCS11](https://github.com/wolfSSL/wolfPKCS11), wolfSSL Inc.; released 2026-10-21, its latest release) is built only by the same CI job, from the archive GitHub makes of its release tag `v2.2.0-stable`, `wolfPKCS11-2.2.0-stable.tar.gz`, checked against the SHA-256 pinned in the job, `11c3c69888a57ba13468de54b75ab5704d295bea09c8619845eb767d211063bd`, and cached with wolfSSL's build. The release's `wolfPKCS11-2.2.0-stable.tar.gz.asc` signs, with the same wolfSSL key, the archive the tag gave on 2026-12-11 (SHA-256 `15e002fb72814d031b87f0430a0f6fab7f3ba4dd8ce5114f4464e0c1325260af`), when it named commit `dbf5bd478d08c6bb783e4b9f93820087a91b6aab`; upstream has since rewritten its history and the tag names `6e390720415bcd7e7f29b298039f69db71b7d813`. The two commits have the same tree, `2644746d8048b0bb4eb1d0f47d5ffd152df2093b`, and the two archives differ only in the commit id in their header (compared on 2026-12-24), so the files built are the signed ones, though the signature does not verify the archive now served. Its `LICENSE` makes it available under the GPL version 3 or wolfSSL Inc.'s commercial licence, and its source files say "version 3 of the License, or (at your option) any later version". `tools/wolfssl/build.sh` builds it from that source, unchanged, as a PKCS#11 module with the job's wolfSSL linked into it, in the job's temporary directory; `tools/enterprise-pki/pkcs11_token.py`, this repository's own code, loads it there through its C interface, reading the function list from wolfPKCS11's own `pkcs11.h` there, and nothing of it is kept, copied into this repository, built into an image or the bundle. It is the third software token `/ca`'s model of an issuing CA's key is held to (row 4.4h.94); it backs no key up and carries nothing over a QKD link.

The JDK, OpenJDK 27.0.1 with its first emergency patch ([openjdk/jdk27u](https://github.com/openjdk/jdk27u); JEP 322's PATCH element is 1, its version date 2026-11-17, build 4), as Eclipse Temurin builds it ([adoptium/jdk27u](https://github.com/adoptium/jdk27u)), runs only in the CI jobs `jdk` and `conscrypt` (the second runs Conscrypt 2.10.0 on it, below), in the official image `eclipse-temurin` pinned by its digest `sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351` (its base Ubuntu 26.04, each package under its own licence). The JDK is under the GNU GPL version 2 with the Classpath Exception, as the image's `/opt/java/openjdk/legal/java.base/LICENSE` and `ASSEMBLY_EXCEPTION` say, with the third-party notices of its other files in that directory, and Temurin's `NOTICE`. GPL code runs here in CI only, never in an image, the bundle or anything the public site serves (the rule of 2026-12-03): `tools/jdk/TlsEchoServer.java`, `tools/jdk/JdkX509Agrees.java`, `tools/jdk/tls_server.sh` and `tools/jdk/jdk_hierarchy.sh` are this repository's own code, run in the container by the JDK's own `java` and `keytool`: the first as a TLS 1.3 server on 127.0.0.1 for the page's TLS code to reach, with an ECDSA P-256 certificate keytool makes for the run (row 4.4g.32), the second on the hierarchies `/ca` makes, with no network, and the last, with no network, to make the ML-DSA hierarchy `/ca`'s checks read (row 4.4h.97). `src/lib/pki/fixtures/jdk-27.0.1-patch1/` holds certificates, requests and a CRL keytool made on 2026-12-12, no key. Nothing of the JDK is copied into this repository, built into an image or the bundle.

libsodium 1.0.23 ([jedisct1/libsodium](https://github.com/jedisct1/libsodium), ISC, its `LICENSE`: "ISC License", Copyright (c) 2013-2026 Frank Denis; released 2026-12-21, its tarballs added to the release on 2026-12-22, its latest release on 2026-12-25; this repository pinned 1.0.22 until then), whose 1.0.22 added ML-KEM-768 as `crypto_kem_mlkem768_*` and X-Wing as `crypto_kem_*`, and whose 1.0.23 added ML-DSA-44 and SLH-DSA-SHA2-128s as `crypto_pqsign_*`, is built only by the CI job `libsodium`, from its release tarball `libsodium-1.0.23.tar.gz`, checked against the SHA-256 pinned in the job, `7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4` (the digest GitHub gives the release asset), and against its minisign signature `libsodium-1.0.23.tar.gz.minisig`, which the job verifies with the Ed25519 key libsodium's documentation published for its tarballs until 2026-12-10, `RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3` (key id E7620F1842B4E81F; since that day the documentation names a Minisign 2 key for `.minisig2` files, and the one this release carries is not checked; the signature was checked on 2026-12-25 with minisign 0.11, Ubuntu 24.04's, as the job does). `tools/libsodium/build.sh` builds it from that source, unchanged, as a static library in the job's temporary directory, and `tools/libsodium/harness.c`, this repository's own code, is linked to it there and run there alone, for `src/lib/tls/libsodiumMlKem.test.ts` to hold `/tls`'s ML-KEM-768 to libsodium's (row 4.4g.40), and for `src/lib/pki/libsodiumSignatures.test.ts` to hold `/pki`'s ML-DSA-44 and SLH-DSA-SHA2-128s to it (row 4.4f.34). Its X-Wing is not called. Nothing of it is copied into this repository, built into an image or the bundle.

Conscrypt 2.10.0 ([google/conscrypt](https://github.com/google/conscrypt), Apache-2.0, its `LICENSE`, with a `NOTICE` that says it holds modified parts of Netty and Apache Harmony, both Apache-2.0; released 2026-11-23, the latest release on 2026-12-18), Google's Java security provider over BoringSSL, runs only in the CI job `conscrypt`, from the jar Maven Central publishes, `conscrypt-openjdk-uber-2.10.0.jar` (`org.conscrypt:conscrypt-openjdk-uber:2.10.0`), checked against the SHA-256 `69bf993353dd86d493b3bf07152aa124a5de0adad92bec11ee77c10f9d78e59b`, the `.sha256` Maven Central publishes beside it. The jar holds Conscrypt's classes and, for each platform, its JNI library, which links BoringSSL ([google/boringssl](https://github.com/google/boringssl), its `LICENSE` the Apache License 2.0) statically, at the commit the jar's manifest names, `3dc4b63808921e914a3fb1fa61869abc3938781b`, the tag 0.20261105.0; the jar carries no licence file of its own. It runs in the `jdk` job's `eclipse-temurin` image, pinned by the same digest, under the JDK's own `java`: `tools/conscrypt/ConscryptChecker.java`, with no network, answers what `src/lib/pki/conscryptInterop.test.ts` asks of Conscrypt's KeyFactory, KeyPairGenerator, Signature and CertificateFactory about `/pki`'s ML-DSA and composite keys, signatures and certificates (row 4.4f.29), and `tools/conscrypt/ConscryptTlsServer.java` serves /pki chains on 127.0.0.1 through Conscrypt's SSLServerSocket and its SSLEngine for the page's TLS code (row 4.4g.39); both are this repository's own code. Nothing of Conscrypt is copied into this repository, built into an image or the bundle, and the page never loads it.

OpenSSH 10.7p2 ([openssh.com](https://www.openssh.com/), portable OpenSSH; released 2026-12-28; the release has one archive under the names 10.7p1 and 10.7p2) is built only by the CI job `ssh-mldsa`, from its release tarball `openssh-10.7p2.tar.gz`, which `openssh-10.7p2.tar.gz.asc` signs with Damien Miller's release key (fingerprint 7168B983815A5EEF59A4ADFD2A3F414E736060BA; the signature was checked on 2026-12-29), checked against the SHA-256 pinned in the job, `16f91007ae0b9730bafaa2d5f2ecf085e03e815d2c4283c325b4bfbb20d12460` (its release notes give the same hash in base64), and cached by that hash. Its `LICENCE` says every component is under a BSD licence or a freer one and that it contains no GPL code; its ML-DSA and ML-KEM come from Cryspen's libcrux, extracted into `libcrux_internal.h` under libcrux's MIT licence and wrapped by `libcrux-mlkem-mldsa.c`. `tools/ssh-mldsa/build.sh` builds it from that source, unchanged, with the runner's libcrypto and zlib, in the job's temporary directory; its `ssh`, `sshd` and `ssh-keygen` run there on 127.0.0.1 against this repository's peers (row 4.4m.1), and its `ssh-keygen` prints the SSHFP records of the two composites (row 4.4j.13). Nothing of it is copied into this repository, built into an image or the bundle. The workflow `shipped-pairs` runs OpenSSH (the same licence) and OpenSSL (Apache-2.0) as ten Linux releases package them, Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Red Hat Enterprise Linux 9 and 10 (the Universal Base Images), Amazon Linux 2023, openSUSE Leap 16.0 and Fedora 45, in the distributors' own container images, which are discarded with the runner (`tools/shipped-pairs/measure.py`, row 4.4m.3). Only which key exchange they used and the lists they offer are kept, in `shippedPairs.json`.

The workflow `shipped-pairs` runs, and this repository does not distribute, the container images of the ten Linux releases with their packages, among them Postfix, Exim, Dovecot and OpenVPN, the official images of Eclipse Temurin, Go, Node.js, Bun, Deno and Erlang/OTP, and those of nginx, Apache httpd, HAProxy, Caddy, Traefik, Tomcat, PostgreSQL, MySQL, MariaDB, MongoDB, Redis, Valkey, RabbitMQ, Mosquitto, NATS and Kafka (`tools/shipped-pairs/measure.py` names each; rows 4.4m.3 to 4.4m.10). It keeps only which key exchange they used and what they offered, and whether they take a certificate with ML-DSA in how many packets and round trips they answer with it, and how many authorities with each kind of key are on their lists, on that of the package certifi and on those that Mozilla, Chrome and Microsoft publish.

golang.org/x/crypto ([golang/crypto](https://github.com/golang/crypto), BSD-3-Clause, its `LICENSE`, with the Go project's `PATENTS` grant) is built only by the CI job `ssh-mldsa`, as the Go module dependency of `tools/ssh-mldsa/xcrypto`, this repository's own SSH peer, with golang.org/x/sys (BSD-3-Clause) beside it: v0.62.0 (2026-12-15), the latest release, whose ML-DSA host keys came with v0.60.0 (2026-12-04) and need Go 1.27's crypto/mldsa (v0.62.0's `ssh` package differs from v0.61.0's in its default key exchange order, which puts the NIST curves P-384 and P-521 ahead of Curve25519 and P-256, and in the `agent` package's documentation); fetched from the Go module proxy and pinned by the peer's `go.mod` and `go.sum`, built with Go 1.27. Nothing of it is copied into this repository, built into an image or the bundle: the peer is a client and a server of x/crypto/ssh on 127.0.0.1, and checks signatures the page makes (row 4.4m.1).

wolfSSH 1.6.0 ([wolfSSL/wolfssh](https://github.com/wolfSSL/wolfssh), wolfSSL Inc.; released 2026-10-06, its latest release) is built only by the CI job `ssh-mldsa`, from the archive GitHub makes of its release tag `v1.6.0-stable`, `wolfssh-1.6.0-stable.tar.gz`, which the release's `wolfssh-1.6.0-stable.tar.gz.asc` signs with the same wolfSSL key as wolfSSL's (the signature was checked on 2026-12-12), checked against the SHA-256 pinned in the job, `e345b580643af6715a4293ed7bab4e99ea562bb379adb8898eeae55c38b12f56`, and cached with the job's other builds. Its `LICENSING` makes it available under the GPL version 3 or wolfSSL Inc.'s commercial licence, and its source files say "version 3 of the License, or (at your option) any later version". `tools/ssh-mldsa/build.sh` builds it twice in the job's temporary directory, on a wolfSSL 5.9.6 built there for it from the same archive as the `wolfssl` job's (with `--enable-wolfssh`): once from that source unchanged, and once from a second copy of the archive in which the one name of its ML-DSA-44 and Ed25519 composite, `ssh-mldsa44-ed25519@openssh.com`, is changed to `ssh-mldsa44-ed25519` in its three places in `src/internal.c`, as an experiment installed apart; `tools/ssh-mldsa/wolfssh_peer.c`, this repository's own code, is linked to each there, and the binaries are run there on 127.0.0.1 and neither kept nor distributed (row 4.4m.1). Nothing of wolfSSH, changed or not, is copied into this repository, built into an image or the bundle.

russh 0.67.1 ([warp-tech/russh](https://github.com/warp-tech/russh), Apache-2.0, as its crate states; released on crates.io 2026-12-22, its latest on 2026-12-25; 0.67.0 of the same day is yanked, and this repository pinned 0.66.2 until 2026-12-25) and RustCrypto's ssh-key 0.7.0 ([RustCrypto/SSH](https://github.com/RustCrypto/SSH), Apache-2.0 OR MIT; released 2026-12-05, the version russh 0.67.1's own lock names, which asks for 0.7; 0.7.1 of 2026-12-19 adds standalone ML-DSA behind a feature russh does not name, and its security notes concern p521, which this build does not compile) are built only by the CI job `ssh-mldsa`, from crates.io, as dependencies of `tools/ssh-mldsa/russh`, this repository's own SSH peer, with russh's default features off and `ring`, `cipher-aes-gcm`, `kex-mlkem` and `key-mldsa` on, and the crates they bring, each under its own licence: russh-cryptovec 0.66.2 and russh-util 0.66.0 (Apache-2.0), RustCrypto's ml-dsa 0.1.3, ml-kem 0.3.8, p384 0.14.0, ssh-encoding 0.4.2 and ssh-cipher 0.4.0 (Apache-2.0 OR MIT), ed25519-dalek 3.0.0 and curve25519-dalek 5.1.0 (BSD-3-Clause), ring 0.17.14 (Apache-2.0 AND ISC) and tokio 1.54.2 (MIT), among the 154 packages its lock names. Every crate is pinned by `tools/ssh-mldsa/russh/Cargo.lock`, by version and checksum, and built `--locked`; OSV lists no advisory against any of them (checked 2026-12-25; it did not list russh's of 2026-12-22 against 0.66.2 either, which are in the project's own list, and 0.67.1 is past the range of each). Nothing of them is copied into this repository, built into an image or the bundle: the peer is a client and a server of russh on 127.0.0.1 and checks signatures the page makes (rows 4.4m.1 and 4.4m.2).
NetBird 0.85.1 ([netbirdio/netbird](https://github.com/netbirdio/netbird), NetBird GmbH; released 2026-12-11, its client archives and server image published on 2026-12-12; 0.85.0 until 2026-12-13) runs only in the CI job `netbird-mlkem`. Its `LICENSE` puts the repository under the BSD-3-Clause licence ("Copyright (c) 2022-2026 NetBird GmbH & AUTHORS") except the directories `management/`, `signal/`, `relay/` and `combined/`, which are under the GNU Affero General Public License version 3.0. The client comes from its release archive `netbird_0.85.1_linux_amd64.tar.gz`, checked against the SHA-256 the release's `netbird_0.85.1_checksums.txt` lists and GitHub records for the asset, `968da59cf5b510f9a87f571d5e74ec191d1df768476dd256429fdbf99a62df0c` (also the hash of the archive downloaded on 2026-12-13); the combined server from NetBird's image on Docker Hub pinned by the digest of its image index, `netbirdio/netbird-server@sha256:8d678300c3fce70c627a86e44b3878bfc1ed491be21cc2cfb397aaae231fb6d8` (the tag `0.85.1`). `tools/netbird-mlkem/observe.py`, this repository's own code, starts the server and four client peers on one Docker network created `--internal` (the client binary mounted read-only into a Debian trixie image that `tools/netbird-mlkem/Dockerfile.peer` builds for the job), reads them with `wg` and their logs, and removes them; neither is changed, and nothing of NetBird is copied into this repository, built into an image the stack runs or the bundle, or kept after the job (row 3.7).

qosst-skr 0.10.0 and qosst-sim 0.10.0 ([qosst/qosst-skr](https://github.com/qosst/qosst-skr), [qosst/qosst-sim](https://github.com/qosst/qosst-sim); QOSST, Quantum Open Software for Secure Transmissions; "Copyright (C) 2021-2024 Yoann Piétri" and, in qosst-sim, "Copyright (C) 2021-2024 Mayeul Chavanne"), with the qosst-core 0.10.1 they import, are installed only by the CI job `cvqkd-oss`, from PyPI (their releases of 2024-04-29, the latest there; the repositories' `dev` branches are newer and unreleased) into a virtual environment of its own, from `tools/cvqkd-oss/qosst-requirements.txt`, which pins them and NumPy 1.26.4 and SciPy 1.17.1 (both BSD-3-Clause) with their hashes. **GPL-3.0-or-later**: their files say "either version 3 of the License, or (at your option) any later version", and PyPI and GitHub name GPLv3. They are installed `--no-deps`: qosst-core also names qosst-hal, falcon-digital-signature, toml and requests, which nothing the checkers import needs. GPL code runs here in CI only, never in an image, the bundle or anything the public site serves (the rule of 2026-12-03): `tools/cvqkd-oss/qosst_skr_agrees.py` and `qosst_sim_agrees.py`, this repository's own code, import it in the job's environment and run there alone, comparing its numbers with `/cv-qkd`'s (rows 4.4l.13 and 4.4l.14). Nothing of QOSST is copied into this repository, built into an image or the bundle, and no service imports it.

information-reconciliation 1.0.0 ([erdemeray/IR_for_CVQKD](https://github.com/erdemeray/IR_for_CVQKD), Erdem Eray Çil and Laurent Schmalen, Karlsruhe Institute of Technology; released on PyPI 2026-06-18, its only release there), a C++ library for CV-QKD's information reconciliation with a Python module, is installed only by the CI job `cv-reconciliation`, from its PyPI wheel for CPython 3.12 on x86-64 Linux into a virtual environment of its own, from `tools/cvqkd-reconciliation/ir-requirements.txt`, which pins it and NumPy 2.5.5 (BSD-3-Clause) with their hashes. **GPL-3.0-or-later**: its package metadata says so, and its `LICENSE` is the GPL version 3. The wheel also carries its two parity-check matrices as text and GCC's libgomp (GPL-3.0 with the GCC Runtime Library Exception). GPL code runs here in CI only, never in an image, the bundle or anything the public site serves (the rule of 2026-12-03): `tools/cvqkd-reconciliation/ir_agrees.py`, this repository's own code, imports it in the job's environment and runs there alone, comparing its matrix, its mapping and the frames it fails with HDirac's (row 4.4l.64). Nothing of it, its matrices included, is copied into this repository, built into an image or the bundle, and no service imports it.

Piquasso 8.1.0 ([Budapest-Quantum-Computing-Group/piquasso](https://github.com/Budapest-Quantum-Computing-Group/piquasso), Apache-2.0, its `LICENSE`; released 2026-11-23, the latest) is installed only by the CI job `cvqkd-oss`, from PyPI into a second virtual environment, from `tools/cvqkd-oss/piquasso-requirements.txt`, which pins it and what it requires with their hashes: NumPy 2.5.5 and SciPy 1.18.1 (BSD-3-Clause), Numba 0.68.1 (BSD-2-Clause) with llvmlite 0.50.0 (BSD-2-Clause, and Apache-2.0 with the LLVM exception for the LLVM it bundles), quantum-blackbird 0.5.0 (Apache-2.0, Xanadu) with SymPy 1.14.0, mpmath 1.3.0 and NetworkX 3.7 (BSD-3-Clause each), and antlr4-python3-runtime 4.9.2 (BSD-3-Clause), the one source distribution among them, built there with setuptools 84.2.1 (MIT), pinned in `tools/cvqkd-oss/piquasso-build-requirements.txt`. Nothing of it is copied into this repository, built into an image or the bundle: `tools/cvqkd-oss/piquasso_agrees.py` is this repository's own code (row 4.4l.15). The `bb84-kme` image's `cvqkd` backend still runs Strawberry Fields and is not changed by this check.

sdn-path-finding-simulation ([ait-crypto/sdn-path-finding-simulation](https://github.com/ait-crypto/sdn-path-finding-simulation), MIT, its `LICENSE` "Copyright (c) 2026 Cryptography @ AIT"), the code the authors of arXiv:2608.17539 released, has no tag or release; it runs only in the CI job `cvqkd-oss`, fetched there by its commit id alone, `66a1880357a3bfbc5875903dccdba99381db191b`, into a directory of the runner, and checked against that id and its tree's. Its `algorithms.py` runs in the virtual environment Piquasso's packages are in, whose NetworkX 3.7 it imports, and its example graph is read; `tools/qkdn-routing/many_demands_agree.py`, this project's own code (Apache-2.0), compares its max-min routes with `/protocol-lab`'s (checklist row 4.4c.41), and SciPy's `linprog`, there too, with the page's optima. Nothing of it is copied into this repository, an image or the bundle; the page's rule is written from the paper, with ties taken as that code takes them, and the five-node example's links and numbers are restated in two test files.

Published values restated for a comparison: `tests/test_cvqkd_finite_size_against_published_rates.py` restates numbers from Table I of Y. Zhang et al., Phys. Rev. Lett. 125, 010502 (2020), and eight rows of a table of Y. Zhang et al., Quantum Sci. Technol. 4, 035006 (2019), read in their arXiv versions (2001.02555, 1709.04618), and `tests/test_cvqkd_phase_against_published_values.py` twelve points read from a figure of A. Marie and R. Alléaume, Phys. Rev. A 95, 012316 (2017) (arXiv:1605.03642). Each names its source beside the numbers; no file, figure or text of the three is stored here.

ETSI's YANG module of GS QKD 015 V2.1.1 ([qkd/gs015-ctrl-int-sdn](https://forge.etsi.org/rep/qkd/gs015-ctrl-int-sdn) on ETSI Forge, BSD-3-Clause, its `LICENSE` "Copyright 2022 ETSI"; the tag v2.1.1) stands unchanged in [`tools/etsi-gs015`](../tools/etsi-gs015), with its [`README.md`](../tools/etsi-gs015/README.md) and its `LICENSE`, as it is at the commit `f6abcfd5590356f02a3e0c434ebd4f75e25f825a`; the CI job `cvqkd-oss` compares the folder with the id of that commit's tree. It was fetched from ETSI for each run until 2027-01-02, when ETSI's server was away for hours. Ubuntu's yanglint (`libyang2-tools`, libyang, BSD-3-Clause) reads there the settings `/protocol-lab` writes for each node against it, as published and with its three conditions on a link's type given the module prefix (checklist row 4.4c.43). Nothing of it is copied into an image or the bundle; the page uses its parameter names.

Siemens' CMP test suite ([siemens/cmp-test-suite](https://github.com/siemens/cmp-test-suite), Apache-2.0, under REUSE: its `REUSE.toml` and its files' headers say "Copyright 2024 Siemens AG" and `SPDX-License-Identifier: Apache-2.0`, its `LICENSES/Apache-2.0.txt` the licence) has no tag or release; it runs only in the CI job `cmp-test-suite`, fetched there by its commit id alone, `7787fb1bb324ef78576ee4ab1b5f576e1861074e` (2026-12-16, its `VERSION` 0.0.2), into a directory of the runner, and checked against that id and its tree's. It runs in a virtual environment of its own from `tools/cmp-test-suite/requirements.txt`, which pins with their hashes the versions its `pyproject.toml` pins and what they require: cryptography 51.0.1 (Apache-2.0 OR BSD-3-Clause), pyasn1 0.6.5 and pyasn1-alt-modules 0.4.10 (BSD-2-Clause, BSD), Robot Framework 7.5.1 and robotframework-requests 0.9.7 (Apache-2.0, MIT), pkilint 0.13.5 (MIT), pycryptodome 4.7.0 (BSD-2-Clause, Unlicense and MIT), bitstring 5.0.0 and tibs 2.0.2 (MIT), pyhsslms 2.0.0 (MIT), liboqs-python 0.16.0.2 (MIT), requests 2.34.2 (Apache-2.0) with urllib3, idna, certifi (MPL-2.0) and charset-normalizer, cffi and pycparser, and pkilint's own requirements; and tinyec 0.4.0 (**GPL-3.0**, its `LICENSE` and PyPI's "GPLv3"), the one source distribution among them, built there with setuptools 84.2.1 (MIT), pinned in `tools/cmp-test-suite/build-requirements.txt`. liboqs-python loads `submodules/liboqs` (above), built for the job by `tools/cmp-test-suite/build_liboqs.sh` with XMSS key generation and signing on, which the suite's setup needs for its XMSS test keys; LMS stays off. GPL code runs here in CI only, never in an image, the bundle or anything the public site serves (the rule of 2026-12-03). `tools/cmp-test-suite/run_suite.py`, `pqcqkd_lab.resource` and `lab_ml_kem_cr.robot` are this repository's own code: the runner copies the last two into the suite's directory for the run and changes four of its defaults in memory, as it says; nothing of the suite or its packages is copied into this repository, built into an image or the bundle (row 4.4h.108).

pyHanko 0.38.2 ([MatthiasValvekens/pyHanko](https://github.com/MatthiasValvekens/pyHanko), MIT, its `LICENSE` "Copyright (c) 2020-2023 Matthias Valvekens"; released 2026-11-19, the tag v0.38.2 at commit `83b6374d277338d6ff83ebffeb9a001602b5ac16`, its latest release on 2026-12-18), a library that signs and validates PDFs, is installed only by the CI job `pyhanko`, from PyPI into a virtual environment, from `tools/pyhanko/requirements.txt`, which pins it and what it requires on CPython 3.12 with their hashes, each released before 2026-12-04 but cryptography and pyhanko-certvalidator (2026-12-24): pyhanko-certvalidator 0.33.2 (MIT, from the same repository; its `LICENSE` also names Will Bond, whose certvalidator it began from), asn1crypto 1.5.1 and oscrypto 1.3.0 (MIT), uritools 7.0.1 (MIT), certifi 2026.11.20 (MPL-2.0), tzlocal 5.4.5 (MIT), lxml 6.2.1 (BSD-3-Clause), aiohttp 3.14.5 (Apache-2.0 AND MIT) with aiohappyeyeballs 2.7.1 (PSF-2.0), aiosignal 1.4.0, frozenlist 1.8.0, multidict 7.2.1, propcache 0.5.4 and yarl 1.25.1 (Apache-2.0), attrs 26.1.0 (MIT), idna 3.20 (BSD-3-Clause) and typing_extensions 4.16.0 (PSF-2.0), and cryptography 51.0.1 (Apache-2.0 OR BSD-3-Clause, the wheel and hashes `tools/enterprise-pki/lamps-requirements.txt` pins, with cffi 2.1.1, MIT-0, and pycparser 3.12, BSD-3-Clause), which signs and verifies ML-DSA for it. Nothing of it is copied into this repository, built into an image or the bundle: `tools/pyhanko/pyhanko_agrees.py` is this repository's own code, run with socket connections and name lookups disabled before pyHanko is imported, on a PDF it writes and the certificates `/ca`'s code makes; the PDFs it signs and validates stay in the runner (rows 4.4f.31 and 4.4f.32).

Traefik v3.8.3 ([traefik/traefik](https://github.com/traefik/traefik), MIT, its `LICENSE.md`: "The MIT License (MIT)", Copyright (c) 2016-2020 Containous SAS; 2020-2025 Traefik Labs; released 2026-12-17, the tag v3.8.3 at commit `c2f95b0c01003af5c1807f2fe7d1ab75948b8de0`, its latest release on 2026-12-19) runs only in the CI job `traefik`, from its release tarball `traefik_v3.8.3_linux_amd64.tar.gz`, checked against the SHA-256 the release's checksums file gives, `363fd1d499dd6a17b9acab8650a254f9d3581f115c0d46c8f6ad21fc98743cd1`; its `traefik version` must say 3.8.3, built with go1.27.5, whose crypto/tls is its TLS. The binary carries the Go modules it was built with, each under its own licence. It is run there with `tools/traefik/default.yml` and `tools/traefik/listed.yml`, this repository's own dynamic configurations, on the runner's loopback address, never checking for a new version or sending usage data, and the page's TLS code, OpenSSL 3.5.10's `s_client` and `tools/traefik/goclient` are its clients (row 4.4g.48). Nothing of it is copied into this repository, built into an image or the bundle.

graviola 0.4.6 and rustls-graviola 0.4.6 ([ctz/graviola](https://github.com/ctz/graviola), Apache-2.0 OR ISC OR MIT-0: its `LICENSE` at the tag v/0.4.6, commit `8e9010ad7c46e36ef7c3226edefd2db7920ca94b`, gives the three texts, "Copyright 2024 Joe Birr-Pixton", under "SPDX-License-Identifier: Apache-2.0 OR ISC or MIT-0"; its first lines say "MIT license" where the text that follows is MIT-0's, as the crates' license fields say; the s2n-bignum code graviola incorporates is Apache-2.0 OR ISC OR MIT-0; released 2026-12-04, the latest) are built only by the CI job `graviola`, from crates.io, as dependencies of `tools/graviola`, this repository's own code, with rustls 0.23.49 (as above) built without its own providers, so that no ring or aws-lc-rs crate is compiled; every crate is pinned by `tools/graviola/Cargo.lock`, which names crates.io's checksums for both, and built `--locked`. Nothing of them is copied into this repository, built into an image or the bundle: the ClientHello rustls writes with graviola's provider is read by the page's own code, the page's TLS code completes a handshake with a server on it, and graviola's ML-KEM-768 is held to the page's (rows 4.4g.49 to 4.4g.51).

aws-lc-rs 1.20.0 ([aws/aws-lc-rs](https://github.com/aws/aws-lc-rs), ISC AND (Apache-2.0 OR ISC), its `LICENSE`; released 2026-12-12, the latest) and aws-lc-sys 0.48.0 (AWS-LC 5.16.0; ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0), as its crate states) are built by the CI job `aws-lc-rs`, from crates.io, as the one dependency of `tools/aws-lc-rs`, this repository's own code, with aws-lc-rs's "unstable" feature, every crate pinned by `tools/aws-lc-rs/Cargo.lock`, which names crates.io's checksums for both, and built `--locked`; the build-time crates `cc` 1.11.2 and `find-msvc-tools` 0.1.15 are held as in `tools/rustls-hello`'s lock. The same two releases are in `tools/rustls-hello` and `tools/webpki-rcgen` (above). Nothing of them is copied into this repository, built into an image or the bundle: the tool's ML-DSA keys, signatures and RFC 9881 key forms are held to the page's (row 4.4f.33).

OpenSC 0.27.1 ([OpenSC/OpenSC](https://github.com/OpenSC/OpenSC), LGPL-2.1-or-later: its `COPYING` the GNU Lesser General Public License version 2.1, its files "either version 2.1 of the License, or (at your option) any later version"; released 2026-03-31, the annotated tag 0.27.1, its latest release on 2026-12-19) runs only in the CI job `opensc`, built by `tools/opensc/build.sh`, this repository's own code, from its release tarball `opensc-0.27.1.tar.gz`, checked against the SHA-256 the release gives, `976f4a23eaf3397a1a2c3a7aac80bf971a8c3d829c9a79f06145bfaeeae5eca7`, unchanged, against the OpenSSL 3.5.10 built as for the job `symcrypt`: it does not build against OpenSSL 4.x. Its pkcs11-tool is run there against Kryoptic and SoftHSMv2, built in the job as the job `enterprise-pki` builds them, for the page to check what it signs and makes (row 4.4h.111); it backs no key up and carries nothing over a QKD link (`docs/threat-model.md` section 7). Nothing of it is copied into this repository, built into an image or the bundle, so the LGPL's terms for distributing it do not arise.

Dogtag PKI 11.10.1 ([dogtagpki/pki](https://github.com/dogtagpki/pki); GPL-2.0-only AND LGPL-2.0-only, as its Fedora package `dogtag-pki-ca` states it; the tag v11.10.1 at commit `da07c70dec3ac4fe4917409f978f2ae2a06c3c2b`, 2026-07-28; the release's change notes for its PQC support, `docs/changes/v11.10.1/`, were committed after the tag, at `1332c01d`) runs only in the CI job `dogtag`, as Fedora 45's build of the release, `dogtag-pki-ca-11.10.1-1.fc45`, with Dogtag's JSS (`dogtag-jss-5.10.1-2.fc45`; (MPL-1.1 OR GPL-2.0-or-later OR LGPL-2.1-or-later) AND Apache-2.0, its package says) and 389 Directory Server (`389-ds-base-3.3.1-3.fc45`; GPL-3.0-or-later WITH GPL-3.0-389-ds-base-exception, with the other licences its package lists), each from Fedora 45's frozen release repository, in an image `tools/dogtag/Dockerfile` builds from `fedora@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c`, whose packages are each under their own licence. The image is built on the runner and never pushed; `tools/dogtag/dogtag_ca.sh`, this repository's own code, runs it with no network, installs the CAs from Dogtag's own sample configuration and drives its enrolment servlet and command-line interface (rows 4.4h.112 and 4.4h.113). `src/lib/pki/fixtures/dogtag-11.10.1/` holds the page's requests and the certificates, CRLs, OCSP messages and refusals Dogtag made on 2026-12-19, no key. Nothing of Dogtag or 389 Directory Server is copied into this repository, built into an image it ships or the bundle, so the GPL's terms for distributing them do not arise.

SPIRE 1.16.1 ([spiffe/spire](https://github.com/spiffe/spire), Apache-2.0, its `LICENSE`; released 2026-12-14, the tag v1.16.1 at commit `c81100d0`; v1.17.0 followed on 2026-12-21), the SPIFFE runtime, runs only in the CI job `spire`, from its release archive `spire-1.16.1-linux-amd64-musl.tar.gz`, checked against the SHA-256 `ee687fa253b43deab0c559390478a3973003ddbf95332eb2a32865ad83263bbd`, the digest GitHub shows for the asset and the release's `spire-1.16.1-linux-amd64-musl_sha256sum.txt` give; its `spire-server` and `spire-agent` say 1.16.1, and their build information names that commit (as `v1.16.1+dirty`) and Go 1.27.4. The binaries carry the Go modules they were built with, each under its own licence, go-jose v4.1.9 (Apache-2.0) among them. Its ML-DSA key types are those of spiffe/spire#7436 and #7503, which came with 1.16.1. `tools/spire/run.sh`, this repository's own code, runs a server and an agent from that archive, unchanged, on the runner's loopback address, and the page's code reads the SVIDs and bundles they issue (row 4.4h.114). Nothing of it is copied into this repository, built into an image or the bundle.

## Data CI fetches without a submodule

x509-limbo's `limbo.json` ([C2SP/x509-limbo](https://github.com/C2SP/x509-limbo), Apache-2.0, the repository's `LICENSE`), its path-validation testcases as one 41.8 MB file, is fetched only by the CI job `frontend`, from the commit `b12423782a88abead01141fa6582254e3eb49e74` (2026-11-17, the head of its `main` on 2026-12-02), and checked against the SHA-256 `src/lib/pki/limbo.test.ts` names before the test reads it (row 4.4h.30). Nothing of it is copied into this repository, built into an image or the bundle.

BoringSSL's Merkle Tree certificate test data (`crypto/x509/test/mtc` of [google/boringssl](https://github.com/google/boringssl), Apache-2.0, the repository's `LICENSE`; certificates the PLANTS working group's demo made, and two proof files transcribed from the demo) is fetched only by the CI job `frontend`, from the commit `206085077de9c59ee63cfa957e20ccd5d630299c` (2026-12-17, the head of its `main` on 2026-12-18; `28b35f3b3e55ea27a855a513bfe68bace2d56d66` until 2026-12-19, each file the same at both), with git by `tools/boringssl-mtc/fetch.sh`, each checked against the SHA-256 that `tools/boringssl-mtc/files.sha256` lists before the test reads it (row 4.4h.68). The demo configurations beside them, which carry test-only private keys, are not fetched. Nothing of it is copied into this repository, built into an image or the bundle; `files.sha256` holds only the file names and their hashes.

## A model copied unchanged

`docs/pqcmm/pqcmm-model-1.1.0.yaml` is the PKI Consortium's PQC Maturity Model, version 1.1.0 ([pkic/pqcmm](https://github.com/pkic/pqcmm), release `v1.1.0`, 2026-11-30), copied unchanged: SHA-256 `c1fa85dd27b50a4a069da67bdfac2681a296d62c315f4aca62de6282284ed8c9`, as the release's `SHA256SUMS` gives it. MIT, "Copyright (c) 2022 PKI Consortium", its licence text in `docs/pqcmm/LICENSE`. [`pqcmm-evidence-map.md`](pqcmm-evidence-map.md) cites five of its questions, and `tests/test_pqcmm_evidence_map.py` holds the copy to that hash.

## Values computed with a dependency

`services/webui-frontend/src/lib/sim/tno-spline/` holds values this project computed with `tno-qkd-key-rate`
v2.0.5 (the submodule above, Apache-2.0, TNO) -- its asymptotic decoy-state BB84 rate at grid nodes (307,461 for the
copy `v3b`, 600,281 for `v4b`) and at training, validation and test points -- and splines and networks this project
fitted to them: each copy's `header.json` and `coef.f64`, which `/physics` fetches, and `test-5000.f64`, which the
tests read and the page fetches only for the reader's re-check. How they were made and judged is
[`tools/tno-spline`](../tools/tno-spline/README.md). No code of TNO's is copied or shipped: the page evaluates the two
files with its own code (`src/lib/sim/tnoSpline.ts`) and names TNO's program, its version and its licence beside the
result. TNO has not reviewed the copy.

## Published data restated in the WebUI (facts only)

`/qkd-protocols` restates results from the papers it cites, each beside its reference,
and copies no figure or passage; its formulas are derived in `docs/keyrate.md` section 9.

`/cv-qkd` does the same: each result in its table of reported results is restated beside
its reference, and the numbers it reads from two papers' figures (Qi et al. 2010, Fig. 4;
Kumar et al. 2015, Fig. 2b) are positions read off the arXiv renderings, kept with their
source in `tools/cvqkd_wdm.py`; no figure or passage is copied. Its formulas are derived in
`docs/keyrate.md` section 10. Its run (section 10.6) implements the estimators and the
finite-size rate of two papers from their text, cites each equation it uses, and quotes a
few words of them, in quotation marks; the constants of its normal quantile are those of
Wichura's Algorithm AS 241 (1988), as published.

`/cv-qkd` also shows a few numbers of two published data sets, as their authors report
them and under the licence they chose, **CC BY 4.0**
(https://creativecommons.org/licenses/by/4.0/). They are in
`services/webui-frontend/src/lib/sim/cvqkdReportedData.json`, which
`tools/cvqkd-oss/reported_data.py` writes from the published files (their SHA-256 pinned
in it; the files themselves are not in this repository) and which carries each set's
title, creators, source and licence and says what was changed; the page shows the same
beside each table (row 4.4l.16). Nothing of either is computed or reproduced here.

| Data set | Licence | What is shown | What is not |
|---|---|---|---|
| N. Jain, T. Gehring, H.-M. Chin, H. Mani, C. Lupo, D. S. Nikolic, A. Kordts, T. B. Pedersen, S. Pirandola, C. Pacher, U. L. Andersen, *Raw data used in Figure 3 of practical continuous-variable quantum key distribution with composable security*, Technical University of Denmark (2022), [doi:10.11583/DTU.20198891.v1](https://doi.org/10.11583/DTU.20198891.v1); the data of Fig. 3 of Nat. Commun. 13, 4740 (2022) | CC BY 4.0 | Five of the 25 experimental points of Fig. 3a, the key fraction in the average and in the worst case; the simulated asymptotic value; the one point computed with the earlier proof's confidence intervals. The numbers as the files print them, rounded to three digits on the page | The simulated curves; Fig. 3b's noise, which is in photon number units; the figure itself |
| I. Derkach, A. Hajomer, *Data summary for "Chip-based 16 GBaud Continuous-Variable Quantum Key Distribution"*, Zenodo (2026), [doi:10.5281/zenodo.19698433](https://doi.org/10.5281/zenodo.19698433); the data of Optica 13, 1035 (2026), arXiv:2504.09308 | CC BY 4.0 | For each of the 37 measurements, the constellation's size, the symbol rate, the fibre's length, the number of symbols and the three key rates; grouped on the page, each group with its smallest and largest rate | The modulation variance, the detector's efficiency and electronic noise, the column headed "Channel loss", and the excess noise, whose header says "% SNU" while its values are those the paper's Table 1 gives in mSNU |

`tests/test_key_rate_against_a_commercial_system.py` holds 25 rows computed from a published data set: the medians of the
QBER and of the secret key rate at each whole decibel of `characterisation_toshiba_production_full_sweep.csv`, from J.
Horgan, N. Quigley, B. Hajar, D. Briantcev, A. Kaszubowska-Anandarajah and D. Kilper, *QKD Network Characterisation and
Coexistence Datasets with Standardised Performance Metrics and Experimental Methods*, Zenodo (2026),
[doi:10.5281/zenodo.21792844](https://doi.org/10.5281/zenodo.21792844), CC BY 4.0. The files themselves are not in this
repository.

`tests/test_dead_time_against_an_event_simulation.py` holds the 11 lengths and sifted rates of `runs/A_full/l1_sweep.csv`,
rounded to 1 bit/s, and `tests/test_protocol_rates_against_other_groups.py` the seven lengths, rates, error rates and
intervals of `runs/A_full/l1s_validation.csv`, rounded, from I. Cvitić, D. Peraković and J. Bošnjak, *Containerized multi-layer QKD network simulation:
trusted-node BB84 versus one shared entangled-photon source*, Zenodo (2026),
[doi:10.5281/zenodo.25695147](https://doi.org/10.5281/zenodo.25695147), data CC BY 4.0. Nothing else of it is in this
repository.

`services/webui-frontend/src/lib/sim/protocolLab/generatedNetworks.json` holds 188 networks, their links and the largest
common demand of each, from M. Alvarez Roa, S. Verschoor and S. Rommel, *Generated Network Topologies for QKD Key Relaying
Strategies Evaluation*, Zenodo (2026), [doi:10.5281/zenodo.24504271](https://doi.org/10.5281/zenodo.24504271), CC BY 4.0,
rewritten in a shorter form by `tools/qkdn-routing/published_capacities.py`. A unit test reads it; the page does not.

`/physics`'s section on data light in the same fibre computes the model of arXiv:2612.29498v1 from its equations and
restates a few results of arXiv:2612.12793v1, each beside its reference. The 90 distances of the first paper's Tables IV
and V are in `services/webui-frontend/src/lib/sim/fibreDistance.test.ts`, for the test only. No figure or passage of
either is copied.

`services/webui-frontend/src/lib/sim/twinField.test.ts` has twelve points read off Fig. 1 of M. Curty, K. Azuma and H.-K. Lo,
*Simple security proof of twin-field type quantum key distribution protocol*, npj Quantum Information 5, 64 (2019),
[doi:10.1038/s41534-019-0175-6](https://doi.org/10.1038/s41534-019-0175-6), CC BY 4.0, from the vector file of its preprint. The page
calculates from the article's equations and copies no figure.

`services/webui-frontend/src/lib/sim/cvManyUsers.ts` has the numbers of Table 1, and its test 23 points read off Fig. 2(a), of A. A. E.
Hajomer *et al.*, *Continuous-variable quantum passive optical network*, Light: Science & Applications 13, 291 (2024),
[doi:10.1038/s41377-024-01633-9](https://doi.org/10.1038/s41377-024-01633-9), CC BY 4.0, from the source of its preprint. No figure is copied.

`services/webui-frontend/src/lib/tls/shippedPairs.test.ts` restates 24 results of the Post-Quantum Index as yes or no and 21 as the group used, with the key and
the version of each: Post-Quantum Index, pq-doctor and HelloWorld PC (https://postquantumindex.org/), `index/results/latest.json`
of 30 December 2026, CC BY 4.0. Nothing else of it is in this repository, and nothing of the program pq-doctor.

`/protocol-lab`'s section on the key store computes from a published data set: J. Weiss, *Performance Assessment of
Fiber-Optic Railway Infrastructure QKD Testbed by Upper Bounded Deviation Method*, Zenodo (2025),
[doi:10.5281/zenodo.15873852](https://doi.org/10.5281/zenodo.15873852), **CC BY 4.0**
(https://creativecommons.org/licenses/by/4.0/). `services/webui-frontend/src/lib/sim/protocolLab/fieldKeyRate.json`,
which `tools/qkd-field-rate/key_store.py` writes from the published files (their SHA-256 pinned in it), carries the
title, creator, source and licence and says what was changed: the single readings are left out, and in their place are
sums of rate times time and the stores computed from every reading. The same file has the sums by the day and the stores of
one more series, `to_plot.csv` of G. Foletto *et al.*, *Dataset and analysis workflow for 'Deploying QKD on the fiber links of
the National Quantum Communication Infrastructure in Sweden'*, Zenodo (2026),
[doi:10.5281/zenodo.24080253](https://doi.org/10.5281/zenodo.24080253), data **CC BY 4.0**. The page shows the same (row
4.4c.49). The files themselves are not in this repository.

The same page's section on the Cambridge network uses four files of J. F. Dynes *et al.*, *Data relating to Cambridge Quantum
Network*, University of Cambridge (2023), [doi:10.17863/CAM.44524](https://doi.org/10.17863/CAM.44524), **CC BY 4.0**.
`tools/cambridge-day/day.py` writes `services/webui-frontend/src/lib/sim/protocolLab/cambridgeDay.json` from them (their MD5
pinned in it): the readings, one every one or two seconds, are replaced by the turning points of the key store and by the time, the way and
the bytes of each refill. The file and the page name the title, the source, the licence and the change (row 4.4c.50).

Seven more sets of published measurements stand on the pages, each reduced by a script that pins the published file's
hash and says what was changed. The files themselves are not in this repository. All seven are **CC BY 4.0**, and each page
names the creators, the source and the licence beside the numbers.

| Data | Written by, to | What is kept | Shown |
|---|---|---|---|
| S. Kırmızı *et al.*, *pqc-vpn-measurements* v1.1.0, [doi:10.5281/zenodo.25503812](https://doi.org/10.5281/zenodo.25503812) | `tools/published-measurements/sessions.py`, `src/lib/costs/publishedSessions.json` | the set-up times of the IPsec sessions: one median, and 720 times sorted | `/?tab=costs`, row 4.3.32 |
| A. Tabrani *et al.*, [doi:10.5281/zenodo.24851873](https://doi.org/10.5281/zenodo.24851873) | `tools/published-measurements/first_flight.py`, `src/lib/tls/publishedFlights.json` | medians of 30 handshakes each for 12 settings and three programs | `/tls`, row 4.4g.59 |
| I. Derkach, A. A. E. Hajomer, H. Q. Nguyen, [doi:10.5281/zenodo.21933410](https://doi.org/10.5281/zenodo.21933410) | `tools/published-measurements/hybrid_channel.py`, `src/lib/sim/cvHybridChannel.json` | 22 of the 30 rows, ten digits kept | `/cv-qkd`, tab D, row 4.4l.68 |
| N. Linale *et al.*, [doi:10.34810/data3607](https://doi.org/10.34810/data3607) | `tools/published-measurements/raman_directions.py`, `src/lib/sim/ramanDirections.json` | the arrays of one figure | `/cv-qkd`, tab D, row 4.4l.69 |
| T. Hühn, *Polarisation Drift Measurement on Darfiber Link Q-net-Q Testbed 4 Sundhausen-Erfurt 70km*, [doi:10.5281/zenodo.17078970](https://doi.org/10.5281/zenodo.17078970), and *… Sundhausen-Nordhausen 71km*, [doi:10.5281/zenodo.15183223](https://doi.org/10.5281/zenodo.15183223) | `tools/polarisation-drift/drift.py`, `src/lib/sim/polarisationDrift.json` | the readings with light, several a second, averaged over each second; from these the calculated error of a receiver's setting by its age and by the time between two corrections, and two hours of each record with one point every ten seconds | `/bb84`, rows 4.4d.15 and 4.4d.16 |
| A. Mecozzi, *Data to reproduce the figures in the Optica paper "Earth-Scale Precursors of the Kamchatka Earthquake Revealed via Polarization Monitoring in Undersea Mediterranean Optical Fiber Links"*, [doi:10.5281/zenodo.21397470](https://doi.org/10.5281/zenodo.21397470) | `tools/polarisation-drift/undersea.py`, `src/lib/sim/polarisationSea.json` | its five lines: the turns averaged over each minute, without the stretches that repeat one value; from these the calculated error of a receiver's setting by its age, and the turn every ten minutes of two days | `/bb84`, row 4.4d.18 |
| Deutscher Wetterdienst, the strongest gust in every ten minutes at Erfurt-Weimar (station 01270), [opendata.dwd.de](https://opendata.dwd.de/climate_environment/CDC/observations_germany/climate/10_minutes/extreme_wind/historical/) | the same | the gusts, joined to the two records by time: classes, and the mean of an hour | the same |

`services/webui-frontend/src/lib/tls/vectors/grid-link.json` has numbers typed in from Tables IV, V and VI of F. Bohigas-Daranas *et al.*,
[arXiv:2612.48965v1](https://arxiv.org/abs/2612.48965v1), whose text and figures are CC BY-NC-SA 4.0: packets, bytes and times, for a test that compares
them with this project's calculation (row 4.4g.61). No text, table image or figure of it is copied.

`/protocol-lab` restates numbers from five papers and names from one
specification. Nothing below is vendored or redistributed: no figure, map,
table image or passage of text is copied. The topology drawings are this
project's own; which node stands left of or above which follows the sources'
figures. Each number carries its source reference in
`services/webui-frontend/src/lib/sim/protocolLab/publishedNetworks.ts`. That
facts are not protected by copyright is this project's reading, not legal
advice; the non-commercial sources are held to numbers and names for that
reason.

| Source | Licence | What is restated | What is not |
|---|---|---|---|
| Dynes et al., *Cambridge quantum network*, npj Quantum Inf. 5, 101 (2019), doi:10.1038/s41534-019-0221-4 | CC BY 4.0 | Link lengths, losses, 580-day average rates; the 1000/800-key global store | Figures |
| Peev et al., *The SECOQC quantum key distribution network in Vienna*, New J. Phys. 11, 075001 (2009), doi:10.1088/1367-2630/11/7/075001 | CC BY-NC-SA 3.0 | Link lengths, losses, rates, QBERs; the section 5.1.2 re-routing stores and times | Figures, map, text |
| Sasaki et al., *Field test of quantum key distribution in the Tokyo QKD Network*, Opt. Express 19, 10387 (2011), doi:10.1364/OE.19.010387, arXiv:1103.3566 | Optica open-access agreement (non-commercial) | Link lengths, losses, rates, QBERs; the section 4 switch-over | Figures, text |
| Martin et al., *MadQCI: a heterogeneous and scalable SDN-QKD network deployed in production facilities*, npj Quantum Inf. 10, 80 (2024), doi:10.1038/s41534-024-00873-2, arXiv:2311.12791 | CC BY 4.0 | Span lengths and losses; Table 1's rate, error rate and maker of each system, and which nodes have an optical switch | Figures; Table 1's rows for combinations of links |
| Dosan et al., *Secure Medical Data Transmission Using Quantum Key Distribution and Post-Quantum Cryptography in Real-World Fiber Networks*, arXiv:2608.18869v2 (2026) | CC BY 4.0 | Table I values (rates, QBERs, coincidence rates); aerial and buried lengths; campaign lengths; the 2022 route of about 75 km; the BBM92 protocol; node names; a short quoted phrase about the keystore; the wind correlation r = 0.78; the QuantShake algorithms and its 120 s interval. One length, the 19 km buried section, is a number read from a Fig. 1(a) label; it also follows from the text (70 - 51 km, section IV.B) | Figures: none is reproduced |
| Minder et al., *A Reconfigurable Multilayer Quantum Key Distribution Network over Existing Metropolitan Fibre*, arXiv:2609.24561v1 (2026) | CC BY 4.0 | Table I (rates, QBERs, availability), Table S3 (lengths, losses) and Table S4 (the parameters of its rate model); four printed ratios of measured to modelled rate; the 17 ± 5 min after a switch; node names; the numbers of node pairs that can be reached | Figures, map, text |
| ETSI GS QKD 004 V2.1.1 (2020-08) | ETSI copyright, all rights reserved | Function, parameter and QoS field names, types, units and the numeric status codes 0-8, in `etsi004SpecV211.json` | Any description: every one is this project's paraphrase, and the PDF is not bundled |

## Code Components copied from IETF RFCs and Internet-Drafts

Test vectors copied from RFCs, and from three Internet-Drafts, for the PKI, TLS, OpenPGP and DNSSEC lab libraries
(`services/webui-frontend/src/lib/pki/`, `src/lib/tls/`, `src/lib/pgp/` and `src/lib/dnssec/`). The base64 and hex of each example are
copied unchanged; where an RFC prints PEM armour lines, they are left out, so that
secret scanners, which look for them, do not take an RFC's published example keys
for leaked ones. Each file carries its RFC's (or the draft's)
attribution, the IETF Trust copyright line and the full Revised BSD License text
of the Trust Legal Provisions 5.0 (section 4.c, which section 4.e lets a Code
Component carry in full), and only test files import it. The Trust's list of Code
Components (version 3.0) names ASN.1 structures, JSON and tables of values, which
these examples are (RFC 9881's and RFC 9935's encoded ASN.1, RFC 9936's encoded ASN.1
and values, RFC 10073's Appendix E JSON and its Appendix D values, RFC 9964's Appendix A.1 JSON, RFC 7515's Appendix A.3 JSON and base64url, RFC 9654's section 2.1 hex, RFC 9580's Appendix A.10 hex, RFC 9980's Appendix A.3 and A.4 base64 and hex, the draft's hash values and ranges, the alternate-certificate draft's certificates, and the DNS records, in presentation format, of RFC 5702's, RFC 6605's and RFC 8080's section 6.1, the last as its Verified Erratum 4935 corrects it, and of draft-westerbaan-dnssec-mldsa-04's section 6); that they are Code Components is this project's reading of the
provisions, not legal advice.

| File | Source | Licence | What it holds |
|---|---|---|---|
| `services/webui-frontend/src/lib/pki/vectors/rfc9881AppendixC.ts` | RFC 9881 (October 2025), Appendix C | Revised BSD (IETF Trust), (c) 2025 IETF Trust and the persons identified as authors of the code | The 18 examples: ML-DSA-44, -65 and -87 private keys in the seed, expanded and both formats (C.1), public keys (C.2), self-signed certificates (C.3), and the three inconsistent ML-DSA-44 keys (C.4) |
| `services/webui-frontend/src/lib/pki/vectors/rfc9935AppendixC.ts` | RFC 9935 (March 2026), Appendix C | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The 19 examples: ML-KEM-512, -768 and -1024 private keys in the seed, expanded and both formats (C.1), public keys (C.2), certificates signed with RFC 9881's ML-DSA keys (C.3), and the four inconsistent ML-KEM-512 keys (C.4.1) |
| `services/webui-frontend/src/lib/pki/vectors/rfc9936AppendixC.ts` | RFC 9936 (March 2026), Appendix C | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The example: Bob's ML-KEM-512 public and private keys and key identifier, the shared secret and ciphertext, CMSORIforKEMOtherInfo, the key-encryption key, the content-encryption key and its wrapping, and the AuthEnvelopedData that carries "Hello, world!" |
| `services/webui-frontend/src/lib/pki/vectors/rfc10073Appendices.ts` | RFC 10073 (November 2026), Appendices D and E | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The two message representatives M' of Appendix D (id-MLDSA65-ECDSA-P256-SHA512, without and with a context), and the 21 test vectors of Appendix E: for each of the 18 composites and each ML-DSA parameter set alone, a public key, a self-signed certificate, a private key (raw and PKCS #8) and two signatures over one message, one with the appendix's context |
| `services/webui-frontend/src/lib/pki/vectors/rfc10082AppendixB.ts` | RFC 10082 (November 2026), Appendix B | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The example SignedData: one id-MLDSA65-ECDSA-P256-SHA512 signer, signed attributes (content type, signing time, message digest), the content and the signature; it verifies with RFC 10073 Appendix E's certificate for that algorithm |
| `services/webui-frontend/src/lib/pki/vectors/rfc9654Section2.ts` | RFC 9654 (August 2024), section 2.1 | Revised BSD (IETF Trust), (c) 2024 IETF Trust and the persons identified as authors of the code | The example of an encoded OCSP Nonce extension with a 32-octet nonce, in hex |
| `services/webui-frontend/src/lib/pki/vectors/rfc9964AppendixA.ts` | RFC 9964 (May 2026), Appendix A.1 | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The three JOSE examples, for ML-DSA-44, -65 and -87: the seed of 32 zero bytes, the AKP JWK made from it (its kid the JWK Thumbprint), a JWS in the compact serialization signed with it, and in hex its signing input, signature and public key |
| `services/webui-frontend/src/lib/pki/vectors/rfc7515AppendixA3.ts` | RFC 7515 (May 2015), Appendix A.3 | Revised BSD (IETF Trust), (c) 2015 IETF Trust and the persons identified as authors of the code | The ES256 example: the P-256 key in JWK form (x, y and d) and the JWS it signed, in the compact serialization |
| `services/webui-frontend/src/lib/pki/vectors/mtcDraft09AppendixC.ts` | draft-ietf-plants-merkle-tree-certs-09 (2 December 2026, an Internet-Draft: work in progress), Appendix C, which is -08's unchanged | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The four accumulated SHA-256 values of Appendix C.1 (subtree hashes, inclusion proofs, consistency proofs and covering subtrees, for trees of up to 130 entries), the six valid and six invalid subtrees of C.2.1, and the 15 ranges of C.2.4 (in trees bounded by 2^48 - 1, 2^63 - 1 and 2^64 - 1) with the subtrees that cover them |
| `services/webui-frontend/src/lib/pki/vectors/taiDraft08.ts` | draft-ietf-tls-trust-anchor-ids-08 (2 December 2026, an Internet-Draft: work in progress), sections 4, 4.1, 5.3.1 and 7.3 and Appendix B | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The example ID 32473.1 in its three forms and its distinguished name, the pattern example with the IDs it does and does not contain, the CERTIFICATE PROPERTIES blocks of section 7.3's example (not its two certificates) and of its empty list, and Appendix B's 18 IDs against two patterns and B.1's four invalid patterns |
| `services/webui-frontend/src/lib/pki/vectors/turduckenDraft03AppendixB.ts` | draft-davidben-lamps-turducken-certs-03 (9 December 2026, an individual Internet-Draft: work in progress), Appendix B, which refers to the test vectors in the draft's source repository (davidben/turducken-certs, commit 8e6dc80), whose CONTRIBUTING.md makes its material Contributions to the IETF Standards Process under the Trust Legal Provisions and their rules for Code Components | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The 28 cases for extracting alternate certificates, each with its description: 10 outer certificates with the 12 alternate certificates to be extracted from them, one of them with none, and 18 outer certificates to extract none from. The configurations and test keys they were made with are not copied |
| `services/webui-frontend/src/lib/pki/vectors/c2spMtcTlogV020.ts` | C2SP, "Merkle Tree Certificates With Tiled Transparency Logs" (c2sp.org/mtc-tlog), the tag mtc-tlog/v0.2.0 (4 December 2026), section "Landmarks" | CC BY 4.0 (C2SP's specifications; the file names its source), not the IETF Trust's | The example landmarks document (latest landmark 42, landmarks 40 to 42 active and 39 expired) and the time it is published at |
| `services/webui-frontend/src/lib/pgp/vectors/rfc9580AppendixA10.ts` | RFC 9580 (July 2024), Appendix A.10 | Revised BSD (IETF Trust), (c) 2024 IETF Trust and the persons identified as authors of the code | The AEAD-OCB sample with AES-128: the v6 SKESK packet, the HKDF output, nonce and data that decrypt its session key, and the session key; the v2 SEIPD packet, the message key and IV, the nonce and data of its one chunk, the Literal Data and Padding packets it decrypts to, and the final tag's nonce and data |
| `services/webui-frontend/src/lib/pgp/vectors/rfc9980AppendixA.ts` | RFC 9980 (June 2026), Appendices A.3 and A.4 | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The samples for ML-DSA-65+Ed25519 with ML-KEM-768+X25519 and for ML-DSA-87+Ed448 with ML-KEM-1024+X448: the transferable secret key, the certificate, the encrypted and signed message and the detached signature (the base64 of each armor), the two fingerprints, and the ML-KEM and ECDH key shares, the output of multiKeyCombine and the session key |
| `services/webui-frontend/src/lib/dnssec/vectors/rfc5702Section6.ts` | RFC 5702 (October 2009), section 6.1 | Revised BSD (IETF Trust), (c) 2009 IETF Trust and the persons identified as authors of the code; RFC 5702 names it the Simplified BSD License, which the Trust's 2021 correction says was the wrong name | The RSA/SHA-256 example: a 512-bit key's values, its DNSKEY (key tag 9033), and the RRSIG it makes over www.example.net.'s A record (the address as its four octets) |
| `services/webui-frontend/src/lib/dnssec/vectors/rfc6605Section6.ts` | RFC 6605 (April 2012), section 6.1 | Revised BSD (IETF Trust), (c) 2012 IETF Trust and the persons identified as authors of the code; RFC 6605 names it the Simplified BSD License, which the Trust's 2021 correction says was the wrong name | The P-256 example: the private key, the DNSKEY, the DS (key tag 55648) and the RRSIG over www.example.net.'s A record (the address as its four octets) |
| `services/webui-frontend/src/lib/dnssec/vectors/rfc8080Section6.ts` | RFC 8080 (February 2017), section 6.1, as its Verified Erratum 4935 (2017-02-16) corrects it | Revised BSD (IETF Trust), (c) 2017 IETF Trust and the persons identified as authors of the code; RFC 8080 names it the Simplified BSD License, which the Trust's 2021 correction says was the wrong name | The two Ed25519 examples: the seeds, the DNSKEYs and DS records (key tags 3613 and 35217), example.com.'s MX record and the erratum's RRSIGs over it, and the signatures the RFC printed before the erratum |
| `services/webui-frontend/src/lib/pki/vectors/sshCompositeSigsDraft04.ts` | draft-ietf-sshm-composite-sigs-04 (23 December 2026, an Internet-Draft: work in progress), its example keys and signatures and section 6 | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The two example public keys and signatures (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`), their hexadecimal dumps written as base64, the string they sign and the two SHA-256 fingerprints; not the private keys |
| `services/webui-frontend/src/lib/dnssec/vectors/mldsaDraft04Section6.ts` | draft-westerbaan-dnssec-mldsa-04 (11 August 2026, an Internet-Draft: work in progress), section 6 | Revised BSD (IETF Trust), (c) 2026 IETF Trust and the persons identified as authors of the code | The ML-DSA-44 example: the 32-octet seed, the DNSKEY, the DS (key tag 59829), example.com.'s MX record and the deterministic RRSIG over it, the base64 in the draft's lines |
| `services/webui-frontend/src/lib/tls/vectors/rfc8448Section3.ts` | RFC 8448 (January 2019), Section 3 | Revised BSD (IETF Trust), (c) 2019 IETF Trust and the persons identified as authors of the code; RFC 8448 names it the Simplified BSD License, which the Trust's 2021 correction says was the wrong name | The trace of the simple 1-RTT handshake: both X25519 key pairs, the ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify, both Finished messages and the NewSessionTicket, and every secret, traffic key and IV it prints, 42 values |
| `services/webui-frontend/src/lib/tls/vectors/rfc8448Section4.ts` | RFC 8448 (January 2019), Section 4 | Revised BSD (IETF Trust), (c) 2019 IETF Trust and the persons identified as authors of the code; RFC 8448 names it the Simplified BSD License, which the Trust's 2021 correction says was the wrong name | The trace of the resumed 0-RTT handshake, which takes the PSK Section 3's NewSessionTicket made: both X25519 key pairs, the PSK, the ClientHello before and after its binder, the binder hash, binder key, binder finished key and binder, the ServerHello, EncryptedExtensions, EndOfEarlyData and both Finished messages, and every secret of the schedule with its transcript hashes, 38 values |
| `services/webui-frontend/src/lib/tls/vectors/rfc8448Section5.ts` | RFC 8448 (January 2019), Section 5 | Revised BSD (IETF Trust), (c) 2019 IETF Trust and the persons identified as authors of the code; RFC 8448 names it the Simplified BSD License, which the Trust's 2021 correction says was the wrong name | The trace of the handshake through a HelloRetryRequest: the client's X25519 key pair, both ClientHellos, the HelloRetryRequest with its cookie, the client's and the server's P-256 key pairs, the ServerHello, EncryptedExtensions, Certificate, CertificateVerify and both Finished messages, and every secret, traffic key and IV it prints with its transcript hashes, 45 values |

## Submodule currency, and how it was checked

Verified 2026-12-27 by querying each upstream directly with
`git ls-remote --tags` and its host's API, not from memory or from a package
index. Every pin that this section calls the latest tag, release or head was
still that, with two exceptions: the `main` of `wycheproof` had one newer commit,
to its `go.mod` only, and that of the software token had two.

**Seven pins are exactly on the latest semver tag:** `SimQN` v0.2.3,
`arnika` v2.0.0 (since 2026-12-11), `liboqs` 0.17.0 (since 2026-12-10), `openQKDsecurity` v2.2.0, `rosenpass` v0.2.3,
`tno-qkd-key-rate` v2.0.5 (since 2026-11-25), and since its
addition on 2026-11-29 `cyclonedx-specification` 1.7.2. `oqs-provider` was on
0.12.0 from 2026-11-10 to 2026-12-10 and is now on a `main` commit past it
(below). `strongswan` is on the annotated `6.2.0` (moved up from `6.1.0` on 2026-12-08).
`bc-java`, added on 2026-11-29, is on `r1rv87`, the tag of release 1.87 and the latest; Bouncy Castle
names its release tags `r1rvNN`, which the filter of trap 1 below does not count as semver.
`pkilint`, added on 2026-12-01, is on `v0.13.5`, its latest release (2026-11-30).
`cfssl`, added on 2026-12-01, is on `v1.7.2`, its latest release (2026-11-19).
`pebble`, added on 2026-12-02, is on `v2.10.3`, its latest release (2026-11-11).
`lego`, added on 2026-12-02, is on `v5.10.3`, its latest release (2026-12-14), since 2026-12-18.
`kryoptic`, added on 2026-12-02, is on `v1.5.5`, its latest release (2026-11-23).
`mlkem-native`, added on 2026-12-03, is on `v2.1.0`, its latest release (2026-11-26).
`mldsa-native`, added on 2026-12-03, is on `v2.1.0`, its latest release (2026-11-26).
`rpgp`, added on 2026-12-03, is on `v0.23.1`, its latest release (2026-12-23), since 2026-12-24.
`botan`, added on 2026-12-03, is on `3.14.1`, its latest release (2026-11-06; still its latest tag on 2026-12-04). Its master past that tag, at `db695112`, is built apart from the submodule for a pre-release check (row 4.4g.17).
`go-crypto`, added on 2026-12-03, is on `v1.5.2`, its latest release (2026-09-28).
`softhsmv2`, added on 2026-12-03, is on `f3f1a8c3`, the head of its `main` on 2026-12-25 (dated 2026-12-24), past its latest release 2.7.0 (2026-01-20), which has no PKCS#11 3.2 ML-DSA or ML-KEM; a software token for `/ca`'s model, it does not implement the HSM backup use case.
`pkcs11-provider`, added on 2026-12-04, is on `v1.3.0`, its latest release (2026-09-22).
`zlint`, added on 2026-12-06 at the release candidate `v3.7.4-rc1` (2026-12-05), is on `v3.7.4`, its latest release (2026-12-13), which tags the same commit: the first with RFC 9881's lints, which row 4.4h.86 needs.
`s2n-tls`, added on 2026-12-06, is on `v1.7.17`, its latest release (2026-12-23), since 2026-12-24. The AWS-LC it links, 5.15.0, is fetched by its commit id, not a submodule (above).
`boulder`, added on 2026-12-11, is on `v0.20261214.0`, its latest release (2026-12-14), since 2026-12-18.
`sequoia-sq`, added on 2026-12-12, is on `sequoia-sq/v1.5.1`, its latest release (2026-11-26).
`step-ca`, added on 2026-12-18, is on `v0.31.0`, its latest release (2026-12-16).
`SymCrypt`, added on 2026-12-18, is on `v103.13.1`, its latest tag (2026-12-08); its latest GitHub release is v103.13.0 (2026-09-04).
`SymCrypt-OpenSSL`, added on 2026-12-18, is on `v1.11.3`, its latest tag (2026-11-18 UTC); it publishes no GitHub releases.
`wycheproof`, added on 2026-12-01, is on `c0cfeee0`, the head of its `main` that day (below).
`qkd-kem-provider`, added on 2026-12-23, is on `0.3.0`, its latest release (2026-12-23), since 2026-12-24; `qkd-etsi-api-c-wrapper` is on `666ecd47` (2026-12-08), the head of its `main`, 16 commits past its latest release 0.1.1 (2026-07-15), since 2026-12-24: the pair the provider's compatibility table names. Both are source-only reads, not built or run.

**Three upstreams publish no semver tags at all**, by the release-tag filter of
trap 1 below, so "behind" has no meaning for them: `qkd-pqc-paper-supplementary`, `qkd_kme_server`, `wycheproof`.
The first has no tags of any kind; the second has one pre-release tag,
v0.0.1-alpha, which that filter excludes, and the pin is 80 commits past it.
The third has two tags, `wycheproof-v0-vectors` and `google-wycheproof/v0.9`, neither a release
tag by that filter; its vectors are published on `main`, and the pin is the head of `main` on the day it
was added, so "current" for it means no newer commit touches the seven files its test reads.
`qkdnetsim` was the third until it published `v3.1.3` on 2026-09-03 (and
`v3.1.4` on 2026-09-21).

### Three traps in reading this, each of which produced a wrong answer first

**1. Sorting tags naively picks nonsense.** Filter to `vX.Y.Z` before
comparing, or the "latest tag" comes out as `nist-branch-snapshot-2018-11` for
liboqs, `ietf116` for oqs-provider and `6.0dr18` for strongSwan.

**2. A newer tag can be an older tree.** `wgephemeralpeer` looks behind
`v1.0.6`, and moving to it would go back **fifteen months**:

| | commit | date |
|---|---|---|
| the pin then | `0080bf8` | **2026-05-08** |
| `v1.0.6` | `8795a5a` | **2025-02-03** |

`v1.0.6` is an **ancestor** of the pin: `git merge-base --is-ancestor` succeeds,
`git rev-list --left-right --count v1.0.6...HEAD` is **0 / 45**, and
`git describe --tags` returns `v1.0.6-45-g0080bf8`, which only resolves for a
descendant. Moving to the tag would be a strict fifteen-month downgrade. An
earlier version of this passage called the two "divergent lines" and quoted a
count that does not reproduce; 45 is the correct number. Since 2026-12-18 the
pin is the tag `v1.0.7` (`d2b724fc`, 2026-12-16), which has `0080bf8` as an
ancestor, 27 commits on; the trap above is kept as it was found.

**3. Ancestry and counts are both meaningless in a shallow clone.** This is the
trap that produced the numbers above, and it is easy to hit here: most
submodule clones in a normal working tree are shallow, and a shallow clone
reports `git rev-list --count HEAD` = 1. CI makes it worse by design --
`.github/workflows/ci.yml` and `ci-interop.yml` check submodules out with
`--depth 1`, so anyone reproducing a figure there gets a different answer from
someone with full history, and neither is obviously wrong on its face. Check
`git rev-parse --is-shallow-repository` **before** quoting any `rev-list` or
`merge-base` result, and prefer a `--bare --filter=blob:none` mirror for audits.
Dates and `git describe` degrade more honestly than counts do.

### The pins that are not on a tag, and why each stays

Deliberately not on a tag, one paragraph each. (Written as prose rather than a
table: `tests/test_notices_match_the_pins.py` keys off any row whose first cell
is a submodule name, and a second table of the same shape silently overrode the
canonical one above -- it caught that on the first run of this section.)

- **oqs-provider**, pin `0997910`, `main` of 2026-12-17. Its latest release,
  0.12.0, does not compile against the liboqs pin, 0.17.0, and `pqc-tls-demo`
  builds the two together, so the provider cannot stay on it (see
  [oqs-provider](#oqs-provider)). The first release that builds against
  liboqs 0.17.0 replaces it.

- **strawberryfields**, pin `162125d8`. Upstream **archived**. The pin is the
  final `master` commit, 8 commits ahead of the last tag `v0.23.0-post1`.
  Nothing newer exists.

- **HDirac**, pin `8e3b2148`, the head of its `main` on 2026-12-18, 20 commits
  after its only tag, v1.0.0 (2026-05-07). Its regression, which the CI job
  `cv-reconciliation` runs (the script, its code's matrix and its reference
  file), came after the tag, on 2026-06-15: the tag has nothing to run.
  `.gitmodules` sets `update = none` for it: that job checks it out with
  `--checkout`, and the four jobs that check out with `submodules: recursive`,
  the deploy scripts and `make init` do not clone it, nor AFF3CT's submodules
  and Eigen through it.


## Licence files in the images

Each image this repository builds carries, under `/usr/share/licenses/`, the
licence files of the third-party code it contains as a binary built from
source, a vendored copy or a module linked into a binary.
`tests/test_images_carry_their_licences.py` reads every Dockerfile and fails if
one copies a submodule, builds a Go or Rust binary, clones a tree, unpacks a
release archive or builds the bundle without putting the matching licence files
in its final stage.

| Image | Directory under `/usr/share/licenses/` | What it holds | How it gets there |
|---|---|---|---|
| `node-alice` | `arnika/` | arnika's `LICENSE` and `NOTICE` | copied from `submodules/arnika` |
| `node-alice` | `arnika/go-modules/` | the 9 Go modules and the Go standard library linked into `arnika`; `MODULES` is the binary's `go version -m` | `tools/licences/go_module_licences.sh`, in the build stage, from the module cache the build filled |
| `node-alice` | `rosenpass/` | `LICENSE-MIT` and `LICENSE-APACHE` | copied from `submodules/rosenpass` |
| `node-alice` | `rosenpass/crates/` | the 38 crates compiled into `rosenpass` (`CRATES`: name, version, declared licence), the liboqs 0.8.0 that oqs-sys vendors, and the Rust standard library (`rust-std/`: the toolchain's `COPYRIGHT-library.html` and the licence texts it names) | `tools/licences/cargo_crate_licences.sh`, in the build stage: `cargo tree -e normal,no-proc-macro` for the host platform, from the registry the build filled |
| strongSwan node | `strongswan/` | `LICENSE` (GPL-2.0-or-later with the OpenSSL and LGPL linking exception, and the plugins under other terms) and `COPYING` | copied from `submodules/strongswan`; its `make install` installs no licence file |
| strongSwan node | `arnika/`, `arnika/go-modules/` | as in `node-alice`; this binary links `govici`, `x/crypto` and `x/sys` | as in `node-alice` |
| `pqc-validator` | `liboqs/` | `LICENSE.txt`, each third-party subfolder's licence (paths kept), `README.md` (its list of file-level terms) and `file-notices/` (the header notices of `brg_endian.h`, `KeccakP-1600-AVX2.S` and `rand_nist.c`) | `tools/licences/liboqs_licences.sh`, in the build stage |
| `pqc-tls-demo` (oqs-provider lane) | `liboqs/`, `oqs-provider/` | as in `pqc-validator`; oqs-provider's `LICENSE.txt` | the same script; copied from `submodules/oqs-provider` |
| `bb84-kme` | `simqn/`, `sequence/`, `strawberryfields/`, `tno-qkd-key-rate/` | each backend's `LICENSE` | copied from the submodules (their editable installs' metadata does not always carry it: SeQUeNCe's has none) |
| `bb84-kme` | `antlr4-python3-runtime/` | upstream's `LICENSE.txt` at the tag 4.9.2 | copied from [`licenses/`](../licenses/README.md); the image's build fails if any installed distribution has no licence file in its metadata or here |
| `webui-frontend` | `npm/` | the licence files of the 20 npm packages whose code is in the bundle (`PACKAGES`: name, version, declared licence; Vite's and Rolldown's own for the helpers they add) | `services/webui-frontend/thirdPartyLicences.ts`, a Vite plugin that reads the modules Rolldown rendered into each chunk, workers included, and writes `dist-licences/` beside `dist/`, not in the web root |
| zone checkers (CI job `dnssec`) | `ldns/` | ldns's `LICENSE` | copied from the release tarball's tree |
| Knot DNS's image (CI job `knot-dnssec`) | `knot/` | Knot DNS's `COPYING` (GPL-2.0-or-later) | copied from the release tarball's tree |

Packages apt installs carry `/usr/share/doc/<package>/copyright`, and packages
pip installs carry their own licence files in their `.dist-info` (checked on
2026-12-12 by installing each image's requirements: none lacked one but
antlr4-python3-runtime).
jdnssec-tools' release jar, copied unchanged into the zone checkers' image,
carries its own and those of the libraries it bundles under `META-INF/`. The
three scripts and the plugin fail the build when a component has no licence
file, so a licence that upstream moves or renames stops the build instead of
going missing.

## License compatibility considerations

- **SimQN (GPL-3.0)** is used as a Python-importable library inside `services/bb84-kme`.
  Per the standard library-vs-binary distinction we treat this service as a GPLv3
  sub-component of the otherwise Apache-2.0 repository; the GPL only extends to
  derivative works of SimQN itself.
- **gmpy2 (LGPL-3.0-or-later)** is loaded into the same `bb84-kme` process,
  because SeQUeNCe imports it. Its wheel bundles GMP, MPFR and MPC as shared
  objects (GMP is dual-licensed LGPL-3.0-or-later / GPL-2.0-or-later; MPFR and
  MPC are LGPL-3.0-or-later). Redistributing the image means carrying those
  licence texts and a source offer for the three libraries; the relinking
  condition is met because they are shared objects. The **MPL-2.0** packages
  (`certifi`, `tqdm`, `fqdn`) are file-level copyleft; they ship unmodified, so
  pointing to their upstream source meets the obligation.
- **qkdnetsim (GPL-2.0-only)** is a submodule that a test reads as source. No
  image builds or carries it, or ns-3: `services/qkdnetsim-kme` runs
  `kme_facade.py`, a Flask app of this project's own. Until 2026-12-27 that image
  also compiled both and shipped the unused result, so an image built before then
  holds GPL-2.0 object code, and handing it to someone needs the source offer for
  ns-3-dev and qkdnetsim. "Only" matters: GPL-2.0-only code cannot be combined
  into one work with GPL-3.0 code (SimQN) or with the Apache-2.0 code.
- **openQKDsecurity (MIT)** is *not* shipped in the runtime image and is not
  currently used to produce anything. `config/qkd_keyrate_table.json` names
  `tools/precompute_keyrate_table_fallback.py` in its `provenance` field and
  only Lo-Ma-Chen and Lim et al. PRA 89, 022307 (2014) in its `formulas` field;
  no MATLAB ran, so there is no derivative-work question to answer. If the
  submodule is ever used to generate a shipped artefact, the data-not-code
  argument has to be made then, on that premise.
- **Strawberry Fields (Apache-2.0)** is fully compatible with this repository's
  Apache-2.0 baseline.
- **strongSwan (GPL-2.0-or-later, with an OpenSSL/LGPL linking exception)** runs
  only in the `alice-ipsec` and `bob-ipsec` containers, built from
  `nodes/strongswan/` and started by the `ipsec` compose profile. Its source is
  unmodified. The Go VICI key-writer in `services/arnika-vici/` talks to charon
  over the local VICI unix socket (`/var/run/charon.vici`) through the MIT
  `govici` client and links no strongSwan code; it and the wrapper
  `entrypoint.sh` are this project's own work and remain Apache-2.0. Anyone who
  *redistributes* that image must meet the GPL-2.0 source-offer obligation for
  the strongSwan binaries (the special exception permits combining with OpenSSL
  and LGPL libraries).
  In the CI job `images` the same image also runs, in throwaway containers,
  `pki` on `/ca`'s certificates and two charon daemons with a configuration of
  `tools/strongswan-pki/`; `tools/strongswan-pki/fixed_time.c`, this project's
  own code (Apache-2.0), is compiled on the runner and loaded into `pki` with
  LD_PRELOAD to fix its wall clock, and is never built into an image.
- **wolfSSL and wolfPKCS11 (GPL-3.0-or-later, or a commercial licence)** run
  only in the CI job `wolfssl`, built from their release archives there; wolfSSL
  is linked there to `tools/tls/wolfssl_keylog.c` and
  `tools/enterprise-pki/wolfssl_pki.c`, this project's own code, which stays
  Apache-2.0, and wolfPKCS11's module is loaded there by
  `tools/enterprise-pki/pkcs11_token.py`. The linked binaries and the module are
  GPL-3.0 code, but they are made in the job's temporary directory, run there and
  never kept, copied into this repository, built into an image or the bundle, or
  served, so nothing GPL-3.0 is distributed. Running them to check the page's
  code against them is use, not distribution.
- **The JDK (GPL-2.0 with the Classpath Exception)** runs only in the CI jobs
  `jdk` and `conscrypt`, in the `eclipse-temurin` image pinned by digest;
  `tools/jdk/` and `tools/conscrypt/`, this project's own code, are run there by
  its `java` and `keytool` and stay Apache-2.0. Nothing of the JDK is kept, copied into this repository, built
  into an image or the bundle, or served, so nothing GPL-2.0 is distributed.
- **wolfSSH (GPL-3.0, or a commercial licence)**, with the wolfSSL built for
  it, runs only in the CI job `ssh-mldsa` in the same way: built from its
  release archive there, once unchanged and once with one name changed as an
  experiment, and linked there to `tools/ssh-mldsa/wolfssh_peer.c`, this
  project's own code, which stays Apache-2.0; the binaries are made, run and
  dropped in the job's temporary directory, so nothing GPL-3.0 is distributed.
- **QOSST's qosst-skr, qosst-sim and qosst-core (GPL-3.0-or-later)** run only
  in the CI job `cvqkd-oss`, installed from PyPI into the job's own virtual
  environment; `tools/cvqkd-oss/qosst_skr_agrees.py` and `qosst_sim_agrees.py`,
  this project's own code, import them there and stay Apache-2.0. Nothing of
  QOSST is kept, copied into this repository, built into an image or the
  bundle, or served, so nothing GPL-3.0 is distributed; running it to check the
  page's formulas against it is use, not distribution.
- **information-reconciliation (GPL-3.0-or-later)**, Çil and Schmalen's
  library, runs only in the CI job `cv-reconciliation`, installed from PyPI into
  the job's own virtual environment;
  `tools/cvqkd-reconciliation/ir_agrees.py`, this project's own code, imports it
  there and stays Apache-2.0. Nothing of it, its parity-check matrices included,
  is kept, copied into this repository, built into an image or the bundle, or
  served, so nothing GPL-3.0 is distributed. HDirac's repository holds one of
  those matrices cut to its first 184,800 rows; this repository names HDirac by
  its commit and copies no file of it.
- **tinyec (GPL-3.0)**, which Siemens' CMP test suite requires, runs only in
  the CI job `cmp-test-suite`, built from its source distribution into the
  job's own virtual environment; the suite imports it there, and
  `tools/cmp-test-suite/`, this project's own code, stays Apache-2.0. Nothing of
  it is kept, copied into this repository, built into an image or the bundle,
  or served, so nothing GPL-3.0 is distributed.
- **NetBird's combined server (AGPL-3.0)** runs only in the CI job
  `netbird-mlkem`, from NetBird's own image pinned by digest, unchanged, on a
  Docker network no other host can reach, and is removed at the end of the job.
  Nothing of it is modified, copied into this repository, built into an image or
  the bundle, or served, so neither the AGPL's distribution terms nor its
  section 13 (a modified version offered over a network) is reached. The client
  binary it serves there is BSD-3-Clause.
- **SeQUeNCe (custom Argonne "OPEN SOURCE LICENSE")** uses a non-standard header
  ("Copyright © 2026 UChicago Argonne, LLC / All Rights Reserved / OPEN SOURCE
  LICENSE"); GitHub's auto-detector therefore returns `NOASSERTION`. Reading the
  actual text, its operative terms are **BSD-3-Clause-equivalent** (retain
  notice / reproduce in binary / no-endorsement) plus the BSD disclaimer, which
  **permits commercial use with attribution**. It is imported as a Python
  library by `services/bb84-kme` (the `sequence` backend); the no-endorsement
  clause only forbids marketing a derived product *as endorsed by* Argonne.
- **rosenpass (MIT / Apache-2.0 dual)** is a pinned submodule (**v0.2.3**) built
  from source into the `nodes/alice` image; it performs the real post-quantum
  key exchange whose output key becomes the preshared key of the `wg1` data
  tunnel (before release 0.2.0 it was HKDF-combined with the QKD key by arnika). Both
  licenses are permissive and fully compatible with the Apache-2.0 baseline, as
  are `oqs-sys` and the liboqs 0.8.0 it links statically (see the notes above
  for the component terms).
- **qkd-pqc-paper-supplementary** contains experimental data only (CSV traces,
  pcap captures) and ships with **no license** (all-rights-reserved upstream).
  It is **reference-only and optional**: a git submodule stores only a commit
  pointer, so this repository never redistributes its files, and **no build or
  shipped image depends on it**. It is read (when present) via
  `tools/compare_to_paper.py` purely as input data for paper comparison.

## SaaS vs. distribution

None of the bundled components are **AGPL**. Consequently, **operating the WebUI
as a hosted/SaaS service triggers no copyleft source-disclosure obligation** —
GPL/LGPL duties attach only when you *distribute* the binaries or container
images to a third party. For client/PoC *delivery* (where images change hands),
prefer the fully-permissive physics backend profile
(`SIMULATOR_BACKEND=cvqkd`, Strawberry Fields, Apache-2.0; QuTiP/BSD-3 is also
fine), which avoids **invoking** the GPL-3.0 SimQN and the custom-Argonne
SeQUeNCe with its LGPL `gmpy2`. Note the word: `SIMULATOR_BACKEND` is a runtime
variable and cannot un-ship a baked layer. `services/bb84-kme/Dockerfile` runs
`pip install -c constraints.txt -e /opt/SimQN` regardless of backend, and
installs SeQUeNCe the same way, so the image you hand over contains GPL-3.0 and
LGPL-3.0 code whichever backend it is configured to run. To avoid shipping
either, build without the SimQN line and without SeQUeNCe, which is what brings
in `gmpy2`; the MPL-2.0 packages remain, with only their file-level duties.
strongSwan is confined to the `alice-ipsec` and `bob-ipsec` image; the
WireGuard nodes contain no strongSwan code.

For the exact license text of each submodule, see the `LICENSE` file inside the
respective `submodules/<name>/` directory; the images carry those of what they
contain under `/usr/share/licenses/` ([above](#licence-files-in-the-images)).
