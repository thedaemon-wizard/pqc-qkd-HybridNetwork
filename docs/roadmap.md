# Roadmap - future research extensions

Actionable work items beyond the current PoC. The code base must remain stable
before starting any of these.

Status is stated and dated per entry, and reviewed against the implemented
tree rather than carried forward untouched. Last full review: 2026-09-25; the
entries dated 2026-09-26 came with the arnika #51 adoption, the entry dated
2026-10-12 with the move of the Docker socket to `stack-status`, the entry
dated 2026-11-05 with `/qkd-protocols`, the entries dated 2026-11-21 with
the re-pin of arnika to `0bb8401`, and the entries dated 2026-11-29 with the
qkdnetsim v3.1.5 note and the design of the PKI and TLS 1.3 labs, the
entries dated 2026-12-03 and 2026-12-04 with the browser labs' state, the
entries dated 2026-12-10 with the relay that fakes announcements on
`/qkd-protocols` and the decision not to build section C's detector, and the
entries dated 2026-12-11 with the re-pin of arnika to `6210bd8`, its release
v2.0.0, and the entries dated 2026-12-12 with the `/bb84` click model and the
asymptotic bound's estimate of $`Y_0`$, and the entries dated 2026-12-13 with the
three views of `/qkd-protocols` and the navigation's groups, and with the run on
`/cv-qkd`, the entry dated 2026-12-18 with Knot DNS signing the DNSSEC lab's
zone, and the entry dated 2026-12-26 with the pages that became tabs of `/`;
each was checked against the tree that day. A review date older than the newest
entry below is a defect in this file.

## Completed since this roadmap was written

These were on the list, or implied by it, and are now done. They are recorded
here so the roadmap does not keep proposing work that already exists.

| Item | Where |
|---|---|
| Crypto-agility matrix across ML-KEM **and HQC** KEMs and ML-DSA **and SLH-DSA** signatures -- two mathematical families on each side, so a break in module lattices does not take out every option (HQC added 2026-09-25). Rendered on `/verify` from `POST /api/pqc/agility`; the browser side of the same claim is `src/lib/sim/pqc.ts`. Until 2026-08 the SERVER matrix was ML-KEM + ML-DSA only -- six algorithms, all module-lattice -- so the page called it agility while showing none. |
| Independent key-rate cross-check | TNO-Quantum backend, plus a golden vector pinned to Ma et al. 2005 in `tests/test_keyrate_golden_vector.py` |
| CI enforcement of the ETSI 014 contract | `.github/workflows/ci.yml`, job `live-stack` |
| A written key-rate derivation | [`keyrate.md`](keyrate.md) |
| The asymptotic decoy bound bounds $`Y_0`$ from the decoys (2026-12-12). Was a known gap recorded 2026-09-25: `asymptotic_skr_per_pulse` and its TypeScript port put the configured dark-count yield into the bound on $`Y_1`$, where a real protocol has only $`Y_0^L`$. Both now take $`Y_0^L`$ by Ma et al.'s Eq. (18) (arXiv:quant-ph/0503005v5) and use it in Eq. (21), from the gains the intensities show; at the shipped vacuum decoy ($`\nu_2 = 0`$) it is the vacuum's own gain and the rate is bit-identical, and at $`\nu_2 > 0`$ the rate falls -- by less than a part in a thousand out to 150 km, by 8 % at 250 km and $`\nu_2 = 0.05`$, and the cut-off moves in by 0.19 km ([`keyrate.md`](keyrate.md) section 4 has the table). The bounds are now the large-block limit of the finite-key estimators on the same counts, which they were not before. The "configured $`Y_0`$" form is not kept: no page needs it, and the one test that compares with it rebuilds it. | `services/bb84-kme/app/backends/_skr.py` (`two_decoy_bounds`, `vacuum_yield_lower_bound`), `src/lib/sim/keyrate.ts`; `tests/test_asymptotic_bound_estimates_the_vacuum_yield.py` |
| `/bb84` click model (2026-12-12). Was deferred from the 2026-09-25 batch: every engine clicked with `etaTotal + Y0`, leaving out the signal intensity $`\mu`$, and handed a dark count Alice's bit. All four -- the TypeScript Worker, the WGSL and GLSL shaders and the WASM kernel -- now click with $`Q_\mu = Y_0 + 1 - e^{-\eta\mu}`$ ([`keyrate.md`](keyrate.md) section 2) from one draw against two thresholds computed once in f64, and a background click gives Bob a random bit ($`e_0 = \tfrac12`$). They still agree with each other (`wasmAgreesWithWorker.test.ts`, `bb84Channel.test.ts`), and the shaders with their CPU replay (`scripts/bb84_shader_replay_check.py`, in the CI job `frontend`). | `src/lib/sim/bb84Channel.ts` (`clickThresholds`), `bb84.worker.ts`, `bb84Gpu.ts`, `bb84Gl.ts`, `wasm/bb84/src/lib.rs`; checklist row 4.6.29 |
| Secret scanning in CI | `.github/workflows/ci.yml`, job `secrets` (was listed as "recommended" for months) |
| Reproducible seeded simulation runs | `reconcile()` now takes an injectable RNG |
| Userspace WireGuard fallback | The node image installs `wireguard-go` from Debian bookworm `main`, and `wg-quick` falls back to it with no configuration when the kernel module is absent. See [`BUILD.md`](BUILD.md) section 5.3 |
| Protocol Lab: trusted-node key relay, re-routing, and the ETSI GS QKD 014 / 004 message sequence, over published networks | `/protocol-lab`, client-side and labelled a simulation; see the decision record below (2026-09-25) |
| ETSI GS QKD 004 V2.1.1 application interface | `bb84-kme`, over this project's HTTP/JSON binding, off by default; [`etsi004-binding.md`](etsi004-binding.md) (2026-09-25) |
| The Docker socket off the internet-facing backend (2026-10-12). It was the highest-priority item of the 2026-09-25 batch: the full profile mounted `/var/run/docker.sock` read-only into `webui-backend`, and read-only as a file does not make the Docker API read-only. `stack-status` is now the one container that mounts it. It serves a fixed, GET-only API on `status-net`, an internal network only the backend also joins, with no published port: container status, bounded log tails and log windows of named containers, and the fixed `wg show` and `swanctl` commands in the lane nodes. The containers each route may read, the commands and the bounds are `stack_contract.py`, the one file both services import. The backend has no socket and no Docker SDK, container control is removed rather than switched off, and where no `stack-status` runs (the demo overlay) the affected routes say the data is not available there. What remains is in [`LIMITATIONS.md`](LIMITATIONS.md): whoever compromises `stack-status` itself still holds the socket. | `services/stack-status/`, `services/webui-backend/app/stack_contract.py`; checklist rows 4.8.22 and 4.8.23 |

## Known gaps - model and protocol

Recorded rather than scheduled. These are limitations of the physics and
protocol modelling, and are not expected to close without new work upstream.
Implementation gaps are tracked separately, under "Implementation gaps still
open" below.

| Gap | Consequence |
|---|---|
| No real error correction | `reconciliation.py` hashes Alice's bits and applies a heuristic entropy margin. $`f_{\mathrm{EC}}`$ is an assumed constant, and no leakage is measured. |
| ~~First-order finite-key term only~~ **CLOSED 2026-08-28** | Was "not a composable security proof". It now is one: Lim et al. PRA 89, 022307 (2014) with $`\varepsilon_{\text{sec}}`$ and $`\varepsilon_{\text{cor}}`$ tracked separately and a key LENGTH in bits. See [`keyrate.md`](keyrate.md) section 5. The residual caveat is different in kind and is stated there -- the counts fed to the estimators are EXPECTED under the channel model, not observed, so the output is an expected key length and the $`\varepsilon_{\text{sec}}`$ guarantee does not attach to a simulated number. |
| ~~Upstream plans to remove the file-based PQC handover~~ **ADOPTED 2026-09-26** | arnika PR [#51](https://github.com/arnika-project/arnika/pull/51), *feat(keyreader): pqc-hpke (RFC 9180)*, replaced the file handover this PoC's PQC half used (Rosenpass wrote `/var/lib/rosenpass/pqc.psk`, arnika read it through `PQC_PSK_FILE`) with an in-band HPKE key agreement between the arnika peers. This repository pinned `f4cf9ba`, the PR's head as of 2026-09-24, ahead of its merge; #51 merged on 2026-11-20 as `c850db6`; from 2026-11-21 the pin was `0bb8401`, arnika's `main` after #51 and the key_id-exchange hardening of #54 to #57, and it is now `6210bd8`, the release tag v2.0.0 (2026-12-07), which carries #60 (merged on 2026-12-01), which fixes each node's role by its configuration (checked 2026-12-11). Every arnika instance runs `PQC_ENABLED=true` with `QkdAndPqcRequired`, and Rosenpass keys the separate `wg1` data tunnel inside `wg0`, the layering of the reference paper. The three files the build asserts on moved as recorded here before (`repositories/kms/kms.go`, `repositories/wgnetlink/netlink.go`, `wire_wireguard_netlink.go`), and the VICI adapter moved to the one-method port. What remains open is listed under "Follow-ups from adopting arnika #51" below. |
| Static channel model | Measured field data (arXiv:2608.18869): the mostly aerial link showed about twice the QBER of the mostly buried one despite lower attenuation, measured in separate campaigns, and its QBER correlates with wind speed (r = 0.78 at 15-minute resolution, section IV.B). See [`references.md`](references.md). The model cannot express that. |
| Rotation cadence set by policy, not by link capacity | At the measured 12-22 bit/s a 256-bit key needs 12-20 s to accumulate; `ARNIKA_INTERVAL` should be derived from measured SKR. |
| RFC 9867 not available on this lane | Stated as two reproducible observations rather than the flat "no open-source IKEv2 implementation has it" that stood here -- that claim is not checkable, and the supporting one ("strongSwan marks it unsupported in its own features table") pointed at a file that is **not in the pinned tree**: it lives in the separate `strongswan/strongswan-docs` repository. What can be established: (1) `USE_PPK_INT` (16445) and `PPK_IDENTITY_KEY` (16446) appear nowhere under `submodules/strongswan/src/`, and **16444 is the highest Status Type** in `notify_payload.h`, so they sit immediately above the top of the range; (2) the `IKE_SA_INIT` response on this lane carries `N(USE_PPK)`, and RFC 9867 §3.1 has a responder return either that or `USE_PPK_INT`, never both. Both are pinned by `tests/test_claims_about_the_pinned_strongswan_hold.py`. Consuming fresh QKD material therefore needs a full reauthentication per rotation. See [`vici-ppk.md`](vici-ppk.md). |
| ETSI `key_ID` not bound to the ciphertext | arXiv:2607.06602 binds it into the AEAD AAD; neither arnika nor this project does. |

## A. Shor's Algorithm Attack Simulator
**Goal:** Quantify the threat that motivates the entire PQC/QKD investment.

**Tasks:**
1. Add `services/shor-attack-sim/` (Python + CUDA-Q + PennyLane + pyzx)
2. Implement period-finding circuit for small N (N=15, 21, 35) end-to-end
3. Add ZX-calculus T-count optimisation (`pyzx`) and report the optimised gate count
4. Add NVIDIA cuQuantum / Tsim tensor-network backend for ≥ 30-qubit demonstrations
5. WebUI page "Attack Lab" with side-by-side: classical brute force vs Shor scaling curve

**Files to add:**
- `services/shor-attack-sim/app/shor.py`
- `services/shor-attack-sim/app/zx_optimize.py`
- `services/webui-frontend/src/pages/AttackLab.tsx`

**References:**
- NVIDIA CUDA-Q docs
- `pyzx` GitHub
- NIST IR 8545, *Status Report on the Fourth Round of the NIST Post-Quantum
  Cryptography Standardization Process* (2025-03), and NIST IR 8610, *Status
  Report on the Second Round of the Additional Digital Signature Schemes*
  (2026-05). These replace NIST IR 8413, the 2022 third-round report.

## B. HNDL (Harvest Now, Decrypt Later) Simulator
**Goal:** Make the time-shifted attack tangible for stakeholders.

**Tasks:**
1. `services/hndl-simulator/` captures `tcpdump` of the `wan-net` UDP/51820 traffic
2. Stores ciphertext blobs into a "cold archive" volume
3. WebUI timeline: rotation interval ↔ HNDL exposure window plot
4. Manim animation: "captured today, decrypted once a CRQC exists" -- the date
   is deliberately unspecified, as in [`threat-model.md`](threat-model.md)

**References:**
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final,
  October 2026; the initial public draft was 2024-11-12)
- CISA, NSA and NIST, *Quantum-Readiness: Migration to Post-Quantum
  Cryptography* (factsheet, 2023-08-21)

## C. QLSTM-IDS for QKD attack detection: not built here (2026-12-10)

**Decision.** The testbed does not build the detector this section planned: a
QLSTM in PennyLane, trained on eight attack scenarios generated from
`app/bb84/simulator.py`, benchmarked against a random forest and gradient
boosting, and streamed on an "IDS Live" page. The reasons come from the work
below, each read at the source on 2026-12-10: a detector trained on generated
data mostly measures its generator, and what a link monitor needs, few false
alarms on an honest link whose operating conditions drift, has to be measured
in operation.

- **A detector trained on a generator learns the generator.** QF-LOG
  ([arXiv:2610.25203](https://arxiv.org/abs/2610.25203), QUANCOM 2026) tells
  normal operation from three simulated attack conditions with four log
  features. Its learned models reach macro F1 0.8211 to 0.8243 on the generator
  they were trained on, and 0.5645 to 0.5669 without retraining on a second
  generator with the same equations and shifted operating parameters.
- **A monitor is only as good as its reference.** Q-TRACE
  ([arXiv:2611.28945](https://arxiv.org/abs/2611.28945)) is a physics-based
  monitor for decoy-state BB84 that uses no attack data. Its hardware study ran
  33 BB84 links on an IBM Heron processor, the quantum channel emulated with
  superconducting qubits rather than optical fibre. In the pre-registered
  analysis, whose reference had been taken under different operating
  conditions, all three tests, Q-TRACE and two plain QBER tests, flagged 92 % to
  95 % of the 66 honest link-epochs. In an analysis defined afterwards, with a
  reference matched to the conditions, none was flagged, and a probe adding
  0.3 % to the ideal QBER was caught on 14 of 14. The same paper proves that a
  Trojan-horse probe with filtered back-reflection is invisible to every
  telemetry monitor: that one has to be excluded by device measures, such as
  optical isolation and power monitoring, or priced into the key rate.
- **Classical baselines hold their own on intrusion data.** In a benchmark of
  quantum and classical detectors on four network-intrusion datasets
  ([arXiv:2608.18155](https://arxiv.org/abs/2608.18155)), tuned random forests and
  XGBoost matched or exceeded the quantum models on aggregate detection on every
  dataset, and its attribution audit credited classical preprocessing and
  regularisation rather than quantum effects. Two narrower advantages survived
  correction for false discoveries: a quantum-kernel SVM over its random-feature
  surrogate on AUPRC and ROC-AUC, and a four-qubit hybrid at a 1 %
  false-positive rate on distribution-shifted NSL-KDD. On three IoT datasets a
  classical deep-learning baseline generally outperformed a hybrid quantum
  detector, ideal or noisy, while the quantum one stayed competitive under data
  scarcity and domain shift and could outperform it under temporal constraints
  ([arXiv:2611.32314](https://arxiv.org/abs/2611.32314)). On NSL-KDD and ToN-IoT,
  XGBoost reached 98.94 % and 99.41 % accuracy against 91.80 % and 82.98 % for
  Pegasos-QSVC, and 8 of 56 quantum runs collapsed into degenerate classifiers,
  two of them on a noiseless backend
  ([arXiv:2611.12219](https://arxiv.org/abs/2611.12219)).
- **Real hardware sees small subsets.** The three quantum detectors above ran on
  simulators, with or without modelled noise. One that did meet a quantum
  processor, a four-qubit QSVM, met it on a stratified 100-sample subset of its
  test set ([arXiv:2609.32911](https://arxiv.org/abs/2609.32911)).

**Where the work belongs instead.** The sibling public project,
[QSMPC-QKD-QHE-AI-Hybrid](https://github.com/Quantum-Daemons/QSMPC-QKD-QHE-AI-Hybrid),
already holds a synthetic eight-class QKD-attack detector: a random forest on
simulated telemetry, compared with a quantum-kernel SVC and a variational QNN.
A second one here would repeat it, and a study of false alarms on honest
operation, the question Q-TRACE shows matters, belongs with that detector, not
in this testbed. At the MDI relay the protocol's own estimates already do the
monitor's work: `/qkd-protocols` models a relay that fakes announcements
([`keyrate.md`](keyrate.md) section 9.6) and says, with sources, where
monitoring belongs.

**The plan's reference figures**, kept for the record, from Al-kuwari et al.,
*Resisting Quantum Key Distribution Attacks Using Quantum Machine Learning*, IET
Quantum Communication (2026), doi:[10.1049/qtc2.70028](https://doi.org/10.1049/qtc2.70028),
[arXiv:2509.14282](https://arxiv.org/abs/2509.14282): the hybrid QLSTM at 50
epochs reports accuracy 94.7 %, precision 95.1 %, recall 94.7 % and F1 94.7 %.
The authors evaluate on a semi-realistic, simulation-generated decoy-state BB84
dataset and describe the result as a proof of concept, not an assessment on
field-deployed QKD systems -- so these are figures to compare against, not
targets a detector would be expected to reach on real data. In their Table VIII
the QLSTM leads every other model, their random forest reaching 81.5 % to 82.6 %
accuracy by tree count; that comparison is made on the generator the models
learned from, which is the first point above.

## D. NIST PQC Algorithm Sweep
**Goal:** Benchmark the NIST post-quantum algorithms exposed by `liboqs`, with
their standardisation status stated per row.

**Tasks:**
1. `services/pqc-benchmark/` runs liboqs-python on the host
2. Algorithms, in two groups that must not be merged:
   - **NIST-standardised (FIPS 203/204/205):** ML-KEM-{512,768,1024},
     ML-DSA-{44,65,87}, SLH-DSA parameter sets.
   - **Selected or draft, not yet standardised:** FN-DSA / Falcon (FIPS 206,
     no public draft), HQC (FIPS 207, no public draft; the pinned liboqs
     already builds it), and the additional SLH-DSA parameter sets of
     SP 800-230 (initial public draft, 2026-04-13).
3. Compare key/signature sizes, handshake time, RAM, CPU
4. WebUI page "PQC Catalogue" — sortable table + bar chart

## E. NIST CSF 2.0 / SP 800-56C / SP 800-208 compliance mapping
**Goal:** Make the PoC defensible in audit conversations.

**Tasks:**
1. Add `docs/compliance.md` with explicit mapping:
   - NIST CSF 2.0 functions (GOVERN/IDENTIFY/PROTECT/DETECT/RESPOND/RECOVER) ↔ PoC components
   - SP 800-56C Rev 2 ↔ HKDF-SHA3-256 implementation in `submodules/arnika/kdf/kdf.go`.
     NIST announced a revision of SP 800-56C Rev. 2 on 2026-01-06, to let the
     shared secret Z include a KEM shared secret; map against the revision
     once a draft exists. See [`references.md`](references.md).
   - SP 800-208 ↔ optional LMS/XMSS signing of WireGuard config (D-stage)
2. CI job to fail if mapping drifts

## F. QuLore-style adaptive security
**Goal:** Implement the 4-level dynamic security model.

**Tasks:**
1. Add `services/qusec/` (central controller in Python)
2. Per-link security level selection (L1 direct QKD, L2 multi-hop OTP relay, L3 hybrid KDF, L4 PQC-only)
3. WebUI Topology page colours edges by current level

## G. QRNG + AI quality evaluation
- Replace classical numpy RNG in BB84 with QRNG model output
- CNN-based quality evaluation (no source selected yet; an earlier entry cited
  a journal without an identifier)

## H. Quantum Federated Learning + FHE
- Use QKD-derived keys to securely distribute FHE parameters across federated participants
- Reference: `elucidator8918/QFL-MLNCP-NeurIPS`

## Implementation order
1. **D** (PQC sweep) — pure compute, low risk, immediate research value
2. **A** (Shor sim) — needs CUDA-Q and time
3. **B** (HNDL) — mostly visualisation; small lift
4. **E** (Compliance) — documentation
5. **F**, **G**, **H** — longer-term

**C** (QLSTM-IDS) is not in the order: the testbed does not build it (section C,
2026-12-10).

## A PKI lab and a TLS 1.3 lab (design and both pages 2026-11-29)

Two browser-only pages, `/pki` (certificates signed with ML-DSA, RFC 9881, and
with composite ML-DSA, RFC 10073) and `/tls` (the TLS 1.3 key schedule of
RFC 9846 with the `X25519MLKEM768` group of RFC 10024), each checked against the
RFCs' own known answers. The design, its scope, what it would not claim and the
order of work are in [`lab-pki-tls-design.md`](lab-pki-tls-design.md). Both are
built (2026-11-29): `/pki` with ML-DSA alone and the 18 composites of RFC 10073
(checklist 4.4f), and `/tls` with the key schedule held to RFC 8448 and a handshake
over X25519MLKEM768 authenticated with ML-DSA (checklist 4.4g). The OpenSSL 3.5 TLS
demo now authenticates with an ML-DSA chain too, and CI checks its chain and /pki's
against each other both ways.

## An enterprise PKI lab and a Triple Ratchet lab (designs 2026-11-29)

Two more browser-only pages:

- `/ca`, which takes `/pki` to three tiers of CA with PKCS #10 requests, revocation
  lists signed with ML-DSA, an ML-KEM certificate (RFC 9935) issued by CMP with an
  encrypted certificate (RFC 9810, RFC 9629, RFC 9936), and a model of Merkle Tree
  Certificates (draft-ietf-plants-merkle-tree-certs-09), checked against the RFCs'
  examples and against Bouncy Castle, OpenSSL, cfssl, pkilint and zlint built from source:
  [`lab-enterprise-pki-design.md`](lab-enterprise-pki-design.md). **Built** (as of
  2026-12-04): the three tiers with their requests and path validation (step 1, which
  Bouncy Castle 1.87 checks in CI), the issuing CA's CRL (step 2), ML-KEM keys and
  certificates and the KEMRecipientInfo held to RFC 9935's and RFC 9936's examples, and
  steps 3 and 4 as the `/ca` entry below lists them.
- `/ratchet`, another party's end-to-end architecture computed and animated, Alice to
  Bob: PQXDH, the Double Ratchet and the Sparse Post-Quantum Ratchet with the ML-KEM
  Braid, combined as the Triple Ratchet, from Signal's public-domain specifications:
  [`lab-triple-ratchet-design.md`](lab-triple-ratchet-design.md). Not built yet.

### What remains of the three labs

- **`/ca`**: steps 3 and 4 are built: Bouncy Castle 1.87, pkilint, zlint and cfssl check what the page
  makes, OpenSSL reads its ML-KEM certificates, the page reads the CMP messages Bouncy Castle
  makes, the model of Merkle Tree Certificates, and its CBOM (checklist section 4.4h).
  EJBCA Community Edition 9.6.3 makes hierarchies the page's checks read (row 4.4h.95),
  OCSP with ML-DSA is built (rows 4.4h.79 to 4.4h.81), and so is a CMP exchange protected with
  PBMAC1 from a shared secret, for an end entity that holds no certificate (rows 4.4h.100 to
  4.4h.104). Name constraints, certificate policies and cross-certification are candidates.
- **`/tls`**: a handshake through a HelloRetryRequest is built, held to RFC 8448 section 5
  and run both ways with OpenSSL 3.5 (checklist rows 4.4g.34 to 4.4g.38). What remains: a
  HelloRetryRequest in a handshake with a PSK, and the pure ML-KEM groups of
  draft-ietf-tls-mlkem once it is an RFC.
- **`/pki`**: composite ML-KEM, once draft-ietf-lamps-pq-composite-kem is an RFC.

### Candidates after `/ratchet` (not started)

Other end-to-end protocols with post-quantum keys, each checked for known answers before
it is chosen:

- ~~OpenPGP with post-quantum keys, RFC 9980: ML-KEM-768 with X25519 for encryption and
  ML-DSA-65 with Ed25519 for signatures, with test vectors in its Appendix A. Bouncy
  Castle 1.87 carries a test of them.~~ **Built** ahead of `/ratchet`, as `/pgp` (below).
- The post-quantum cipher suites of MLS, draft-ietf-mls-pq-ciphersuites (an
  Internet-Draft).
- The hybrid ML-KEM key exchange of SSH, RFC 10042: `mlkem768x25519-sha256`, which
  OpenSSH 10.0 uses by default, and two more with NIST curves. It is close to `/tls`.

## An OpenPGP lab (2026-12-03)

`/pgp`: RFC 9980's composite keys for OpenPGP (ML-KEM-768+X25519 and ML-DSA-65+Ed25519 on RFC 9580's
version 6 keys), a message made, read step by step and broken in the browser, and a box that reads another
tool's certificate and signature. Its code reproduces RFC 9980's Appendices A.3 and A.4, and in CI Bouncy Castle
1.87 and rPGP 0.21.1 each read what the code makes while the code reads what each makes (checklist rows 4.4i.6 and
4.4i.9). Its figure replays the exchange, as
`/tls` and `/ca` do, and it saves a CBOM of the keys, the message and the signatures (checklist rows 4.4i.7 and
4.4i.8).

## A DNSSEC lab (2026-12-04)

`/dnssec`: the zone lab.example. signed with DNSSEC algorithm 8, 13, 15 or 18 (ML-DSA-44, which IANA registered from
draft-westerbaan-dnssec-mldsa, an Internet-Draft) and validated from its DS step by step, a model in the browser that
sends no DNS query, with seven ways of breaking it, the four algorithms' answer sizes against DNS Flag Day 2020's 1232
octets, a replayed figure and a CBOM. Its code reproduces the examples of RFC 5702, RFC 6605, RFC 8080 (as its
erratum 4935 corrects it) and the draft, and in CI dnspython 2.9.2, BIND 9.21.28's dnssec-verify, ldns 1.9.2's
ldns-verify-zone and jdnssec-tools 0.22.1's verifyzone read the zones it makes, with no network (checklist rows 4.4j.1
to 4.4j.7). Since then the zone can deny existence with NSEC3 (RFC 5155, at RFC 9276's parameters by default), with
four ways of breaking it, and miekg/dns v0.6.153 (codeberg.org/miekg/dns, the library's version 2, whose Go code also has
ML-DSA-44) is a fifth implementation in CI (rows 4.4j.8 and 4.4j.9). Since 2026-12-18 the page's validator reads back a
zone another tool signed, in CI: Knot DNS 3.6.3 signs lab.example. with each of the four algorithms, NSEC and NSEC3;
`src/lib/dnssec/zoneFile.ts` reads what it wrote, and the validator validates all eight from their DS (rows 4.4j.10 and
4.4j.11). What remains: the page itself offering to read a zone a reader brings; the reader is not on it.

## Decision record: the word "phase" appears in three unrelated schemes

Recorded because a request to delete the Phase labels if they were not needed
was raised repeatedly and never actioned, and the reason was never written
down, so it kept coming back. It is written down now.

There are three numbering schemes, all called "phase":

| Scheme | Numbers | Owner |
|---|---|---|
| Build phases | 0, 2-4, 8-14 | this project's own milestones, `docs/phases.md` |
| Protocol phases | 1-5 | this project's split of the paper's four numbered stages (arXiv:2604.05599, 4.2 and 4.3), laid out against its Table 1 |
| `/e2e` orchestration | 1-4 | this project's own invention |

**The second is ours, not the paper's.** arXiv:2604.05599 never uses the word
"phase". It numbers the components (1)-(4) in 4.2 (Integration Workflow) and
4.3 (Fail-Safe Mechanism), calls them the "stages" of the setup Figure 3
illustrates, and captions Table 1 "Packets and Traffic per Handshake or Key
Negotiation". The five-way split is this repository's: phase 1 is stage (1),
phase 2 is (2), phases 3 and 4 split (3) into the WireGuard hop handshake and
the Rosenpass exchange carried over it, so each Table 1 row is its own phase,
and phase 5 is (4). `services/webui-backend/app/paper_budgets.py` holds Table 1
in that layout and quotes its caption verbatim, `/paper-flow` draws it, and
`tests/test_paper_budgets.py` pins the totals to the three rows the paper
prints.

`/protocol-lab` has a fourth list, what one simulated tick does (`TICK_PIPELINE`, added
2026-11-05), and calls its items neither phases nor stages, so it adds no meaning to
either word; the page numbers them and calls them the parts of a tick.

It keeps the word "phase" anyway, because the obvious alternative collides:
"stage" is the paper's word for a four-way count, and calling this five-way
split stages as well would make "stage 4" mean two different things.

**So the fix is disambiguation, not deletion.** `/e2e`'s scheme has no
counterpart in the paper, so it now says **step** -- "Active step", "Step
history" -- which removes one of the three collisions at no cost to fidelity.
`/paper-flow` keeps "phase" as its own label and puts the paper's stage number
beside it: "this page's 5 phases, splitting the paper's stages (1)-(4)",
"phase 5 = paper stage (4)". A reader who sees `Phase 8` in the docs and
`phase 5 = paper stage (4)` in the UI can now tell they are unrelated, which
was the actual problem behind the request.

The build phases keep the bare word because `docs/phases.md` is where a reader
already expects project history.

---

## Decision record: client-side compute stack

The public demo must not put simulation load on the server, so every simulation
page computes in the browser. Several runtimes are routinely suggested for that.
Recording which are used and which are not, so each reads as a decision rather
than an oversight.

**What is used.** Pure-TypeScript `@noble/*` for the cryptography, and a Web
Worker for the BB84 Monte-Carlo with optional **WASM**, WebGL2 and WebGPU
compute paths for the pulse loop.

**WASM was rejected below and later adopted.** The rejection rested on bundle
cost. That prior was then measured -- the Rust kernel compiled to **907 bytes**,
1090 since it took the background-click branch on 2026-12-12 -- and the decision
was reversed; `services/webui-frontend/src/lib/sim/bb84Sim.ts` ships an engine
named `WASM (Rust, <size> B)`, read from the generated module, and `/bb84` offers it in the
accelerator picker. This section's summary was not updated at the time, and
neither was checklist row 4.6.5, which went on asserting "zero occurrences" of
WASM in the frontend source until 2026-08-29 while row 4.5.14b twelve lines
above pinned WASM as a measured tier. Both are corrected; the paragraph below
is kept because the reasoning it records still applies to the ML runtimes, and
because a reversal is more useful with its original argument visible than
without.

The tier is chosen by measurement rather than preference: each GPU rung is
benchmarked against the Worker for one round and adopted only if it wins. On
the public demo that currently keeps the Worker, and the console records why --
`[bb84] WebGPU 34M/s <= Worker 62M/s -- keeping Worker`.

> **Correction.** This paragraph previously said "every rung produces identical
> results because the physics is seeded through `pure-rand`". No part of that
> held. `pure-rand` was declared in `package.json`, imported nowhere, and has
> been removed. The Worker seeds a **mulberry32** (`bb84.worker.ts`) while both
> shaders run **xorshift32**, and every rung reseeds from `Math.random()` each
> round -- so the rungs are statistically equivalent, not identical, and no run
> is reproducible.
>
> **Closed 2026-08-29 for the run, not for the rungs.** `?seed=1234` on `/bb84`
> pins the per-round seeds through `lib/sim/runSeed.ts`, so the SAME rung
> replays exactly and `/bb84`'s stats panel reports `seed` and
> `reproducible: true`. Without the parameter the path is exactly what it
> was, which matters because the demo's throughput figures were measured on it.
> What is still NOT closed is cross-rung agreement: Worker mulberry32 and
> shader xorshift32 give the same seed different samples, and making them
> identical means one PRNG in three languages. The seed buys reproducibility,
> not tier equivalence -- do not conflate them.
>
> **Correction, 2026-12-14: that closure held on one rung of four.** The
> per-round seeds reached the WASM kernel alone: the Worker seeded its
> mulberry32 from the clock when it loaded and ran on, and both shaders drew a
> seed from `Math.random()` every round, so `?seed=` replayed nothing on three
> rungs while the panel said `reproducible: true` (measured 2026-12-13:
> `/bb84?seed=7`, one Step on the Worker, QBER 1.39 % and then 1.53 %). Every
> rung now draws round *i* from `roundSeed(seed, i)`, counted over the rungs
> that ran the rounds before it, and nothing else. The Worker and the WASM
> kernel, both mulberry32 started at the round's seed, now agree bit for bit;
> the shaders still give another sample, so cross-rung agreement remains open
> for them alone. Without `?seed=` the page now draws one seed for the visit
> and shows it, as `/cv-qkd` does, where the Worker's draws came from the
> clock and the shaders' from `Math.random()`; the draws are the same
> generators, so the throughput figures are not affected.
>
> What IS bit-exact is narrower and worth keeping straight: `Xorshift32` in
> `bb84Channel.ts` reproduces the shader PRNG exactly, so the photon-frame
> replay shows the pulses the shader actually computed rather than an unrelated
> sample. That is the only place identical output is claimed, or needed.

**WebAssembly.** Rejected for the cryptography, on size: `@noble` is small
enough that the bundle cost of a WASM build outweighs the throughput gain at
the sizes used here (a few ML-KEM operations per page view, not a stream).
Constant time is not part of the reason. `@noble/post-quantum` states that it
does not claim constant-time execution (its README, *Constant-timeness*, read
at 0.8.1), and `@noble/ciphers` aims at algorithmic constant time only; the
pages use them on keys they generate in the visitor's browser for one run, not
on anyone's long-term secrets. It remains the right answer if the PQC sweep in
section D grows to thousands of keygen operations per run, at which point the
tradeoff reverses; the interface is deliberately narrow enough to swap.

**WebNN and WebLLM.** Rejected on correctness grounds, not performance. Both
target neural inference, where approximate arithmetic and non-deterministic
operator scheduling are acceptable. This project needs exact integer arithmetic
for ML-KEM and bit-reproducible results for the physics, since a seeded run must
produce the same key rate on every machine for the golden vector in
`tests/test_keyrate_golden_vector.py` to mean anything. An inference runtime is
the wrong tool for both.

**ONNX Runtime Web.** Same objection, plus it would add a multi-megabyte
dependency to serve a workload with no model in it.

The QLSTM-IDS once planned in section C was the first item that would have
wanted an ML runtime; since 2026-12-10 the testbed does not build it, so nothing
here wants one. If a later item does and runs in the browser, ONNX Runtime Web is
the candidate to revisit, scoped to that page alone rather than adopted as the
general compute story.


---

## Decision record: Protocol Lab (2026-09-25)

**The commitment.** An early plan promised a "Protocol Lab" page: a side-by-side
view of ETSI GS QKD 014 and 004, key buffers at each node, trusted-node relay,
re-routing around a failed link, and a route controller's view, backed by an
NS-3 / qkdnetsim simulation and a "Czech National 13-node" topology.

**What shipped** is route 14, `/protocol-lab`, computed entirely in the browser
and labelled a simulation before anything runs:

- five published networks -- Cambridge 2019, SECOQC Vienna 2008, Tokyo 2010,
  MadQCI 2024 and the Thuringia chain of arXiv:2608.18869 -- with every number
  stored as the source printed it, with its reference;
- three cited scenarios that replay the sources' own runs and state where the
  replay departs from them (SECOQC section 5.1.2, Tokyo section 4, Cambridge
  Fig. 3);
- per-link key stores following this repository's KeyPool rules, a service-side
  store, trusted-node relay with real one-time pads (prefixes only ever leave
  the simulator), the routes held so far, and what a controller would write to
  each node of a route, which is shown and sent nowhere;
- a timeline pairing this stack's 014 message shapes per hop (sizes in bits)
  with a simulated 004 V2.1.1 stream end to end (sizes in bytes, status codes
  from Table 2), driven by `etsi004SpecV211.json` -- the same file the KME's
  real endpoint loads;
- this project's key-rate model beside each reported rate in the link table,
  never in the simulation.

On 2026-11-05 the page gained a playback of what the engine records for each tick,
and readable captions; no number in the engine changed.

**What was withdrawn, and why.**

- *NS-3 / qkdnetsim backend.* No qkdnetsim binary is run anywhere in this
  repository; `qkdnetsim-kme` is a Flask facade that builds NS-3 and does not
  execute it. Driving a live page from NS-3 would need its real-time emulation
  path: qkdnetsim's own ETSI 014 emulation examples attach to real interfaces
  through `EmuFdNetDevice` (raw sockets, `CAP_NET_RAW`) or, in the `_tap`
  variant, `TapFdNetDevice` (TAP, `CAP_NET_ADMIN`) under
  `RealtimeSimulatorImpl`, and the image does not build the `fd-net-device`
  module. That is a privileged server-side process per demo, for a view the
  browser can compute. The licence is not the reason: GPL-2.0 does not
  restrict running or hosting the program and permits commercial use; its
  source obligations arise only if the image or binaries are distributed (see
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
- *A 004 endpoint on qkdnetsim-kme (port 81).* Depends on the above, and
  qkdnetsim's own 004 application is partial: point to point, reads only
  Key_chunk_size, returns no status codes and ignores a requested index. The
  real 004 endpoint went into `bb84-kme` instead.
- *Live buffers on `/?tab=topology` and a qkdnetsim statistics poller.* Nothing
  produces those statistics, and a page that reports live state must not show
  browser-simulated values.
- *A re-routing API.* There is no route controller in the running stack.
- *Benchmarks fed by qkdnetsim callbacks.* `/?tab=rounds` is live state.
- *Cross-validating relay and the 004 lifecycle against live KMEs.* The running
  stack relays nothing; the 004 endpoint is tested by its own contract suite.
- *Czech National 13-node.* No source for a 13-node network was found. The one
  Czech paper models a six-node chain whose rates are calculated, not measured,
  whose segment lengths do not add up to its stated spans, and which says itself
  that no equipment data is available.
- *Beijing-Shanghai backbone.* Paywalled, with no per-link table.

Two citations were corrected on the way: the QKDNetSim+ paper is by Soler et
al., not Mehic (checked on Crossref), and a claim that a DRCN 2023 paper was the
basis of a route controller had never been verified and is not repeated.

**Still open.**

- MadQCI's Table 1 rates are per system, some per direction, and from different
  periods; binding one to each span is left undone rather than guessed.
- Maximum-flow capacity between two nodes (SECOQC section 5.2) and more than one
  concurrent demand.
- Edition 3 of GS QKD 004, once published, as a separate spec file.
- qkdnetsim commit `7a99fc17` (2026-08-24) adds QKD+PQC key mixing to the key
  management layer upstream; worth reading before any further qkdnetsim work.

---

## Decision record: withdrawn or deferred from the early plans (2026-09-25)

The early plans promised more than the Protocol Lab. Each item below is either
withdrawn or deferred, with the reason, so none of them reads as an oversight
or comes back as new work.

| Item | Status | Reason |
|---|---|---|
| CV-QKD Lab page (homodyne histogram, PLOB bound curve) | Reopened 2026-12-11 as `/cv-qkd`, without the histogram; a run from symbols to key added 2026-12-13 | The `cvqkd` backend (GG02) is a full KME backend: whenever it is selected (`SIMULATOR_BACKEND=cvqkd`, which `deploy/.env.example` sets, or the `/physics` selector where live overrides are enabled), both KMEs produce keys with it and both VPN lanes draw from them. It is not the repository default (`simqn`). What was missing was the page: a teaching view would need its own key-rate model derived and tested first. That model now exists, beside classical channels in the same fibre, and since 2026-12-13 a run draws symbols through it: see the two records below. |
| Protocol Zoo (B92, E91, SARG04) | Withdrawn | Only decoy-state BB84 is modelled end to end. Each further protocol needs its own derivation in [`keyrate.md`](keyrate.md) and a golden vector, which is the bar BB84 had to meet. BBM92 and MDI-QKD met that bar as rate curves on 2026-11-05: see the record below. |
| MDI-QKD backend and its detector-side-channel immunity test | Withdrawn | Needs a two-sender channel model and a separate finite-key analysis, and nothing in the stack would consume its keys. Still true: the curve on `/qkd-protocols` is not a backend and has no finite-key analysis. |
| Hardware-in-the-loop compose profile, dry-run test and a fake HIL device | Deferred | No hardware has been tested against this PoC, and a fake device would test the fake. Blocked on the ETSI 014 TLS gap listed under "Implementation gaps still open" below; `/hil` documents the manual path. |
| QOSST (CV-QKD software stack) as a backend | Withdrawn as a backend; adopted as a CI check on 2026-12-13 | Not vendored; `cvqkd` already covers GG02 in simulation, and `/cv-qkd` (2026-12-11) is a model in the browser, not a backend. That decision stands: QOSST is GPL-3.0-or-later and drives hardware, and nothing of it is in an image, a service or the page. What changed is that two of its modules now check `/cv-qkd` in the CI job `cvqkd-oss`, installed there from PyPI with their hashes and nowhere else: qosst-skr 0.10.0, whose trusted homodyne and heterodyne calculators are the same closed forms as the page's rate and agree with it to 1e-9 bit over a grid of 45,360 points a detection, and qosst-sim 0.10.0, whose heterodyne channel draws the samples the run's estimators recover the link from. Three differences are pinned, each found by the comparison: its untrusted homodyne bound takes no square roots, its simulated detector's bound leaves the electronic noise out, and it raises where a symplectic eigenvalue is exactly 1 ([`keyrate.md`](keyrate.md) section 10.8; checklist rows 4.4l.13 and 4.4l.14). None was reported upstream. |
| Cross-validating the Rust ETSI 014 KME | Deferred | `submodules/qkd_kme_server` is vendored and in no compose profile ([`phases.md`](phases.md), Phase 14). Running `tests/test_etsi014_contract.py` against it needs a build stage and a service definition first. |
| Paper-baseline overlay on `/?tab=rounds` | Withdrawn | `/?tab=rounds` (`/benchmarks` until 2026-12-26) shows live state only, and no local measurement exists to overlay ([`benchmarks.md`](benchmarks.md)). The paper's figures are on `/paper-flow` and `/verify`. |
| Prometheus and Grafana containers | Deferred | The KMEs already expose `/metrics`; a scraper and dashboards would duplicate the WebUI's polling on a single-host demo. |
| Generated SBOM (CycloneDX or SPDX) for the images | Deferred | [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) is the hand-maintained inventory, checked against the pins by `tests/test_notices_match_the_pins.py`. |
| A running `wgephemeralpeer` container | Withdrawn | Reasons in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`IMAGE1_VPN_SCOPE.md`](IMAGE1_VPN_SCOPE.md). |
| QuNetSim and NetSquid | Withdrawn | Reasons in [`keyrate.md`](keyrate.md) section 8. |

## Decision record: QKD protocol rates in the browser (2026-11-05)

**Why this reopens a line above.** The early plans' MDI-QKD and protocol-zoo items
were withdrawn on 2026-09-25 because each needs its own derivation and golden vector,
and because nothing in the stack would consume the keys. On 2026-11-05 the project's
owner chose to show MDI-QKD and other discrete-variable families on the public page,
including key-rate curves. The bar stands, and this meets it; the reasons against a
backend stand too, so there is none.

**What shipped** is route 15, `/qkd-protocols`, computed entirely in the browser and
labelled a model before anything runs:

- one idealised round of BB84, BBM92 or MDI-QKD at a time, with no loss, noise or
  eavesdropper and no running count of bits, so it cannot be read as a key generator;
- asymptotic key-rate curves for decoy-state BB84, BBM92 from a thermal source and
  MDI-QKD, with a two-arm channel and the repeaterless bound, derived in
  [`keyrate.md`](keyrate.md) section 9 and pinned by golden vectors that
  `tests/test_protocol_rates.py` checks against exact optics, a direct detector count
  and the published curves of Lo, Curty and Qi, Fig. 2;
- the families compared with the conditions of each result, read at the source, with
  no ranking.

**What it is not.** No KME backend, no key, no finite-key bound, no attack model and
no detector-side-channel test: the withdrawn immunity test stays withdrawn, because
a page with no attack model cannot show what MDI-QKD removes. B92, SARG04, E91's
rate, twin-field and CV-QKD are not modelled, and the CV-QKD Lab stays deferred (it was
reopened on 2026-12-11; see the next record, and the one after it for GG02 on this page
since 2026-12-13).

**Wording it keeps.** MDI-QKD targets attacks on the measurement unit, and its sources
must still be trusted and characterised; it is not called immune. Its rate does not
beat the repeaterless bound. Distances carry their fibre, their key-length regime and
whether the fibre is deployed.

**Added 2026-12-10: one adversarial input.** The relay may now fake announcements,
at a rate per pair of pulses the reader picks from 0 to $`10^{-4}`$. The decoy
estimates count each fake as background with a 50 % error, and
[`keyrate.md`](keyrate.md) section 9.6 proves that the rate can then only fall, by at
least $`f`$ times that rate; at the published parameters the MDI curve's reach drops
from 232.1 km to 12.0 km over the choices. This is the page's own model, labelled so in
its banner, and not a cited result. It is still no detector-side-channel test and no
model of the senders, so the immunity test stays withdrawn. A note beside it says
where monitoring belongs: at the relay the protocol's own estimates do the work, the
senders need guarding against light sent in, and neither denial of service nor the
classical channel's authentication is a monitor's to fix, each line with its sources.

## Decision record: CV-QKD beside classical channels (2026-12-11)

**Why this reopens a line above.** The CV-QKD Lab was deferred on 2026-09-25 because a
teaching view needs its own key-rate model, derived and tested first. On 2026-12-11 the
project's owner asked for it again, with what classical channels in the same fibre do to
the key, on the condition that it first be checked against the published results and
against whether anyone needs it. Both held. Carriers and national programmes are trying
CV-QKD on fibre that carries traffic (in Madrid, in Denmark's power grid, in the EuroQCI
projects, in a 25 km C+L-band ROADM system at NICT with NEC's CV-QKD beside 400G and 800G
channels), and the papers that measure what limits it find the Raman noise the classical
channels scatter, which grows with their power. And a model of it can be pinned to
published numbers.

**What shipped** is route 22, `/cv-qkd`, computed entirely in the browser and labelled a
model before anything is shown:

- the asymptotic GG02 rate with reverse reconciliation under collective attacks and a
  trusted homodyne or heterodyne receiver, and the Raman noise of classical channels
  running with the quantum signal and against it, counted as the eavesdropper's
  ([`keyrate.md`](keyrate.md) section 10);
- curves against length and against each channel's power, the longest fibre and the
  highest power with key, and a replay that raises the power and draws where the noise
  comes from;
- golden vectors from three papers, checked by `tests/test_cvqkd_wdm.py`: Qi *et al.*
  (2010), Fig. 4, read from the figure, whose reach with no, one and 38 channels the model
  gives to 0.02 km; the 48.3 kbit/s Hajomer *et al.* (2025) report in their text for 120 km (conditions from their Table 1), to 0.5 %;
  the shape of Kumar *et al.*'s (2015) Raman noise. Twice the Raman coefficient misses Qi
  *et al.*'s figure by kilometres;
- the sources' own results, from other protocols and receivers too, in a table apart from
  the curves, each with its conditions, and ranked by nothing.

**What it is not.** No backend: the `cvqkd` backend keeps its own simpler rate, the special
case of a perfect receiver with no Raman noise, which the tests hold the new model to. No
key, no finite-size bound, no discrete modulation (NEC's QPSK results are reported, not
computed), no homodyne histogram, and no claim of conformance: no ETSI or ITU-T document
sets a launch power, a channel plan or a Raman budget for QKD in a shared fibre.

**Wording it keeps.** The Raman noise is Eve's and the receiver is trusted, and the page says
so, as ETSI GR QKD 003 section 5.2.5 asks of any noise not attributed to Eve. A reach is a
statement about these formulas at these parameters, and the page compares no products.

## Decision record: DV, CV and a comparison on `/qkd-protocols`, and a grouped navigation (2026-12-13)

**Why.** Two things read wrongly once `/cv-qkd` existed. `/qkd-protocols` listed GG02 as
one line of a table of discrete-variable families, worded as its 2002 paper analysed it
(individual attacks, a line transmission above 50 %), while `/cv-qkd` drew GG02's rate
under collective attacks with reverse reconciliation: the same protocol at two levels,
on two pages, with nothing to say they were one. And the sidebar was a flat list of 22
links, each new route appended at its end, which put `/cv-qkd` last, far from the
other QKD pages, and said nothing of which page reads the running stack. On 2026-12-13
the project's owner chose a switch between a discrete-variable view, a
continuous-variable view and a comparison on the same axes, and a grouped navigation
with each page's kind beside its link.

**What shipped.**

- `/qkd-protocols` in three views, `?view=` naming the one shown. The discrete-variable
  view is the page as it was, its numbers unchanged. The continuous-variable view plays
  one idealised round of GG02 and draws its asymptotic rate for a homodyne and a
  heterodyne receiver, which is `/cv-qkd`'s rate with no classical channel
  ([`keyrate.md`](keyrate.md) section 10.7), from `/cv-qkd`'s functions and under its
  conventions; its table gives the 2002 analysis as the 2002 paper's and each later step
  with its own source. The comparison draws both families' curves over one fibre, with
  their units, their assumptions and what differs between them.
- One file, `src/lib/sim/qkdFamilies.ts`, through which all three views draw, with no
  formula of its own, so the comparison cannot drift from either family's page.
- The navigation in eight groups with a kind beside each link, from the table `/e2e`'s
  guide reads (`src/lib/labMap.ts`); every address is what it was.

**What it is not.** No new rate model and no new derivation: a curve added here would
still need its own section of `keyrate.md` and its own golden vector. Discrete
modulation, CV-MDI, finite-size keys and twin-field are not drawn; the first two are
listed as not modelled, with one source each. The comparison is of two formulas at one
parameter set each, in bits per pulse and bits per symbol: no clock rate, no bits per
second, no finite key, no comparison of systems or of security, and no advice on which
family suits a link.

**Wording it keeps.** "Asymptotic", "collective attacks", "reverse reconciliation" and
"trusted receiver" go together wherever GG02's curve is drawn, on both pages. A longer
or a higher curve is a statement about these formulas at these parameters. A page that
reads the running stack is "live" in the navigation, and no other page is.

## Decision record: a run on `/cv-qkd`, from symbols to key (2026-12-13)

**Why.** The page of 2026-12-11 evaluated formulas: it drew no symbol, estimated nothing and
had no run, where `/e2e` and `/bb84` each have one. On 2026-12-13 the project's owner asked
for a continuous run of the whole chain on the page, with a figure of it, and chose its
scope: symbols, parameter estimation and a finite-size key, with the reconciliation
efficiency an input.

**What shipped**, above the curves of 2026-12-11, which are unchanged
([`keyrate.md`](keyrate.md) section 10.6):

- blocks of Gaussian-modulated coherent states drawn from a seeded generator in a Web
  Worker, through the page's own link (its transmittance, its excess noise with the Raman
  term, its trusted receiver), with homodyne detection of a quadrature chosen at random or
  heterodyne detection of both;
- parameter estimation on the share of a block that is disclosed: the estimators of
  Leverrier, Grosshans and Grangier (2010) and of Jouguet *et al.* (2012), their confidence
  bounds, and the transmittance and excess noise they give;
- the finite-size rate of the same papers under collective attacks, from the largest Holevo
  bound in the confidence region, and a count of the bits privacy amplification would
  leave; a key store that is that count;
- a figure of the seven stages that lights the stages the latest block computed and no
  others, and four plots: phase space, the estimates block by block, the Wigner function of
  the state that reaches Bob, and the finite-size and asymptotic rates against length;
- blocks of up to 1e12 symbols, by drawing a block's sums from their exact distributions,
  which the tests hold to drawing every symbol.

**One departure from the source**, recorded because it is a finding and not a choice of
style: Leverrier *et al.* evaluate the Holevo bound at the lower end of the confidence
interval of the channel's gain, taking the bound to fall as the gain rises (their
Eqs. (18) and (19)). For Gaussian modulation that holds only above a transmittance of
about 0.5 to 0.7; below it the bound rises with the gain. The run therefore takes the
largest bound over the whole interval, which is never below the source's and costs 2.2 %
of the rate at the page's defaults for 1e8 symbols. The page says so and shows both.

**What it is not.** Nothing is reconciled and no key is made: the reconciliation efficiency
is an input, the correction term takes the raw key to be encoded on bits, and the store
counts. No key-delivery interface is modelled, and the page links to `/e2e` for what a key
is used for. The rate holds under collective attacks with a Gaussian channel and
calibrated shot noise, efficiency and electronic noise: it is not a composable proof, it
does not cover general attacks, and it reproduces no experiment's finite-size key. The
`cvqkd` backend is untouched.

**What the page is called.** With the run on it the banner begins "Simulation, not
measurement." and calls the curves under the run a model, and the navigation and `/e2e`'s
guide give the page's kind as simulation, as they give `/bb84`'s, which also draws
samples; `/physics`, which draws curves alone, stays a model.

**Left for later, and not started:** a pilot and phase recovery at the receiver; a real
reconciliation, with a measured efficiency in place of the input; and an attack on the
receiver, such as detector saturation. Setting discrete- and continuous-variable protocols
side by side on `/qkd-protocols` and in the navigation, which this list named when it
was written, shipped the same day (the record above).

## Deferred from the 2026-09-25 batch

Found or decided during the 2026-09-25 batch and left for a later change of
its own. Related items live elsewhere in this file and are not repeated:
$`Y_0^L`$ in the asymptotic bound, done on 2026-12-12 (Completed, above); the
arnika bump past PR #51, done on 2026-09-26 (Known gaps, and its follow-ups
below); Protocol Lab
maximum-flow capacity and concurrent demands, under that decision record's
"Still open".

| Item | What is wrong or missing | What closing it involves |
|---|---|---|
| `/bb84` variability mode | The field data of arXiv:2608.18869 varies with time; `/bb84` draws every round from one static channel. | A mode drawing per-round parameters from a distribution. Deferred because the distribution's parameters would be this project's derivation, not the source's. |
| ~~SeQUeNCe v1.3.1~~ **CLOSED 2026-12-16** | The pin was `v1.0.0` (`ffd7c837`, 2026-06-17); v1.3.1 (`6e548943`, 2026-10-17) was 84 commits ahead. | Done: the pin moved to v1.3.1; `tests/test_sequence_v131_pin_and_numpy.py` holds the pin, the licence and `numpy>=2.3.5` against the KME's `numpy==2.5.3` pin; the `sequence` backend's before/after run is CI's `test_sequence_backend_actually_uses_sequence.py` inside the `bb84-kme` image. |
| ~~oqs-provider~~ **CLOSED 2026-11-10** | The pin was `5fd81fb` (2026-05-12), 37 commits past 0.10.0 on `main`, and lacked four fixes -- a heap overflow (#810), a double free (#816), a use-after-free (#829) and missing length checks on hybrid KEM public keys (#814). It is now the 0.12.0 release (`7e9d095`, 2026-10-08), which carries them and the re-activation of HQC (#787). | Done: rebuilt against the pinned liboqs 0.16.0; the Dockerfile's per-group negotiation check passes with `hqc1` added to `TLS_GROUPS`. |
| ~~qkdnetsim v3.1.5~~ **CLOSED 2026-12-16** | The pin was `1cda34c` (2026-05-03), behind v3.1.3 and v3.1.4; v3.1.5 (`51ddeb07`, 2026-11-11) adds the KMS application's PQC key generation fix and the ETSI 004 application's authentication tag defaulting to 32 zeros, and runs on NS-3 v3.48. | Done: the pin moved to v3.1.5 and `NS3_REF` to ns-3.48; CI-only submodule read as source, not built or run (`tests/test_qkdnetsim_v315_source_read.py` holds the pin, the PQC mixing formula and the auth tag default). Building the image is still by hand, since CI does not build it. |
| qfabric v1.0.0.2 | Added as a CI-only submodule on 2026-12-16 for reference, not run: it needs a FABRIC testbed slice, carries no photons or quantum states on the wire (a statistical model), slices are single-site by default, and it is cross-validated against SeQUeNCe and NetSquid ([`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)). | Nothing to close: reference only (`tests/test_qfabric_reference_v1002.py` holds the pin, licence and README claims); cited in [`references.md`](references.md) and [`keyrate.md`](keyrate.md) section 10.12. |
| Strawberry Fields | Archived upstream on 2026-01-16, and still installed in the `bb84-kme` image (editable, from `submodules/strawberryfields`) because the `cvqkd` backend runs its Gaussian simulator. It imports `pkg_resources`, which holds `setuptools<81` in `services/bb84-kme/requirements.txt` and `constraints.txt`. | Replace the dependency in `cvqkd_backend.py`, then drop the submodule and the `setuptools` hold. `tests/test_cvqkd_is_a_cv_protocol.py` must keep passing. A candidate was tried in CI only on 2026-12-13, with the backend and its image untouched: Piquasso 8.1.0 (Apache-2.0, maintained) builds the state `/cv-qkd`'s model describes and has its moments to 1e-12 and its rate to 1e-8 bit (checklist row 4.4l.15). Two things a replacement would have to work around were found there: 8.1.0 draws heterodyne outcomes with twice their covariance (corrected on its main branch, in no release yet), and its general Gaussian channel refuses a loss given as matrices, so the channel has to be its attenuator. |
| Base images | The WireGuard node image (`nodes/alice/Dockerfile`) is still on bookworm: its runtime (`debian:bookworm-slim`), its Rust stage (`rust:1.90-bookworm`) and its arnika stage (`golang:1.27-bookworm`). The strongSwan node's runtime is on trixie, but its arnika stage is `golang:1.27-bookworm` too (`nodes/strongswan/Dockerfile`). `services/qkdnetsim-kme/Dockerfile` is on `ubuntu:22.04`. | Move the bookworm stages to trixie and the Rust stage to a current image, each verified by the `images` CI job. The Go stages must stay on Go 1.27.4 or later (the pin's `go.mod`; arnika uses `runtime/secret`). |
| Frontend and backend frameworks | The frontend is on React 18, Vite 6, TypeScript 5.7 and `@vitejs/plugin-react` 4, while npm's latest are React 19.3.1, Vite 8.3.7, TypeScript 7.0.2 and plugin-react 6.3.0. The Python services pin FastAPI 0.141.1, Starlette 1.7.0, uvicorn 0.32.1 and pydantic 2.10.4, against 0.162.2, 1.10.0, 0.54.0 and 2.14.3 on PyPI (both checked 2026-11-10). A security fix that lands only in a newer major would need the bump first. | One framework at a time, each its own change with the full frontend suite, the layout sweep over all routes and the backend tests, starting with whichever a security advisory reaches first. |

## Follow-ups from adopting arnika #51 (2026-09-26)

The pin moved to `f4cf9ba`, the head of arnika PR #51 as of 2026-09-24, then
open, for release 0.2.0, tagged and deployed on 2026-10-03 (see Known gaps
above and [`phases.md`](phases.md)). #51 merged on 2026-11-20, and on
2026-11-21 the pin moved to `0bb8401` (the first row). It has since moved to
`6210bd8`, arnika's release tag v2.0.0 (2026-12-07), which carries #60, merged
on 2026-12-01 as `cd11bea`, which makes the PRIMARY a fixed role chosen by the
configuration instead of electing it per interval (checked 2026-12-11). What
the adoption left open, with each row's state after a re-pin where it changed:

| Item | What is open | What closing it involves |
|---|---|---|
| ~~Re-pin on merge~~ **DONE 2026-11-21** | arnika#51 merged on 2026-11-20 as `c850db6`, which carries the code of `e37d043`, #51's last head (2026-11-05; only `README.md` differs), and four PRs by the same author that harden the key_id exchange, #54 to #57, merged after it in the same minute. `submodules/arnika` was re-pinned on 2026-11-21 from `f4cf9ba` to `0bb8401` (#57), arnika's `main` after them. Past `f4cf9ba`: `da00e6d` (2026-09-30) removes comments, refactors some non-test code, updates documentation and tests and adds Makefile `lint`/`fmt` targets, behaviour-identical by our reading of its diff; `ce0ad48` changes documentation only; `a2d1734` (2026-10-02) adds a `PqcOnly` mode; `000a72d` (2026-11-05) numbers the QKD intervals by the system clock instead of by each process's own ticker; `e37d043` pins the CI runner; #54 to #57 change the UDP transport and the PQC-HPKE wiring, and #57 also has a PRIMARY skip an interval in which its KMS answers with less than `ARNIKA_PEER_TIMEOUT` left (`main.go:312-317` at `0bb8401`, `main.go:365-373` at `6210bd8`). Unchanged: the environment variables arnika reads, the log messages this repository reads, the KDF, the key-writer port and the layout `services/arnika-vici/build.sh` relies on; the VICI adapter builds, vets and passes its tests against `0bb8401`. Before the merge, `e37d043` ran for 48.3 h on a separate development host, with the counts on [#51](https://github.com/arnika-project/arnika/pull/51#issuecomment-6759071117); `0bb8401` has run on the public host since its deployment on 2026-11-21. | Done. Comparing the new pin's behaviour on the public demo with arm B's is the row on fail-closed paths below. The steps of a later re-pin stay the same: diff the new commit against the current pin, re-run the build guards and CI, update the line citations into arnika -- `git grep -nE 'main\.go(:\| line )[0-9]'` lists the citations in `ARCHITECTURE.md` section 5, `scripts/ppk_race_report.py`, its tests, the entrypoints and these documents -- update the `arnika` row of [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), and when the new commit's `go.mod` asks for a newer Go, move the arnika stage of both node Dockerfiles and the CI job `go` with it (v2.0.0 asks for 1.27.4). |
| Before/after measurement of the IPsec lane's authentication failures | Done. Arm A ran from 2026-09-25T10:55Z to 2026-10-02T10:55Z at `3a8cc13`, arm B from 2026-10-03T07:04:06Z to 2026-10-10T07:04:06Z at `f4cf9ba`, on the same host and configuration with the counting rules fixed before either run; arm B's span after an interval-number mismatch (from 2026-10-08T08:42:21Z) is excluded and reported apart, as those rules require. The reports are in [`measurements/2026-10-ppk-before-after/README.md`](measurements/2026-10-ppk-before-after/README.md), and the numbers were reported upstream first, on [arnika#51](https://github.com/arnika-project/arnika/pull/51#issuecomment-6117990327) (2026-10-12). | Nothing further for this comparison. A re-run belongs after a change to arnika's interval loop (the row on fail-closed paths below), on the same host and configuration; that change came with the `0bb8401` pin of 2026-11-21, and no re-run has been made yet. |
| What `3e02741` does to the rotation race | Measured: the window moved and shrank, as the code reading expected. C3 went from 31 in 10,035 rotations to 0 in 7,241 where alice is PRIMARY, and from 0 in 10,120 to 4 in 7,354 where alice is BACKUP (arm A against arm B's in-step part; [`measurements/2026-10-ppk-before-after/README.md`](measurements/2026-10-ppk-before-after/README.md)). Reading the code, the BACKUP now installs before it ACKs and the PRIMARY after, so the race is left where alice, always the IKE initiator, is BACKUP. | The measurement above has decided it. If failures appear in alice-BACKUP intervals, the candidate mitigations are a generation-scoped `PPK_ID` ([`vici-ppk.md`](vici-ppk.md), "The actual fix") or delaying the initiator's reauthentication; neither is started before the numbers exist. |
| New fail-closed paths and start offsets | Under `QkdAndPqcRequired` arnika installs, from `f4cf9ba` on, a random key when a BACKUP interval ends without a `key_id`, when the PRIMARY gets no ACK, and when no PQC-HPKE key exists yet; `0bb8401` adds one more, a PRIMARY whose KMS answers with less than `ARNIKA_PEER_TIMEOUT` left in the interval (#57; `main.go:365-373` at the pin, `6210bd8`). At `f4cf9ba` the interval counter was per process, so two processes started at different moments disagreed about which interval a `key_id` belongs to: local runs without alignment showed `no key_id from the peer` invalidations on the later-started node, at the end of 13 of its 21 BACKUP intervals over three WireGuard runs and twice in one IPsec run of about 6 minutes (observations, not a measurement). The WireGuard entrypoint starts arnika on a wall-clock interval boundary, which restored the start synchronisation that lane had before; the IPsec entrypoint deliberately does not, so that both arms of the measurement ran the same entrypoint start behaviour, with the start offset measured in each arm ([`BUILD.md` 7.3](BUILD.md#73-starting-arnika-on-the-interval-boundary)). Neither is a mitigation of the rotation race. At `f4cf9ba` the alignment also held only at the start: each ticker re-based after its own processing, so the offset between the two ends wandered by milliseconds per interval (in that IPsec run, from about 255 ms to about 217 ms over 12 intervals). From reading the code, at `f4cf9ba` a BACKUP that lags its PRIMARY by more than the PRIMARY's KMS fetch time can receive the `key_id` before its own boundary and count it in its previous interval, and it then fails closed at the end of the current interval if the next `key_id` is not early too, in practice at its BACKUP-to-PRIMARY transitions; in the IPsec run bob received early `key_id`s in intervals 2 to 8, 10 and 11 and invalidated only at 8 and 11. Measured since, in arm B at `f4cf9ba`: 1,844 such failures in the 7,354 alice-BACKUP intervals of the in-step part, every one on a tick whose `key_id` reached alice before her own boundary, while the offset between the IPsec nodes' boundaries grew from 30 ms to 15 s in five days without a restart; in the same window the WireGuard lane, aligned at its start, logged 1,414 `no key_id from the peer` invalidations on alice ([`measurements/2026-10-ppk-before-after/README.md`](measurements/2026-10-ppk-before-after/README.md)). Why the offset grew is an inference from the code: the fail-closed write ran between the tick and the next ticker reset, so each invalidation lengthened that node's interval. Raised on [arnika#51](https://github.com/arnika-project/arnika/pull/51#issuecomment-6117990327) with the measurement. From `0bb8401` on the boundaries no longer re-base: each process numbers its interval by the Unix time divided by the interval (at the pin, `6210bd8`: `main.go:158-164`, called at the top of the PRIMARY's loop, `main.go:334-338`, and of the BACKUP's watchdog, `main.go:410-414`) and sleeps to that interval's end before the fail-closed check (`main.go:415-419`), so the offset is the two clocks' offset plus scheduling delay, does not grow and does not depend on the start times, and with an interval of whole seconds a `key_id` is early only where the BACKUP's boundary lags by about a second or more. Since #60 the roles are fixed, so the BACKUP has no BACKUP-to-PRIMARY transitions at which an early `key_id` leaves an interval without one. That is read from the code, not measured. | Upstream's to fix, for example with interval boundaries that do not re-base on processing, or a `key_id` that carries its sender's interval: `0bb8401` has the first (`000a72d`), and at `6210bd8` the DATA payload is still the `key_id` alone. Left here: after deployment, run `scripts/ppk_race_report.py` over the public demo's IPsec pair and compare the offset, its trend and the `no key_id from the peer` invalidations with arm B's. At `f4cf9ba`, recreating both nodes of each pair together reset the offset, which was a reset and not a fix; it stays the rule. No tool records these quantities for the WireGuard pair yet, whose lines are counted by hand. |
| ~~Raise the single-restart case on arnika#51~~ The single-restart case at `0bb8401` (2026-11-21) and since #60 (pinned in v2.0.0, 2026-12-11) | At `f4cf9ba` neither lane's start timing helped a node restarted alone: its count started again at 0 while its peer's did not, the two HMAC elections stopped being complementary, and in each interval where both came out BACKUP both ends failed closed. On the WireGuard lane two containers that reached the alignment on either side of a boundary started whole intervals apart, with the same result. That was read from the code, not measured. At `0bb8401` the interval number is the Unix time divided by the interval (`intervalAt`, `main.go:132-138` at `0bb8401`, taken at the top of the loop, `main.go:277-281` at `0bb8401`), so a node restarted alone takes its peer's numbering again, and the two elections stay complementary whenever the two clocks agree, whatever the start times; a straddled start no longer separates the counts either. That too is read from the code, not measured. Since #60 there is no election: arnika PR [#60](https://github.com/arnika-project/arnika/pull/60), merged on 2026-12-01, fixes each node's role by its configuration (`IsPrimary` in `config/config.go`), so no interval number can give the two ends the same role. A restarted node still fails closed until its first PQC-HPKE round has completed, the start-up path of the row above; since #60 the PRIMARY initiates every round, so the WireGuard entrypoint starts a BACKUP at once rather than at the next boundary, which would come after that boundary's round had given up (`nodes/alice/entrypoint.sh`, seen locally on 2026-12-04). | Not tested here: no run restarts one node of a pair on its own. The operating rule stands: the two nodes of a pair are recreated together. |
| ~~The PQC-HPKE read gap~~ **CLOSED upstream by #60, in the pin `6210bd8`, v2.0.0 (2026-12-11)** | Up to `0bb8401` each peer read the latest published PQC-HPKE key when it built its PSK: the PRIMARY before it sent the `key_id` (`main.go:319` at `0bb8401`), the BACKUP after its `dec_keys` request. The two reads were apart by the `key_id` delivery plus a KME round trip, and a round published between them gave the peers different keys until the next rotation. Since #60 the BACKUP names the round it derived its PSK from in its ACK (`transport/server.go:294-300`), and the PRIMARY derives its own from that round (`main.go:401-405` at `6210bd8`), which it still holds if it is its latest or the one before (`KeyForRound` in `repositories/pqchpke/pqchpke.go`); upstream's `docs/pqc-hpke.md` now states that a QKD rekey agrees on the round. Read from the code, not measured. | Nothing here beyond the check the next re-run makes: compare the two nodes' `round agreed a fresh PQC key` lines for any failing interval, so a round the PRIMARY no longer holds is not confused with the race. |
| SP 800-227, the PQC input | The combiner's PQC input is now an HPKE export over MLKEM1024-P384. Whether that counts as derived from an approved KEM is open, and FixedInfo is still absent ([`vici-ppk.md`](vici-ppk.md#appendix-sp-800-227-and-this-projects-key-combiner)). | Revisit when draft-ietf-hpke-pq is published as an RFC or a draft of SP 800-56C Rev. 3 appears. |
| One Rosenpass initiator per pair | Only the node with the lower `wg0` address initiates the Rosenpass exchange; the other answers and never initiates, which is how rosenpass v0.2.3 behaves when a peer has no endpoint, not an interface it documents ([`BUILD.md` 7.2](BUILD.md#72-arnika-and-the-two-wireguard-interfaces)). With both ends initiating, cold starts left the two ends on different `wg1` keys for 120 s. | `tests/test_rosenpass_responder_never_initiates.py` ties the assumption to the pinned rosenpass commit (`512fe42`, v0.2.3) and checks the source lines it rests on. Re-check the behaviour whenever `submodules/rosenpass` moves; that test fails on the new commit until it is updated, so a bump cannot skip the re-check. |
| Upstream's description of this project | The arnika README, at `f4cf9ba` and still at `0bb8401` and `6210bd8`, describes this project's lanes as fusing the key of a McEliece + Kyber512 PQC sidecar, which stopped being true with release 0.2.0. | Offer the maintainers replacement text; the wording of their README is theirs to decide. |

## Status as of 2026-08-21

Closed by 2026-08-21, with the evidence rather than the intention:

- **VICI lane** verified in CI on `main`: both peers negotiate
  `AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_256/KE1_ML_KEM_768/PPK`, hold exactly
  one IKE_SA, and rotate. The residual rotation race (the responder loads its
  PPK after the initiator has sent IKE_AUTH) was **1 failure in 45
  rotations** on the first two-node run; its later, much lower rate is in
  [`vici-ppk.md`](vici-ppk.md). The CI job observes only ~6 rotations in its
  240 s window, so its 20 % ceiling tolerates one failure per run.
- **Dead backend removed.** `e2e_orchestrator.py` and `paper_flow.py` are gone
  along with ~200 lines of unreachable routes; `main.py` 842 -> 684. The paper
  budgets moved to `paper_budgets.py` and are now pinned by a test.
- **rosenpass** 2024 pin -> v0.2.3, which forced `rust:1.83` -> `rust:1.90`
  because a transitive dependency declares edition 2024.
- **README** 490 -> 380 lines; build detail and limitations split out.
- **Formulas** all render on GitHub -- `\boxed{}` and `aligned` are not in its
  MathJax subset and were showing as raw source.
- **Two shell scripts were unrunnable** (CRLF), including the repository's own
  secret scanner. Fixed by normalisation; `.gitattributes` prevents recurrence.
> **On the 12.07 Mbps figure.** It is the closed-form rate the SHIPPED
> configuration implies, not something any run measured. `skr_bps_from_config`
> takes only `cfg`; two demo nodes at 6 and 12126 rounds report it
> bit-identically. It is the right number to compare a backend against -- that
> is the whole point of the comparison below -- but it is a prediction, and
> "an actual 12.07 Mbps" said otherwise. (It now returns the
> finite-key rate, 3.99 Mbps at the shipped configuration, and `/sim/stats` shows
> that as `modelled_skr_bps`; the asymptotic rate is 12.33 Mbps.)

- **`skr_bps` reported a sifting fraction, not a secret-key rate**, in all
  three backends -- 500 Mbps against a closed-form 12.07 Mbps, a factor of 41. All
  now route through the golden-vector-tested GLLP/Lo-Ma model. SimQN also
  flags synthesised rounds, which the default configuration produces.
- **The CV-QKD backend emitted zero keys** (165 rounds, 165 aborts on the live
  demo). Five defects: transmittance applied twice, excess noise passed as a
  thermal photon number, modulation at twice the intended variance,
  `Coherent(r, phi)` used as if Cartesian, and a BB84 QBER threshold gating a
  continuous-variable protocol. The Holevo bound is now the symplectic form.
- **The liboqs "independent cross-check" compared byte counts.** It asserted
  `ss_len` and `ct_len` against the browser's values -- two implementations
  agreeing that ML-KEM-768 ciphertext is 1088 bytes shows only that both read
  the same table in FIPS 203. `/api/interop/mlkem` now has liboqs encapsulate
  to a key the browser generated, and the two must derive the same shared
  secret. `/api/kat`, which accepted a seed and used it only for `len(seed)`,
  no longer describes itself as a known-answer test or reports a PQClean check
  it never performed. Building PQClean was rejected as the remedy: archived
  2026-08-04, its notice redirects to mlkem-native / mldsa-native / slhdsa-c.
- **ML-KEM now has a known-answer test.** Pinned to NIST ACVP
  (`ML-KEM-keyGen-FIPS203` tgId 2 tcId 26, commit `15c0f3de`) in both liboqs
  and `@noble`, plus a cross-derived vector covering all three parameter sets.
  The C2SP/CCTV intermediate vectors were tested and discarded -- they target
  FIPS 203 ipd, not the final standard, and every value mismatches.
- **Two view-layer defects that no test could see.** The `/e2e` failure banner
  recomputed the fatality rule in JSX and mislabelled the two cells where a
  mode never used the failed layer; the `/pqc` panel heading was a hardcoded
  "FIPS 204" over correct FIPS 205 sizes. In both the data was right and only
  the label was wrong, so the suites passed. Both now read the model.
- **GIF playback ran faster than the recording.** Frame delays are timed as
  captured rather than assumed from the nominal interval.
- **`/bb84`'s photon table is now the run** on the GPU tiers: the round is
  replayed from its own seed instead of resampled with `Math.random()`.
- **The QBER threshold line reads `qber_threshold_abort`** rather than a
  literal `0.11`, and the key-pool model is one shared function instead of
  three verbatim copies.
- **`/bb84`'s offline defaults had drifted from `qkd_params.yaml`** -- 25 km
  against a configured 10 km, and 1e7 against 1e9 pulses per second. A test now
  compares the two files.
- **The paper-budget match check could not fail.** It compared the sum of the
  phase table against a constant defined as that same sum; the paper totals are
  now transcribed independently.

## Implementation gaps still open

Re-verified 2026-09-25 against the code.

- **ETSI GS QKD 014 runs without TLS.** The KMEs serve plain HTTP and arnika
  connects without a client certificate, while ETSI 014 specifies mutually
  authenticated TLS between SAE and KME. arnika at the pin already reads
  `CERTIFICATE`, `PRIVATE_KEY` and `CA_CERTIFICATE` (`config/config.go:192-194`,
  used at `wire_qkd_kms.go:15`, at `6210bd8`, which also refuses a partial set
  of the three); this repository's compose files and entrypoints set none
  of them, the KME configures no TLS, and nothing consumes `pki/`. The KMEs
  run uvicorn 0.32.1, which can require a client certificate
  (`--ssl-cert-reqs`) but does not hand it to the application, so confirming
  the calling SAE's ID from its certificate, as section 5.1 of ETSI GS QKD 014
  V1.1.1 requires, needs a TLS-terminating proxy in front of each KME or
  another server. Required before any hardware-in-the-loop run against a
  real KMS; see
  [`LIMITATIONS.md`](LIMITATIONS.md).
- **The IPsec lane's CI-only authentication failures.** Open. The full account,
  with each observation and what it rules out, is kept in one place:
  [`vici-ppk.md`](vici-ppk.md#2026-08-27-the-ci-failures-are-a-different-fault-from-the-race-above).
  It is a different fault from the rotation race in
  [`vici-ppk.md`](vici-ppk.md#known-limitation-the-rotation-race), and was not
  seen outside CI until 2026-11-10 (the last point below). State on
  2026-09-25:
  * The two causes found on 2026-08-28 are both fixed. Ours: `KeyPool.run`
    gated production on buffered peer replicas it could never dispense, so a
    KME could read FULL while answering `enc_keys` with 503; it now gates on
    `dispensable()`. Upstream: given that 503, `kmsRequest` read a closed
    response body after its retry loop
    ([arnika#43](https://github.com/arnika-project/arnika/issues/43)). That was
    fixed by #44 and #49, both merged 2026-09-02 (#44 as `40f96ec`), and
    `3a8cc13`, `f4cf9ba`, `0bb8401` and the current `6210bd8` all contain them. Both
    node Dockerfiles assert it (the KMS sentinel, `ErrUnavailable` in package
    `kms` since #51), so a bump to a revision without the fix fails the build.
  * The failing run of 2026-09-25 carries neither signature: no retrieval
    failure, and both sides fed HKDF the same QKD half. The PQC half written by
    the Rosenpass sidecar was the input not yet ruled out for that run; the
    2026-08-23 finding that both nodes held byte-identical PQC halves held for
    that run only. Since release 0.2.0 there is no such file on this lane: the PQC
    half is arnika's own PQC-HPKE key, and the corresponding suspect is the
    read gap described in [`vici-ppk.md`](vici-ppk.md#2026-09-26-arnika-51-head-what-changes-for-the-rotation-race).
  * How often runs fail has not been measured on either of the last two pins,
    so no rate is stated here; the per-run figures of 2026-08-29 predate both.
    The 20 % ceiling in `.github/workflows/ci.yml` is unchanged.
  * 2026-11-10: one start-up cause, found and fixed. With no IKE_SA yet, the
    VICI writer initiated inside `SetPSK` and waited for IKE_AUTH. In a BACKUP
    interval bob installs his key only on the ACK that `SetPSK`'s return
    releases, so every such initiation failed until alice's first PRIMARY
    interval. Three CI runs of #140 that day began with alice as BACKUP for
    three intervals and failed the ceiling with 3 failures in 12 writes, and a
    development host showed the same, so this cause was not CI-only. Since #142
    the writer initiates after `SetPSK` returns. Failures after the first SA
    are not explained by it.

  Withdrawn readings, kept so they are not re-derived: that the failure count
  was "bimodal, 4 or 0, never 1 to 3" (the series once the dump was made
  unconditional was 0, 0, 1, 4, 8, 4 -- checklist row 2.13), and that the
  condition was "specific to the CI environment, not to the code path" (the
  2026-08-28 trigger was in this project's own `KeyPool`).
- **IKE_AUTH rests on a secret derived from `ARNIKA_PSK`** (added 2026-11-10).
  Both IPsec nodes authenticate with `auth = psk`
  (`nodes/strongswan/swanctl.conf.tmpl`), and the entrypoint derives that PSK
  from `ARNIKA_PSK` by HKDF-SHA256 (`derive_bootstrap_secret`), the secret
  both arnika peers of a pair already share. So the classical half of the IKE
  authentication is one shared secret per pair, and anyone holding
  `ARNIKA_PSK` can derive it; the PPK, required on both ends, still has to
  match. Closing it means per-node keys and certificates (`auth = pubkey`)
  under a CA of this deployment's own, so the IKE identity stops depending on
  the arnika secret.
- **The KMEs' key API was reachable from webui-backend** (added 2026-11-10,
  closed on the public host the same day). The KMEs serve the ETSI GS QKD 014
  key API, `/internal/sync` and the simulator's control routes without
  authentication. On the public host the cloud overlay first took them, and
  `pqc-validator`, off `mgmt-net`, where Caddy, the frontend and the other sites
  a `caddy.d/` drop-in proxies to sit; it now also takes `webui-backend` off
  `qkd-net`. The backend reads KME status through `kme-relay`
  (`deploy/kme-relay.Caddyfile`), which passes only the GET routes the backend
  reads and answers anything else, key routes and writes included, with 403;
  it reaches `pqc-validator` on the internal `backend-net`
  (`tests/test_the_004_binding_is_not_public.py`). Still open: the local
  compose files keep `webui-backend` on `qkd-net`, and the nodes reach the key
  API over plain HTTP; mutually authenticated TLS is the item "ETSI GS QKD 014
  runs without TLS" above.
- **The VICI writer does not confirm the new IKE SA** (added 2026-11-10, since
  `services/arnika-vici/repositories/swanvici/vici.go` says this file tracks
  it). `SetPSK` queues the reauthentication and returns; nothing waits for the
  new IKE SA before the next rotation, and a reauthentication that fails is
  seen only in the logs. Closing it means subscribing to the `ike-updown`
  event stream and treating a missing `up` within a bound as a failed
  rotation. Since #142, `VICI_REAUTH_RETRY_AFTER` (off by default) polls
  `list-sas` after each rotation and reauthenticates once if no newer SA came
  up; the event stream is still open.

## Implementation gaps closed

Kept with their dates so the roadmap does not argue for work that exists.

- **`PQC_PROVIDER` selects the TLS lane** (closed 2026-12-12). It had been
  withdrawn from the documentation on 2026-08-21 rather than faked, because
  neither TLS lane was in any compose file. `docker-compose.tls.yml` (profile
  `tls`) now runs one container, `pqc-tls`, at `pqc-tls:4433` on an internal
  network of its own: `PQC_PROVIDER=oqs` makes it the oqs-provider image,
  `native` the OpenSSL 3.5 one, and any other value, or none, stops compose
  before it creates anything. CI's `tls-demo` job runs both behind the switch
  and tells them apart over a handshake from the native image's `s_client`
  (checklist row 4.4g.33). It supports less than the withdrawn claim said: TLS
  carries the group's identifier, so the client does not change when the
  implementation behind it does (RFC 7696 section 2.1), and the oqs lane adds
  groups through OpenSSL's provider mechanism, which is section 1's modular
  implementation; over X25519MLKEM768 both lanes use OpenSSL's default
  provider, and no WebUI page targets either lane.
- ~~**Multi-hop cannot relay.**~~ **Done.** Every layer now carries a
  QKD-derived key, and each fix was smaller than the entry that preceded it
  claimed:

  | layer | what was actually wrong |
  |---|---|
  | Rosenpass | `exchange` was always variadic; only our sidecar was single-peer |
  | WireGuard | one more `wg set peer` was needed |
  | arnika lookup | upstream returned "not found" on the first NON-match, so it worked only with exactly one peer |
  | arnika instances | it manages one `WIREGUARD_PEER_PUBLIC_KEY`, so a node facing two neighbours needs two instances |

  Measured with `charlie` up: alice runs both instances (bob on :9999, charlie
  on :9998), **2 of 2 peers carry a preshared key**, 7 PSK installs and 0
  lookup errors, HKDF over QKD+PQC on both legs, and the KME issues keys for
  the `BOB` and `CHARLIE` SAE paths. Ping is 0 % loss over both.

  Two traps worth keeping, because both produced a confident wrong reading:

  * **Ping is not the check.** After the WireGuard fix it was 0 % loss in all
    directions while alice had installed no PSK at all -- WireGuard runs
    perfectly well unprotected. Count PSK installs. Checklist rows 2.11 and 3.5.
    Since version 0.2.0 both halves of this changed: every `wg0` and `wg1`
    peer starts with a random placeholder PSK, so a `preshared key` line no
    longer shows that a daemon wrote it, and an unkeyed tunnel no longer
    passes traffic. The evidence is arnika's install lines together with a
    recent handshake and a ping that answers over the interface.
  * **`docker compose up` does not rebuild.** One attempt at "the second
    instance never started" was the old entrypoint still in the image; the
    running container had no trace of the variable it was supposed to read.

  Also corrected here: charlie's `KMS_URL` named `CHARLIE`. ETSI 014 names the
  **peer**, never yourself -- the same inversion previously found in
  `ARCHITECTURE.md`'s trace.

- **Exports no longer round-trip through the backend** (closed 2026-08-29).
  `saveToBackendAndDownload` used to POST every JSON/PNG/CSV/GIF/WebM to
  `/api/exports/save` and then download it from the URL that returned. The file
  is now delivered from memory FIRST and offered to the catalogue afterwards,
  which removes the visitor's wait on a round trip for bytes their browser
  already held -- base64 inflates a high-DPI PNG or a 10 s WebM by a third --
  and takes every export off the server, which is what the standing
  browser-computes rule is about. It also deletes a failure mode instead of
  reporting one: by the time the POST can fail the file is on disk, so the
  toolbar notice now says the saved-exports list missed a copy rather than that
  the download degraded. Since 2026-09-25 the copy is sent only when the
  visitor ticks "copy to shared gallery" (off by default). **Still true:** a
  static-only deployment cannot populate the saved-exports gallery, because
  that gallery is the backend. See
  [`deployment-economics.md`](deployment-economics.md).

- **`/verify` is no longer server-only** (closed 2026-08-29). It still calls
  `/api/pqc/agility`, `/api/verify/keyrate` and `/api/verify/paper-budgets`,
  and without a backend it degrades, but the agility matrix can now also be
  run in the browser and compared -- see the cross-check button on that page.
  The panel labels which half of the comparison is strong (both
  implementations ran a real round-trip) and which is weak (byte lengths,
  where both are reading the same FIPS table).

- ~~**Export toolbars are on 5 of 13 pages.**~~ **Done.** Sixteen of
  eighteen pages carry one (`/dnssec` since 2026-12-04, `/pgp` since 2026-12-03, `/ca`, `/tls` and `/pki` since 2026-11-29, `/qkd-protocols` since 2026-11-05; since 2026-09-25
  including `/vpn`, which exports
  the per-node PPK, ESP-counter and SPI-pairing evidence for checklist rows 2.3
  and 2.11, `/topology`, and `/keyflow`, which exports its Sankey as PNG and
  its edge list as JSON); the one without, `/hil`, is display-only. `/bb84`
  exports its QBER history, key-pool history and photon frames (`BB84.tsx`).
- ~~**`/e2e` has no failure-injection control.**~~ **Done.** `/e2e` injects on
  `qkd`, `pqc` and `data` with a `clear`, and decides fatality from the mode
  rather than the layer -- see `e2eSim.injectFailure` and `e2eFailure.test.ts`.
- **DONE 2026-08-28 — the finite-key analysis is now Lim et al. PRA 89, 022307
  (2014), arXiv:1311.7129.** This entry previously recorded that a paper was
  cited for a formula it does not contain. Checking the formula against the
  paper found three further faults, so it was replaced outright rather than
  re-cited; what was wrong with it is set out once, in
  [`keyrate.md`](keyrate.md) section 5, "What this replaced, and why".
  Implemented from the paper and cross-checked to 8 significant figures against
  an independent transcription. The zero-crossing moved from 93.3 km to 98.49 km
  at $`N = 10^9`$, and the curve now saturates against the asymptotic wall
  rather than gaining ~25 km per decade of $`N`$ without limit — the old shape
  would have claimed key past 500 km at $`N = 10^{30}`$.
  `tools/precompute_keyrate_table_fallback.py` held a SECOND copy of the same
  wrong formula and wrote it into `config/qkd_keyrate_table.json` as shipped
  data; it now delegates to `_skr.py`, and the table has been regenerated.
- **Operator-private working files are inside `/private/`** (closed
  2026-09-25). The tracked `.gitignore` rule for that directory travels to
  every clone, unlike a per-clone `.git/info/exclude`, and the files now sit
  under it. The move is a local action no test can observe;
  `tests/test_private_files_have_a_safe_harbour.py` guards the rest: the
  directory stays ignored by the tracked rule, and neither `.gitignore` nor
  any other tracked file names a private file.

## Status as of 2026-08-22 — external claims

The two pages that had never been systematically fact-checked, `/hil` and
`/console`, were both checked. All thirteen routes of the time had then had
their computed numbers or their factual claims verified against a source
outside the codebase (`/protocol-lab`, route 14, was added on 2026-09-25).

Everything found in that review was one class, and a different class from the
earlier reviews: not *a plausible number nobody executed* but **a plausible
reference nobody followed**. Nothing in a build can contradict a citation or a
product name, so these survive every green CI run.

- ~~**`/hil` listed hardware that does not exist.**~~ **Fixed.** Under the
  heading "Reported interoperable devices": "Toshiba MUSE Q-KMS" and
  "Thinkquantum TQ-KME" are not real products (they are Toshiba **Q-KMS** and
  ThinkQuantum **QUKY**), ThinkQuantum documents ETSI 014 + **004** rather than
  020, Toshiba's ETSI 014 API is the default rather than a "compatibility
  mode", and ID Quantique exposes the ETSI interface from **Clarion KX** rather
  than natively. The heading also asserted interoperability nobody had tested.
  Now checklist row 7.12; the vendor list itself is kept in
  [`LIMITATIONS.md`](LIMITATIONS.md).
- ~~**Every citation of the reference paper pointed nowhere.**~~ **Fixed.**
  Thirteen files said "§IV-B Table III"; the paper has no Roman-numeral
  sections and one table. See row 7.13 — the guard now derives Table 1 from the
  redistributed PDF instead of trusting the transcription.
- ~~**`/console` never exported the container it displayed.**~~ **Fixed.** All
  four selections were wrong, and two returned HTTP 200 with a comment in place
  of a log. Rows 4.5.15 and 4.5.16.
