# PQC-QKD Hybrid Security Layer — Research PoC

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![Status](https://img.shields.io/badge/Status-Research%20PoC-orange.svg)](docs/LIMITATIONS.md)

> Research PoC that fuses Quantum Key Distribution (QKD) and Post-Quantum
> Cryptography (PQC) into a single **HKDF-SHA3-256**-derived key and rotates
> it into two VPN lanes on a configurable interval (30 s for demos; the paper
> uses 120 s). A pluggable BB84 physical simulator -- seven selectable
> backends, QuTiP among them -- is wrapped behind the ETSI GS QKD 014 REST API
> and wired into [arnika](https://github.com/arnika-project/arnika) (Go; the
> IPsec lane's build adds one key writer to it), which agrees the PQC half with its peer over HPKE and
> installs the fused key. The WireGuard lane follows the reference paper's
> layering: a QKD-keyed hop tunnel, a
> [Rosenpass](https://github.com/rosenpass/rosenpass) (Rust) exchange carried
> through it, and an end-to-end data tunnel keyed by Rosenpass.
>
> Version 0.3.0, released on 2026-12-05 (tag `v0.3.0`); see
> [Releases and citation](#releases-and-citation).

Reference papers:
- [PQC-Enhanced QKD Networks: A Layered Approach](https://arxiv.org/abs/2604.05599)
  (Spooren et al., CC BY 4.0 — included under [`references/`](references/))
- [QuLore: An Adaptive Security Framework to Extend Quantum-Safe Communications to Real-World Networks](https://arxiv.org/abs/2511.22416)
  (Sanz et al., CC BY-NC-ND — cited only, not redistributed)

## Documentation

| Document | What it answers |
|---|---|
| [`docs/threat-model.md`](docs/threat-model.md) | What this defends against and why hybrid: harvest-now-decrypt-later, Mosca's inequality, the CRQC estimates, and the CNSA 2.0 gap this repository does not close |
| [`docs/keyrate.md`](docs/keyrate.md) | The decoy-state BB84 key-rate model, derived, with the golden vector CI asserts against; the MDI-QKD and BBM92 rates behind `/qkd-protocols`; and the GG02 rate beside classical channels, with their Raman noise, and the parameter estimation and finite-size rate of the run, behind `/cv-qkd` |
| [`docs/vici-ppk.md`](docs/vici-ppk.md) | How the QKD key reaches strongSwan (RFC 8784 PPK + RFC 9370 hybrid key exchange), and why a plain IKEv2 PSK would not work |
| [`docs/etsi004-binding.md`](docs/etsi004-binding.md) | The ETSI GS QKD 004 V2.1.1 endpoint and this project's HTTP binding for it |
| [`docs/webui-pages.md`](docs/webui-pages.md) | The eighteen WebUI routes: what each computes in the browser and what it needs the backend for |
| [`docs/figures.md`](docs/figures.md) | Every drawing of the pages: the published figure or the standard it is drawn after, or that it is this project's own |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | The detailed design and the annotated repository layout |
| [`docs/BUILD.md`](docs/BUILD.md) | Toolchains, per-service builds, configuration variables, the dev environment |
| [`deploy/README.md`](deploy/README.md), [`docs/deployment-economics.md`](docs/deployment-economics.md) | The stack behind a reverse proxy on your own machine, and which pages need a backend |
| [`docs/benchmarks.md`](docs/benchmarks.md) | The benchmark scripts, and what has (not yet) been measured |
| [`docs/paper_mapping.md`](docs/paper_mapping.md) | The paper's claims, one by one, against this implementation |
| [`docs/IMAGE1_VPN_SCOPE.md`](docs/IMAGE1_VPN_SCOPE.md), [`docs/IMAGE2_MULTIHOP.md`](docs/IMAGE2_MULTIHOP.md) | The two reference-architecture figures mapped to code: the single tunnel, and the trusted-node multi-hop chain |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md), [`docs/roadmap.md`](docs/roadmap.md), [`docs/decisions.md`](docs/decisions.md) | What is simulated rather than measured; what is open, awaited or closed; and what was decided, with the reasons |
| [`docs/phases.md`](docs/phases.md), [`CHANGELOG.md`](CHANGELOG.md) | The phase-by-phase implementation record, and the release history it is summarised into |
| [`docs/references.md`](docs/references.md) | Every paper, standard and dependency, with identifiers and licences |
| [`docs/pqcmm-evidence-map.md`](docs/pqcmm-evidence-map.md) | Which checks are the kind of evidence five questions of the PKI Consortium's PQC Maturity Model 1.1.0 name; not an assessment, no level |
| [`docs/breaking-our-own-lab.md`](docs/breaking-our-own-lab.md) | What breaking the lab's own PKI, OpenPGP and DNSSEC output, and running public test suites through it, found: each number from a row of the checklist |
| [`docs/cards/`](docs/cards/README.md) | Verification cards: one implementation each, the CI jobs and checklist rows that check it, its known differences with their upstream reports, and the date checked (CC BY 4.0) |
| [`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md), [`NOTICE`](NOTICE) | Submodules and packages: licences, pins, and what a redistributor must know |
| [`VERIFICATION_CHECKLIST.md`](VERIFICATION_CHECKLIST.md) | What must be checked before a release, and how |
| [`docs/faq.md`](docs/faq.md) | Short answers to the questions people ask, each pointing to the document that has the full answer |

---

## 1. Introduction

The question behind this testbed is how quantum-derived key material can be
delivered into a running IPsec or WireGuard tunnel. It began as a reproduction of
the layered model from *"PQC-Enhanced QKD Networks: A Layered Approach"* (Spooren
et al.) in a **research environment that has no physical QKD hardware**, and that
model is still what its running stack builds. It now has three parts:

| Part | What it is | What it is checked against |
|---|---|---|
| Two VPN lanes | arnika, Rosenpass, WireGuard and strongSwan in containers, keyed from a simulated QKD link | CI brings each lane up and checks its keys |
| QKD models | BB84, CV-QKD, MDI-QKD, fibre shared with data, relays and networks: `/bb84`, `/physics`, `/qkd-protocols`, `/cv-qkd`, `/protocol-lab` | Values printed in papers, and other open-source code, in CI |
| Browser labs | Certificates, handshakes, messages and zones with ML-DSA and ML-KEM, made in the browser: `/pki`, `/ca`, `/tls`, `/pgp`, `/dnssec`. `/interop` lists the comparisons | The standards' own examples and test vectors, and other implementations, in CI |

The labs are here because neither VPN lane authenticates with post-quantum
signatures: they show what that would take. No key made in a lab reaches a lane.

The layers of the paper's model, as the WireGuard lane builds them:

| Layer | Role | Implementation |
|---|---|---|
| End-to-End (PQC) | Post-quantum key exchange between alice and bob, carried inside the hop tunnel; its key protects the end-to-end data tunnel `wg1` | Rosenpass v0.2.3 (Classic McEliece 460896 + Kyber512), which writes `wg1`'s WireGuard preshared key through its own WireGuard output |
| Transport | Fetches the QKD key over ETSI 014, agrees a PQC-HPKE key with its peer, fuses the two with HKDF-SHA3-256 and injects the result | **arnika (Go), pinned to `6210bd8`, the release tag v2.0.0 (2026-12-07), which carries PR #60, built as it is for the WireGuard lane; the IPsec lane's build adds this project's strongSwan VICI key writer** |
| Hop (WireGuard) | Real encryption with ChaCha20-Poly1305 + Noise + PSK, keyed by arnika | WireGuard `wg0` (kernel module, or `wireguard-go` without one) |

**PQC-HPKE** is arnika's own key agreement: HPKE in Base mode (RFC 9180) with
the KEM MLKEM1024-P384, the KDF HKDF-SHA384 and an export-only AEAD, run over
the UDP socket the two arnika peers already share, one round per interval. The
KEM is itself a hybrid of ML-KEM-1024 and P-384 ECDH, and its codepoint
(0x0051) comes from draft-ietf-hpke-pq, which is **not yet an RFC**. The arnika
pin (`6210bd8`) is the release tag v2.0.0 (2026-12-07), arnika's first release
since v1.0.1. It carries PR #60, merged on 2026-12-01, which makes each node's
role fixed by its configuration (the node given `SERVER_ADDRESS` is the
PRIMARY, the node given `LISTEN_ADDRESS` the BACKUP) instead of elected per
interval; after #60 the release raises the Go toolchain to 1.27.4 and adds an
optional FIPS 140-3 build, and its key_id exchange and log messages are #60's.
Before #60, PR #51, which adds PQC-HPKE, was merged on 2026-11-20 as `c850db6`,
and four pull requests that harden arnika's key_id exchange (#54 to #57) were
merged after it in the same minute; the pin before this one was `0bb8401`, the
last of them, and before that `f4cf9ba`, #51's head from 2026-09-24 to 2026-09-30, at which
the before/after measurement reported on #51 on 2026-10-12 was made. Past
`f4cf9ba`, `a2d1734` adds a `PqcOnly` mode and `000a72d` numbers the QKD
intervals by the system clock instead of by each process's own ticker, so two
nodes whose clocks agree also agree on the interval number, whatever their
start times. That is read from the code. The pin has run on the public demo:
in the 168 hours from 2026-12-11 02:35 UTC the IPsec pair made 20,135 rotations
of its pre-shared key, with no interval mismatch between the two ends and one
authentication failure, at start-up. Both ends are on one host, so the run says
nothing about two clocks that differ. See
[`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md#arnika).

The QKD layer is supplied by a **pluggable BB84 physical simulator** wrapped
behind the ETSI GS QKD 014 REST API. It has seven backends: QuTiP, SimQN,
SeQUeNCe, CV-QKD and TNO, and two that need the `crossvalidate` overlay,
composite and a QKDNetSim proxy. The BB84 key-rate model is derived in
[`docs/keyrate.md`](docs/keyrate.md); the CV-QKD and TNO backends bring their own. Eve's intercept-resend attack can be
toggled from the WebUI, and the resulting QBER jump is visible in real time.
The toggle reconfigures the in-browser simulation engine only -- it does not
reach a KME or arnika, so it does not exercise arnika's fall-back path.

## 2. Architecture

The whole path of a key, from the simulated QKD link to the two VPN lanes. There is
no quantum hardware anywhere in it.

```mermaid
flowchart TB
  ui["<b>WebUI</b>, 18 routes<br/>several computed in the browser"]
  subgraph status["Read-only status"]
    direction LR
    api["<b>webui-backend</b><br/>FastAPI: /api/stack, /api/stats, /api/verify/*"] --> ss["<b>stack-status</b><br/>only holder of the Docker socket, GET only"]
  end
  subgraph kmes["Simulated QKD link: no fibre, photons or detectors"]
    direction LR
    ka["<b>bb84-kme-a</b><br/>BB84 simulator + ETSI GS QKD 014"] <-- "/internal/sync" --> kb["<b>bb84-kme-b</b><br/>BB84 simulator + ETSI GS QKD 014"]
  end
  subgraph wg["WireGuard lane"]
    direction LR
    a1["<b>alice</b><br/>arnika + Rosenpass"] <-- "wg0 hop tunnel: PSK = HKDF-SHA3-256(QKD || PQC-HPKE)<br/>wg1 inside wg0: PSK from Rosenpass" --> b1["<b>bob</b><br/>arnika + Rosenpass"]
  end
  subgraph ipsec["IPsec lane (ipsec compose profile)"]
    direction LR
    a2["<b>alice-ipsec</b><br/>arnika + strongSwan 6.2.0"] <-- "IKEv2: ECP-256 + ML-KEM-768 (RFC 9370)<br/>PPK (RFC 8784) = HKDF-SHA3-256(QKD || PQC-HPKE), over VICI" --> b2["<b>bob-ipsec</b><br/>arnika + strongSwan 6.2.0"]
  end
  ui -- "REST" --> status
  status --> kmes
  kmes -- "ETSI GS QKD 014 over HTTP, each node to its own KME (mTLS not implemented)" --> wg
  wg ~~~ ipsec
  kmes --> ipsec
  status -. "status and bounded logs" .-> wg
  status -. "status and bounded logs" .-> ipsec
```

One rotation on either lane. The PRIMARY is fixed by configuration: the node
given `SERVER_ADDRESS`, which is alice on both lanes. In the
`QkdAndPqcRequired` mode this stack runs, a missing ACK, `key_ID` or PQC key
installs a random key, so a failed rotation invalidates the tunnel rather than
extending the previous key.

```mermaid
sequenceDiagram
  participant KA as KME, PRIMARY's side
  participant P as arnika, PRIMARY (given SERVER_ADDRESS)
  participant B as arnika, BACKUP (given LISTEN_ADDRESS)
  participant KB as KME, BACKUP's side
  participant T as Tunnel, both ends
  Note over P,B: Roles fixed by configuration, not elected
  P->>KA: enc_keys (ETSI GS QKD 014)
  KA-->>P: key and key_ID
  Note over P: checks a PSK can be built, before sending
  P->>B: key_ID, on the authenticated UDP channel
  B->>KB: dec_keys(key_ID)
  KB-->>B: the same key
  Note over B: HKDF-SHA3-256(QKD key || latest PQC-HPKE key)
  B->>T: install: WireGuard PSK, or PPK over VICI
  B-->>P: ACK, naming the PQC-HPKE round B used
  Note over P: HKDF-SHA3-256(QKD key || that round's PQC-HPKE key)
  P->>T: install, only after the ACK
  Note over T: IPsec lane: alice re-authenticates with the new PPK
```

Each WireGuard node runs two interfaces. `wg0` is the hop tunnel between the
two nodes, keyed by arnika. `wg1` is the end-to-end data tunnel: its peer
endpoint is the other node's `wg0` address, so its packets travel inside `wg0`,
and its preshared key is written by Rosenpass, whose own exchange also runs
between the two `wg0` addresses (UDP 9997): the node with the lower `wg0`
address initiates it, and the other only answers. Every peer of both
interfaces starts with a random placeholder PSK, so neither tunnel completes a
handshake until its keying daemon has installed the same key on both ends.
Section 4.2 of the reference paper describes the same layering, with one
difference: the paper's hop key is the QKD key alone, while arnika here also
mixes in the PQC-HPKE half.

A second lane, strongSwan IKEv2 with ML-KEM-768 as an additional key exchange
(RFC 9370) and an RFC 8784 PPK, runs under the `ipsec` compose profile. Its PPK is arnika's
HKDF-SHA3-256(QKD ‖ PQC-HPKE) output, produced by a second pair of arnika
instances that use the same KMEs and agree their own PQC-HPKE keys; Rosenpass
plays no part in that lane. See
[`ARCHITECTURE.md` section 4](ARCHITECTURE.md#4-the-ipsec-lane).

### The WebUI

Each route says on the page what is live, what is simulated and what is a model.
Captured on 2026-12-26 at 1280 x 800, with the running stack behind it.

| `/protocol-lab`: relay and re-routing, simulated over six published networks | `/qkd-protocols`: one idealised round of BB84, BBM92 or MDI-QKD at a time |
|---|---|
| ![Protocol Lab, during a run on the SECOQC network](docs/images/webui/protocol-lab.png) | ![QKD Protocols, with one MDI-QKD round](docs/images/webui/qkd-protocols.png) |

<details>
<summary>More routes, and the tabs of `/`</summary>

| | |
|---|---|
| `/`: architecture and live container status | `/qkd-protocols`: asymptotic key-rate curves ([`docs/keyrate.md`](docs/keyrate.md) section 9) |
| ![Overview](docs/images/webui/overview.png) | ![Key rate against fibre length](docs/images/webui/qkd-protocols-rates.png) |
| `/e2e`: the four-step exchange, simulated in the browser; its HKDF-SHA3-256 and ChaCha20-Poly1305 are real | `/paper-flow`: the reference paper's multi-hop exchange and its packet budgets |
| ![Quantum-Secure E2E](docs/images/webui/e2e.png) | ![Paper Data Exchange](docs/images/webui/paper-flow.png) |
| `/bb84`: pulse-by-pulse Monte Carlo in the browser | `/?tab=keys`: where each key's bits go |
| ![BB84 Live](docs/images/webui/bb84.png) | ![Key flow](docs/images/webui/keyflow.png) |
| `/?tab=topology`: a drawing of the stack's nodes and links | `/?tab=rounds`: the duration and QBER of the KMEs' simulated BB84 rounds |
| ![Topology](docs/images/webui/topology.png) | ![KME rounds](docs/images/webui/benchmarks.png) |
| `/?tab=logs`: bounded container logs | `/physics`: the parameters and a client-side key rate |
| ![Logs](docs/images/webui/console.png) | ![Physics Params](docs/images/webui/physics.png) |
| `/pqc`: FIPS 203, 204 and 205 round trips in the browser | `/verify`: the crypto-agility matrix and the cross-checks |
| ![PQC Validator](docs/images/webui/pqc.png) | ![Verification](docs/images/webui/verify.png) |
| `/vpn`: both VPN lanes, live | `/hil`: what attaching a real device would take |
| ![VPN Protocols](docs/images/webui/vpn.png) | ![Hardware-In-Loop](docs/images/webui/hil.png) |

</details>

## 3. Quickstart

```bash
git clone --recurse-submodules https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork.git
cd pqc-qkd-HybridNetwork
make init      # writes .env, with a random ARNIKA_PSK, and fetches submodules
make build     # about 3-5 min the first time: arnika (Go), Rosenpass (Rust), Python
make up        # the stack with the WireGuard lane, detached
make smoke     # ETSI 014 contract, a ping over wg0, PSK rotation in arnika's logs
```

`make up-ipsec` starts the strongSwan lane beside it.

The repository has 40 submodules. Adding `--shallow-submodules` to the clone fetches each
one at its pinned commit only: on 2026-12-13 a fresh clone that way took 51 s and 2.2 GB, with
every submodule at the commit this repository pins.

Then open <http://localhost:5173>. Configuration variables are listed in
[`docs/BUILD.md` section 7](docs/BUILD.md#7-configuration); numeric BB84
parameters live in `config/qkd_params.yaml`, not in the environment.

## 4. Verification

`make test` runs the host test suite through the project venv, and `make
smoke` the live end-to-end subset. The release gates -- CI-checked and manual,
including the browser pass over every page -- are in
[`VERIFICATION_CHECKLIST.md`](VERIFICATION_CHECKLIST.md).

The order a change goes through:

```mermaid
flowchart LR
  a["Local build<br/>tests and type check"] --> b["Local browser<br/>the changed routes"] --> c["PR and CI<br/>unit tests, build, images,<br/>two live KMEs and the IPsec lane,<br/>interop checks with other implementations"] --> d["The stack behind the proxy<br/>headers and switches"] --> e["Its pages<br/>checklist rows, every route"]
```

## 5. Paper mapping

| Paper claim | Status |
|---|---|
| KMS-free layered overlay | Implemented |
| ETSI GS QKD 014 client/server contract | Implemented; contract tested in CI against two live KMEs |
| arnika as key injector | Implemented; the pin is `6210bd8`, the release tag v2.0.0 (2026-12-07), which carries PR #60; the IPsec lane's build adds this project's strongSwan VICI key writer |
| Rosenpass PQC layer | Implemented with the real binary, as the paper layers it: the exchange runs through the `wg0` hop tunnel and its key becomes the preshared key of the `wg1` data tunnel |
| Multi-hop trusted-node chain | Implemented under the `multihop` profile, both layers per leg; unlike the paper, the relay also terminates each leg's `wg1`. Checklist row 3.5 checks every leg; last run by hand on 2026-12-27 |
| The paper's evaluation (its tests 1 to 5) | Not measured here. The benchmark scripts exist and no results are committed; see [`docs/benchmarks.md`](docs/benchmarks.md) |
| Adaptive security levels (QuLore L1-L4) | Not implemented; see [`docs/roadmap.md`](docs/roadmap.md) |

Claim by claim, with the evidence for each: [`docs/paper_mapping.md`](docs/paper_mapping.md).

## 6. License

Apache-2.0 for this repository's own code: the full text is in
[`LICENSE`](LICENSE), and [`NOTICE`](NOTICE) lists the submodules and their
terms, including the copyleft ones a redistributor must know about. The
verification cards in [`docs/cards/`](docs/cards/README.md) are CC BY 4.0. This
software redistributes cryptographic implementations; check your
jurisdiction's export-control rules (for example US ECCN 5D002) before a
public deployment.

## Contributing

PRs are welcome. Please open an issue to discuss larger changes before
submitting. Every change must pass `make smoke && make test`.

## Releases and citation

Releases are git tags (`v0.1.0`, `v0.2.0`, ...) numbered by
[Semantic Versioning](https://semver.org/spec/v2.0.0.html); while the major
version is 0, any release may change configuration or interfaces.
[`CHANGELOG.md`](CHANGELOG.md) says what each one changed.
[`CITATION.cff`](CITATION.cff) carries the citation metadata, which GitHub
offers as "Cite this repository".

## Acknowledgements

- arnika: developed at CANCOM Converged Services GmbH within the QCI-CAT
  project (EU DIGITAL-2021-QCI-01, No. 101091642, and Austria's National
  Foundation for Research, Technology and Development), which covered
  arnika v1.x; maintained by XBC Digital GmbH since Q2 2026. The pinned
  revision is later than the QCI-CAT-funded v1.x line: `6210bd8`, the release
  tag v2.0.0 (2026-12-07), which carries pull request arnika#60, merged on
  2026-12-01, which fixes each node's role by its configuration, and
  arnika#51, merged on 2026-11-20, which adds the PQC-HPKE key agreement.
- liboqs / oqs-provider: Open Quantum Safe project
- Rosenpass: Rosenpass project contributors
