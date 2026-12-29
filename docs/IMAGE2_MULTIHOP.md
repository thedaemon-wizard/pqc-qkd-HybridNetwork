# Reference image 2 (multi-hop trusted node) → code mapping

The reference image is Fig. 3 of Spooren et al., *PQC-Enhanced QKD Networks:
A Layered Approach* ([arXiv:2604.05599](https://arxiv.org/abs/2604.05599)),
"Multi-hop setup with Alice, Bob and a trusted node in-between", in the
redistributed PDF `references/PQC-Enhanced_QKD_Networks_A_Layered_Approach.pdf`:
End Node Alice | Trusted Node | End Node Bob, with four numbered stages (1
Quantum Plane, 2 QKD Key IDs, 3 PQC Handshake, 4 Data Exchange). It is the
reference for the `/paper-flow` WebUI page introduced in Phase 14, and
complements image 1 (the single-tunnel `/e2e` page) with hop-wise QKD-secured
tunnels, an end-to-end PQC handshake, and a final WireGuard data tunnel. The
figure is the paper's; the arnika README's figures show a single tunnel and no
trusted node.

`/paper-flow` is a client-side simulation: `services/webui-frontend/src/lib/sim/paperSim.ts`
runs the phases, the failure cascade and the ChaCha20-Poly1305 payload in the
browser, driven by the page's buttons. The page needs no backend; the only
requests it can make come from the export toolbar (the optional copy to the
shared gallery, and the Saved-exports list).

## Element-by-element mapping

All of it is in `services/webui-frontend/src/components/MultiHopTopologySvg.tsx`. Every part and link in the drawing has a
`data-part` or `data-link` attribute with the name below, and
`services/webui-frontend/src/lib/figures/figuresAreLikeTheirSources.test.ts` holds the drawing with one trusted node to the
list typed in from the figure (`sourceFigures.ts`): all 22 parts, 19 links and 17 marks and no others, the arrowheads, the
parts that each link touches, and which part stands left of or above which.

| Image element | On the page | Lit in phase |
|---|---|---|
| End Node Alice, Trusted Node, End Node Bob | a frame each. 1 to 8 trusted nodes (`hopCount`, the slider); from three on, only the first is drawn and the others are counted, so that the text stays readable | |
| `QKD Device`, two in a trusted node | `QKD Device` | 1 |
| `KMS Keystore (ETSI014)`, under each device | `KMS Keystore` | 2 |
| `Arnika`, two in a trusted node | `Arnika` | 2 |
| `VPN WireGuard` of the hop, two in a trusted node | `VPN WireGuard` | 3 |
| `PQC Rosenpass`, end nodes only | `PQC Rosenpass` | 4 |
| `VPN WireGuard` of the data tunnel, end nodes only | `Final VPN WireGuard` | 5 |
| `DATA IPv4/IPv6` | `DATA` | 5 |
| (1) Quantum Plane, dotted, device to device | `QKD Device>QKD Device`, one for each hop | 1 |
| Request QKD key, with a key in the hop's colour | `KMS Keystore>Arnika` and a key icon; each hop has a colour of its own | 2 |
| (2) QKD Key IDs, dashed, Arnika to Arnika | `Arnika>Arnika`, one for each hop | 2 |
| Inject QKD Key, with the same key | `Arnika>VPN WireGuard` and a key icon | 3 |
| the hop's tunnel, with a closed lock in the hop's colour | `VPN WireGuard>VPN WireGuard`, two lines | 3 |
| (3) PQC Handshake, dashed, from Rosenpass to Rosenpass inside the tunnels | `PQC Rosenpass>PQC Rosenpass`, one way through every tunnel | 4 |
| Inject PQC Key, with a key | `PQC Rosenpass>Final VPN WireGuard` | 4 |
| (4) Data Exchange: the data tunnel with a closed lock, and the data in it | `Final VPN WireGuard>Final VPN WireGuard` and `DATA>DATA` | 5 |
| Numbered circles 1 to 4 | the same numbers at the same places. The row at the bottom has this page's five phases, each with the paper's stage | |
| | Failure banner (a warning sign, then "<layer> failure"), and the failed layer's boxes in red: this page's own | |

Until 2026-12-29 the drawing had one device, key store, Arnika and WireGuard for each trusted node, no keys, and the PQC
handshake as an arc past the tunnels, and the page called it faithful to the figure.

## Per-phase handshake cost

`services/webui-backend/app/paper_budgets.py::PHASE_BUDGETS` quotes the
paper's Table 1 ("Packets and Traffic per Handshake or Key Negotiation"),
`paperSim.ts` carries the client-side copy, and
`tests/test_paper_constants_agree_across_ports.py` keeps the two equal. The
phases are this repository's layout of that table: the paper numbers four
stages, (1)-(4), and never uses the word "phase"; phases 3 and 4 split its
stage (3) so that each Table 1 row is its own phase. The packet and byte
figures:

| Phase | Name | Packets | Bytes |
|---|---|---|---|
| 1 | Quantum Plane | 0 | 0 |
| 2 | Arnika QKD key_ID exchange | **2** | **78** |
| 3 | WireGuard hop handshake | **3** | **398** |
| 4 | Rosenpass PQC handshake (Classic McEliece + Kyber) | **4** | **4772** |
| 5 | Final data tunnel + Data Exchange | variable | variable |
| **Total handshake** | | **9** | **5248** |

The timing the paper states in 4.3 Fail-Safe Mechanism: WireGuard, Arnika and
Rosenpass each refresh their key every 120 s, with a 60 s grace window before
terminating a connection (WireGuard) or injecting random keys (Arnika,
Rosenpass). The model's `period_s` and `grace_s` fields live in
`PHASE_BUDGETS` and are not copied here.

## Failure cascade

The page's cascade is `CASCADE_STAGES` in `paperSim.ts`, scheduled in the
browser when a layer-failure button is pressed. Its stage list is not copied
here, so this file cannot drift from it. What it models is the paper's own run
(5 Evaluation, Test 5 -- Simulated QKD malfunction), after the first QKD
container was terminated:

| t (s) | Reported in Test 5 |
|---|---|
| 180 | Arnika fails to negotiate a QKD key and disrupts the WireGuard tunnel between end node A and trusted node 01 |
| 240 | The WireGuard hop tries a new session key and fails on the random PSK Arnika injected |
| 300 | The WireGuard hop's grace period has passed; no further PQC handshakes can be exchanged |
| 360 | Rosenpass tries a new exchange, which fails |
| 420 | Rosenpass injects random keys |
| 480 | The WireGuard data tunnel starts a new session handshake, which fails |
| 540 | The data tunnel is disrupted |

Across 100 runs the paper reports a mean of 548.42 s from terminating the QKD
simulator to the disruption of the data tunnel. Its general bound, from 4.3, is
240 s to 720 s: each component stops no earlier than 60 s and no later than
180 s after the previous layer fails.

## How to run

```bash
# Any way of serving the frontend works; a run makes no backend call.
docker compose up -d webui-frontend

# Open http://localhost:5173/paper-flow
# Move the "Trusted Nodes" slider to 1-8
# Click "Run" -> the 5-phase cycle starts; the KPI cards count up
# Click a layer button, e.g. "qkd" -> the failure cascade timeline animates
# Click "clear" to restore healthy operation
# Use the export toolbar at the top to save:
#   - PNG (topology SVG only -- pngTargetSelector="#paper-flow-topology-svg")
#   - JSON of the live state
#   - CSV of the phase history
#   - WebM or GIF animation
#   - Logs: this run's log, built from the browser state
```

## Browser verification (Phase 14 release, historical)

A dated record of what was checked when the page was introduced, while
`/paper-flow` still ran on a backend orchestrator that has since been deleted.
It is not re-run as written: the app's routes have changed since, and the
orchestrator row describes code that no longer exists. Current checks are in
`VERIFICATION_CHECKLIST.md`.

| Check | Result |
|---|---|
| Sidebar lists 13 routes, including "Paper Data Exchange" | Yes |
| `#paper-flow-topology-svg` viewBox 1060 × 720, 160 elements | Yes |
| `#paper-flow-sequence-svg` 91 elements | Yes |
| Hop slider 1 → 8 renders 3 → 10 columns | Yes |
| `inject-failure qkd` → 7 cascade events scheduled | Yes |
| Live cycles ≥ 300 after ~1 s of the (since deleted) backend orchestrator | Yes |
| Paper KPIs show 9 packets / 5248 bytes | Yes |
| 0 console errors | Yes |
