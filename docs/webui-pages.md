# WebUI pages

The eighteen routes the dashboard serves, what each one computes in the
browser, and what it needs the backend for.

Which routes survive without a backend, and what each one costs to host, is a
different question -- see [`deployment-economics.md`](deployment-economics.md).

---

## Pages

1. **Overview** (`/`) — Layered architecture SVG + live container status badges. Its Logs export is the rotating `webui-backend` server log from `GET /api/logs/download/webui-backend?lines=1000` (Logs export only)
2. **Quantum-Secure E2E** (`/e2e`) — **client-side** 4-step orchestration (Quantum Plane → QKD Key IDs → PQC Handshake → Data Exchange) with **real in-browser HKDF-SHA3-256 + ChaCha20-Poly1305** (`@noble`) over random surrogate keys, drawn over the arnika architecture diagram, Run/Pause/Resume/Reset/Step + Mode A/B/C. See [`IMAGE1_VPN_SCOPE.md`](IMAGE1_VPN_SCOPE.md) for what each element does and does not stand for. Below the cycle, a guide gives each of the four steps, and authentication beside them, the pages that go deeper, each labelled running stack, simulation, model, in the browser, diagram or checklist from one table, `src/lib/labMap.ts`; `/protocol-lab`, `/qkd-protocols` and `/pki` link back to the step that lists them
3. **Paper Data Exchange** (`/paper-flow`) — **client-side** multi-hop trusted-node Data Exchange (Spooren et al. arXiv:2604.05599): swimlane sequence, hop-count slider (1–8), layer-aware failure-cascade timeline, ChaCha20-Poly1305 payload
4. **BB84 Live** (`/bb84`) — **client-side** Monte-Carlo photon simulation in a **Web Worker**, with optional **WASM (Rust, 907 B)**, **WebGL2** and **WebGPU** tiers -- each benchmarked against the Worker for one round and adopted only if it wins, so the badge names the engine that actually ran. Throughput depends on the visitor's device: one run on the public demo kept the Worker at 62M pulses/s over WebGPU at 34M/s. Real-time QBER chart, key-pool size, photon-frame table, **Eve toggle** + intercept-probability slider, live engine badge
5. **Key Flow** (`/keyflow`) — a fixed Plotly Sankey of the key path, drawn from the edge list in `keyFlowGraph.ts`, not from live data, with widths in bits. Two components that never meet: QKD raw → sifted → reconciled → QKD key, and arnika's PQC-HPKE key (HPKE with MLKEM1024-P384), both into HKDF-SHA3-256 and on to the `wg0` hop tunnel's WireGuard PSK; and Rosenpass (Classic McEliece 460896 + Kyber512) into the `wg1` data tunnel's WireGuard PSK. The first three widths are marked illustrative, not the block sizes `/bb84` runs. The text says the IPsec lane's own arnika pair derives its RFC 8784 PPK the same way, and quotes the derivation from the pinned `kdf/kdf.go`
6. **Topology** (`/topology`) — D3-force graph of alice, bob and the two KMEs, from `GET /api/topology`. alice and bob are joined by two edges on one line: the `wg0` hop tunnel (PSK = HKDF(QKD‖PQC-HPKE)) and the `wg1` data tunnel carried inside it (PSK = Rosenpass). Charlie is **not** shown: `/api/topology` returns a fixed four-node graph with no multihop branch.
7. **Benchmarks** (`/benchmarks`) — Round latency, QBER history, KPI cards (accepted/aborted/avg ms). Its Logs export is `alice.log`, the rotating log that `bb84-kme-a` writes (its `SAE_ID` is `ALICE`), from `GET /api/logs/download/alice?lines=1000` (Logs export only)
8. **Console** (`/console`) — Live log tail of one of six containers: `alice`, `bob`, `bb84-kme-a`, `bb84-kme-b`, `alice-ipsec` and `bob-ipsec`. `GET /api/logs/{name}` accepts only those names and answers 404 for any other before `stack-status`, the service that reads Docker for it, is asked; secret lines are redacted, by `stack-status` and again by the backend
9. **Physics Params** (`/physics`) — Editable parameter inputs with a **client-side** key rate and **client-side** μ/ν optimiser that recompute in the browser as you edit. The rate shown is the closed-form **asymptotic** Lo-Ma two-decoy bound; the KMEs and `/protocol-lab` use the Lim et al. finite-key rate, which is lower -- see [`keyrate.md`](keyrate.md). `config/qkd_params.yaml` provides the defaults, with bundled defaults when no backend answers. Whether Apply, Reset and the backend selector (incl. `tno`) reach the KMEs depends on `ENABLE_LIVE_PARAM_OVERRIDES`; see [Server-side switches](#server-side-switches). The two backends that forward to `qkdnetsim-kme` (`qkdnetsim_proxy`, `composite_sim_to_net`) are offered only while `/api/stack` reports that container running, since it exists only in the `crossvalidate` overlay. Below the form, a read-only **field reference** panel shows the measured link values of arXiv:2608.18869v2 with the source's digits beside what this project's model gives at the same loss -- its rate under the shipped configuration, and its QBER tolerance at the shipped block size $`N = 10^9`$ and at $`N = 10^{18}`$ (`LARGE_BLOCK_N` in `lib/sim/protocolLab/rates.ts`, the model's large-block tolerance) -- and states that the paper's BBM92 system is a different protocol from the model's decoy-state BB84
10. **PQC Validator** (`/pqc`) — client-side ML-KEM / ML-DSA / SLH-DSA via @noble. The ML-KEM half is cross-checked against liboqs when the backend answers: `POST /api/pqc/interop` has liboqs encapsulate to a key the browser generated, and the browser must derive the same shared secret (`/api/interop/mlkem` is the pqc-validator's internal route behind it); `POST /api/pqc/roundtrip` adds liboqs's own round trip. The signatures are checked in the browser only; the liboqs signature check is on `/verify`
11. **Verification** (`/verify`) — Research-implementation evidence: a crypto-agility matrix run through liboqs by `POST /api/pqc/agility` (the pqc-validator's internal `/api/agility` behind it), spanning **two mathematical families on each side** -- KEMs ML-KEM 512/768/1024 (module lattice) and HQC-1/3/5 (code-based), signatures ML-DSA 44/65/87 (module lattice) and SLH-DSA SHA2-128s/128f/192s/256s (hash-based). Each signature row carries `verified` and `rejects_tampered`: liboqs signs, verifies the genuine message, and must reject a tampered one, and the row passes only if both hold. The same page can run the matrix in the browser and compare the two halves. Also a key-rate cross-check (our closed-form vs the independent **TNO-Quantum** engine) and the arXiv:2604.05599 packet-budget match
12. **Hardware-In-Loop** (`/hil`) — Checklist for wiring real ETSI 014 KMS hardware (mTLS not yet implemented; see [`LIMITATIONS.md`](LIMITATIONS.md))
13. **VPN Protocols** (`/vpn`) — WireGuard status of alice's `wg0` and `wg1`, one set of rows each (status, peers with a recent handshake, peers that ever handshaked, last handshake, preshared-key count and the configured writer: arnika for `wg0`, Rosenpass for `wg1`). A recent handshake is the evidence that both ends held the same key when it completed; "recent" means younger than WireGuard's 180 s REJECT_AFTER_TIME, which the API reports beside the count. The count of peers that ever handshaked is not that evidence, since it stays full after the two ends diverge. The preshared-key count shows only that some key is installed, which from version 0.2.0 on is always true, because every peer starts with a random placeholder. Then strongSwan IPsec/IKEv2 status, parsed live from both IPsec nodes: the negotiated proposal (RFC 9370 ML-KEM-768), per-SA RFC 8784 PPK use (`/PPK`), whether a PPK is required and used on both ends, whether the ESP SPIs pair across the ends, and ESP byte/packet counters per CHILD_SA (alice's view on the page; both nodes in the JSON export and `GET /api/vpn/protocols`), plus each IPsec node's PPK rotation count over the last 10 minutes from `GET /api/vpn/ppk-rotations`
14. **Protocol Lab** (`/protocol-lab`) — **client-side simulation**, labelled as such before anything runs: trusted-node key relay and re-routing over five published QKD networks (Cambridge 2019, SECOQC Vienna 2008, Tokyo 2010, MadQCI 2024, and the Thuringia medical-data chain of arXiv:2608.18869, whose paper itself relays no key: the preset's relay models the KMS key-forwarding approach the paper contrasts itself with), with this stack's ETSI GS QKD 014 message shapes per hop and a simulated ETSI GS QKD 004 V2.1.1 stream end to end. Three cited scenarios replay the sources' own re-routing runs and state where the replay differs. Every reported number keeps the source's digits and reference; this project's key-rate model appears in the link table only. The drawing plays each tick back from what the engine recorded for it: the stages light in order with their outcomes, the key crosses the route hop by hop, in the clear only at a trusted node, and the speed (Slow, Normal, Fast) changes how fast it is drawn and nothing that is computed. The time a key takes to cross a link on screen is not a latency. On a route slower than its demand -- Thuringia's SND-ERF reports 12.7 bit/s, about one 256-bit key every 20 s -- the hop the relay waits on is outlined amber, its bar fills as that hop makes its next key, and the band says so (`waiting for key on SND-ERF (next key 34 %)`); a supply line under the network selects gives the route's slowest hop, its rate as printed and how often it makes a key. Under route-only accounting (MadQCI), where no rate is bound to a span, the band and a note under the drawing say that no key is drawn, and the legend lists only what is drawn. Below 768 px the link captions make way for a larger drawing, and their figures stay in the "Links as published" table.
15. **QKD Protocols** (`/qkd-protocols`) — a **model, labelled as such before anything runs**. One idealised round of BB84, BBM92 or MDI-QKD at a time, with no loss, noise or eavesdropper and no running count of bits; the asymptotic key-rate curves of the same three with a two-arm channel and the repeaterless bound, derived in [`keyrate.md`](keyrate.md) section 9; and the families compared, each result with its fibre and key-length regime. Computed in the browser, with no request of its own. It is not a backend, and no key comes from it.
16. **PKI Lab** (`/pki`) — **client-side simulation**, labelled as such before anything is shown. A self-signed root and an end-entity certificate it signs, each with its own algorithm: ML-DSA-44, -65 or -87 (FIPS 204, in X.509 as RFC 9881 puts it), or one of the 18 composites of RFC 10073, an ML-DSA and a traditional signature (RSA, ECDSA or EdDSA) over one message representative that must both verify. The keys are made in the browser, RSA ones by its WebCrypto and the others from fresh random seeds; choosing an algorithm makes a new chain. Each certificate is shown as a table, a composite key and signature split into their two parts, and as an ASN.1 tree with offsets; the checks run one at a time, of the root with its own key and of the end entity with the root's (algorithm identifiers, the signature, or each half of a composite one over M', validity, subject key, the key usages RFC 9881 and RFC 10073 allow, names, RFC 7093 key identifiers, basicConstraints). Ten ways of breaking the end entity each fail only the checks they name, three of them only on a composite root: a changed traditional signature, and the signature stripped to either part and checked as a plain signature, which RFC 10073 section 9.2.3 makes fail. A DER or PEM certificate opened from disk is checked in the tab. The chain is offered as a CycloneDX 1.7 CBOM (`src/lib/cbom/cbom.ts`): its algorithms, named by the CycloneDX Cryptography Registry and listed on the page with their NIST category and the library that implements each one, the two certificates, identified by issuer and serial number, and their public keys, as SHA-256 fingerprints; no private key is in it. No key is kept or sent, and nothing in the running stack uses these certificates. It is not RFC 5280 path validation. The design is [`lab-pki-tls-design.md`](lab-pki-tls-design.md).
17. **TLS Lab** (`/tls`) — **client-side simulation**, labelled as such before anything is shown. One TLS 1.3 full handshake with both ends in the browser, over one of the three hybrids of RFC 10024 or x25519 alone. X25519MLKEM768 puts ML-KEM first: the client share is the ML-KEM-768 encapsulation key then an X25519 share (1216 bytes), the server share the ciphertext then its X25519 share (1120 bytes), and the shared secret the ML-KEM one then the X25519 one (64 bytes). SecP256r1MLKEM768 (1249, 1153 and 64 bytes) and SecP384r1MLKEM1024 (ML-KEM-1024; 1665, 1665 and 80 bytes) put the P-256 or P-384 part first, a point in uncompressed form checked to be on the curve. The server authenticates with an ML-DSA certificate made as `/pki` makes them, its CertificateVerify under the ML-DSA SignatureScheme of draft-ietf-tls-mldsa; the client checks the chain, the signature and the Finished. Each end computes the key schedule of RFC 9846 section 7.1 on its own and the page shows them agreeing at every step, with the traffic keys of section 7.3. Eight ways of breaking it each stop the end RFC 10024 or RFC 9846 names, with its alert, in the groups that have the part they break. The record layer is left out, and the page cannot tell which group the visitor's own connection used. A finished handshake is offered as a CycloneDX 1.7 CBOM: the TLS 1.3 protocol with its cipher suite, group and signature scheme, the group's parts, the schedule's HKDF and HMAC, the server's chain, and the libraries; no secret of the run is in it. The code behind it reproduces RFC 8448 Section 3 byte for byte; the page runs fresh keys and loads none of those vectors. A figure replays the run step by step (Play, Pause, Step, Reset, a speed, and a line that says the step reached): the client and server lanes with each message the run sent, the key schedule's cells lit at each end only where the run derived them, and a broken run stopped at the message whose check failed, with its alert. What the tab computed is drawn solid; a dashed box says what CI checks of the same code (RFC 8448 in the unit tests; in the TLS demo's OpenSSL, the handshake secrets over each hybrid and the ML-DSA chains), not on this run. The figure is the PNG export, and the page offers WebM and GIF of it; `/pki` and `/ca` offer neither until their figures replay.
18. **CA Lab** (`/ca`) — **client-side simulation**, labelled as such before anything is shown. A three-tier CA as an organisation runs one: a self-signed root, an intermediate CA (pathLenConstraint 1), an issuing CA (pathLenConstraint 0) and an end entity, each tier's algorithm any of the 21 of `/pki` (ML-DSA alone or one of RFC 10073's composites). Each subject below the root sends its issuer a PKCS#10 request (RFC 2986) signed with its own key; the issuer checks the request (its version, its algorithm being its key's, its signature, its key) and issues. The path is then checked as RFC 5280 section 6.1 processes one, the root being the trust anchor: each certificate's own checks (RFC 5280's profile rules among them: each extension once and none critical that the lab cannot process, the criticality it asks, keyCertSign only with cA, the serial number's form), names and key identifiers chaining, and each CA being a CA within the path length the CAs above allow and allowed to sign certificates; validity inside the issuer's is shown as a CA practice, not an RFC 5280 rule. The issuing CA publishes a v2 CRL (cRLNumber, authorityKeyIdentifier, one earlier end entity revoked as superseded), and the end entity's revocation is checked from it as RFC 5280 section 6.3.3 checks a complete CRL: its issuer, cRLSign, its signature, whether it is current, and whether its number increases on the last one seen (the page's own check, from section 5.2.3). Ten ways of breaking the hierarchy or its CRL each fail only the checks they name. Certificates, requests and the CRL save as PEM. No policies, name constraints, OCSP or delta CRLs. A figure replays the hierarchy step by step, with the same controls as `/tls`'s: the four tiers in a column, each request going up and each certificate coming down (a refused request issues none), the issuing CA's CRL, and then the relying party's result for each tier from the root down, a tier in red with the first check it fails. What the tab made is drawn solid; a dashed box says what CI checks of the same code (OpenSSL 3.5 and Bouncy Castle 1.87, on hierarchies made from fixed seeds), not on this run. The figure is the PNG export, and the page offers WebM and GIF of it. Below the hierarchy, the end entity asks its issuing CA for a certificate for a new ML-KEM key (RFC 9935; ML-KEM-512, -768 or -1024) by the indirect method of CMP (RFC 9810): the CA returns the certificate encrypted to that key in a KEMRecipientInfo (RFC 9629, RFC 9936), the end entity proves it holds the key by sending back the certificate's hash, and only then does the CA publish it. A second figure replays the exchange as a sequence, with every check in a table, and seven ways of breaking it each stop where they must; a request in cmp2000 gets the error RFC 9810 section 7 asks for, unsupportedVersion. An ACME section has an ACME client get an ML-DSA certificate from a model of an ACME server in front of the issuing CA (RFC 8555), with an ML-DSA or ES256 account key, http-01 and a CSR naming the identifier; six ways of breaking it are each refused with the problem RFC 8555 names. Bouncy Castle 1.87 reads the CMP messages in CI: it verifies each protection, decrypts the certificate with the ML-KEM key, checks certConf's hash, and refuses each broken exchange where the page stops it; the other way round, the page's checks read the exchanges Bouncy Castle makes playing both parties, and refuse only its certConf for an ML-DSA certificate, which names no hash (RFC 9810 section 5.3.18). Last, a model of Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-08 and draft-ietf-tls-trust-anchor-ids-07, Internet-Drafts that may still change): a CA whose cosigners sign subtrees of its log rather than each certificate, a site's certificate standalone (with three ML-DSA-44 cosignatures) and, once a landmark covers it, landmark-relative (the inclusion proof alone), a relying party that trusts landmarks only when told to update, and the certificate the server picks for the trust anchor IDs it sends, with the relying party's twelve steps for what it was sent. The clock moves only when the reader moves it; five ways of breaking the standalone certificate each stop at their step. A section shows the issuing CA's key in a model of a PKCS#11 3.2 token: the ML-DSA-65 key pair made inside it, the token signing the CA's request, the end entity's certificate and the CRL, each call drawn as a sequence with its return value, how the private key is kept, and six requests the token must refuse, each answered with the return value PKCS#11 3.2 gives; the same requests are asked of Kryoptic 1.5.5, a software token, in CI. The design is [`lab-enterprise-pki-design.md`](lab-enterprise-pki-design.md); the figures', [`lab-diagrams-design.md`](lab-diagrams-design.md).

Seventeen of the eighteen pages carry an export toolbar (all but `/hil`) -- **high-DPI PNG (2×)**, JSON, CSV, **WebM (HQ)** + **full-resolution GIF** animation where the page animates, and logs. Every file except the server-log download on `/` and `/benchmarks` is built in the browser and downloaded from memory; on those two pages the Logs button fetches a server log through `GET /api/logs/download/<service>` instead. A copy goes to the backend only when the visitor ticks "copy to shared gallery" (off by default), which is what lets the "Saved exports" picker list it again.

---

## Layout

One breakpoint decides the shell: `NARROW_LAYOUT_MAX_PX` (767) in
`services/webui-frontend/src/lib/layout.ts`, the widest viewport in CSS px that
gets the collapsed layout. From 768 px up the dashboard is the 220 px sidebar
beside `<main>`, as before. At 767 px and below:

- The sidebar collapses into a top bar with a button named **Menu**, which
  carries `aria-expanded` and `aria-controls="site-nav"`. The panel it opens
  holds the same eighteen links and the same algorithm attribution as the
  sidebar. Opening it moves focus to the first link. Escape closes it and
  returns focus to the button, and a press outside it closes it. Following a
  link closes it and leaves focus on `<main>`, so the next Tab starts in the
  page rather than at the top of the document. Crossing the breakpoint with
  focus on the Menu button, a menu link or a sidebar link moves focus to its
  counterpart in the other layout.
- `<main>` keeps a 16 px gutter (`NARROW_MAIN_PADDING`).
- Panel grids go to one column (`narrowColumns`), and a key/value row may put
  its value on the line below its label.
- A wide table, a `<pre>` or the Key Flow Sankey scrolls inside its own box, and
  the Topology graph is cropped to its drawing, so the page itself never scrolls
  sideways. The Sankey, the wide tables and, below 768 px, the `/vpn` notes
  `<pre>` sit in a `ScrollRegion` (below). From 768 px up that `<pre>`, and at
  every width the `/keyflow` `kdf.go` snippet, scroll themselves and take the
  same rule through `useScrollsSideways`. The other `<pre>` blocks scroll
  inside themselves.
  Under the Key Flow chart a line says that it scrolls sideways.

A box that scrolls sideways is a named Tab stop at any width, not only on a
phone. `ScrollRegion` (`src/components/ScrollRegion.tsx`) follows its content,
not the viewport: while the content is more than 1 px (`SUBPIXEL_OVERFLOW_PX`)
wider than the box, the box is a `role="region"` with `tabIndex={0}` and its
`aria-label`, so Tab reaches it and the arrow keys scroll it. On `/keyflow`
below 768 px the region also points to the visible line under the chart with
`aria-describedby`. While the content fits, the box is a plain div and adds no
Tab stop. From 768 px up the `/vpn` notes `<pre>` scrolls itself and takes the
same attributes the same way. So which boxes are Tab stops depends on the
width and on the data. For example, measured on 2026-09-26 at 768 px, the
`/protocol-lab` links table and the `/vpn` notes were regions with an idle
backend, and the `/e2e` step history became one while a run filled it. If a
box has focus when its content stops being wider, its Tab stop goes with it
and the browser moves focus elsewhere.

Pages read the breakpoint through `useNarrowLayout()` and carry none of their
own: `src/lib/layout.test.ts` fails if any other source file calls
`matchMedia` or writes a width media query. Two fixes in the same change also
show from 768 px up: the saved-exports list is kept on screen at 768 px, and
the `/e2e` controls row wraps there while a run is going
([`phases.md`](phases.md#2026-09-26--responsive-shell-the-webui-on-a-phone-release-020)).
The phone check, and the check that a box is a region exactly while it
scrolls, is row 4.2.8b of
[`VERIFICATION_CHECKLIST.md`](../VERIFICATION_CHECKLIST.md).

---

## Server-side switches

Environment variables on `webui-backend` that decide what a visitor can change
on the server. The boolean ones accept `1`, `true`, `yes` or `on`, case
insensitive; anything else, including unset, is off. `GET /api/config` reports
each one, so a deployment's posture can be checked from outside without
attempting the call it guards.

| Variable | Default | Effect | Reported in `/api/config` as |
|---|---|---|---|
| `ENABLE_LIVE_PARAM_OVERRIDES` | off | When off, `POST /api/sim/params`, `POST /api/sim/params/reset` and `POST /api/sim/backend` answer **403**. `GET` routes are unaffected. | `live_param_overrides` |
| `ENABLE_SHARED_EXPORT_DELETE` | off | When off, `DELETE /api/exports/{filename}` answers **403** before it reads the name, and the saved-exports picker offers no Delete button and says why. Listing, downloading and saving are unaffected, and the store still drops its oldest files by itself. | `shared_export_delete` |
| `DEMO_MODE` | off | Removes nothing any more: it vetoed container control, which no build has now (below). `deploy/docker-compose.demo.yml` sets it beside a sim-only profile that runs no privileged node and no `stack-status`, so no container of that profile holds the Docker socket. It does not switch the rate limit. | `demo_mode` |
| `DEMO_RATE_MAX` / `DEMO_RATE_WINDOW_S` | 120 per 60 s | A token bucket on every mutating request (POST, PUT, PATCH, DELETE), **always on** whatever `DEMO_MODE` says; an empty bucket answers **429**. | `rate_limit` |
| `EXPORT_MAX_FILES` / `EXPORT_MAX_BYTES` / `EXPORT_MAX_TOTAL_BYTES` | 100 files / 25 MiB each / 512 MiB in total | Bounds the saved-exports store, oldest file removed first; a single file over the per-file limit, or over the total if that is smaller, answers **413**. | -- |

**Why live overrides are off by default.** The simulator parameters and the
selected backend live in each KME process and are shared by everyone: one
visitor's Apply changes what every other visitor sees, and what both live VPN
lanes draw their QKD keys from, with the last write winning. On a public host
that is a conflict between visitors, not a feature. Turn it on for a
single-user or local stack.

**What `/physics` does when they are off.** The page already computes the key
rate and the μ/ν optimiser in the browser, so Apply and Reset change only the
in-browser model, and the page says so plainly. The backend-switch buttons
are disabled with the same explanation. Nothing on the KMEs changes.

**Why deleting saved exports is off by default.** The gallery is one directory
for every visitor of a host. With deletes allowed, any visitor could empty it,
other visitors' exports included, and the rate limiter would only slow that
down. Turn it on for a single-user or local stack.

**Container control is not a switch.** `ENABLE_CONTAINER_CONTROL` used to
enable `POST /api/stack/{action}/{name}` through the Docker socket the backend
mounted. The backend now mounts no socket, so the route answers **403**
whatever the environment says, `/api/config` reports `container_control:
false`, and the Overview shows no restart buttons.

Local full-stack and the `deploy/` cloud real-WireGuard stack run with
`DEMO_MODE` unset.

> Note: `webui-backend` holds no Docker socket and no Docker SDK. The one
> container that mounts the socket is `stack-status`, which serves the backend
> a fixed, GET-only API on an internal network no other container joins, and
> publishes no port; `/`, `/console` and `/vpn` read the stack through it. Its
> own exposure, and what it serves to the public through the backend, are in
> [`LIMITATIONS.md`](LIMITATIONS.md).
