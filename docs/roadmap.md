# Roadmap

What is still to come, what waits for something outside this repository, and what will not be built. What was decided and
closed before, with the reasons, is in [`decisions.md`](decisions.md). Last full review: 2026-12-27.

## Open here

Nothing outside is awaited for these. The larger ones are under "Implementation gaps still open" below.

| Item | Why | What closes it |
|---|---|---|
| The finite-key rate and Fig. 1 of its source differ | By up to 16 % for blocks of 10^7 sifted bits or more, and by more for small ones, with the cause not known ([`keyrate.md`](keyrate.md) section 5). The rate decides whether a KME accepts a round. | The setting or formula that gives the figure, from the authors or from another published implementation |
| Strawberry Fields | Archived upstream on 2026-01-16, and still in the `bb84-kme` image because the `cvqkd` backend runs its Gaussian simulator. It imports `pkg_resources`, which holds `setuptools<81`. | Another Gaussian simulator in `cvqkd_backend.py`; then the submodule and the hold go |
| Base image of `qkdnetsim-kme` | `services/qkdnetsim-kme/Dockerfile` is on Ubuntu 22.04, whose standard support ends in the second quarter of 2027. Neither CI nor the public host builds it. | Move it to 24.04, or drop the NS-3 stage, which it builds and does not run |
| Frontend frameworks | React, Vite, TypeScript and Node.js are behind their latest releases (checked 2026-12-27). A security fix that lands only in a newer major would need the move first, and support for Node.js 22, which builds the page, ends on 2027-04-30. | One upgrade at a time, each through every gate |
| `/bb84` variability mode | The field data of arXiv:2608.18869 varies with time, and `/bb84` draws every round from one static channel. | A published distribution; its parameters would otherwise be this project's own |

## Waiting for something outside

| What | State | What it changes here |
|---|---|---|
| draft-ietf-hpke-pq | HPKE working group document, -05 (2026-07-06) | arnika's PQC key agreement uses its KEM MLKEM1024-P384 |
| draft-ietf-tls-mlkem | In the RFC Editor's queue | The pure ML-KEM groups on `/tls` |
| draft-ietf-lamps-pq-composite-kem | In the RFC Editor's queue, -24 (2026-12-23) | Composite ML-KEM on `/pki` |
| SP 800-56C Rev. 3 | Announced by NIST on 2026-01-06, no draft yet | Whether the combiner's PQC input counts as an approved KEM's ([`vici-ppk.md`](vici-ppk.md#appendix-sp-800-227-and-this-projects-key-combiner)), and a mapping of the key derivation to the revision |
| ETSI GS QKD 004 edition 3, GS QKD 014 edition 2 | Drafts; ETSI's work items give 2027-06-30 as the approval target | The bindings of both interfaces |
| RFC 9867 in strongSwan | Not in the pinned release (Known gaps, below) | A PPK that changes without a full reauthentication |

`services/webui-frontend/src/lib/drafts.ts` lists every draft the pages follow, and a weekly workflow fails when one has a
newer revision.

## Not scheduled

| Item | Note |
|---|---|
| Adaptive security levels | A central controller that picks a level for each link, after QuLore ([arXiv:2511.22416](https://arxiv.org/abs/2511.22416)): direct QKD, multi-hop OTP relay, hybrid derivation, PQC only. [`paper_mapping.md`](paper_mapping.md) says what this repository has of it |
| `/ratchet` | Designed, not built: [`lab-triple-ratchet-design.md`](lab-triple-ratchet-design.md) |
| The post-quantum cipher suites of MLS | draft-ietf-mls-pq-ciphersuites, before the IESG |

### What remains of the labs

- `/ca`: name constraints, certificate policies and cross-certification.
- `/tls`: a HelloRetryRequest in a handshake with a PSK.
- `/dnssec`: the page reading a zone a reader brings; the reader exists and is used in CI only.

## Closed without being built (2026-12-27)

These were in the first version of this file. Each would add a page or a service beside the subject of this testbed, how
keys reach a tunnel and what protects them on the way.

| Item | Why it is closed |
|---|---|
| Shor's algorithm attack simulator | Factoring 15 or 21 says nothing about when a key size falls. The estimates that do are cited in [`threat-model.md`](threat-model.md) |
| HNDL (harvest now, decrypt later) simulator | [`threat-model.md`](threat-model.md) section 2 makes the argument with its sources, and a recording of the lanes' own traffic would add no evidence to it |
| NIST PQC algorithm sweep | Mostly built: `/verify` runs liboqs over the algorithms of two families on each side and compares them with the browser's. A table of timings on one machine would not carry over to another |
| QRNG and AI quality evaluation | A QRNG simulated in software draws its bits from a pseudorandom generator, so `/bb84` would show nothing new with it. And a black-box test or a trained predictor can show that output bits are bad, not that their source is good, which takes a model of the source ([NIST IR 8446](https://doi.org/10.6028/NIST.IR.8446), sections 2.3 and 3.1) |
| Quantum federated learning with FHE | It belongs to the sibling project, [QSMPC-QKD-QHE-AI-Hybrid](https://github.com/Quantum-Daemons/QSMPC-QKD-QHE-AI-Hybrid), which has federated training and FHE |
| A page for SSH's hybrid key exchange (RFC 10042) | CI holds SSH implementations to each other instead (checklist section 4.4m) |

## Known gaps - model and protocol

Recorded rather than scheduled. These are limitations of the physics and
protocol modelling, and are not expected to close without new work upstream.
Implementation gaps are tracked separately, under "Implementation gaps still
open" below.

| Gap | Consequence |
|---|---|
| No real error correction | `reconciliation.py` hashes Alice's bits and applies a heuristic entropy margin. $`f_{\mathrm{EC}}`$ is an assumed constant, and no leakage is measured. |
| Static channel model | Measured field data (arXiv:2608.18869): the mostly aerial link showed about twice the QBER of the mostly buried one despite lower attenuation, measured in separate campaigns, and its QBER correlates with wind speed (r = 0.78 at 15-minute resolution, section IV.B). See [`references.md`](references.md). The model cannot express that. |
| Rotation cadence set by policy, not by link capacity | At the measured 12-22 bit/s a 256-bit key needs 12-20 s to accumulate; `ARNIKA_INTERVAL` should be derived from measured SKR. |
| RFC 9867 not available on this lane | Stated as two reproducible observations rather than the flat "no open-source IKEv2 implementation has it" that stood here -- that claim is not checkable, and the supporting one ("strongSwan marks it unsupported in its own features table") pointed at a file that is **not in the pinned tree**: it lives in the separate `strongswan/strongswan-docs` repository. What can be established: (1) `USE_PPK_INT` (16445) and `PPK_IDENTITY_KEY` (16446) appear nowhere under `submodules/strongswan/src/`, and **16444 is the highest Status Type** in `notify_payload.h`, so they sit immediately above the top of the range; (2) the `IKE_SA_INIT` response on this lane carries `N(USE_PPK)`, and RFC 9867 §3.1 has a responder return either that or `USE_PPK_INT`, never both. Both are pinned by `tests/test_claims_about_the_pinned_strongswan_hold.py`. Consuming fresh QKD material therefore needs a full reauthentication per rotation. See [`vici-ppk.md`](vici-ppk.md). |
| ETSI `key_ID` not bound to the ciphertext | arXiv:2607.06602 binds it into the AEAD AAD; neither arnika nor this project does. |

## Implementation gaps still open

Re-verified 2026-09-25 against the code.

- **ETSI GS QKD 014 runs without TLS.** The KMEs serve plain HTTP and arnika
  connects without a client certificate, while ETSI 014 specifies mutually
  authenticated TLS between SAE and KME. arnika at the pin already reads
  `CERTIFICATE`, `PRIVATE_KEY` and `CA_CERTIFICATE` (`config/config.go:192-194`,
  used at `wire_qkd_kms.go:15`, at `6210bd8`, which also refuses a partial set
  of the three); this repository's compose files and entrypoints set none
  of them, the KME configures no TLS, and nothing consumes `pki/`. The KMEs
  run uvicorn 0.58.0, which can require a client certificate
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
