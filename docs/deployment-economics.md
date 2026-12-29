# Which pages need a backend

The simulation work in this project runs in the browser, so much of the WebUI
works without any server. This document says which pages do, page by page.

Reviewed 2026-09-25: the route table below was re-read against every page's
fetch calls on that date.

---

## 1. Which pages actually need a backend

Measured by reading every page's fetch calls, including the ones routed through
`services/webui-frontend/src/api.ts`. This table is the one place that
records it; other documents link here. An earlier claim that a static
deployment "disables only `/verify`" was wrong by five pages: six routes need
the backend, not one.

| Route | Backend calls | Static-only behaviour |
|---|---|---|
| `/e2e` | none during a run (exports aside) | **Fully works.** Real HKDF-SHA3-256 and ChaCha20-Poly1305 in-browser |
| `/paper-flow` | none during a run (exports aside) | **Fully works.** Includes the AEAD payload and failure cascade |
| `/?tab=keys` | none (exports aside) | **Fully works** (static diagram) |
| `/hil` | none | **Fully works** (static) |
| `/protocol-lab` | none during a run (exports aside) | **Fully works.** Relay, re-routing and the ETSI 014 / 004 timeline are simulated in the browser from published data |
| `/qkd-protocols` | none (exports aside) | **Fully works.** Idealised rounds and rate curves, asymptotic and for a finite number of signals, computed in the browser |
| `/pki` | none (exports aside) | **Fully works.** ML-DSA and composite ML-DSA certificates made, checked and broken in the browser |
| `/tls` | none (exports aside) | **Fully works.** A TLS 1.3 handshake over X25519MLKEM768 with an ML-DSA certificate, both ends in the browser |
| `/ca` | none (exports aside) | **Fully works.** A three-tier CA with PKCS#10 requests, made and checked in the browser |
| `/pgp` | none (exports aside) | **Fully works.** An OpenPGP message with RFC 9980's composite keys, made, read and broken in the browser |
| `/dnssec` | none (exports aside) | **Fully works.** A zone signed with RSA, ECDSA, Ed25519 or ML-DSA-44 and validated from its DS in the browser; a model that sends no DNS query |
| `/interop` | none (exports aside) | **Fully works.** The repository's record of its CI comparisons, from a JSON file in the bundle |
| `/cv-qkd` | none (exports aside) | **Fully works.** A run of GG02 from symbols to a count of key bits, block by block in a Web Worker, and the key rate beside classical channels, with their Raman noise, all computed in the browser; a simulation and a model |
| `/bb84` | `GET /api/sim/params` once at mount | **Works**, falls back to bundled defaults |
| `/pqc` | `GET /api/pqc/algorithms`, `POST /api/pqc/roundtrip`, `POST /api/pqc/interop` | **Works client-side**; the liboqs cross-checks are skipped and the UI says so |
| `/physics` | `GET /api/sim/params/editable`, `GET /api/stats` and `GET /api/sim/params` (5 s poll), `GET /api/stack` (5 s poll, so the two backends that forward to `qkdnetsim-kme` are offered only while it runs), `GET /api/config`; `POST /api/sim/params`, `POST /api/sim/params/reset` and `POST /api/sim/backend` only where live overrides are enabled | **Works**: the form falls back to bundled defaults, and the key rate and optimiser run in the browser. Apply and Reset change only the in-browser model, as they do on any backend with live overrides off; the backend selector is disabled. See [`webui-pages.md`](webui-pages.md#server-side-switches) |
| `/` | `GET /api/stack` (3 s poll), `GET /api/config`; `GET /api/logs/download/webui-backend?lines=1000` (Logs export only) | Degrades: container status is empty, and the Logs export fails |
| `/?tab=rounds` | `GET /api/stats` (1 s poll); `GET /api/logs/download/alice?lines=1000` (Logs export only) | Degrades: no live statistics, and the Logs export fails |
| `/?tab=logs` | `GET /api/logs/<name>` (1.5 s poll) | Degrades: no container logs |
| `/?tab=rotation` | `GET /api/vpn/last-rotation?lane=<lane>` (10 s poll) only while "the running stack's latest rotation" is ticked | **Works**: the recorded rotation is in the page |
| `/?tab=costs` | none (exports aside) | **Fully works.** Recorded measurements, in a JSON file in the bundle, and a rate computed in the browser |
| `/?tab=topology` | `GET /api/topology` | Degrades: no graph data |
| `/vpn` | `GET /api/vpn/protocols` (5 s poll, served from a 5 s server-side sample cache), `GET /api/vpn/ppk-rotations?window_s=600` (30 s poll) | Degrades: no lane status and no rotation counts |
| `/verify` | `POST /api/pqc/agility`, `GET /api/verify/keyrate`, `GET /api/verify/paper-budgets` | Degrades: no server evidence; the browser half of the agility cross-check still runs |

**Of these 24 rows, a route each or a tab of `/` (18 routes since 2026-12-26),
fourteen need no backend call besides the optional export copy below. Four more
work without one, on bundled defaults or data or without their server cross-check. Six
need the backend for their content.** A tab of `/` makes its calls only while it
is the open one.

Every page but `/hil` carries an export toolbar, `/` one on each of its tabs. Every
file except the server-log download on `/` and `/?tab=rounds` is built in the
browser and delivered from memory. On those two tabs the Logs button fetches
the tail of a server-side log (`webui-backend.log`, and the `alice.log` that
`bb84-kme-a` writes) through `GET /api/logs/download/<service>`, so it is the
one export that needs the backend. The toolbar sends `POST /api/exports/save`
only when the visitor ticks "copy to shared gallery", which is off by default,
and `GET /api/exports/list` only when the Saved-exports picker is opened.
Neither is needed for the export itself.

The four pages that carry the project's actual argument — the E2E hybrid
exchange, the paper reproduction, BB84 and the PQC validator — all work
without a backend.

---

## 2. Without a backend, on your own machine

```sh
cd services/webui-frontend && npm ci && npx vite build && npx vite preview
```

Any static file server does, if it answers unknown paths with `index.html`: the
router uses real paths, not hashes, and without that rule a deep link such as
`/paper-flow` returns 404 on reload. The six backend pages above lose their
content. The ways to start the backend as well are in
[`../deploy/README.md`](../deploy/README.md).

---

## 3. What must not be assumed

- **The client-side pages are genuinely client-side.** Verified by recording the
  resource timeline during a run on `/e2e` and `/paper-flow`: zero `/api` and
  zero WebSocket requests. `VERIFICATION_CHECKLIST.md` item 4.6.2 asserts this
  with a command, so it stays true.
- **Exports download from memory first.** `services/webui-frontend/src/lib/exporters.ts`
  hands the file to the browser, and posts a copy to `/api/exports/save` only
  when the visitor asked for one; that copy only feeds the Saved-exports
  picker, which a static-only deployment lacks. The exception is the Logs
  button on `/` and `/?tab=rounds`, whose file is a server log and so comes
  from `GET /api/logs/download/<service>`.
- **The server-side switches matter if others can reach the backend.** Live parameter
  overrides and deleting from the shared export gallery are both off by
  default, container control no longer exists, and the rate limit is always
  on; what each switch does is in
  [`webui-pages.md`](webui-pages.md#server-side-switches).
