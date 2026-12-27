# Architecture

## 1. Layered model (matches `references/PQC-Enhanced_QKD_Networks_A_Layered_Approach.pdf`)

```
+---------------------------------------------------------------------+
| Layer 3 — End-to-end PQC and the data tunnel                        |
| Rosenpass in alice and bob; its exchange runs between the two wg0   |
| addresses (UDP 9997), so it travels inside the hop tunnel; the      |
| lower wg0 address initiates, the other end only answers             |
| Output: the preshared key of wg1, written by Rosenpass itself       |
| wg1 (alice 10.0.1.1, bob 10.0.1.2) has the peer's wg0 address as    |
| its endpoint, so every wg1 packet is carried inside wg0             |
+---------------------------------------------------------------------+
| Layer 2 — Transport orchestration                                   |
| arnika (Go; submodules/arnika at 6210bd8, the tag v2.0.0)           |
| - ETSI 014 client (plain HTTP; mTLS not implemented)                |
| - PQC-HPKE round with its peer over arnika's own UDP socket:        |
|   HPKE Base mode (RFC 9180), MLKEM1024-P384, HKDF-SHA384            |
| - HKDF-SHA3-256(qkd || pqc) -> 32B PSK                              |
| - wgctrl netlink call -> writes PSK to wg0 peer entry               |
+---------------------------------------------------------------------+
| Layer 1 — Hop encryption                                            |
| WireGuard wg0 between alice and bob (or alice-charlie-bob)          |
| ChaCha20-Poly1305 + Noise + PSK                                     |
| PSK written by arnika every `ARNIKA_INTERVAL` (30s default);        |
| WireGuard mixes it in at its next handshake (section 3)             |
+---------------------------------------------------------------------+
```

## 2. Container topology

| Container | Compose file (profile) | Image source | Networks | Privileges |
|---|---|---|---|---|
| `bb84-kme-a` | `docker-compose.yml` | `services/bb84-kme/` | qkd-net, mgmt-net (qkd-net only on the public host) | none |
| `bb84-kme-b` | `docker-compose.yml` | `services/bb84-kme/` (same image) | qkd-net, mgmt-net (qkd-net only on the public host) | none |
| `alice` | `docker-compose.yml` | `nodes/alice/Dockerfile` | qkd-net, wan-net | NET_ADMIN, SYS_MODULE, `/dev/net/tun` |
| `bob` | `docker-compose.yml` | `nodes/alice/Dockerfile` (same image) | qkd-net, wan-net | NET_ADMIN, SYS_MODULE, `/dev/net/tun` |
| `webui-backend` | `docker-compose.yml` | `services/webui-backend/` | mgmt-net, qkd-net, status-net (on the public host mgmt-net, status-net, backend-net: it reads the KMEs through `kme-relay`) | none; no Docker socket and no Docker SDK |
| `stack-status` | `docker-compose.yml` | `services/stack-status/Dockerfile` | status-net | the Docker socket, mounted read-only as a file (the Docker API behind it is not read-only); read-only root filesystem, every capability dropped, no published port |
| `webui-frontend` | `docker-compose.yml` | `services/webui-frontend/` | mgmt-net | none |
| `pqc-validator` | `docker-compose.yml` | `services/pqc-validator/Dockerfile` | mgmt-net, qkd-net (backend-net only on the public host) | none; no published port |
| `alice-ipsec` | `docker-compose.strongswan.yml` (`ipsec`) | `nodes/strongswan/Dockerfile` | qkd-net, wan-net | NET_ADMIN, SYS_MODULE |
| `bob-ipsec` | `docker-compose.strongswan.yml` (`ipsec`) | `nodes/strongswan/Dockerfile` (same image) | qkd-net, wan-net | NET_ADMIN, SYS_MODULE |
| `charlie` | `docker-compose.multihop.yml` (`multihop`) | `nodes/alice/Dockerfile` (same image) | qkd-net, wan-net | NET_ADMIN, SYS_MODULE, `/dev/net/tun` |
| `qkdnetsim-kme` | `docker-compose.qkdnetsim.yml` (`crossvalidate`) | `services/qkdnetsim-kme/Dockerfile` | qkd-net, mgmt-net | none; no published port |
| `pqc-tls` | `docker-compose.tls.yml` (`tls`) | `services/pqc-tls-demo/Dockerfile.oqs-provider` or `Dockerfile.openssl35-native`, the one `PQC_PROVIDER` names (`oqs` or `native`; any other value is refused) | tls-net, internal and its own | none; read-only root filesystem, every capability dropped, no published port; not on the public host |
| `caddy` | `deploy/docker-compose.cloud.yml` | upstream `caddy:2-alpine` | mgmt-net | publishes 80 and 443 |
| `kme-relay` | `deploy/docker-compose.cloud.yml` | upstream `caddy:2-alpine` with `deploy/kme-relay.Caddyfile` | qkd-net, backend-net | none; no published port; passes only the KME GET routes `webui-backend` reads, 403 for anything else |

Only the first eight start with a plain `docker compose up`. The rest come from
an overlay and, where shown, its profile.

`stack-status` is the one container that mounts the Docker socket. The
backend answers the internet, so it holds neither the socket nor the Docker
SDK: what it reports about containers -- their status, bounded log tails and
log windows, `wg show wg0` and `wg show wg1` in the WireGuard nodes, `swanctl
--list-sas` and `--list-conns` in the IPsec nodes -- it asks `stack-status`
for, over `STACK_STATUS_URL`. `stack-status` serves that and nothing else: a
fixed API, GET only, with the containers each route may read, the commands it
may run and the bounds of its parameters taken from
`services/webui-backend/app/stack_contract.py`, the one file both services
import (its image copies it in). No route starts, stops, creates or removes a
container. Without `STACK_STATUS_URL`, as in the sim-only demo overlay, which
runs no `stack-status`, those routes say the data is not available on that
deployment.

Each KME serves two key-delivery interfaces over one key pool: ETSI GS QKD 014
(`/api/v1/keys/...`, what arnika uses) and ETSI GS QKD 004 V2.1.1
(`/etsi004/v2.1.1/...`, this project's HTTP binding, off by default; see
[`docs/etsi004-binding.md`](docs/etsi004-binding.md)). Neither is published to
the host.

Networks:
- `qkd-net` — `internal: true`. KME ↔ arnika, KME-KME key sync, and the 004 stream exchange (`/internal/etsi004/...`). No host bridge.
- `wan-net` — simulated public Internet. The `wg0` and IKEv2 endpoints. `wg1` and the Rosenpass exchange run between the two `wg0` IPs (the lower one initiates each Rosenpass exchange, the other answers), so on `wan-net` they appear only as `wg0` traffic.
- `mgmt-net` — WebUI plane. Exposes 5173 and 8000 to host. On the public host it is also where Caddy and any site a `caddy.d/` drop-in proxies to sit, so `deploy/docker-compose.cloud.yml` takes the KMEs and `pqc-validator` off it, and takes `webui-backend` off `qkd-net`: on the public host nothing on `mgmt-net` shares a network with a KME.
- `status-net` — `internal: true`. `webui-backend` and `stack-status` only, so the one service with the Docker socket is reachable from the one service that needs it, and from nothing on `mgmt-net`. No host bridge, no published port.
- `backend-net` — public host only (`deploy/docker-compose.cloud.yml`), `internal: true`. `webui-backend`, `kme-relay` and `pqc-validator`. The backend reaches the KMEs only through the relay, which passes the GET routes it reads (`deploy/kme-relay.Caddyfile`); the key API, `/internal/sync`, the 004 binding and the simulator's write routes answer 403 there.

## 3. Data flow (one PSK rotation on the WireGuard lane)

```
start every wg0 and wg1 peer is created with a random placeholder PSK that
      only its own node knows, so no handshake completes on either
      interface until arnika (wg0) or Rosenpass (wg1) has installed the same
      key on both ends; the WireGuard entrypoint starts the PRIMARY's arnika
      at the next wall-clock multiple of ARNIKA_INTERVAL, which is also where
      arnika's own intervals begin, since it numbers them by the clock, and
      the BACKUP's at once (below the diagram)
each  the two arnika peers run one PQC-HPKE round on their existing UDP
round socket, every PQC_ROUND_INTERVAL (arnika's default is the rotation
      interval, 30 s here): the round's initiator, always the PRIMARY, sends
      a fresh MLKEM1024-P384 public key, the responder encapsulates and both
      export 32 bytes; confirmation tags go both ways, and each side
      publishes the round's key only once the peer's tag matches
T+0   bb84-kme-a runs a key-production round with the configured simulator
      backend (`simulator.backend` in config/qkd_params.yaml; simqn by default)
T+0.1 reconciliation produces a 256-bit secret key, base64-encoded
T+0.1 KME-a stores key by UUID and POSTs /internal/sync to KME-b
T+0.2 the PRIMARY arnika (fixed by configuration: the node given
      SERVER_ADDRESS, alice; `config.go` IsPrimary) polls
      /api/v1/keys/<peer SAE>/enc_keys?number=1&size=256
T+0.2 it receives {keys: [{key_ID, key}]}, checks that it can build its PSK,
      and sends key_ID to the BACKUP's :9999 over UDP, AES-256-GCM encrypted
      and HMAC-SHA256 signed under keys derived from ARNIKA_PSK (the HMAC key
      also from the sender's role), with a timestamp window and a cache of
      the datagrams already processed against replay
T+0.3 the BACKUP arnika (bob, given LISTEN_ADDRESS) receives key_ID, calls
      .../dec_keys?key_ID=..., builds its PSK = HKDF-SHA3-256(qkd || latest
      published PQC-HPKE key), writes it as the wg0 peer's preshared key via
      netlink, and only then ACKs, naming the PQC-HPKE round it used
T+0.3 the PRIMARY builds its PSK from that round's key and writes it only
      after that ACK. In QkdAndPqcRequired a
      missing ACK, a missing key_id, a missing PQC key or a KMS answer that
      leaves less than ARNIKA_PEER_TIMEOUT of the interval installs a random
      PSK instead, so a failed rotation invalidates wg0 rather than extending
      the previous key
later The new PSK takes effect at WireGuard's NEXT handshake. arnika only
      overwrites the peer entry; it triggers no handshake. The entrypoint sets
      persistent-keepalive 25, so traffic always flows and the initiator
      re-handshakes every REKEY_AFTER_TIME = 120 s. With ARNIKA_INTERVAL=30s,
      roughly three of every four PSKs are replaced before any handshake uses
      them; each handshake uses the PSK installed most recently before it.
apart Rosenpass in alice and bob exchanges keys between the wg0 addresses
      (UDP 9997), inside wg0, on its own schedule: the lower wg0 address
      initiates every exchange, about every 130 s, and the other end only
      answers. Each new key becomes wg1's preshared key; arnika never sees it
```

Two properties of the pinned arnika, both from reading its code and neither
measured here: the two peers derive their PSKs from the same PQC-HPKE round,
because the BACKUP names the round it used in its ACK
(`transport/server.go:294-300`) and the PRIMARY derives from that round
(`main.go:401-405`), where up to `0bb8401` each read "the latest published"
key and a round published between the two reads gave them different PSKs
until the next rekey; and because the BACKUP installs before it ACKs and the
PRIMARY after, the two nodes do not install at the same moment. What the
second means for the IPsec lane is in
[`docs/vici-ppk.md`](docs/vici-ppk.md#2026-09-26-arnika-51-head-what-changes-for-the-rotation-race).

Since #51 a BACKUP whose interval ends without a `key_id` fails closed, so
the two ends have to agree on where the intervals fall and on their numbers.
At the pin arnika numbers each interval by the system clock, the Unix time
divided by the interval (`intervalAt`, `main.go:158-164`, called at the top of
the PRIMARY's loop, `main.go:334-338`, and of the BACKUP's watchdog,
`main.go:410-414`), and sleeps to that interval's end (`main.go:339` and
`main.go:415`). Two processes whose clocks agree therefore agree on the
interval number whatever their start times, and since arnika #60 no role is
elected from it: the PRIMARY and the BACKUP are fixed by configuration. That
is read from the code, not measured here. At `f4cf9ba`, the pin
until 2026-11-21, each process instead counted the ticks of its own ticker
from its own start (`main.go:327-333` there), and the ticker re-based after
its own processing. When the BACKUP's boundary lagged the PRIMARY's by more
than the PRIMARY's KMS fetch time, the PRIMARY's `key_id` could arrive before
the BACKUP's boundary ("early") and was then counted in the BACKUP's previous
interval. The BACKUP failed closed at the end of the current interval only if
the next interval's `key_id` was not early too, which in practice meant at
its BACKUP-to-PRIMARY transitions. That is an inference from that code. In
short local runs at `f4cf9ba` without alignment the later-started node did
this at the end of 13 of its 21 BACKUP intervals over three WireGuard runs,
and in one IPsec run of about 6 minutes it received early `key_id`s in nine
intervals and invalidated at two of them, each before an interval in which it
was PRIMARY, while the offset between the two ends went from about 255 ms to
about 217 ms over 12 intervals (observations, not a measurement). So the
WireGuard entrypoint holds arnika back to the next wall-clock multiple of the
interval, which restored the start synchronisation that lane had while arnika
waited for the first Rosenpass key; at the pin the wait no longer decides
where the intervals fall, and only a PRIMARY waits, since a BACKUP that waited
for the boundary would come up after that boundary's PQC-HPKE round had given
up. The IPsec entrypoint deliberately does not wait: the before/after
measurement compares that lane, so its two arms run the same entrypoint start
behaviour, and the start offset itself is measured in each arm. The two nodes
of a pair are still recreated together: at `f4cf9ba` a node restarted alone
came back with a different count from its peer's, and the elections stopped
being complementary; and since #60 changed the HMAC direction labels and the
ACK payload, the two must run the same arnika
([`docs/BUILD.md`](docs/BUILD.md#73-starting-arnika-on-the-interval-boundary)).

## 4. The IPsec lane

The strongSwan lane (`docker-compose.strongswan.yml`, profile `ipsec`) is a
second consumer of the same KMEs, not a second output of the WireGuard lane's
arnika:

- `alice-ipsec` and `bob-ipsec` run **their own** arnika instances
  (`alice-ipsec` the PRIMARY, `bob-ipsec` the BACKUP listening on UDP
  `:9998`) against the same KMEs, and agree their
  own PQC-HPKE keys over that socket. Nothing on this lane reads Rosenpass
  output, and no Rosenpass runs in these containers.
- Their arnika is built with the VICI key writer
  (`services/arnika-vici/`, package `repositories/swanvici`, wired by
  `wire_strongswan_vici.go` under `-tags strongswan_vici`) instead of the
  netlink one. It implements upstream's one-method key-writer port,
  `SetPSK(psk []byte) error`; invalidation and the write lock live in
  arnika's `KeyWriterService`. It hands the HKDF output to charon over the
  VICI socket as an RFC 8784
  Post-quantum Preshared Key (`load-shared`, type `ppk`), not as an IKEv2 PSK:
  a PSK only authenticates, while a PPK is mixed into `SK_d`, `SK_pi` and
  `SK_pr`.
- A PPK applies to the initial IKE SA only, so each rotation is consumed by a
  full reauthentication, which the initiator (`VICI_IKE_ROLE`) requests over
  VICI after loading the new key. `ppk_required = yes` on both ends makes a
  missing or mismatched PPK an authentication failure rather than a silent
  fallback to `NO_PPK_AUTH`.
- The key exchange itself is RFC 9370 hybrid IKEv2: ECP-256 plus ML-KEM-768
  (`ke1_mlkem768`).

The mechanism, the rotation sequence and the open issues are in
[`docs/vici-ppk.md`](docs/vici-ppk.md).

## 5. Critical reused arnika code paths

These are the points we depend on; changing them in upstream arnika would require
contract updates here. Line numbers are at the pinned submodule commit,
`6210bd8`, arnika's release tag v2.0.0 (2026-12-07). They differ from the
numbers at the previous pin, `0bb8401` (`main` after PR #51, merged on
2026-11-20 as `c850db6`, and the four pull requests #54 to #57 that harden its
key_id exchange): PR #60, merged on 2026-12-01 as `cd11bea`, replaces
`main.go`'s per-interval election with fixed roles, splitting its loop into
`runPrimary`, `rotateAsPrimary`, `runBackup` and `runBackupWatchdog`, and
reworks `config/config.go`, `auth/auth.go`, `transport/server.go`,
`repositories/kms/kms.go` and `repositories/pqchpke/pqchpke.go`. After #60,
v2.0.0 adds one line to `main.go` (the `flag.Parse()` that makes `-version`
and `-help` work again), so its numbers from line 193 on are one higher than
at `cd11bea`; adds a FIPS 140-3 banner line and its helper to
`config/config.go`, which moves that file's later numbers by 1, 2 or 15; and
has `auth/auth.go` seal and open with Go's random-nonce AES-GCM, in the same
nonce, ciphertext and tag layout. At `f4cf9ba` (#51's head as of
2026-09-24), the pin before `0bb8401`, the numbers differed again: #51's later
commit `da00e6d` dropped comments, `a2d1734` added a `PqcOnly` mode,
`000a72d` numbered the QKD intervals by the system clock, and #57 added a
branch to the PRIMARY's path that skips an interval when the KMS answers too
late in it.

| Symbol | File:Lines | Why we depend |
|---|---|---|
| `setPSK()`, `buildPSK()`, `writePSK()` | `submodules/arnika/main.go:48-52`, `:74-133`, `:135-147` | Drive the rotation; `writePSK` logs `msg="PSK configured on WireGuard interface"` (`:144`), the line the smoke tests grep |
| `kms.Repository.GetNewKey()` | `submodules/arnika/repositories/kms/kms.go:99-101` | Defines `enc_keys?number=1&size=256` URL |
| `kms.Repository.GetKeyByID()` | `submodules/arnika/repositories/kms/kms.go:103-109` | Defines `dec_keys?key_ID=...` URL (`:107`) |
| `type kmsKey struct` | `submodules/arnika/repositories/kms/kms.go:44-47` | JSON field names `key_ID` + `key` — exactly what our Python KME emits |
| `DeriveKey()` | `submodules/arnika/kdf/kdf.go:14-33` | HKDF-SHA3-256 contract shown in the Sankey of `/?tab=keys` (the Manim scene in `animations/` is not rendered or shipped); the same derivation as at the earlier pins `0bb8401`, `f4cf9ba` and `3a8cc13`: the file is the same at `0bb8401` as at the pin, the copies at `f4cf9ba` and `3a8cc13` are byte-identical, and the pin's differs from theirs only in a renamed local variable and dropped comments |
| `pqcSuite()` | `submodules/arnika/repositories/pqchpke/pqchpke.go:152-154` | The PQC half: MLKEM1024-P384, HKDF-SHA384, export-only |
| `keyWriterRepository` | `submodules/arnika/services/keywriter.go:12-14` | The one-method port (`SetPSK(psk []byte) error`) the VICI adapter implements |
| `RunKeyIDWorker()` | `submodules/arnika/transport/server.go:369-387` | The BACKUP installs its key before it ACKs, and the ACK names the PQC-HPKE round it used (`transport/server.go:294-300`); the PRIMARY sends the key_ID and writes after the ACK, from that round (`main.go:382-405`) |
| `IsPrimary()` | `submodules/arnika/config/config.go:86-89` | The role, fixed by configuration since PR #60: `SERVER_ADDRESS` makes the PRIMARY, `LISTEN_ADDRESS` the BACKUP, and `Parse` refuses both or neither (`:187-191`); why each pair's compose services set exactly one each (`tests/test_arnika_peers_have_fixed_roles.py`). The role also picks each direction's HMAC key (`auth/auth.go`, `DirectionFor`); up to `0bb8401` the role was elected per interval and the ARNIKA_ID parity picked that key |
| Operational modes | `submodules/arnika/config/config.go:37`, validated at `:252-257` | 5 modes (`PqcOnly` is new since `f4cf9ba`); every node of this deployment runs `QkdAndPqcRequired`, and both peers must use the same one. The WebUI does not select a mode |

## 6. Why this matches the paper

| Paper claim | Implementation correspondence |
|---|---|
| WireGuard PSK rotated periodically per hop | `ARNIKA_INTERVAL` (default 30s in PoC, 120s in paper) |
| ETSI GS QKD 014 between KME and Arnika | `services/bb84-kme/app/etsi014.py` mounts `/api/v1/keys/{SAE}/...`, which is the `KMS_URL` base arnika is configured with; arnika appends `/enc_keys?number=1&size=256` (`repositories/kms/kms.go:100`) or `/dec_keys?key_ID=...` (`kms.go:107`), builds a GET for `r.baseURL+path` at `kms.go:126` and issues it at `kms.go:129` (`r.conn.Do(req)`) |
| PQC E2E via Rosenpass, carried over the QKD-secured hop tunnel (4.2) | Rosenpass in alice and bob exchanges between the two `wg0` addresses, the lower address initiating and the other answering, and writes the preshared key of `wg1`, the end-to-end data tunnel whose packets travel inside `wg0`. It does not feed arnika: arnika's PQC half is its own PQC-HPKE round, fused with the QKD key via HKDF (`kdf/kdf.go`) into `wg0`'s key, which the paper's hop key does not include |
| Layered composability (compromise of one layer ≠ catastrophe) | Three Docker networks isolate planes; data in `wg1` is encrypted under `wg1`'s session keys, which mix in Rosenpass's key, and then again under `wg0`'s, which mix in arnika's; mode `QkdAndPqcRequired` makes `wg0` require both the QKD and the PQC-HPKE key |
| Setup time scales with slowest QKD hop, not cumulative | **Not measured.** `benchmarks/handshake_timer.py` samples ONE container's handshake age over time (`--container`, `--duration`; output `epoch,handshake_age_s`). It varies no chain length and has no hop dimension, so nothing in it could distinguish scaling-with-slowest-hop from scaling-cumulatively. No handshake-age series has been captured, so `tools/compare_to_paper.py` reports this project's side as `"ours": {"n": 0}` with a note saying why. |
| Forward secrecy at both QKD and PQC layers | Independent rotation: the BB84 producer triggers the QKD refresh, each PQC-HPKE round uses a fresh key pair, and Rosenpass renews `wg1`'s key on its own schedule |

## 7. Repository layout

The main tracked entries, from `git ls-files` and `.gitmodules`.

```
pqc-qkd-HybridNetwork/
├── README.md                          # Entry point and documentation index
├── ARCHITECTURE.md                    # This file
├── VERIFICATION_CHECKLIST.md          # Manual and CI-backed verification rows
├── LICENSE, NOTICE
├── docker-compose.yml                 # Default topology (8 services)
├── docker-compose.strongswan.yml      # IPsec lane (profile ipsec)
├── docker-compose.multihop.yml        # Adds the Charlie relay (profile multihop)
├── docker-compose.qkdnetsim.yml       # Second ETSI 014 server (profile crossvalidate)
├── docker-compose.tls.yml             # One PQC TLS lane, the one PQC_PROVIDER names (profile tls)
├── .env.example                       # Sample environment for a local stack
├── Makefile                           # build / up / smoke / bench / lint / test
├── .github/workflows/ci.yml           # CI
├── .github/workflows/ci-interop.yml   # CI interop: the jobs that hold the labs to other implementations
├── references/                        # Reference papers (only where the licence permits)
├── submodules/                        # Git submodules, pinned and unmodified
│   ├── arnika/                        # Go; built into the node images (the tag v2.0.0, 6210bd8)
│   ├── rosenpass/                     # PQC handshake daemon keying wg1, built into the node image
│   ├── strongswan/                    # IKEv2 daemon, built into the IPsec image
│   ├── wgephemeralpeer/               # Mullvad ephemeral-peer reference (not built)
│   ├── liboqs/                        # NIST PQC library for pqc-validator and pqc-tls-demo
│   ├── oqs-provider/                  # OpenSSL provider for the pqc-tls-demo agility lane
│   ├── SimQN/                         # BB84 simulator backend
│   ├── SeQUeNCe/                      # Photonic discrete-event simulator backend
│   ├── strawberryfields/              # CV-QKD (GG02) backend
│   ├── tno-qkd-key-rate/              # TNO-Quantum decoy-state key-rate engine (cross-check)
│   ├── qkdnetsim/                     # NS-3 qkdnetsim; compiled by qkdnetsim-kme, not run
│   ├── openQKDsecurity/               # MATLAB SDP toolkit (vendored, not used)
│   ├── qkd_kme_server/                # Rust ETSI 014 KME (vendored, not built)
│   ├── qkd-pqc-paper-supplementary/   # Spooren et al. containerlab supplementary files
│   ├── cyclonedx-specification/       # CycloneDX 1.7 schema and registry, read by the CBOM tests
│   ├── bc-java/                       # Bouncy Castle 1.87, built in CI to check /ca and /pgp (not in an image)
│   ├── pkilint/                       # pkilint 0.13.5, installed in CI to lint what /ca makes (not in an image)
│   ├── cfssl/                         # cfssl 1.7.2, built in CI to make an ML-DSA hierarchy /ca checks (not in an image)
│   └── wycheproof/                    # Project Wycheproof's test vectors, run through /tls's key-share checks
├── config/
│   ├── qkd_params.yaml                # Single source of truth (hot-reloaded)
│   └── qkd_keyrate_table.json         # Pre-computed SKR table (Lo-Ma 2005 + Lim 2014)
├── services/
│   ├── bb84-kme/                      # Python KME: pluggable QKD backends, ETSI 014 REST,
│   │   │                              #   ETSI 004 V2.1.1 binding (off by default)
│   │   └── app/backends/              # qutip / simqn / sequence / cvqkd / composite / qkdnetsim_proxy / tno
│   ├── webui-backend/                 # FastAPI API behind the dashboard; app/stack_contract.py
│   │                                  #   is the allow-list stack-status serves by
│   ├── stack-status/                  # The only holder of the Docker socket: a fixed GET API
│   │                                  #   on status-net (standard-library HTTP + Docker SDK)
│   ├── webui-frontend/                # React/Vite dashboard, 18 routes incl. /e2e,
│   │                                  #   /paper-flow, the /protocol-lab simulation,
│   │                                  #   the /qkd-protocols and /cv-qkd models and the /pki lab
│   ├── pqc-validator/                 # liboqs; @noble-vs-liboqs ML-KEM interop
│   ├── pqc-tls-demo/                  # The two PQC TLS lanes; docker-compose.tls.yml runs one
│   ├── arnika-vici/                   # strongSwan VICI key writer for arnika (RFC 8784 PPK)
│   └── qkdnetsim-kme/                 # 2nd ETSI 014 server (Flask; image builds NS-3, does not run it)
├── nodes/
│   ├── alice/                         # WireGuard node image; bob and charlie reuse it
│   └── strongswan/                    # IPsec node image (alice-ipsec, bob-ipsec)
├── deploy/                            # Single-host cloud and demo overlays, Caddy, deploy scripts
├── scripts/                           # Release gates and external audits
├── tools/                             # Precompute and paper-comparison scripts (Python)
├── pki/                               # mTLS cert generation (`make pki`; nothing consumes the output yet)
├── animations/                        # Manim scenes (.py)
├── benchmarks/                        # Latency / throughput scripts
├── tests/                             # pytest contract, unit and repository-guard tests
└── docs/                              # keyrate, vici-ppk, references, roadmap, decisions,
                                       #   phases, paper_mapping, THIRD_PARTY_NOTICES, ...
```

---

## Appendix A. Phase history

How the system arrived at this shape, phase by phase, is kept in
[`docs/phases.md`](docs/phases.md); sections 1-7 above describe what runs today.
