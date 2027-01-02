# The stack behind a reverse proxy, on your own machine (`deploy/`)

The base `docker-compose.yml` publishes the WebUI's own ports. The overlays here put the
stack behind Caddy instead, with the response headers and the network layout that CI checks,
so that both can be tried and tested locally. `docs/BUILD.md` has the prerequisites and the
plain local start.

| File | Purpose |
|---|---|
| `docker-compose.cloud.yml` | Overlay for the full stack: Caddy is the only service with a published port, the KMEs and `pqc-validator` leave the network the proxy is on, and `webui-backend` reads the KMEs through `kme-relay`. Use it with the base compose file. |
| `docker-compose.demo.yml` | Overlay for the **simulation-only** stack: `DEMO_MODE=1`, no privileged WG nodes and no `stack-status`, so no container mounts `docker.sock`; `STACK_STATUS_URL` is emptied, and the container-status, log and VPN routes say their data is not available here. The E2E / Paper / Physics / BB84 pages run **client-side** (browser JS + Web Worker/WebGPU, real `@noble` crypto). |
| `Caddyfile` | The proxy to `webui-frontend`, the response headers and the filtered access log. |
| `kme-relay.Caddyfile` | The KME GET routes `webui-backend` may read; everything else answers 403. |
| `caddy.d/` | Extra Caddy sites (`*.caddy`, gitignored), imported by the `Caddyfile`. |
| `.env.example` | Copy it to `.env` at the repository root for these overlays. |

## Start it

```sh
git submodule update --init --recursive
cp deploy/.env.example .env      # set ARNIKA_PSK: openssl rand -base64 32
docker compose -f docker-compose.yml -f deploy/docker-compose.cloud.yml up -d --build
```

The WebUI is then at `http://localhost/`: `PUBLIC_HOST=:80` in the example file is Caddy's way
of saying plain HTTP on every name, and no certificate is asked for. Ports 80
and 443 must be free. Add
`-f docker-compose.strongswan.yml --profile ipsec` for the IPsec lane.

The full stack needs the `wireguard` kernel module and VPN containers that may change their own
network (`NET_ADMIN`, `/dev/net/tun`), at least 4 GB of RAM (8 GB to build everything) and
about 15 GB of free disk. It runs on x86-64 and on arm64 Linux: CI builds the images and starts
both VPN lanes on each. Docker Desktop on a Mac or on Windows brings a Linux kernel of its own,
and the lanes have not been tried on it. The simulation-only stack needs no kernel
module and no privileged container, and much less memory and disk:

```sh
docker compose -f docker-compose.yml -f deploy/docker-compose.demo.yml \
  up -d --build bb84-kme-a bb84-kme-b pqc-validator webui-backend webui-frontend
```

It has no proxy: the WebUI is at `http://localhost:5173/`. Which pages need a backend at all is
in [`../docs/deployment-economics.md`](../docs/deployment-economics.md), and the switches the
backend reads are in [`../docs/BUILD.md` section 7](../docs/BUILD.md#7-configuration).

## Check it

```sh
sh scripts/check-public-headers.sh http://localhost      # the headers are those of the Caddyfile
sh scripts/verify-demo-hardening.sh http://localhost     # the switches, seen from outside
python3 scripts/protocol_lab_smoke.py --base http://localhost   # the Protocol Lab in depth
python3 scripts/spa_tabs_smoke.py --base http://localhost       # every tab, every control, the exports
```

The last two need Chrome and take about fifteen minutes together. CI runs both against the
build on every pull request.

Caddy reads the `Caddyfile` through a single-file bind mount, and git replaces the file rather
than editing it, so a running container keeps the old one. After a change or a pull:

```sh
docker compose -f docker-compose.yml -f deploy/docker-compose.cloud.yml \
  up -d --no-deps --force-recreate caddy
```

## When `bb84-kme-a` does not start

`bb84-kme-b` (and `alice`/`bob`) then only report `Error dependency bb84-kme-a failed to
start`, because they depend on it. Read the actual error first:

```sh
docker compose -f docker-compose.yml build bb84-kme-a   # a build error
docker compose -f docker-compose.yml logs bb84-kme-a    # a runtime error
```

1. **A QKD-backend submodule was empty when the image was built, or the configured backend fails at runtime.**
   The KME default backend is **`simqn`** in `config/qkd_params.yaml`, but **`deploy/.env.example` sets `cvqkd`** (`SIMULATOR_BACKEND`), and the env var wins (`docker-compose.yml` reads `${SIMULATOR_BACKEND:-}`). Diagnose against the backend actually configured.
   The bb84-kme image installs SimQN / SeQUeNCe / Strawberry Fields / TNO from `submodules/` at build
   time, and each install must succeed: an empty submodule (clone failed, or cloned without
   `--recurse-submodules`) fails the **build**, with pip's error, rather than producing an image
   without that backend.

   | `SIMULATOR_BACKEND` | Submodule it needs |
   |---|---|
   | `cvqkd` (`deploy/.env.example`) | `submodules/strawberryfields` |
   | `simqn` (the config default) | `submodules/SimQN` |
   | `sequence` | `submodules/SeQUeNCe` |
   | `tno` | `submodules/tno-qkd-key-rate` |
   | `qutip` | none |

   - **(a) Populate the submodule and rebuild.** For `cvqkd`:
     ```sh
     git submodule update --init --force --recursive submodules/strawberryfields
     ls submodules/strawberryfields/setup.py        # must exist
     docker compose ... up -d --build --force-recreate bb84-kme-a bb84-kme-b
     ```
   - **(b) Run on the built-in `qutip` backend.** If the image built but the configured backend fails
     when the KME starts, `qutip` (in `requirements.txt`, no submodule) always constructs. Set the
     override and recreate the KMEs:
     ```sh
     SIMULATOR_BACKEND=qutip docker compose -f docker-compose.yml \
       -f deploy/docker-compose.cloud.yml up -d --force-recreate bb84-kme-a bb84-kme-b
     ```
     The Physics page's backend selector cannot change the KMEs under this overlay:
     `deploy/.env.example` keeps `ENABLE_LIVE_PARAM_OVERRIDES=false`, and `kme-relay` answers
     any write to a KME with 403 even where it is set. Recreate the KMEs as above instead.
   - **(c) Runtime fallback.** With no override, `KeyPool.__init__` degrades a backend whose
     constructor raises to `qutip` and logs an error naming it, so the KME does not die on boot.
     (a)/(b) are preferred because they make the choice explicit rather than silent.
2. **The build ran out of memory or disk.** Compare `free -m` and `df -h /` with the figures
   above.

## Counting page loads by route

The public site writes one access log, so that the pages people arrive at can be counted
(`deploy/Caddyfile`, the `log access` block). It holds no visitor data: Caddy's log filter
deletes the client's address and port, every request header (the User-Agent and cookies
included), the TLS details, the user ID and the response headers before a line is written,
so each line keeps only the time, method, host, path, status, size and duration. The log
goes to a file in the `caddy-data` volume (`/data/access/pqcqkd.log`, rolled at 10 MiB, two
kept), not to stdout, so `docker logs caddy` and `/api/logs` never carry it
(`tests/test_public_caddy_access_log.py`).

`scripts/count_route_visits.py` counts the lines by route and prints counts only:

```sh
docker exec caddy cat /data/access/pqcqkd.log | python3 -I scripts/count_route_visits.py --since-days 7
```

A route is a path of the single-page app with no file extension, outside `/assets/` and
`/api/`, answered 200 or 304 to a GET. These are page loads, not visitors: moving between tabs
inside the page does not reach the server, and nothing tells two loads by the same person, or a
crawler, apart. A log line that still carries an address, a header or TLS details stops the
counter (`tests/test_count_route_visits.py`).

Requests that carry the header `X-Pqcqkd-Probe` are not logged at all (`log_skip`), so that
checks of the page are not counted as people's loads. The browser gates send it
(`scripts/spa_tabs_smoke.py`, `scripts/protocol_lab_smoke.py`, `scripts/webui_layout_sweep.mjs`),
and an uptime check of the page should too (`-H 'X-Pqcqkd-Probe: uptime'`), or its loads are
counted as well. A check made by hand in an ordinary browser is counted like any other load.

To stop counting, remove the `log access` block and recreate caddy;
`docker exec caddy rm -rf /data/access` removes what was logged.

> Per-dependency licence terms are in
> [`../docs/THIRD_PARTY_NOTICES.md`](../docs/THIRD_PARTY_NOTICES.md).
