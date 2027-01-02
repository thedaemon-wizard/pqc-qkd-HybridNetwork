#!/usr/bin/env python3
"""The chain bob - alice - charlie: is every leg of the WireGuard lane keyed by an arnika instance of its own, and in use?

    docker compose -f docker-compose.yml -f docker-compose.multihop.yml --profile multihop up -d alice bob charlie bb84-kme-a bb84-kme-b
    python3 -I scripts/multihop_smoke.py            # waits up to 240 s, or the seconds given; exit 1 says which leg of which node is wrong

For each peer of each node: a key that arnika wrote for that peer, and a handshake later than the first of those writes. The entrypoint gives every peer
a random key that only its own node has, so a handshake after the write shows that both ends hold arnika's key, which a ping alone does not
(VERIFICATION_CHECKLIST.md, row 3.5).
"""
from __future__ import annotations

import datetime as dt
import re
import subprocess
import sys
import time

PEERS = {"alice": 2, "bob": 1, "charlie": 1}
REACHED = {"alice": ("10.0.0.2", "10.0.0.3"), "bob": ("10.0.0.1",), "charlie": ("10.0.0.1",)}
WRITTEN_WITHIN = 120  # seconds: four rounds of 30 s
REJECT_AFTER_TIME = 180  # seconds, WireGuard's: an older session carries nothing


def sh(*cmd: str) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, errors="replace")
    return r.stdout + (r.stderr if cmd[1] == "logs" else "")


def when(line: str) -> float:
    return dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d*Z.*", r"\1+00:00", line.split()[0])).timestamp()


def wrong(node: str, peers: list[str], log: str, handshakes: dict[str, int], now: float) -> list[str]:
    """What is not as it should be on a node, from its peers' public keys, its log with times since it started, and the time of each peer's last handshake."""
    out = [] if len(peers) == PEERS[node] else [f"{node}: {len(peers)} peers on wg0, not {PEERS[node]}"]
    for p in peers:
        writes = [x for x in log.splitlines() if "PSK configured on WireGuard interface" in x and p in x]
        if not writes:
            out.append(f"{node}: arnika wrote no key for the peer {p[:8]}...")
            continue
        first = when(writes[0])
        last = handshakes.get(p, 0)
        if now - when(writes[-1]) > WRITTEN_WITHIN:
            out.append(f"{node}: arnika's last key for the peer {p[:8]}... is {now - when(writes[-1]):.0f} s old")
        if last < int(first):  # wg gives whole seconds
            out.append(f"{node}: no handshake with the peer {p[:8]}... since arnika's first key for it")
        elif now - last > REJECT_AFTER_TIME:
            out.append(f"{node}: the last handshake with the peer {p[:8]}... is {now - last:.0f} s old")
    starts = len(re.findall(r"starting arnika (?:for |\()", log))
    if starts != PEERS[node]:
        out.append(f"{node}: {starts} arnika instances started, not {PEERS[node]}")
    if "not found on interface" in log:
        out.append(f"{node}: arnika looked for a peer that wg0 does not have")
    return out


def look() -> list[str]:
    bad = []
    for node, at in REACHED.items():
        bad += [f"{node}: no answer from {ip}" for ip in at if " 0% packet loss" not in sh("docker", "exec", node, "ping", "-c2", "-W2", ip)]
    for node in PEERS:
        started = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", node).strip()  # a container that was stopped keeps what it logged before
        shakes = {k: int(v) for k, v in (x.split() for x in sh("docker", "exec", node, "wg", "show", "wg0", "latest-handshakes").splitlines())}
        bad += wrong(node, sh("docker", "exec", node, "wg", "show", "wg0", "peers").split(), sh("docker", "logs", "-t", "--since", started, node), shakes, time.time())
    return bad


def main() -> int:
    until = time.time() + (int(sys.argv[1]) if sys.argv[1:] else 240)
    while (bad := look()) and time.time() < until:
        time.sleep(5)
    print("\n".join(bad) or "ok: both legs of alice, and bob's and charlie's, hold arnika's key and use it")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
