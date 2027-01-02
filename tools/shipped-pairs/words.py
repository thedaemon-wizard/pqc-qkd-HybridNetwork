#!/usr/bin/env python3
"""What the openssl that a system brings writes of the key exchange with one server that takes X25519MLKEM768.

    python3 -I tools/shipped-pairs/words.py --write FILE    # ask with each and record the lines
    python3 -I tools/shipped-pairs/words.py --check FILE    # ask again; fails where a system writes something else

The server is Debian 13's own openssl in a container beside them, and no other server is asked. LibreSSL is Alpine's package. Exits with 1 where
the words changed, and with 2 where a system could not be asked. Needs Docker and the network; removes what it started. /tls shows the record
(checklist row 4.4m.13).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure as shipped  # noqa: E402

shipped.TAG = TAG = "openssl-words"
sh, host = shipped.sh, shipped.host
SERVER = "the server"
APT = "(apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y openssl) >/tmp/log 2>&1"
DNF = "dnf -q -y install openssl >/tmp/log 2>&1"
LIBRE = "LibreSSL, Alpine"
#: The image, what puts its openssl in place, and a setting.
SYSTEMS = {**{n: (image, APT if image.startswith(("ubuntu", "debian")) else "zypper -q -n install openssl >/tmp/log 2>&1" if image.startswith("opensuse") else DNF + (" && dnf -q -y install crypto-policies-scripts >>/tmp/log 2>&1" if setting else ""), setting)
              for n, (image, _, setting) in shipped.SYSTEMS.items()}, LIBRE: ("alpine:3", "apk add -q libressl >/tmp/log 2>&1 && ln -sf /usr/bin/libressl /usr/bin/openssl", "")}
LINES = re.compile(r"^(?:(?:Peer|Server) Temp Key|Negotiated TLS1\.3 group|New, )", re.M)


def words(said: str) -> list[str]:
    """The lines of `openssl s_client` that tell of the key exchange."""
    return [x.strip() for x in said.splitlines() if LINES.match(x)]


def container(name: str, image: str, prepare: str, run: str, *options: str) -> str:
    return sh("docker", "run", *options, "--platform", "linux/amd64", "--name", host(name), "--network", TAG, "--entrypoint", "sh", image, "-c",
              f"for i in 1 2 3; do ({prepare}) && break; sleep 5; done; command -v openssl >/dev/null || {{ cat /tmp/log >&2; exit 1; }}; {run}", timeout=420)


def ask(name: str) -> dict:
    image, prepare, setting = SYSTEMS[name]
    said = container(name, image, prepare, f"{setting or ':'} >/dev/null 2>&1; openssl version; echo Q | openssl s_client -connect {host(SERVER)}:4433 -servername shop.example 2>/dev/null", "--rm")
    version = re.match(r"(\w+ [\d.]+\w?)", said)
    if not version or not words(said):
        raise SystemExit(f"{name}: no connection\n{said[-400:]}")
    return {"openssl": version[1], "writes": words(said), **({"set": setting} if setting else {})}


def measure(pull: bool) -> dict:
    image, prepare, _ = SYSTEMS[shipped.REFERENCE]
    if pull:
        with cf.ThreadPoolExecutor(6) as ex:
            list(ex.map(lambda i: sh("docker", "pull", "-q", "--platform", "linux/amd64", i), sorted({x[0] for x in SYSTEMS.values()})))
    sh("docker", "network", "create", TAG)
    try:
        container(SERVER, image, prepare, "cd /tmp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -keyout k -out c -days 2 -subj /CN=shop.example 2>/dev/null && exec openssl s_server -accept 4433 -cert c -key k -quiet", "-d")
        for _ in range(90):
            if sh("docker", "exec", host(SERVER), "sh", "-c", "grep -q ':1151 ' /proc/net/tcp /proc/net/tcp6 && echo up || true").strip():
                break
            time.sleep(2)
        else:
            raise SystemExit(f"the server did not start\n{sh('docker', 'logs', host(SERVER))[-400:]}")
        with cf.ThreadPoolExecutor(len(SYSTEMS)) as ex:
            return {"systems": dict(zip(SYSTEMS, ex.map(ask, SYSTEMS)))}
    finally:
        sh("docker", "rm", "-f", host(SERVER), check=False)
        sh("docker", "network", "rm", TAG, check=False)


def outcome(record: dict) -> dict[str, list[str]]:
    """What a new run must find again: the lines, without the number of bits. A new version alone is no change."""
    return {n: [re.sub(r", \d+ bits$", "", x) for x in s["writes"]] for n, s in record["systems"].items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    ap.add_argument("--no-pull", action="store_true", help="with the images that this machine has")
    a = ap.parse_args()
    try:
        got = measure(not a.no_pull)
    except SystemExit as e:
        print(f"NOT MEASURED, which says nothing about a change: {e}", file=sys.stderr)
        return 2
    for n, s in got["systems"].items():
        print(f"{n} ({s['openssl']}): {' | '.join(s['writes'])}")
    if a.write:
        a.write.write_text(json.dumps({"measured": datetime.date.today().isoformat(), **got}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    if a.check:
        then, now = outcome(json.loads(a.check.read_text(encoding="utf-8"))), outcome(got)
        bad = [f"DIFFERS {n}: {now.get(n)}, recorded {then.get(n)}" for n in {**then, **now} if then.get(n) != now.get(n)]
        print("\n".join(bad) or "as recorded")
        return bool(bad)
    return 0


if __name__ == "__main__":
    sys.exit(main())
