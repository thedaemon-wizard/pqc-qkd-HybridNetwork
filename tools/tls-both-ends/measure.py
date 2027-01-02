#!/usr/bin/env python3
"""TLS 1.3 with certificates at both ends over slow lines, measured with the OpenSSL that Debian 13 has and the kernel of this machine (checklist row 4.4g.60).

    python3 -I tools/tls-both-ends/measure.py            # every line, some ten minutes: prints the record
    python3 -I tools/tls-both-ends/measure.py --write    # and writes src/lib/tls/measuredBothEnds.json
    python3 -I tools/tls-both-ends/measure.py --check    # the first line alone: the packets, bytes and round trips are those of the record (half a minute)

It starts two containers on a network of their own, delays and slows what each sends (tc, netem), sets TCP's initial window on the route, and runs ends.py in both.
The network card's help with cutting packets is switched off, so that the line carries what TCP counts. Needs Docker; removes what it started.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "services/webui-frontend/src/lib/tls/measuredBothEnds.json"
IMAGE, TAG, NET = "debian:trixie", "pqcqkd-tls-both-ends", "pqcqkd-tls-both-ends"
#: added round trip in ms, rate in kbit/s (0: none set), TCP's initial window in packets
LINES = [(100, 0, 10), (100, 1000, 10), (100, 64, 10), (300, 0, 10), (100, 0, 2), (100, 0, 4), (100, 0, 25)]
GROUPS = ["X25519MLKEM768", "MLKEM512", "MLKEM1024"]


def sh(*a: str, text: str | None = None, check: bool = True) -> str:
    r = subprocess.run(a, input=text, capture_output=True, text=True, timeout=900)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(a[:6])}: {r.stderr.strip()[-400:]}")
    return r.stdout


def groups(names: str) -> str:
    return f"openssl_conf = a\\n[a]\\nssl_conf = b\\n[b]\\nsystem_default = c\\n[c]\\nGroups = {names}\\n"


def measure(lines: list[tuple[int, int, int]], runs: int) -> dict:
    ends = [f"{NET}-{e}" for e in ("server", "client")]
    clean = lambda: [sh("docker", "rm", "-f", e, check=False) for e in ends] + [sh("docker", "network", "rm", NET, check=False)]  # noqa: E731
    clean()
    sh("docker", "build", "-q", "-t", TAG, "-", text=f"FROM {IMAGE}\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl python3 iproute2 ethtool >/dev/null\n")
    try:
        sh("docker", "network", "create", NET)
        for e in ends:
            sh("docker", "run", "-d", "--name", e, "--network", NET, "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.tcp_no_metrics_save=1", "-v", f"{HERE / 'ends.py'}:/ends.py:ro", TAG, "sleep", "infinity")
            sh("docker", "exec", e, "ethtool", "-K", "eth0", "tso", "off", "gso", "off", "gro", "off")
        server, client = ends
        sh("docker", "exec", server, "sh", "-c", "mkdir /c && python3 /ends.py make /c")
        sh("sh", "-c", f"docker exec {server} tar cf - -C / c | docker exec -i {client} tar xf - -C /")
        sh("docker", "exec", "-d", server, "sh", "-c", f"printf '{groups(':'.join(GROUPS))}' > /g.cnf; OPENSSL_CONF=/g.cnf exec python3 /ends.py server /c > /log 2>&1")
        for _ in range(50):
            if "ready" in sh("docker", "exec", server, "cat", "/log", check=False):
                break
            time.sleep(0.2)
        else:
            raise SystemExit("the server did not start: " + sh("docker", "exec", server, "cat", "/log", check=False)[-400:])
        out = {"openssl": " ".join(sh("docker", "exec", client, "openssl", "version").split()[:2]), "system": IMAGE, "kernel": sh("docker", "exec", client, "uname", "-r").strip(), "measured": time.strftime("%Y-%m-%d"), "runs": runs, "lines": []}
        for rtt, rate, window in lines:
            for e in ends:
                net = sh("docker", "exec", e, "sh", "-c", "ip -4 route show dev eth0 scope link").split()
                sh("docker", "exec", e, "ip", "route", "change", net[0], "dev", "eth0", "proto", "kernel", "scope", "link", "src", net[net.index("src") + 1], "initcwnd", str(window), "initrwnd", "90")
                # taken away and set anew: "replace" keeps the rate of the line before
                sh("docker", "exec", e, "tc", "qdisc", "del", "dev", "eth0", "root", check=False)
                sh("docker", "exec", e, "tc", "qdisc", "add", "dev", "eth0", "root", "netem", "delay", f"{rtt // 2}ms", "limit", "10000", *(["rate", f"{rate}kbit"] if rate else []))
            rows = [json.loads(x) for g in GROUPS for x in sh("docker", "exec", "-e", f"GROUP={g}", client, "sh", "-c",
                    f"printf '{groups(g)}' > /g.cnf; OPENSSL_CONF=/g.cnf exec python3 /ends.py client /c {server} {runs}").splitlines()]
            rows.sort(key=lambda r: (r["signed"], r["root"], not r["pieces"]))
            if len(rows) != 16:
                raise SystemExit(f"{len(rows)} cases answered on the line {rtt, rate, window}: " + sh("docker", "exec", server, "cat", "/log", check=False)[-400:])
            print(f"{rtt} ms, {rate or 'no'} kbit/s, window {window}: {len(rows)} cases", file=sys.stderr, flush=True)
            out["lines"].append({"rtt_ms": rtt, "rate_kbit": rate or None, "window": window, "cases": rows})
        return out
    finally:
        clean()


def trips(r: dict, rtt: int) -> tuple[int, int]:
    return round(r["setup_ms"] / rtt), round(r["command_ms"] / rtt)


def differences(old: dict, new: dict) -> list[str]:
    """What the same cases on the same line sent otherwise, or needed another number of round trips for."""
    name = lambda r: f"{r['signed']} over {r['group']}, {'with its root' if r['root'] else 'alone'}, {'in pieces' if r['pieces'] else 'one piece'}"  # noqa: E731
    was = {name(r): r for r in old["cases"]}
    out = [f"{n} is new or gone" for n in was.keys() ^ {name(r) for r in new["cases"]}]
    for r in new["cases"]:
        o = was.get(name(r))
        if o is None:
            continue
        # a signature with ECDSA has one of a few lengths, and a certificate two
        few = 12 if r["signed"].startswith("ECDSA") else 0
        for end in ("client", "server"):
            if o[end]["packets"] != r[end]["packets"] or abs(o[end]["bytes"] - r[end]["bytes"]) > few:
                out.append(f"{name(r)}, {end}: {r[end]['packets']} packets and {r[end]['bytes']} bytes, and {o[end]['packets']} and {o[end]['bytes']} in the record")
        if trips(o, old["rtt_ms"]) != trips(r, new["rtt_ms"]):
            out.append(f"{name(r)}: {trips(r, new['rtt_ms'])} round trips to the connection and to the first answer, and {trips(o, old['rtt_ms'])} in the record")
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--write", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--runs", type=int, default=5, help="odd")
    a = p.parse_args()
    if a.check:
        old, new = json.loads(OUT.read_text(encoding="utf-8")), measure(LINES[:1], a.runs)
        bad = differences(old["lines"][0], new["lines"][0])
        print(f"{new['openssl']} (the record: {old['openssl']}): " + ("as recorded, 16 cases" if not bad else "\n  ".join([f"{len(bad)} differences", *bad])))
        return bool(bad)
    text = json.dumps(measure(LINES, a.runs), ensure_ascii=False, separators=(",", ":")) + "\n"
    if a.write:
        OUT.write_text(text, encoding="utf-8")
    sys.stdout.write(text if not a.write else f"{OUT}: {len(text)} bytes\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
