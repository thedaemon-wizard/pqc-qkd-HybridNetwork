#!/usr/bin/env python3
"""When each step of a key rotation happened, read from the running stack's logs.

    python3 tools/rotation_timeline.py [--since 3600] [--out FILE]

It reads `docker logs --timestamps` of alice, bob, alice-ipsec and bob-ipsec, finds in every rotation the steps that
services/webui-frontend/src/lib/rotation/rotationSteps.json lists, and prints for each step the median, the 5th and the
95th percentile of its time in milliseconds. Zero is the moment Alice sends the key_ID. No log line leaves the program.
stack-status runs the same reading for GET /api/vpn/last-rotation.

It fails when the IPsec nodes put other payloads into their IKE messages than ikeMessages.json, beside that list, says; when
a lane has no complete rotation; or when the medians are not in the order of the list: the figure on
/?tab=rotation would then show an order that the stack does not have.

The times are Docker's, one clock for all containers of a host; they include the time a line takes to reach Docker.
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

STEPS = Path(__file__).resolve().parent.parent / "services/webui-frontend/src/lib/rotation/rotationSteps.json"
IKE = STEPS.with_name("ikeMessages.json")
NODES = {"wireguard": {"a": "alice", "b": "bob"}, "ipsec": {"a": "alice-ipsec", "b": "bob-ipsec"}}
LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d+)Z (.*)$")
SENT = re.compile(r"^(\d+)\[NET\] sending packet: .* \((\d+) bytes\)")
SAID = re.compile(r"generating (IKE_\w+) (?:request|response) \d+ \[ (.*?) \]")
#: Notifications about the host's addresses, and about there being no SA yet, not about the configuration.
OF_THE_MOMENT = {"N(NO_ADD_ADDR)", "N(ADD_4_ADDR)", "N(ADD_6_ADDR)", "N(INIT_CONTACT)"}
#: Docker reads each container's lines on its own, so lines of two nodes may swap by a little.
BETWEEN_NODES_MS = 1.0
#: A rotation is over this long after the key_ID was sent; the next one starts 30 s after it.
SPAN_MS = 10_000


def parse(text: str) -> list[tuple[float, str]]:
    """(milliseconds, line) of every line that carries Docker's timestamp, in time order."""
    out = []
    for raw in text.splitlines():
        if m := LINE.match(raw):
            whole = datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC).timestamp()
            out.append((whole * 1000 + float("0." + m[2]) * 1000, m[3]))
    return sorted(out, key=lambda x: x[0])


def rotations(steps: list[dict], logs: dict[str, list[tuple[float, str]]]) -> list[tuple[float, dict[str, tuple[float, int]]]]:
    """For each key_ID that Alice sent: when, in ms since 1970, and step -> (ms from then, bytes sent). Only complete rotations."""
    send = next(s for s in steps if s["id"] == "send")
    found = []
    for zero in [t for t, line in logs["a"] if re.search(send["log"], line)]:
        one: dict[str, tuple[float, int]] = {}
        # Before the key_ID: the latest request and answer. After it: each node's steps in their order.
        for s in reversed(steps[: steps.index(send)]):
            limit = min([zero, *(zero + t for t, _ in one.values())])
            hits = [t for t, line in logs[s["node"]] if zero - 30_000 < t < limit and re.search(s["log"], line)]
            if hits:
                one[s["id"]] = (hits[-1] - zero, 0)
        one["send"] = (0.0, 0)
        at = {"a": zero, "b": zero}
        for s in steps[steps.index(send) + 1:]:
            lines = logs[s["node"]]
            i = next((i for i, (t, line) in enumerate(lines) if at[s["node"]] < t < zero + SPAN_MS and re.search(s["log"], line)), None)
            if i is None:
                break
            at[s["node"]] = lines[i][0]
            size = 0
            for _, line in lines[i + 1: i + 9]:   # the packets that carry it follow, before the thread's next message
                if m := SENT.match(line):
                    size += int(m[2])
                elif size:
                    break
            one[s["id"]] = (lines[i][0] - zero, size if "generating IKE" in s["log"] else 0)
        if len(one) == len(steps):
            found.append((zero, one))
    return found


def summary(steps: list[dict], found: list[tuple[float, dict[str, tuple[float, int]]]]) -> dict:
    out = {}
    for s in steps:
        ms = sorted(r[s["id"]][0] for _, r in found)
        q = statistics.quantiles(ms, n=20, method="inclusive") if len(ms) > 1 else [ms[0]] * 19
        out[s["id"]] = {"ms": round(statistics.median(ms), 2), "p05": round(q[0], 2), "p95": round(q[-1], 2)}
        if size := statistics.mode(r[s["id"]][1] for _, r in found):
            out[s["id"]]["bytes"] = size
    return {"rotations": len(found), "steps": out}


def out_of_order(steps: list[dict], made: dict) -> list[str]:
    ms = [made["steps"][s["id"]]["ms"] for s in steps]
    return [f"{a['id']} ({x} ms) comes after {b['id']} ({y} ms)" for a, b, x, y in zip(steps, steps[1:], ms, ms[1:])
            if x > y + (0 if a["node"] == b["node"] else BETWEEN_NODES_MS)]


def other_payloads(messages: list[dict], logs: dict[str, list[tuple[float, str]]]) -> list[str]:
    """What the nodes put into their IKE messages otherwise than `messages` says; fragments and refusals (one notification alone) are not looked at."""
    bad = set()
    for node, lines in logs.items():
        want = {m["exchange"]: [p for p in m["payloads"] if p not in OF_THE_MOMENT] for m in messages if m["from"] == node}
        for _, line in lines:
            if not (m := SAID.search(line)) or m[2].startswith("EF(") or re.fullmatch(r"N\(\w+\)", m[2]):
                continue
            got = [p for p in m[2].split() if p not in OF_THE_MOMENT]
            if got != want.get(m[1]):
                bad.add(f"{node} sends {m[1]} with {' '.join(got)}; the page says {' '.join(want.get(m[1], ['no such message']))}")
    return sorted(bad)


def docker_logs(name: str, since: int) -> str:
    r = subprocess.run(["docker", "logs", "--timestamps", "--since", f"{since}s", name], check=True, capture_output=True, text=True, errors="replace")
    return r.stdout + r.stderr


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--since", type=int, default=3600, help="seconds of log to read (default 3600)")
    p.add_argument("--lane", choices=sorted(NODES), action="append", help="only this lane (default both)")
    p.add_argument("--steps", type=Path, default=STEPS)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    lists = json.loads(a.steps.read_text())
    made, bad = {}, []
    for lane in a.lane or sorted(NODES):
        logs = {n: parse(docker_logs(c, a.since)) for n, c in NODES[lane].items()}
        found = rotations(lists[lane], logs)
        if lane == "ipsec":
            bad += [f"{lane}: {x}" for x in other_payloads(json.loads(IKE.read_text())["messages"], logs)]
        if not found:
            bad.append(f"{lane}: no complete rotation in the last {a.since} s")
            continue
        made[lane] = summary(lists[lane], found)
        bad += [f"{lane}: {x}" for x in out_of_order(lists[lane], made[lane])]
    made = {"measured": datetime.now(UTC).date().isoformat(), **made}
    text = re.sub(r"\{\s+(\"ms\"[^{}]*?)\s+\}", lambda m: "{" + re.sub(r"\s+", " ", m[1]) + "}", json.dumps(made, indent=1))
    if a.out:
        a.out.write_text(text + "\n")
    print(text)
    for b in bad:
        print(f"FAIL {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
