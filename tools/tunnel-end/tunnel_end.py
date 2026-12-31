#!/usr/bin/env python3
"""What leaves on the cable when a strongSwan tunnel ends and cannot be renewed.

    python3 tools/tunnel-end/tunnel_end.py [--image pqcqkd/strongswan:local] [--check FILE | --write FILE]

Two nodes of the IPsec lane's image, Alice and Bob, on a Docker network of their own. Both ask for X25519 and
ML-KEM-768 in IKE, but only Bob asks for them for the CHILD_SA too. So the tunnel comes up, and its first rekeying is
refused for want of a key exchange in common. The lifetimes are seconds in place of an hour. Four pairs differ in what
covers the traffic while there is no tunnel (nothing, a trap policy, a drop policy, a drop policy on Alice's side
alone), and a fifth agrees on everything. While the tunnel is new, after the refusal and after the CHILD_SA has
expired, each node pings the other twice, and a socket on each node's interface counts what that node sends. At the end
Alice's charon is stopped, and she pings once more.

The case is that of the strongSwan example of the PKI Consortium's CBOM working group (pkic/cbom,
drafts/strongswan-lifecycle), measured there with a user-space ESP. This is the kernel's.

--write records what was seen, --check compares it with a record. Needs Docker; the pairs run at the same time, 35 s.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

IKE, ESP = "aes256gcm16-prfsha384-x25519-ke1_mlkem768", "aes256gcm16-x25519-ke1_mlkem768"
REKEY_S, LIFE_S = 8, 20
#: Seconds after the tunnel is up at which the pings begin, by what has happened until then.
SAMPLES = {"new": 1, "after the rekeying": 11, "after the lifetime": 23}
PAIRS = ("agree", "nothing", "trap", "drop", "one side")
#: Counts what the node itself sends (packet type 4 is outgoing) by IP protocol, 50 for ESP and 1 for ICMP, and says so
#: at each line it is given. Only a socket for every protocol (3) is shown outgoing packets.
COUNT = """
import select, socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)); n = {50: 0, 1: 0}
print("ready", flush=True)
while True:
    if s in select.select([s, sys.stdin], [], [])[0]:
        data, addr = s.recvfrom(65535)
        if addr[0] != "lo" and addr[1] == 0x0800 and addr[2] == 4 and data[9] in n: n[data[9]] += 1
    elif sys.stdin.readline(): print(n[50], n[1], flush=True); n = {50: 0, 1: 0}
    else: break
"""
START = """set -e
printf '%s' "$CONF" > /etc/swanctl/conf.d/pair.conf
ip addr add "10.9.$ME.1/24" dev lo; ip route add "10.9.$PEER.0/24" via "$PEER_IP" src "10.9.$ME.1"
/usr/local/libexec/ipsec/charon &
for _ in $(seq 100); do [ -S /var/run/charon.vici ] && break; sleep 0.1; done
swanctl --load-all; echo loaded; wait || true; sleep infinity"""


def sh(*cmd: str, check: bool = True) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(cmd)[:160]} ...\n{r.stdout[-800:]}{r.stderr[-800:]}")
    return r.stdout


def config(name: str, me: int, peer: int, addresses: dict[int, str]) -> str:
    esp = f"esp_proposals = {ESP}" if name == "agree" or me == 2 else ""
    trap = "start_action = trap" if name == "trap" else ""
    drop = f"block {{\n mode = drop\n start_action = trap\n local_ts = 10.9.{me}.0/24\n remote_ts = 10.9.{peer}.0/24\n }}" if name == "drop" or (name == "one side" and me == 1) else ""
    return f"""connections {{
 pair {{
  version = 2
  local_addrs = {addresses[me]}
  remote_addrs = {addresses[peer]}
  proposals = {IKE}
  local {{\n auth = psk\n id = node{me}\n }}
  remote {{\n auth = psk\n id = node{peer}\n }}
  children {{
   net {{
    local_ts = 10.9.{me}.0/24
    remote_ts = 10.9.{peer}.0/24
    rekey_time = {REKEY_S}s
    life_time = {LIFE_S}s
    rand_time = 0s
    {esp}
    {trap}
   }}
   {drop}
  }}
 }}
}}
secrets {{\n ike-pair {{\n id-1 = node1\n id-2 = node2\n secret = "two containers for half a minute"\n }}\n}}
"""


def run(name: str, k: int, image: str, counter: str) -> dict[str, dict]:
    """What one pair did at each sample."""
    tag = f"tunnel-end-{name.replace(' ', '-')}"
    node = {1: f"{tag}-alice", 2: f"{tag}-bob"}
    ip = {1: f"10.39.{k}.2", 2: f"10.39.{k}.3"}
    counts: list[subprocess.Popen] = []

    def sent() -> list[int]:
        """[ESP, ICMP] that the two nodes have sent since the last call."""
        for c in counts:
            c.stdin.write("\n")
            c.stdin.flush()
        return [sum(x) for x in zip(*(map(int, c.stdout.readline().split()) for c in counts), strict=True)]

    def pings(me: int) -> dict[str, int]:
        sent()
        said = sh("docker", "exec", node[me], "ping", "-c", "2", "-i", "0.3", "-W", "1", "-I", f"10.9.{me}.1", f"10.9.{3 - me}.1", check=False)
        time.sleep(0.2)
        encrypted, clear = sent()
        return {"encrypted": encrypted, "clear": clear, "answers": int(said.split(" received")[0].rsplit(" ", 1)[-1])}

    def policies() -> list[int]:
        return [sum(line.startswith("src 10.9.") for line in sh("docker", "exec", n, "ip", "xfrm", "policy").splitlines()) for n in node.values()]

    try:
        sh("docker", "network", "create", "--subnet", f"10.39.{k}.0/29", tag)
        for me, peer in ((2, 1), (1, 2)):
            sh("docker", "run", "-d", "--name", node[me], "--network", tag, "--ip", ip[me], "--cap-add", "NET_ADMIN",
               "-e", f"ME={me}", "-e", f"PEER={peer}", "-e", f"PEER_IP={ip[peer]}", "-e", f"CONF={config(name, me, peer, ip)}",
               "--entrypoint", "bash", image, "-c", START)
        for n in node.values():
            for _ in range(100):
                if "loaded" in sh("docker", "logs", n).splitlines():
                    break
                time.sleep(0.1)
            counts.append(subprocess.Popen(["docker", "run", "-i", "--rm", "--network", f"container:{n}", "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--user", "0",
                                            "--entrypoint", "python3", counter, "-c", COUNT], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
        for c in counts:
            c.stdout.readline()
        sh("docker", "exec", node[1], "swanctl", "--initiate", "--child", "net", "--timeout", "15")
        up, rows = time.monotonic(), {}
        for when, at in SAMPLES.items():
            time.sleep(max(0.0, up + at - time.monotonic()))
            row = rows[when] = {"alice": pings(1), "bob": pings(2), "policies": policies()}
            row["ike_up"] = "ESTABLISHED" in sh("docker", "exec", node[1], "swanctl", "--list-sas")
            row["refused"] = any("NO_PROPOSAL_CHOSEN" in (log := subprocess.run(["docker", "logs", n], capture_output=True, text=True)).stdout + log.stderr for n in node.values())
        sh("docker", "exec", node[1], "sh", "-c", "kill $(cat /var/run/charon.pid)")
        for _ in range(50):
            if "ESTABLISHED" not in sh("docker", "exec", node[2], "swanctl", "--list-sas"):
                break
            time.sleep(0.1)
        time.sleep(0.5)
        return rows | {"charon stopped": {"alice": pings(1), "policies": policies()}}
    finally:
        for c in counts:
            c.stdin.close()
        sh("docker", "rm", "-f", *node.values(), check=False)
        sh("docker", "network", "rm", tag, check=False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", default="pqcqkd/strongswan:local")
    ap.add_argument("--counter", default="pqcqkd/bb84-kme:local", help="an image with python3")
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    a = ap.parse_args()
    version = sh("docker", "run", "--rm", "--entrypoint", "swanctl", a.image, "--version").split()[1]
    with cf.ThreadPoolExecutor(len(PAIRS)) as pool:
        got = dict(zip(PAIRS, pool.map(lambda kv: run(kv[1], kv[0], a.image, a.counter), enumerate(PAIRS)), strict=True))
    for name, rows in got.items():
        for when, r in rows.items():
            print(f"{name:8} {when:19}", *(f"{who}'s pings: {r[who]['encrypted']} encrypted, {r[who]['clear']} in clear, {r[who]['answers']} answers;" for who in ("alice", "bob") if who in r),
                  f"policies {r['policies']}{', refused' if r.get('refused') else ''}")
    if a.write:
        a.write.write_text(json.dumps({"measured": datetime.date.today().isoformat(), "strongswan": version, "kernel": platform.release(),
                                       "rekey_s": REKEY_S, "life_s": LIFE_S, "at_s": SAMPLES, "pairs": got}, indent=1) + "\n", encoding="utf-8")
    if a.check and got != (want := json.loads(a.check.read_text(encoding="utf-8"))["pairs"]):
        print(f"these are not the recorded counts: {json.dumps(want)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
