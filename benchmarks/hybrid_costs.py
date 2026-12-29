#!/usr/bin/env python3
"""What the hybrid costs on one machine: the bytes and the time of an IKEv2 handshake, also on a line that loses packets, and
the speed of the traffic after it.

    make up-ipsec   (or any build of the image pqcqkd/strongswan:local)
    python3 -I benchmarks/hybrid_costs.py --out services/webui-frontend/src/lib/costs/measured.json

Two containers from the IPsec lane's own image, on a private Docker network, with the lane's cipher suites, identities, UDP
encapsulation, authentication (a pre-shared key) and charon.conf, and no arnika. The measurements:

  handshakes  the same connection set up again and again with each of four key exchanges, with no added delay and with
              10 ms each way (netem). The time is from charon's "initiating IKE_SA" to its "CHILD_SA ... established", by
              charon's own clock at the initiator; the bytes are those of the IKE messages that charon logs, both ways. From
              IKE_INTERMEDIATE on, each packet has 4 bytes more in its UDP payload, the marker that tells it from ESP.
  lossy       the same with 50 ms each way and 0 to 10 % of the packets lost, on both ends' way out, with the jitter and the
              reordering of Herzinger et al., arXiv:2610.32356, Table 5, whose Figure 15 has the times of openiked with
              ML-KEM-1024. A lost packet costs the wait before the first retransmission: 4 s in strongSwan's default, then 1.8
              times as long; 2 s there, then twice as long. "hybrid-1024-2s" is strongSwan with that paper's two values.
              `runs` counts the handshakes that came up, `unfinished` those that did not: the responder drops a handshake that is
              not finished after 30 s (charon.half_open_timeout), and what the initiator sends after that gets no answer, unless it
              is still the first message, which starts anew. `sem` is the standard error of the mean.
  traffic     one TCP stream (iperf3) between the same two containers: with no tunnel, through ESP with AES-256-GCM,
              through ESP while the IKE SA is set up again every 5 s, and through WireGuard. It is limited by the CPU of
              one machine, not by a network: it says what changes when the key does, not how fast a product is.
  machine     the CPU, the kernel and the versions that the numbers belong to.

Everything it starts it removes, except the small image `pqcqkd/bench-tools:local` that holds iperf3. Nothing leaves the
machine but the requests for that image's packages.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import platform
import re
import secrets
import statistics
import subprocess
import sys
import time
from pathlib import Path

IMAGE = "pqcqkd/strongswan:local"
TOOLS = "pqcqkd/bench-tools:local"
TOOLS_DOCKERFILE = """FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iperf3 iproute2 wireguard-tools > /dev/null
"""
JITTER = {50: "50ms 5ms"}  # the source's jitter at that delay; it reorders 5 % of the packets, 90 % correlated
LOSSES = (0, 0.5, 2, 5, 10)
LOSSY = {"classical": ("classical", False), "hybrid": ("hybrid", False), "hybrid-1024": ("hybrid-1024", False), "hybrid-1024-2s": ("hybrid-1024", True)}
# id: (IKE proposal, ESP proposal, whether an RFC 8784 PPK is required). `hybrid-ppk` is the lane's own.
ALICE, BOB, PPK_ID = "alice@pqcqkd.local", "bob@pqcqkd.local", "ppk-qkd@pqcqkd.local"  # the lane's, in docker-compose.strongswan.yml
EXCHANGES = {
    "classical": ("aes256gcm16-prfsha384-ecp256", "aes256gcm16-ecp256", False),
    "hybrid": ("aes256gcm16-prfsha384-ecp256-ke1_mlkem768", "aes256gcm16-ecp256-ke1_mlkem768", False),
    "hybrid-ppk": ("aes256gcm16-prfsha384-ecp256-ke1_mlkem768", "aes256gcm16-ecp256-ke1_mlkem768", True),
    "hybrid-1024": ("aes256gcm16-prfsha384-ecp384-ke1_mlkem1024", "aes256gcm16-ecp384-ke1_mlkem1024", False),
}
NODE = r"""
set -eu
sed -i 's/^\( *\)stderr {/\1stderr {\n time_format = %s\n time_precision = us/' /etc/strongswan.conf
[ -z "$SHORT_TIMER" ] || sed -i 's/^charon {/charon {\n retransmit_timeout = 2.0\n retransmit_base = 2/' /etc/strongswan.conf
cat > /etc/swanctl/swanctl.conf <<CONF
connections { cost {
  version = 2
  proposals = $IKE
  local_addrs = $SELF
  remote_addrs = $PEER
  fragmentation = yes
  encap = yes
  $PPK_LINES
  rekey_time = 0
  unique = replace
  local { auth = psk
          id = $SELF_ID }
  remote { auth = psk
           id = $PEER_ID }
  children { net {
    local_ts = $SELF/32
    remote_ts = $PEER/32
    esp_proposals = $ESP
    rekey_time = 0
  } }
} }
secrets {
  ike-cost { secret = 0x$PSK }
  ppk-cost { id = $PPK_ID
             secret = 0x$PPK }
}
CONF
rm -f /var/run/charon.vici /var/run/charon.pid
/usr/local/libexec/ipsec/charon &
while [ ! -S /var/run/charon.vici ]; do sleep 0.1; done
swanctl --load-all
echo "[cost] loaded"
wait
"""
LINE = re.compile(r"^(\d+\.\d{6}) \d+\[(\w+)\] (?:<[^>]*> )?(.*)$")
PACKET = re.compile(r"(sending|received) packet: from \S+ to \S+ \((\d+) bytes\)")


def sh(*args: str, check: bool = True) -> str:
    r = subprocess.run(list(args), capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(args[:4])} ...: exit {r.returncode}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout + r.stderr


class Pair:
    """An initiator and a responder on a network of their own, their configuration loaded and no SA yet."""

    def __init__(self, number: int, exchange: str, short_timer: bool = False) -> None:
        self.ini, self.res, self.network, self.net = f"costs-ini-{number}", f"costs-res-{number}", f"costs-net-{number}", f"10.121.{number}"
        ike, esp, ppk = EXCHANGES[exchange]
        psk, ppk_secret = secrets.token_hex(32), secrets.token_hex(32)
        self.stop()
        sh("docker", "network", "create", "--subnet", f"{self.net}.0/24", self.network)
        for name, self_ip, peer_ip, self_id, peer_id in ((self.res, f"{self.net}.20", f"{self.net}.10", BOB, ALICE), (self.ini, f"{self.net}.10", f"{self.net}.20", ALICE, BOB)):
            sh("docker", "run", "-d", "--name", name, "--network", self.network, "--ip", self_ip, "--cap-add", "NET_ADMIN",
               "-e", f"IKE={ike}", "-e", f"ESP={esp}", "-e", f"SELF={self_ip}", "-e", f"PEER={peer_ip}", "-e", f"PSK={psk}",
               "-e", f"SELF_ID={self_id}", "-e", f"PEER_ID={peer_id}", "-e", f"PPK_ID={PPK_ID}", "-e", f"PPK={ppk_secret}", "-e", f"SHORT_TIMER={'yes' if short_timer else ''}", "--entrypoint", "/bin/sh", IMAGE, "-c",
               NODE.replace("$PPK_LINES", "ppk_id = $PPK_ID\n  ppk_required = yes" if ppk else ""))
        for name in (self.ini, self.res):
            for _ in range(100):
                if "[cost] loaded" in sh("docker", "logs", name):
                    break
                time.sleep(0.1)
            else:
                said = sh("docker", "logs", name)[-800:]
                self.stop()
                raise SystemExit(f"{name} did not load its configuration:\n{said}")

    def __enter__(self) -> Pair:
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    def stop(self) -> None:
        sh("docker", "rm", "-f", self.ini, self.res, f"{self.res}-iperf", check=False)
        sh("docker", "network", "rm", self.network, check=False)

    def log(self) -> str:
        return sh("docker", "logs", self.ini)


def handshakes(log: str) -> list[dict]:
    """Each finished setup in charon's log: its time in ms, the bytes of its IKE messages and its packets."""
    done, now = [], None
    for raw in log.splitlines():
        m = LINE.match(raw)
        if not m:
            continue
        at, text = float(m[1]), m[3]
        if text.startswith("initiating IKE_SA cost["):
            now = {"start": at, "bytes": 0, "packets": 0}
        elif now and (p := PACKET.search(text)):
            now["bytes"] += int(p[2])
            now["packets"] += 1
        elif now and re.match(r"CHILD_SA net\{\d+\} established", text):
            done.append({"ms": (at - now["start"]) * 1000, "bytes": now["bytes"], "packets": now["packets"]})
            now = None
    return done


def spread(values: list[float], digits: int) -> dict:
    q = statistics.quantiles(values, n=20)
    return {"median": round(statistics.median(values), digits), "p05": round(q[0], digits), "p95": round(q[18], digits)}


def setups(p: Pair, exchange: str, runs: int, delay_ms: int = 0, loss: float | None = None) -> dict:
    """`runs` handshakes one after the other, each on a fresh IKE SA. With `loss`, on the source's impaired line."""
    if delay_ms:
        line = ["delay", f"{delay_ms}ms"] if loss is None else ["delay", *JITTER[delay_ms].split(), "loss", f"{loss}%", "reorder", "5%", "90%"]
        for name in (p.ini, p.res):
            sh("docker", "exec", name, "tc", "qdisc", "add", "dev", "eth0", "root", "netem", *line)
    # --force: the next setup does not wait for the answer to the last one's DELETE, which may be lost.
    sh("docker", "exec", p.ini, "sh", "-c", f"for i in $(seq {runs + 5}); do swanctl --initiate --child net > /dev/null; "
       "swanctl --terminate --ike cost --force > /dev/null; done; true")
    done = handshakes(p.log())[5:]  # the first few load code and caches
    if loss is None and len(done) != runs:
        raise SystemExit(f"{exchange}: {len(done)} handshakes of {runs}")
    ms = [d["ms"] for d in done]
    return {"runs": len(done), **({} if loss is None else {"unfinished": runs - len(done)}), "ms": {"mean": round(statistics.mean(ms), 2), "sem": round(statistics.stdev(ms) / len(ms) ** 0.5, 2), **spread(ms, 2)},
            "bytes": round(statistics.median(d["bytes"] for d in done)), "packets": round(statistics.median(d["packets"] for d in done))}


def measure_handshakes(runs: int, delay_ms: int) -> dict:
    out = {}
    for exchange in EXCHANGES:
        with Pair(0, exchange) as p:
            out[exchange] = setups(p, exchange, runs, delay_ms)
        print(f"  {exchange:12} {delay_ms:3} ms each way: {out[exchange]}", flush=True)
    return out


def measure_lossy(runs: int) -> dict:
    """Side by side: a handshake here waits for timers, not for the CPU. No pair is made or removed while another one is measured."""
    cells = [(name, loss) for name in LOSSY for loss in LOSSES]
    pairs: dict[tuple[str, float], Pair] = {}
    out: dict[str, dict] = {}
    try:
        for number, (name, loss) in enumerate(cells, 1):
            pairs[name, loss] = Pair(number, *LOSSY[name])
        with concurrent.futures.ThreadPoolExecutor(len(cells)) as pool:
            jobs = {cell: pool.submit(setups, p, LOSSY[cell[0]][0], runs, 50, cell[1]) for cell, p in pairs.items()}
            for (name, loss), job in jobs.items():
                out.setdefault(name, {})[str(loss)] = got = job.result()
                print(f"  {name:14} 50 ms each way, {loss:3} % lost: {got}", flush=True)
    finally:
        for p in pairs.values():
            p.stop()
    return out


def iperf(p: Pair, target: str, seconds: int) -> float:
    """Gbit/s that one TCP stream delivers from the initiator's network namespace to `target` in the responder's."""
    server = f"{p.res}-iperf"
    sh("docker", "rm", "-f", server, check=False)
    sh("docker", "run", "-d", "--name", server, "--network", f"container:{p.res}", TOOLS, "iperf3", "-s", "-1")
    time.sleep(0.7)
    said = subprocess.run(["docker", "run", "--rm", "--network", f"container:{p.ini}", TOOLS, "iperf3", "-c", target, "-t", str(seconds),
                           "-O", "1", "-J"], capture_output=True, text=True).stdout
    return json.loads(said)["end"]["sum_received"]["bits_per_second"] / 1e9


def esp_octets(p: Pair) -> int:
    """What the initiator's current outbound SA has carried: 0 would mean the traffic went past the tunnel."""
    return max([int(n) for n in re.findall(r"out +\w+, +(\d+) bytes", sh("docker", "exec", p.ini, "swanctl", "--list-sas"))] or [0])


def wireguard(p: Pair) -> None:
    """wg0 between the two containers, fixed keys, in their own network namespaces."""
    keys = {n: sh("docker", "run", "--rm", TOOLS, "sh", "-c", "k=$(wg genkey); echo $k; echo $k | wg pubkey").split() for n in (p.ini, p.res)}
    psk = sh("docker", "run", "--rm", TOOLS, "wg", "genpsk").strip()
    for name, peer, own, other, there in ((p.ini, p.res, "10.122.0.1", "10.122.0.2", f"{p.net}.20"), (p.res, p.ini, "10.122.0.2", "10.122.0.1", f"{p.net}.10")):
        sh("docker", "run", "--rm", "--network", f"container:{name}", "--cap-add", "NET_ADMIN", TOOLS, "sh", "-c",
           f"ip link add wg0 type wireguard && echo {keys[name][0]} > /k && echo {psk} > /p && wg set wg0 listen-port 51820 private-key /k "
           f"peer {keys[peer][1]} preshared-key /p allowed-ips {other}/32 endpoint {there}:51820 && ip addr add {own}/24 dev wg0 && ip link set wg0 up")


def measure_traffic(repeats: int, seconds: int) -> dict:
    subprocess.run(["docker", "build", "-q", "-t", TOOLS, "-"], input=TOOLS_DOCKERFILE, text=True, check=True, stdout=subprocess.DEVNULL)
    out: dict[str, list[float]] = {"plain": [], "esp": [], "esp-rotating": [], "wireguard": []}
    rotations = 0
    for _ in range(repeats):
        with Pair(0, "hybrid-ppk") as p:
            out["plain"].append(iperf(p, f"{p.net}.20", seconds))
            wireguard(p)
            out["wireguard"].append(iperf(p, "10.122.0.2", seconds))
            sh("docker", "exec", p.ini, "swanctl", "--initiate", "--child", "net")
            out["esp"].append(iperf(p, f"{p.net}.20", seconds))
            if esp_octets(p) < 1e6:
                raise SystemExit("the traffic did not go through ESP")
            before = len(handshakes(p.log()))
            # The lane's own way to a new key: a new IKE SA with the next PPK, the old one deleted when it is up.
            turn = subprocess.Popen(["docker", "exec", p.ini, "sh", "-c", "while sleep 5; do swanctl --rekey --ike cost --reauth > /dev/null; done"])
            try:
                out["esp-rotating"].append(iperf(p, f"{p.net}.20", seconds))
                rotations += len(handshakes(p.log())) - before
            finally:
                turn.kill()
        print("  " + ", ".join(f"{k} {v[-1]:.1f} Gbit/s" for k, v in out.items()), flush=True)
    if rotations < repeats:
        raise SystemExit(f"{rotations} rotations in {repeats} runs: the key did not change under the traffic")
    return {"seconds": seconds, "repeats": repeats, "rotations_under_traffic": rotations,
            "gbps": {k: {"median": round(statistics.median(v), 1), "min": round(min(v), 1), "max": round(max(v), 1)} for k, v in out.items()}}


def machine() -> dict:
    cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")),
               platform.machine())  # an arm64 kernel names no model
    return {"cpu": cpu, "kernel": platform.release(), "strongswan": re.search(r"strongSwan ([\d.]+)",
            sh("docker", "run", "--rm", "--entrypoint", "swanctl", IMAGE, "--version"))[1]}


def compare(now: dict, recorded: dict) -> int:
    """1 and a line for each handshake whose bytes, packets or round trips are not the recorded ones. The times may differ."""
    def facts(h: dict, e: str) -> tuple[int, int, int]:
        return h["0"][e]["bytes"], h["0"][e]["packets"], round((h["10"][e]["ms"]["median"] - h["0"][e]["ms"]["median"]) / 20)
    bad = [f"FAIL {e}: {facts(now, e)}, recorded {facts(recorded, e)} (bytes, packets, round trips)" for e in EXCHANGES if facts(now, e) != facts(recorded, e)]
    print("\n".join(bad) or f"the bytes, packets and round trips of the {len(EXCHANGES)} handshakes are the recorded ones")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path("benchmarks/results/hybrid_costs.json"))
    ap.add_argument("--runs", type=int, default=200, help="handshakes per key exchange and line")
    ap.add_argument("--repeats", type=int, default=5, help="rounds of the traffic measurement")
    ap.add_argument("--seconds", type=int, default=12, help="length of each iperf3 run; the key changes every 5 s in one of them")
    ap.add_argument("--only", choices=("handshake", "lossy", "traffic"), help="measure this alone and keep the rest of --out")
    ap.add_argument("--check", type=Path, help="a file this program wrote: fail unless the handshakes are the recorded ones")
    ap.add_argument("--compare", nargs=2, type=Path, metavar="FILE", help="compare two such files and measure nothing")
    a = ap.parse_args()
    if a.compare:
        return compare(*(json.loads(f.read_text())["handshake"] for f in a.compare))
    sh("docker", "image", "inspect", IMAGE)
    result = json.loads(a.out.read_text()) if a.only and a.out.exists() else {}
    result["$comment"] = "Written by benchmarks/hybrid_costs.py, whose head says what each number is."
    where = {"measured": datetime.date.today().isoformat(), "machine": machine()}
    for part, measure in (("handshake", lambda: {str(d): measure_handshakes(a.runs, d) for d in (0, 10)}),
                          ("lossy", lambda: measure_lossy(a.runs)), ("traffic", lambda: measure_traffic(a.repeats, a.seconds))):
        if a.only in (None, part):
            result[part] = measure()
            result.setdefault("runs_of", {})[part] = where
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=1) + "\n")
    print(f"wrote {a.out}")
    return compare(result["handshake"], json.loads(a.check.read_text())["handshake"]) if a.check else 0


if __name__ == "__main__":
    sys.exit(main())
