#!/usr/bin/env python3
"""What two strongSwan gateways agree on, for every pair of seven ways to write `proposals` and `esp_proposals`.

    python3 tools/tunnel-end/settings_pairs.py [--image pqcqkd/strongswan:local] [--check FILE | --write FILE]

Two nodes of the IPsec lane's image. Each has one address and one connection for every setting of its own and of the
other, 49 in all, so one pair of containers holds every pair of settings. The first node starts them all, and swanctl
says which key exchange IKE took. Then new keys are asked for, for every tunnel and for IKE itself, first by the node
that started and then by the other, and swanctl says which key exchange each came from. "Refused" is written only where
the asking node's log says so for that connection.

One more connection is started with the default on both ends. Then both get "ML-KEM required" and load it, and new keys
are asked for: a tunnel that is up keeps the lines it was made with.

--write records it, --check compares it with a record. Needs Docker; about 5 s. One run at a time.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime
import json
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

IKE = "aes256gcm16-prfsha384-x25519-ke1_mlkem768"
ESP = IKE.replace("-prfsha384", "")
#: Name -> (`proposals`, `esp_proposals`); None is no such line, which leaves strongSwan's default.
SETTINGS: dict[str, tuple[str | None, str | None]] = {
    "strongSwan's default": (None, None),
    "X25519 in IKE alone": ("aes256gcm16-prfsha384-x25519", "aes256gcm16"),       # an older setup: nothing for the tunnel's new keys
    "ML-KEM required": (IKE, ESP),
    "ML-KEM or without it": (f"{IKE}-ke1_none", f"{ESP}-ke1_none"),
    "ML-KEM, then the default": (f"{IKE}, default", f"{ESP}, default"),
    "the default, then ML-KEM": (f"default, {IKE}", f"default, {ESP}"),
    "ML-KEM required in IKE alone": (IKE, None),
}
NAMES = list(SETTINGS)
KE = {"ECP_256": "P-256", "ECP_384": "P-384", "ECP_521": "P-521", "ECP_256_BP": "brainpoolP256r1", "ECP_384_BP": "brainpoolP384r1", "ECP_512_BP": "brainpoolP512r1",
      "CURVE_25519": "X25519", "CURVE_448": "X448", "ML_KEM_768": "ML-KEM-768"}
TAG = "settings-pairs"
NODE = {1: f"{TAG}-alice", 2: f"{TAG}-bob"}
START = """set -e
sed -i 's/^ *stderr {/&\\n ike_name = yes/' /etc/strongswan.conf
printf '%s' "$CONF" > /etc/swanctl/conf.d/pairs.conf
for i in $(seq 0 6) 9; do ip addr add "10.39.9.$ME$i/24" dev eth0; done
/usr/local/libexec/ipsec/charon &
for _ in $(seq 100); do [ -S /var/run/charon.vici ] && break; sleep 0.1; done
swanctl --load-all; echo loaded; wait"""


def sh(*cmd: str, check: bool = True) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(cmd)[:160]} ...\n{r.stdout[-800:]}{r.stderr[-800:]}")
    return r.stdout + r.stderr


def connection(name: str, me: int, i: int, j: int, setting: str) -> str:
    """One connection of node `me`, from its address i to the other's address j."""
    (ike, esp), peer, net = SETTINGS[setting], 3 - me, ".".join(name[1:])
    return f"""{name} {{
 version = 2
 mobike = no
 local_addrs = 10.39.9.{me}{i}
 remote_addrs = 10.39.9.{peer}{j}
 {f'proposals = {ike}' if ike else ''}
 local {{\n auth = psk\n id = n{me}{i}\n }}
 remote {{\n auth = psk\n id = n{peer}{j}\n }}
 children {{\n net {{\n local_ts = 10.{me}.{net}/32\n remote_ts = 10.{peer}.{net}/32\n {f'esp_proposals = {esp}' if esp else ''}\n }}\n }}
}}"""


def config(me: int, kept: str = "strongSwan's default") -> str:
    """The connections are named after node 1's setting, then node 2's; `kept` is the setting of the one that is changed while it runs."""
    n = range(len(NAMES))
    conns = [connection(f"c{a}{b}", me, *((a, b) if me == 1 else (b, a)), NAMES[a if me == 1 else b]) for a in n for b in n]
    return ("connections {\n" + "\n".join([*conns, connection("c99", me, 9, 9, kept)])
            + '\n}\nsecrets {\n ike-all {\n secret = "two containers for half a minute"\n }\n}\n')


def exchanges(proposal: str) -> str:
    """The key exchanges at the end of a proposal as swanctl prints it."""
    return " + ".join(KE.get(x.removeprefix("KE1_"), x) for x in proposal.split("/") if re.match(r"KE1_|CURVE_|ECP_|MODP_|ML_KEM", x)) or "none"


def swanctl(node: int, *args: str) -> str:
    return sh("docker", "exec", NODE[node], "swanctl", *args, check=False)


def tunnels(node: int = 1) -> dict[str, tuple[tuple[int, str], tuple[int, str]]]:
    """For each connection its latest IKE_SA and its latest CHILD_SA: number and proposal."""
    out: dict[str, tuple[tuple[int, str], tuple[int, str]]] = {}
    for m in re.finditer(r"^(c\d\d): #(\d+), ESTABLISHED.*?\n  (AES\S+/PRF\S+)$(.*?)(?=^\S|\Z)", swanctl(node, "--list-sas"), re.M | re.S):
        kids = [(int(k), p) for k, p in re.findall(r"net: #(\d+), .*?INSTALLED.*?ESP:(\S+)", m[4])]
        ike = (int(m[2]), m[3])
        if kids and ike > out.get(m[1], (ike[:0],))[0]:
            out[m[1]] = (ike, max(kids))
    return out


def default_order(log: str) -> list[str]:
    """The key exchanges of strongSwan's default IKE proposal in their order, from charon's own log line."""
    first = re.search(r"configured proposals: IKE:(\S+?)(?:,|\s|$)", log)
    return [KE.get(x, x.replace("MODP_", "MODP-")) for x in first.group(1).split("/") if re.match(r"ECP_|CURVE_|MODP_|ML_KEM|KE1_", x)]


def refusals(node: int) -> set[str]:
    """The connections for which this node was told that no proposal fits the tunnel's new keys."""
    return set(re.findall(r"<(c\d\d)\|\d+> received NO_PROPOSAL_CHOSEN notify, no CHILD_SA built", sh("docker", "logs", NODE[node])))


def new_keys(names: list[str], node: int, *child: str) -> dict[str, str]:
    """Asks for new keys for each connection, the tunnel's with ("--child", "net") and otherwise IKE's, and says what each came from."""
    before, which = tunnels(), 1 if child else 0
    with cf.ThreadPoolExecutor(12) as pool:
        for c, said in zip(names, pool.map(lambda c: swanctl(node, "--rekey", "--ike", c, *child), names), strict=True):
            if "completed successfully" not in said:    # strongSwan says so even for keys that are then refused
                raise SystemExit(f"{c}: swanctl --rekey no longer says success at once: {said[-300:]}")
    for _ in range(50):
        now, no = tunnels(), refusals(node) if child else set()
        if all(c in now and (now[c][which][0] > before[c][which][0] or c in no) for c in names):
            return {c: exchanges(now[c][which][1]) if now[c][which][0] > before[c][which][0] else "refused" for c in names}
        time.sleep(0.2)
    raise SystemExit(f"neither new keys nor a refusal for {[c for c in names if c not in now or (now[c][which][0] == before[c][which][0] and c not in no)]}")


def measure(image: str) -> dict[str, object]:
    names = [f"c{a}{b}" for a in range(len(NAMES)) for b in range(len(NAMES))]
    sh("docker", "network", "create", "--subnet", "10.39.9.0/24", TAG)      # fails here, and removes nothing, while another run goes on
    try:
        for me in (2, 1):
            sh("docker", "run", "-d", "--name", NODE[me], "--network", TAG, "--ip", f"10.39.9.{100 + me}", "--cap-add", "NET_ADMIN",
               "-e", f"ME={me}", "-e", f"CONF={config(me)}", "--entrypoint", "bash", image, "-c", START)
        for n in NODE.values():
            for _ in range(150):
                if "loaded" in (log := sh("docker", "logs", n)).splitlines():
                    break
                time.sleep(0.1)
            if log.count("loaded connection 'c") != len(names) + 1:
                raise SystemExit(f"{n} has not loaded its connections: {log[-600:]}")
        start = ("--child", "net", "--timeout", "15", "--loglevel", "2")
        with cf.ThreadPoolExecutor(12) as pool:
            started = dict(zip(names, pool.map(lambda c: swanctl(1, "--initiate", "--ike", c, *start), names), strict=True))
        first = tunnels()
        for c, said in started.items():
            if (c in first) != ("completed successfully" in said) or (c not in first and "received NO_PROPOSAL_CHOSEN notify error" not in said):
                raise SystemExit(f"{c}: neither a tunnel nor a refusal: {said[-400:]}")
        if "no IKE config found" in sh("docker", "logs", NODE[2]):
            raise SystemExit("the second node refused a connection because it does not have it")
        up = [c for c in names if c in first]
        asked = {(what, node): new_keys(up, node, *child) for what, child in (("renewed", ("--child", "net")), ("ike_renewed", ())) for node in (1, 2)}
        pairs = [{"starts": NAMES[int(c[1])], "answers": NAMES[int(c[2])], "ike": exchanges(first[c][0][1]) if c in first else None,
                  **{what: [asked[what, 1][c], asked[what, 2][c]] if c in first else None for what in ("renewed", "ike_renewed")}} for c in names]

        # A tunnel that is up, and other lines loaded on both ends.
        swanctl(1, "--initiate", "--ike", "c99", *start)
        made = tunnels()["c99"]
        for me in (1, 2):
            sh("docker", "exec", "-e", f"CONF={config(me, 'ML-KEM required')}", NODE[me], "sh", "-c", 'printf %s "$CONF" > /etc/swanctl/conf.d/pairs.conf && swanctl --load-all')
        kept = {"made_with": exchanges(made[0][1]), "tunnel": new_keys(["c99"], 1, "--child", "net")["c99"], "ike": new_keys(["c99"], 1)["c99"]}
        swanctl(1, "--terminate", "--ike", "c99")
        swanctl(1, "--initiate", "--ike", "c99", *start)
        return {"default_order": default_order(started["c00"]), "pairs": pairs, "running": {**kept, "made_again": exchanges(tunnels()["c99"][0][1])}}
    finally:
        sh("docker", "rm", "-f", *NODE.values(), check=False)
        sh("docker", "network", "rm", TAG, check=False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", default="pqcqkd/strongswan:local")
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    a = ap.parse_args()
    version = sh("docker", "run", "--rm", "--entrypoint", "swanctl", a.image, "--version").split()[1]
    got = {"strongswan": version, "settings": {n: {"proposals": p, "esp_proposals": e} for n, (p, e) in SETTINGS.items()}, **measure(a.image)}
    for r in got["pairs"]:
        print(f"{r['starts']:28} starts, {r['answers']:28} answers: IKE {r['ike'] or 'refused':19} new keys {r['renewed'] or '-'}, IKE's {r['ike_renewed'] or '-'}")
    print(f"lines changed under a running tunnel: {got['running']}")
    if a.write:
        a.write.write_text(json.dumps({"measured": datetime.date.today().isoformat(), "kernel": platform.release(), **got}, indent=1) + "\n", encoding="utf-8")
    if a.check and got != {k: v for k, v in json.loads(a.check.read_text(encoding="utf-8")).items() if k in got}:
        print("this is not what was recorded")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
