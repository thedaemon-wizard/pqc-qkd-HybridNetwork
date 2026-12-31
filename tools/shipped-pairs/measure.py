#!/usr/bin/env python3
"""Which key exchange two Linux systems use with each other as shipped: TLS 1.3 and SSH, for every pair of the systems below.

    python3 tools/shipped-pairs/measure.py [--check FILE | --write FILE]

Each system is its distributor's container image with its own openssl and OpenSSH packages, installed when this runs, and
nothing set by hand but, in one of them, the distributor's own post-quantum policy. In every pair the client's
`openssl s_client` meets the server's `openssl s_server`, and its `ssh` the server's `sshd`. OpenSSL and OpenSSH say
which key exchange they used. Every SSH session renews its keys while it runs and must stay on the same method.

Beside the outcome it records what each system offers: the groups and key shares of its ClientHello, and the lists
`ssh -G` and `sshd -T` print; and whether it has crypto-policies' PQ module, which it may have and not use. --write records it, --check compares it with a record. Needs Docker and the network; about
one to two minutes, nearly all of it the packages.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

APT = "export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && apt-get -qq install -y --no-install-recommends openssl openssh-server openssh-client"
DNF = "dnf -q -y install openssl openssh-server openssh-clients"
UBI = "registry.access.redhat.com/ubi{0}/ubi"
#: Name -> (image, how its packages are installed, what is set afterwards).
SYSTEMS: dict[str, tuple[str, str, str]] = {
    "Ubuntu 22.04": ("ubuntu:22.04", APT, ""),
    "Ubuntu 24.04": ("ubuntu:24.04", APT, ""),
    "Ubuntu 26.04": ("ubuntu:26.04", APT, ""),
    "Debian 12": ("debian:bookworm-slim", APT, ""),
    "Debian 13": ("debian:trixie-slim", APT, ""),
    "RHEL 9": (UBI.format(9), DNF, ""),
    "RHEL 9, DEFAULT:PQ": (UBI.format(9), f"{DNF} crypto-policies-scripts", "update-crypto-policies --set DEFAULT:PQ"),
    "RHEL 10": (UBI.format(10), DNF, ""),
    "Amazon Linux 2023": ("amazonlinux:2023", DNF, ""),
    "openSUSE Leap 16.0": ("opensuse/leap:16.0", "zypper -q -n install openssl openssh-server openssh-clients", ""),
    "Fedora 45": ("fedora:45", DNF, ""),
}
TAG = "shipped-pairs"
#: IANA's TLS Supported Groups registry, for the groups these systems name.
GROUPS = {0x17: "secp256r1", 0x18: "secp384r1", 0x19: "secp521r1", 0x1D: "x25519", 0x1E: "x448", 0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768",
          0x11ED: "SecP384r1MLKEM1024", **{0x100 + i: f"ffdhe{n}" for i, n in enumerate((2048, 3072, 4096, 6144, 8192))}}
SETUP = """set -e
mkdir -p /run/sshd /root/.ssh /lab
ssh-keygen -A >/dev/null
printf '%s\\n' "$PUB" > /root/.ssh/authorized_keys; printf '%s\\n' "$KEY" > /lab/key
chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys /lab/key
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /lab/tls.key -out /lab/tls.crt -days 2 -subj /CN=lab.example 2>/dev/null
"$(command -v sshd)" -o PermitRootLogin=yes
(openssl s_server -accept 4433 -cert /lab/tls.crt -key /lab/tls.key -tls1_3 -quiet >/lab/tls.log 2>&1 </dev/null &)
for _ in $(seq 100); do openssl s_client -connect localhost:4433 -tls1_3 >/dev/null 2>&1 </dev/null && break; sleep 0.1; done
. /etc/os-release; echo "$PRETTY_NAME"
openssl version | cut -d' ' -f2; ssh -V 2>&1 | sed 's/OpenSSH_\\([^ ,]*\\).*/\\1/'
[ -f /usr/share/crypto-policies/policies/modules/PQ.pmod ] && echo yes || echo no
ssh -G lab | sed -n 's/^kexalgorithms //Ip'; sshd -T | sed -n 's/^kexalgorithms //Ip'"""
PAIR = """openssl s_client -connect "$TO:4433" -tls1_3 -msg 2>&1 </dev/null; echo =====
head -c 1000000 /dev/zero | ssh -v -i /lab/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o RekeyLimit=512K "root@$TO" \
  'cat >/dev/null; head -c 1000000 /dev/zero' 2>&1 >/dev/null; echo =====$?"""


def sh(*cmd: str, check: bool = True, timeout: int = 600) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    if check and r.returncode:
        raise SystemExit(f"{' '.join(cmd)[:160]} ...\n{r.stdout[-800:]}{r.stderr[-800:]}")
    return r.stdout


def host(name: str) -> str:
    return f"{TAG}-{re.sub('[^a-z0-9]+', '-', name.lower())}"


def start(name: str, key: tuple[str, str]) -> dict:
    image, packages, setting = SYSTEMS[name]
    sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", host(name), "--network", TAG, image, "sleep", "1800")
    said = sh("docker", "exec", "-e", f"KEY={key[0]}", "-e", f"PUB={key[1]}", host(name), "sh", "-c",
              f"for i in 1 2 3; do ({packages}) >/lab.log 2>&1 && break; sleep 5; done; command -v sshd >/dev/null || {{ tail -n 20 /lab.log; exit 1; }}; {setting or ':'} >/dev/null 2>&1; {SETUP}")
    system, openssl, openssh, policy, client, server = said.strip().splitlines()[-6:]
    return {"system": system, "openssl": openssl, "openssh": openssh, "set": setting or None, "has_pq_policy": policy == "yes",
            "ssh_client": client.split(","), "ssh_server": server.split(",")}


def client_hello(messages: str) -> tuple[list[str], list[str]]:
    """The groups in supported_groups and in key_share of the first ClientHello `openssl s_client -msg` prints."""
    dump = re.search(r"^>>> .*ClientHello\n((?:    [0-9a-f ]+\n)+)", messages, re.M)
    if not dump:
        raise SystemExit(f"no ClientHello in {messages[:300]!r}")
    b = bytes.fromhex(dump[1])
    at = 4 + 2 + 32                                        # the handshake header, legacy_version and random
    at += 1 + b[at]                                        # legacy_session_id
    at += 2 + int.from_bytes(b[at:at + 2], "big")          # cipher_suites
    at += 1 + b[at] + 2                                    # legacy_compression_methods, and the length of what follows
    found: dict[int, bytes] = {}
    while at < len(b):
        kind, size = int.from_bytes(b[at:at + 2], "big"), int.from_bytes(b[at + 2:at + 4], "big")
        found[kind] = b[at + 4:at + 4 + size]
        at += 4 + size
    named = lambda code: GROUPS.get(code, f"0x{code:04x}")  # noqa: E731
    groups = [named(int.from_bytes(found[10][i:i + 2], "big")) for i in range(2, len(found[10]), 2)]
    shares, i = [], 2
    while i < len(found[51]):
        shares.append(named(int.from_bytes(found[51][i:i + 2], "big")))
        i += 4 + int.from_bytes(found[51][i + 2:i + 4], "big")
    return groups, shares


def meet(client: str, server: str) -> dict:
    tls, ssh, status = sh("docker", "exec", "-e", f"TO={host(server)}", host(client), "sh", "-c", PAIR, timeout=60).split("=====")
    # OpenSSL 3.5 names the group; for a classical one the client names the key.
    group = re.search(r"Negotiated TLS1\.3 group: (\S+)", tls) or re.search(r"(?:Server|Peer) Temp Key: ([^,\n]+)", tls)
    kex = re.findall(r"^debug1: kex: algorithm: (\S+)", ssh, re.M)
    if not group or "Cipher is (NONE)" in tls or status.strip() != "0" or len(kex) < 2 or len(set(kex)) != 1:
        raise SystemExit(f"{client} to {server}: {group and group[1]}, ssh {status.strip()}, key exchanges {kex}\n{ssh[-600:]}")
    return {"client": client, "server": server, "tls": "x25519" if group[1] == "X25519" else group[1], "ssh": kex[0],
            "ssh_warned": "not using a post-quantum key exchange" in ssh, "hello": client_hello(tls)}


def measure() -> dict:
    if sh("docker", "ps", "-aq", "--filter", f"name={TAG}-"):
        raise SystemExit(f"containers named {TAG}-... exist: another run, or what is left of one")
    sh("docker", "network", "create", TAG)
    try:
        # A key for this run alone, made in the first image that has ssh-keygen.
        made = sh("docker", "run", "--rm", "--platform", "linux/amd64", "fedora:45", "sh", "-c",
                  "dnf -q -y install openssh >/dev/null 2>&1; ssh-keygen -q -t ed25519 -N '' -C lab -f /k; cat /k; echo =====; cat /k.pub").split("=====")
        with cf.ThreadPoolExecutor(len(SYSTEMS)) as ex:
            systems = dict(zip(SYSTEMS, ex.map(lambda n: start(n, (made[0].strip(), made[1].strip())), SYSTEMS), strict=True))
        with cf.ThreadPoolExecutor(8) as ex:
            pairs = list(ex.map(lambda p: meet(*p), [(c, s) for c in SYSTEMS for s in SYSTEMS]))
        for p in pairs:
            groups, shares = p.pop("hello")
            if systems[p["client"]].setdefault("tls_groups", groups) != groups or systems[p["client"]].setdefault("tls_shares", shares) != shares:
                raise SystemExit(f"{p['client']} offers other groups to {p['server']}")
        return {"systems": systems, "pairs": pairs}
    finally:
        sh("docker", "rm", "-f", *(host(n) for n in SYSTEMS), check=False)
        sh("docker", "network", "rm", TAG, check=False)


def outcome(record: dict) -> dict:
    """What a new run must find again: who gets which key exchange, and what each system offers. Not the packages' versions."""
    offers = ("set", "has_pq_policy", "ssh_client", "ssh_server", "tls_groups", "tls_shares")
    return {"systems": {n: {k: s[k] for k in offers} for n, s in record["systems"].items()}, "pairs": record["pairs"]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    a = ap.parse_args()
    got = measure()
    for n, s in got["systems"].items():
        print(f"{n:20} {s['system']}, OpenSSL {s['openssl']}, OpenSSH {s['openssh']}")
    for p in got["pairs"]:
        print(f"{p['client']:20} -> {p['server']:20} TLS {p['tls']:16} SSH {p['ssh']}{'  (ssh warns)' if p['ssh_warned'] else ''}")
    if a.write:
        a.write.write_text(re.sub(r"\[\n\s+([^\[\]{}]*?)\n\s+\]", lambda m: "[" + re.sub(r"\n\s+", " ", m[1]) + "]", json.dumps({"measured": datetime.date.today().isoformat(), **got}, indent=1)) + "\n", encoding="utf-8")
    if a.check:
        then, now = outcome(json.loads(a.check.read_text(encoding="utf-8"))), outcome(got)
        for n in SYSTEMS:
            if then["systems"].get(n) != now["systems"][n]:
                print(f"DIFFERS {n}: {now['systems'][n]}, recorded {then['systems'].get(n)}")
        for old, new in zip(then["pairs"], now["pairs"], strict=True):
            if old != new:
                print(f"DIFFERS {new}, recorded {old}")
        if then != now:
            print("this is not what was recorded: write the record again, and read what the page says about it")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
