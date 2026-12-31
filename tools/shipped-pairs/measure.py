#!/usr/bin/env python3
"""Which key exchange two Linux systems use with each other as shipped, TLS 1.3 and SSH for every pair of the systems below, and what programs do.

    python3 tools/shipped-pairs/measure.py [--check FILE | --write FILE]

Each system is its distributor's container image with its own openssl and OpenSSH packages, installed when this runs, and
nothing set by hand but, in one of them, the distributor's own post-quantum policy. In every pair the client's
`openssl s_client` meets the server's `openssl s_server`, and its `ssh` the server's `sshd`. OpenSSL and OpenSSH say
which key exchange they used. Every SSH session renews its keys while it runs and must stay on the same method.

Beside the outcome it records what each system offers: the groups and key shares of its ClientHello, and the lists
`ssh -G` and `sshd -T` print; and whether it has crypto-policies' PQ module, which it may have and not use.

Then two kinds of programs meet Debian 13's openssl, which has ML-KEM: nginx, Apache, curl and Python as each system ships
them, configured as they come but for a port and the certificate; and language runtimes that bring a TLS library, each from
its official image, once as the client and once as the server (programs/). Erlang/OTP takes ML-KEM from the OpenSSL of its image.

--write records it, --check compares it with a record. Needs Docker and the network; two to three minutes, nearly all of
it the packages and the images.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime
import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# dpkg syncs every file to the disk, which takes minutes on a busy one and does nothing for a container that is thrown away.
APT = ("export DEBIAN_FRONTEND=noninteractive; echo force-unsafe-io > /etc/dpkg/dpkg.cfg.d/lab; apt-get -qq update && "
       "apt-get -qq install -y --no-install-recommends openssl openssh-server openssh-client nginx apache2 curl python3")
DNF = "dnf -q -y install openssl openssh-server openssh-clients nginx httpd mod_ssl python3"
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
    "openSUSE Leap 16.0": ("opensuse/leap:16.0", "zypper -q -n install openssl openssh-server openssh-clients nginx apache2 curl python3", ""),
    "Fedora 45": ("fedora:45", DNF, ""),
}
#: The system whose openssl the programs meet.
REFERENCE = "Debian 13"
JAVA = ("java -XshowSettings:properties -version 2>&1 | sed -n 's/.*java.version = \\([0-9]*[.][0-9]*[.][0-9]*\\)[.]*\\([0-9]*\\).*/\\1, patch \\2/p' | sed 's/, patch $//'", "keytool -genkeypair -alias lab -keyalg EC -groupname secp256r1 -dname CN=lab.example"
        " -storetype PKCS12 -keystore /lab/peer.p12 -storepass changeit && javac -d /lab /lab/programs/Peer.java", "java -cp /lab Peer")
NODE = ("node -p 'process.versions.node'", ":", "node /lab/programs/peer.mjs")
#: Name -> (image, what prints its version, what prepares it, the command: with a host and a port it connects, without it serves on 4433).
PROGRAMS: dict[str, tuple[str, str, str, str]] = {
    "Java 17": ("eclipse-temurin:17-jdk", *JAVA),
    "Java 21": ("eclipse-temurin:21-jdk", *JAVA),
    "Java 25": ("eclipse-temurin:25-jdk", *JAVA),
    "Java 27": ("eclipse-temurin:27-jdk", *JAVA),
    "Go 1.27": ("golang:1.27-alpine", "go env GOVERSION | sed s/go//", "go build -o /lab/peer /lab/programs/peer.go", "/lab/peer"),
    "Node.js 22": ("node:22-slim", *NODE),
    "Node.js 24": ("node:24-slim", *NODE),
    "Node.js 26": ("node:26-slim", *NODE),
    "Bun 1": ("oven/bun:1-slim", "bun --version", ":", "bun /lab/programs/peer.mjs"),
    "Deno 2": ("denoland/deno:alpine", "deno --version | sed -n 's/^deno \\([^ ]*\\).*/\\1/p'", ":", "deno run -A /lab/programs/peer.mjs"),
    **{f"Erlang/OTP {n}": (f"erlang:{n}-slim", f"cut -d. -f1-3 /usr/local/lib/erlang/releases/{n}/OTP_VERSION", ":", "escript /lab/programs/peer.escript") for n in (27, 28, 29)},
}
TAG = "shipped-pairs"
#: IANA's TLS Supported Groups registry, for the groups these systems name.
GROUPS = {0x17: "secp256r1", 0x18: "secp384r1", 0x19: "secp521r1", 0x1D: "x25519", 0x1E: "x448", 0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768",
          0x11ED: "SecP384r1MLKEM1024", 0x1F: "brainpoolP256r1tls13", 0x20: "brainpoolP384r1tls13", 0x21: "brainpoolP512r1tls13", **{0x100 + i: f"ffdhe{n}" for i, n in enumerate((2048, 3072, 4096, 6144, 8192))}}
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
#: nginx on 8431 and Apache on 8432, each with the configuration its package brings; then the versions, one to a line.
WEB = r"""cd /lab
TLS='SSLEngine on\nSSLCertificateFile /lab/tls.crt\nSSLCertificateKeyFile /lab/tls.key'
D=/etc/nginx/conf.d; [ -d $D ] || D=/etc/nginx/vhosts.d; mkdir -p $D; rm -f /etc/nginx/sites-enabled/default
echo 'server { listen 8431 ssl; ssl_certificate /lab/tls.crt; ssl_certificate_key /lab/tls.key; location / { return 200 ok; } }' > $D/lab.conf
nginx
if [ -d /etc/httpd ]; then  # Red Hat's family: the host in mod_ssl's own ssl.conf
  sed -i 's/^Listen 443.*/Listen 8432 https/; s/_default_:443/_default_:8432/; s#^SSLCertificateFile .*#SSLCertificateFile /lab/tls.crt#; s#^SSLCertificateKeyFile .*#SSLCertificateKeyFile /lab/tls.key#' /etc/httpd/conf.d/ssl.conf
  sed -i 's/^Listen 80$/Listen 8480/' /etc/httpd/conf/httpd.conf; echo 'ServerName lab.example' > /etc/httpd/conf.d/lab.conf; httpd; A=httpd
else  # Debian's and openSUSE's: a host of its own, with mod_ssl's settings from the package
  a2enmod -q ssl; [ -d /etc/apache2/vhosts.d ] && { a2enflag SSL; V=/etc/apache2/vhosts.d; } || V=/etc/apache2/sites-enabled
  sed -i 's/^Listen 80$/Listen 8480/' /etc/apache2/ports.conf /etc/apache2/listen.conf
  printf "Listen 8432\nServerName lab.example\n<VirtualHost *:8432>\n$TLS\n</VirtualHost>\n" > $V/lab.conf
  if command -v start_apache2; then start_apache2 -k start; A=$(command -v httpd-prefork || command -v httpd); else apache2ctl start; A=apache2; fi
fi >/lab/web.log 2>&1
nginx -v 2>&1 | sed 's#.*/##; s/ .*//'; $A -v | sed -n 's#.*Apache/\([^ ]*\).*#\1#p'; curl -V | sed -n '1s/curl \([^ ]*\).*/\1/p'; python3 -c 'import sys; print(sys.version.split()[0])'"""
#: How each system's curl and Python fetch a page, with their defaults but for the certificate.
FETCH = {"curl": "curl -sk https://{0}:{1}/", "Python": """python3 -c 'import ssl, urllib.request as u; u.urlopen("https://{0}:{1}/", context=ssl._create_unverified_context()).read()'"""}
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


def hello(which: str, messages: str) -> bytes:
    """The first ClientHello or ServerHello among the messages that `openssl s_client` and `s_server` print with -msg."""
    dump = re.search(rf"^(?:>>>|<<<) .*{which}\n((?:    [0-9a-f ]+\n)+)", messages, re.M)
    if not dump:
        raise SystemExit(f"no {which} in {messages[:300]!r}")
    return bytes.fromhex(dump[1])


def extensions(b: bytes, at: int) -> dict[int, bytes]:
    found = {}
    while at < len(b):
        kind, size = int.from_bytes(b[at:at + 2], "big"), int.from_bytes(b[at + 2:at + 4], "big")
        found[kind] = b[at + 4:at + 4 + size]
        at += 4 + size
    return found


def named(code: bytes) -> str:
    return GROUPS.get(int.from_bytes(code, "big"), f"0x{code.hex()}")


def client_hello(messages: str) -> tuple[list[str], list[str]]:
    """The groups in supported_groups and in key_share of a ClientHello."""
    b = hello("ClientHello", messages)
    at = 4 + 2 + 32                                        # the handshake header, legacy_version and random
    at += 1 + b[at]                                        # legacy_session_id
    at += 2 + int.from_bytes(b[at:at + 2], "big")          # cipher_suites
    at += 1 + b[at] + 2                                    # legacy_compression_methods, and the length of what follows
    found = extensions(b, at)
    groups = [named(found[10][i:i + 2]) for i in range(2, len(found[10]), 2)]
    shares, i = [], 2
    while i < len(found[51]):
        shares.append(named(found[51][i:i + 2]))
        i += 4 + int.from_bytes(found[51][i + 2:i + 4], "big")
    return groups, shares


def chosen(messages: str) -> str:
    """The group in the key_share of a ServerHello, after its header, version, random, session id, cipher suite and compression."""
    b = hello("ServerHello", messages)
    return named(extensions(b, 4 + 2 + 32 + 1 + b[38] + 2 + 1 + 2)[51][:2])


def negotiated(said: str) -> str | None:
    """What `openssl s_client` says it used: 3.5 names the group; for a classical one the client names the key."""
    group = re.search(r"Negotiated TLS1\.3 group: (\S+)", said) or re.search(r"(?:Server|Peer) Temp Key: ([^,\n]+)", said)
    return None if not group or "Cipher is (NONE)" in said else "x25519" if group[1] == "X25519" else group[1]


def meet(client: str, server: str) -> dict:
    tls, ssh, status = sh("docker", "exec", "-e", f"TO={host(server)}", host(client), "sh", "-c", PAIR, timeout=60).split("=====")
    group = negotiated(tls)
    kex = re.findall(r"^debug1: kex: algorithm: (\S+)", ssh, re.M)
    if not group or status.strip() != "0" or len(kex) < 2 or len(set(kex)) != 1:
        raise SystemExit(f"{client} to {server}: {group}, ssh {status.strip()}, key exchanges {kex}\n{ssh[-600:]}")
    return {"client": client, "server": server, "tls": group, "ssh": kex[0],
            "ssh_warned": "not using a post-quantum key exchange" in ssh, "hello": client_hello(tls)}


def called(name: str, run: str, port: int) -> str:
    """What the reference's server says of one connection that `run`, in the container of `name`, makes to it."""
    peer = host(REFERENCE)
    sh("docker", "exec", "-d", peer, "sh", "-c", f"openssl s_server -accept {port} -cert /lab/tls.crt -key /lab/tls.key -www -msg >/lab/{port}.log 2>&1 </dev/null")
    sh("docker", "exec", peer, "sh", "-c", f"for _ in $(seq 100); do grep -q ACCEPT /lab/{port}.log && exit; sleep 0.1; done; exit 1")
    sh("docker", "exec", host(name), "sh", "-c", run, timeout=60)
    return sh("docker", "exec", peer, "cat", f"/lab/{port}.log")


def answered(name: str, port: int) -> str:
    """The group the server on `port` of `name` takes from the reference's client."""
    for _ in range(100):
        if group := negotiated(sh("docker", "exec", host(REFERENCE), "sh", "-c", f"openssl s_client -connect {host(name)}:{port} -tls1_3 2>&1 </dev/null", check=False)):
            return group
        time.sleep(0.1)
    raise SystemExit(f"{name}: nothing answers TLS 1.3 on {port}\n" + sh("docker", "exec", host(name), "sh", "-c", "tail -n 20 /lab/*.log", check=False)[-1500:])


def shipped_with(name: str, port: int) -> dict:
    """nginx, Apache, curl and Python of a system: the version of each and the group it uses with the reference."""
    versions = dict(zip(("nginx", "Apache", "curl", "Python"), sh("docker", "exec", host(name), "sh", "-c", WEB).split(), strict=True))
    groups = {"nginx": answered(name, 8431), "Apache": answered(name, 8432)}
    for i, (what, run) in enumerate(FETCH.items()):
        groups[what] = chosen(called(name, run.format(host(REFERENCE), port + i), port + i))
    return {what: {"version": versions[what], "tls": groups[what]} for what in versions}


def program(name: str, port: int, crt: str, key: str) -> dict:
    """A runtime with a TLS library of its own, as the client of the reference and as its server."""
    image, version, prepare, run = PROGRAMS[name]
    sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", host(name), "--network", TAG, "--entrypoint", "sleep", image, "1800")
    sh("docker", "exec", host(name), "mkdir", "-p", "/lab")
    sh("docker", "cp", "-q", str(HERE / "programs"), f"{host(name)}:/lab/programs")
    said = sh("docker", "exec", "-e", f"CRT={crt}", "-e", f"KEY={key}", host(name), "sh", "-c",
              f"printf '%s\n' \"$CRT\" >/lab/tls.crt; printf '%s\n' \"$KEY\" >/lab/tls.key; ({prepare}) >/lab/prepare.log 2>&1 || {{ cat /lab/prepare.log >&2; exit 1; }}; {version}")
    messages = called(name, f"{run} {host(REFERENCE)} {port}", port)
    groups, shares = client_hello(messages)
    sh("docker", "exec", "-d", host(name), "sh", "-c", f"{run} >/lab/serve.log 2>&1")
    return {"version": said.strip().splitlines()[-1], "client": chosen(messages), "server": answered(name, 4433), "tls_groups": groups, "tls_shares": shares}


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
        crt, key = (sh("docker", "exec", host(REFERENCE), "cat", f"/lab/tls.{x}").strip() for x in ("crt", "key"))
        with cf.ThreadPoolExecutor(6) as ex:
            for n, what in zip(SYSTEMS, ex.map(lambda i: shipped_with(i[1], 5000 + 10 * i[0]), enumerate(SYSTEMS)), strict=True):
                systems[n]["programs"] = what
            programs = dict(zip(PROGRAMS, ex.map(lambda i: program(i[1], 6000 + i[0], crt, key), enumerate(PROGRAMS)), strict=True))
        return {"systems": systems, "pairs": pairs, "reference": REFERENCE, "programs": programs}
    finally:
        sh("docker", "rm", "-f", *(host(n) for n in (*SYSTEMS, *PROGRAMS)), check=False)
        sh("docker", "network", "rm", TAG, check=False)


def outcome(record: dict) -> dict:
    """What a new run must find again: who gets which key exchange, and what each system and program offers. Not the versions."""
    offers = ("set", "has_pq_policy", "ssh_client", "ssh_server", "tls_groups", "tls_shares")
    return {"systems": {n: {**{k: s[k] for k in offers}, **{f"its {p}": x["tls"] for p, x in s["programs"].items()}} for n, s in record["systems"].items()}, "pairs": record["pairs"],
            "programs": {n: {k: v for k, v in p.items() if k != "version"} for n, p in record["programs"].items()}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    a = ap.parse_args()
    got = measure()
    for n, s in got["systems"].items():
        print(f"{n:20} {s['system']}, OpenSSL {s['openssl']}, OpenSSH {s['openssh']}; " + ", ".join(f"{p} {x['version']} {x['tls']}" for p, x in s["programs"].items()))
    for n, p in got["programs"].items():
        print(f"{n:20} {p['version']}, as the client {p['client']}, as the server {p['server']}")
    for p in got["pairs"]:
        print(f"{p['client']:20} -> {p['server']:20} TLS {p['tls']:16} SSH {p['ssh']}{'  (ssh warns)' if p['ssh_warned'] else ''}")
    if a.write:
        a.write.write_text(re.sub(r"\[\n\s+([^\[\]{}]*?)\n\s+\]", lambda m: "[" + re.sub(r"\n\s+", " ", m[1]) + "]", json.dumps({"measured": datetime.date.today().isoformat(), **got}, indent=1)) + "\n", encoding="utf-8")
    if a.check:
        then, now = outcome(json.loads(a.check.read_text(encoding="utf-8"))), outcome(got)
        for kind in ("systems", "programs"):
            for n in now[kind]:
                if then[kind].get(n) != now[kind][n]:
                    print(f"DIFFERS {n}: {now[kind][n]}, recorded {then[kind].get(n)}")
        for old, new in zip(then["pairs"], now["pairs"], strict=True):
            if old != new:
                print(f"DIFFERS {new}, recorded {old}")
        if then != now:
            print("this is not what was recorded: write the record again, and read what the page says about it")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
