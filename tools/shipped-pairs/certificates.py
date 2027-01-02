#!/usr/bin/env python3
"""Which servers take a certificate signed with ML-DSA, how long the first answer then takes over a slow line, and which clients can check it (checklist rows 4.4m.8 and 4.4m.9).

    python3 -I tools/shipped-pairs/certificates.py                 # prints what it finds
    python3 -I tools/shipped-pairs/certificates.py --write FILE    # and writes the record (serverCertificates.json)
    python3 -I tools/shipped-pairs/certificates.py --check FILE    # exit 1 where an outcome is not the recorded one

The servers of measure.py, as their images and packages come, and OpenVPN. An authority and a certificate of the same kind are made for the run. A server that does
not serve the certificate is tried once more with what its makers ask for: a private key kept as its seed alone, or a setting. Where a server has a client of its
own in the image, or is asked by curl, that client checks the certificate and makes one request, again first as it comes. The client's line adds 100 ms (tc, netem) to
what it sends, and its network card does not join or cut packets, so that the segments counted are those of the line.

The clients are the language runtimes of measure.py, and curl and Python of its systems. Each is given the authority's certificate and meets OpenSSL's server with a
certificate of ECDSA P-256, with one of ML-DSA-65, and with an ML-DSA-65 key whose certificate an authority with ECDSA P-384 has signed. Needs Docker; removes what it started.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime
import json
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure as shipped  # noqa: E402

shipped.TAG = TAG = "server-certificates"
sh, host = shipped.sh, shipped.host
IMAGE, ASKS, DELAY = "pqcqkd-server-certificates", f"{TAG}-asks", 100
#: The certificate's signature -> openssl's name of a new key. The first decides whether a server takes ML-DSA at all.
KEYS = {"ML-DSA-65": "mldsa65", "ECDSA P-256": "ec -pkeyopt ec_paramgen_curve:P-256", "ML-DSA-44": "mldsa44", "ML-DSA-87": "mldsa87"}
#: What a server needs where the certificate alone does not do: a name for the record, and arguments or the folder with the other form of the key.
SEED = ("the key as its seed alone", "", "seed")
NEEDS = {"Caddy": SEED, "Traefik": SEED, "NATS": SEED, "MySQL": ("use_pqc_sign=ON", "--use-pqc-sign", "")}
OWN = "--ssl-cert=/lab/tls.crt --ssl-key=/lab/tls.key"
#: With the authority's certificate named too, as for clients that show one, OpenSSL sends it after the server's own.
NAMES_ROOT = "--ssl-ca=/lab/ca.crt"
PSQL = 'PGPASSWORD=lab psql "host=lab.example user=postgres sslmode=verify-full sslrootcert=/lab/ca.crt {0}" -Atc "select 1"'
CLI = "{0}-cli --tls --cacert /lab/ca.crt -h lab.example ping | grep PONG"
#: Server -> its client, one request with the certificate checked, and the setting to try where that fails.
CLIENTS = {**{f"PostgreSQL {v}": ("psql", PSQL, "channel_binding=disable") for v in ("17", "18", "19", "19, ML-KEM added")},
           **dict.fromkeys(("MySQL 8.4", "MySQL"), ("mysql", "mysql -h lab.example -uroot -plab --ssl-mode=VERIFY_IDENTITY --ssl-ca=/lab/ca.crt {0} -e 'select 1'", "--use-pqc-sign")),
           **dict.fromkeys(("MariaDB 11.8", "MariaDB"), ("mariadb", "mariadb -h lab.example -uroot -plab --ssl-ca=/lab/ca.crt --ssl-verify-server-cert -e 'select 1'", "")),
           **dict.fromkeys(("MongoDB 8.0", "MongoDB"), ("mongosh", "mongosh --quiet --tls --host lab.example --tlsCAFile /lab/ca.crt --eval 'db.runCommand({{ping: 1}}).ok' | grep 1", "")),
           "Redis 8.2": ("redis-cli", CLI.format("redis"), ""), "Redis": ("redis-cli", CLI.format("redis"), ""), "Valkey": ("valkey-cli", CLI.format("valkey"), ""),
           "Mosquitto": ("mosquitto_pub", "mosquitto_pub -h lab.example -p 8883 --cafile /lab/ca.crt -t lab -m lab", "")}
#: How a client connects to $TO, port $AT, with $LAB_CA as its only authority. The runtimes have their peers (programs/).
RUN = {"curl": 'curl -sS -o /dev/null --cacert "$LAB_CA" --connect-to "lab.example:$AT:$TO:$AT" "https://lab.example:$AT/"',
       "Python": """python3 -c 'import os, socket, ssl; e = os.environ; ssl.create_default_context(cafile=e["LAB_CA"]).wrap_socket(socket.create_connection((e["TO"], int(e["AT"])), 20), server_hostname="lab.example").close()'"""}
#: The certificate that OpenSSL's server shows on a port: the folder of its files.
SHOWS = {5001: "ECDSA-P-256", 5002: "ML-DSA-65", 5003: "ML-DSA-65.by-ecdsa"}
CURL = ("nginx", "Apache httpd", "HAProxy", "Caddy", "Traefik", "Tomcat")
VPN = ("Debian 13", "Ubuntu 26.04", "Fedora 45")
# With what Python from 3.13 on asks of a certificate: what its key is for, and whose key has signed it.
MAKE = r"""set -e; mkdir -p /keys; cd /keys
make() { d=$1; shift; mkdir "$d"; cd "$d"
  openssl req -x509 -newkey $* -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=lab-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
  openssl req -newkey $* -nodes -keyout tls.key -out r.csr -subj /CN=lab.example; printf '%s\n' subjectAltName=DNS:lab.example keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth,clientAuth subjectKeyIdentifier=hash authorityKeyIdentifier=keyid >e
  openssl x509 -req -in r.csr -CA ca.crt -CAkey ca.key -days 2 -extfile e -out tls.crt; cat tls.crt tls.key >both.pem
  openssl pkcs12 -export -in tls.crt -inkey tls.key -passout pass:changeit -name lab -out tls.p12; cd ..; }
seed() { cp -r "$1" "$1.seed"; openssl pkey -in "$1/tls.key" -provparam ml-dsa.output_formats=seed-only -out "$1.seed/tls.key"; cat "$1.seed/tls.crt" "$1.seed/tls.key" >"$1.seed/both.pem"; }
# The key and the request of $1, signed by an authority with ECDSA P-384: root programs are ending P-256 in authorities' keys.
cross() { cp -r "$1" "$1.by-ecdsa"; cd "$1.by-ecdsa"; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=lab-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
  openssl x509 -req -in r.csr -CA ca.crt -CAkey ca.key -days 2 -extfile e -out tls.crt; cat tls.crt tls.key >both.pem; cd ..; }
"""


def answer(at: str, port: int, kind: str) -> list[int] | None:
    """The server's first answer, the middle one of three connections: round trips, segments, those of them that the first round trip brings, and bytes."""
    said = sh("docker", "exec", ASKS, "python3", "-I", "/asks.py", at, str(port), kind or "-", str(DELAY), check=False).strip()
    if not said:
        return None
    ms, segments, size, first = json.loads(said)
    return [round(ms / DELAY), segments, first, size]


def serves(at: str, port: int, starttls: str, signed: str, lasts: float) -> bool:
    """Whether the server comes to answer TLS 1.3 with this certificate within `lasts` seconds."""
    until, scheme = time.time() + lasts, "ecdsa_secp256r1_sha256" if signed.startswith("ECDSA") else KEYS[signed]
    while time.time() < until:
        said = sh("docker", "exec", ASKS, "sh", "-c", f"timeout 5 openssl s_client -connect {at}:{port} -servername lab.example -tls1_3 -CAfile /keys/{signed.replace(' ', '-')}/ca.crt {starttls and '-starttls ' + starttls} 2>&1 </dev/null", check=False)
        if f"Peer signature type: {scheme}" in said and "Verify return code: 0" in said:
            return True
        if sh("docker", "inspect", "-f", "{{.State.Running}}", at, check=False).strip() != "true":
            return False
        time.sleep(0.5)
    return False


def start(name: str, lab: Path, args: str) -> None:
    s = shipped.SERVERS[name]
    args = " ".join((s.get("args", ""), OWN if name.startswith(("MySQL", "MariaDB")) else "", args)).split()
    command = ("--entrypoint", "sh", s["image"], "-c", s["run"]) if "run" in s else (s["image"], *args)
    sh("docker", "rm", "-f", "-v", host(name), check=False)
    sh("docker", "create", "--platform", "linux/amd64", "--name", host(name), "--network", TAG, "--hostname", "lab.example", *(x for k, v in s.get("env", {}).items() for x in ("-e", f"{k}={v}")), *command)
    sh("docker", "cp", "-q", str(lab), f"{host(name)}:/lab")
    for file, place in s.get("files", {}).items():
        sh("docker", "cp", "-q", str(lab / file), f"{host(name)}:{place}")
    sh("docker", "start", host(name))


def request(name: str, signed: str, first: str = "") -> dict | None:
    """One request by the server's own client, or by curl, that checks the certificate: as it comes, and with the setting it needs."""
    what, run, needs = CLIENTS.get(name, ("curl", "", "")) if name in CLIENTS or name in CURL else ("", "", "")
    if not what:
        return None
    port = shipped.SERVERS[name]["port"]
    for with_ in dict.fromkeys((first, needs)):
        where, command = (host(name), run.format(with_)) if run else (ASKS, f"curl -sS -o /dev/null --cacert /keys/{signed}/ca.crt --connect-to lab.example:{port}:{host(name)}:{port} https://lab.example:{port}/")
        for _ in range(20 if with_ == first else 3):
            if "done" in sh("docker", "exec", where, "sh", "-c", f"({command}) >/tmp/said 2>&1 && echo done", check=False):
                return {"name": what, "works": True, "needs": with_ or None}
            time.sleep(0.5)
    return {"name": what, "works": False, "needs": None, "says": sh("docker", "exec", where, "tail", "-n", "1", "/tmp/said", check=False).strip()[-200:]}


def server(name: str, labs: dict[tuple[str, str], Path]) -> dict:
    s, needs = shipped.SERVERS[name], None
    version = sh("docker", "run", "--rm", "--platform", "linux/amd64", "--entrypoint", "sh", s["image"], "-c", s["version"]).strip()
    got: dict = {"version": version, "takes": False, "needs": None, "client": None, "answers": {}}
    for signed in KEYS:
        for how in (None, *([NEEDS[name]] if name in NEEDS else [])) if signed == next(iter(KEYS)) else (needs,):
            start(name, labs[signed, how[2] if how and signed != "ECDSA P-256" else ""], how[1] if how else "")
            if serves(host(name), s["port"], s.get("starttls", ""), signed, 90 if name.startswith(("MySQL", "MariaDB", "Kafka", "Rabbit")) else 25):
                needs = how
                break
        else:
            if signed == next(iter(KEYS)):
                return got
            raise SystemExit(f"{name} serves ML-DSA-65 and not {signed}\n" + sh("docker", "logs", "--tail", "20", host(name), check=False)[-1500:])
        if signed == next(iter(KEYS)):
            got |= {"takes": True, "needs": needs and needs[0], "client": request(name, signed)}
        got["answers"][signed] = answer(host(name), s["port"], s.get("starttls", ""))
    if name in ("MySQL", "MariaDB"):
        start(name, labs["ML-DSA-65", ""], f"{NAMES_ROOT} {needs[1] if needs else ''}")
        got["names_root"] = answer(host(name), s["port"], s["starttls"]) if serves(host(name), s["port"], s["starttls"], "ML-DSA-65", 90) else None
    if name.startswith("PostgreSQL"):
        # What the login is bound to depends on the signature of the authority.
        start(name, labs["ML-DSA-65", "by-ecdsa"], "")
        login = request(name, "ML-DSA-65", "channel_binding=require")
        got["login_by_ecdsa"] = bool(login and login["needs"] == "channel_binding=require")
    return got


def mail(system: str, what: str, pems: dict[str, tuple[str, str]]) -> dict:
    """A mail server of a system: one container, and a new start with each certificate."""
    name = host(f"{system} {what}")
    image, _, setting = shipped.SYSTEMS[system]
    sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", name, "--network", TAG, image, "sleep", "3000")
    sh("docker", "exec", name, "mkdir", "-p", "/lab")
    sh("docker", "cp", "-q", str(HERE / "mail"), f"{name}:/lab/mail")
    if setting:
        sh("docker", "exec", name, "sh", "-c", f"for i in 1 2 3; do dnf -q -y install crypto-policies-scripts && break; sleep 5; done; {setting}")
    got: dict = {"takes": False, "answers": {}}
    for signed, (crt, key) in pems.items():
        sh("docker", "exec", "-e", f"CRT={crt}", "-e", f"KEY={key}", name, "sh", "-c", "kill -9 -1 2>/dev/null; rm -f /run/dovecot/master.pid; printf '%s\n' \"$CRT\" >/lab/tls.crt; printf '%s\n' \"$KEY\" >/lab/tls.key")
        said = sh("docker", "exec", name, "sh", "/lab/mail/serve.sh", what.lower(), ASKS, "7000", check=False).split(None, 1)
        if sh("docker", "exec", name, "ls", "/lab/installed", check=False).strip() != "/lab/installed":
            raise SystemExit(f"{system}: the package of {what} could not be had; this does not say that anything has changed\n" + sh("docker", "exec", name, "sh", "-c", "tail -n 5 /lab/*.log", check=False)[-800:])
        if said:
            got |= {"version": said[0], "library": said[1].strip() if len(said) > 1 else None}
        port, kind = (993, "") if what == "Dovecot" else (25, "smtp")
        if serves(name, port, kind, signed, 12):
            got["takes"] = True
            got["answers"][signed] = answer(name, port, kind)
        elif got["takes"]:
            raise SystemExit(f"{system}: {what} serves ML-DSA-65 and not {signed}")
        else:
            break
    return got


def vpn(system: str, pems: dict[str, tuple[str, str]]) -> dict:
    """OpenVPN at both ends over UDP, each with the certificate: the round trips from the client's first packet until it has the connection."""
    ends = [host(f"{system} OpenVPN {e}") for e in ("server", "client")]
    for e in ends:
        sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", e, "--network", TAG, "--cap-add", "NET_ADMIN", shipped.SYSTEMS[system][0], "sleep", "3000")
        sh("docker", "exec", e, "sh", "-c", "for i in 1 2 3; do if command -v apt-get; then apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y openvpn iproute2; else dnf -q -y install openvpn iproute-tc; fi && exit; sleep 5; done; exit 1", timeout=900)
    sh("docker", "exec", ends[1], "tc", "qdisc", "add", "dev", "eth0", "root", "netem", "delay", f"{DELAY}ms")
    got: dict = {"version": sh("docker", "exec", ends[0], "sh", "-c", "openvpn --version | sed -n '1s/^OpenVPN \\([^ ]*\\).*/\\1/p'").strip(), "trips": {}}
    for signed, (crt, key) in pems.items():
        for e in ends:
            sh("docker", "exec", "-e", f"CRT={crt}", "-e", f"KEY={key}", "-e", f"CA={CA[signed]}", e, "sh", "-c", "kill -9 -1 2>/dev/null; printf '%s\n' \"$CRT\" >/c; printf '%s\n' \"$KEY\" >/k; printf '%s\n' \"$CA\" >/a")
        both = "--dev null --proto udp4 --port 1194 --ca /a --cert /c --key /k --verb 4 --machine-readable-output"
        sh("docker", "exec", "-d", ends[0], "sh", "-c", f"exec openvpn {both} --tls-server --dh none >/log 2>&1")
        sh("docker", "exec", ends[0], "sh", "-c", "for _ in $(seq 100); do grep -q 'UDPv4 link remote' /log && exit; sleep 0.1; done; cat /log >&2; exit 1")
        said = sh("docker", "exec", ends[1], "sh", "-c", f"timeout 6 openvpn {both} --tls-client --remote {ends[0]} >/log 2>&1; cat /log", check=False)
        at = {k: float(m[1]) for k, p in (("first", "TLS: Initial packet"), ("connected", "Peer Connection Initiated")) if (m := re.search(rf"^(\d+\.\d+) .*{p}", said, re.M))}
        # The first packet that the client gets is the answer to its own: one round trip before it.
        got["trips"][signed] = 1 + round(1000 * (at["connected"] - at["first"]) / DELAY) if len(at) == 2 else None
    return got


def checks(at: str, run: str) -> dict:
    """Whether a client takes the two certificates with an ML-DSA key, each with its authority given. One that does not take ECDSA's, or takes it when it was given the other authority with ECDSA, tells nothing."""
    def takes(port: int, authority: str) -> bool:
        return "done" in sh("docker", "exec", "-e", f"LAB_CA=/lab/keys/{authority}/ca.crt", "-e", f"TO={ASKS}", "-e", f"AT={port}", at, "sh", "-c", f"timeout 60 {run} >/tmp/said 2>&1 && echo done", check=False)
    if not takes(5001, SHOWS[5001]):
        raise SystemExit(f"{at} does not connect with a certificate of ECDSA P-256\n" + sh("docker", "exec", at, "tail", "-c", "600", "/tmp/said", check=False))
    if takes(5001, SHOWS[5003]):
        raise SystemExit(f"{at} takes a certificate whose authority it was not given")
    return {"from_mldsa": takes(5002, SHOWS[5002]), "from_ecdsa": takes(5003, SHOWS[5003])}


def runtime(name: str, keys: str) -> dict:
    image, version, prepare, run = shipped.PROGRAMS[name]
    sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", host(name), "--network", TAG, "--entrypoint", "sleep", image, "3000")
    sh("docker", "exec", host(name), "mkdir", "-p", "/lab")
    sh("docker", "cp", "-q", keys, f"{host(name)}:/lab/keys")
    sh("docker", "cp", "-q", str(HERE / "programs"), f"{host(name)}:/lab/programs")
    said = sh("docker", "exec", host(name), "sh", "-c", f"({prepare}) >/lab/prepare.log 2>&1 || {{ cat /lab/prepare.log >&2; exit 1; }}; {version}")
    return {"version": said.strip().splitlines()[-1], **checks(host(name), f'{run} "$TO" "$AT"')}


def system(name: str, keys: str) -> dict:
    """curl and Python of a system. Red Hat's and Amazon's images come with a curl of their own."""
    image, _, setting = shipped.SYSTEMS[name]
    at = host(f"{name} clients")
    sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", at, "--network", TAG, image, "sleep", "3000")
    sh("docker", "exec", at, "mkdir", "-p", "/lab")
    sh("docker", "cp", "-q", keys, f"{at}:/lab/keys")
    sh("docker", "exec", at, "sh", "-c", "for i in 1 2 3; do if command -v apt-get; then apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y curl python3; elif command -v zypper; then zypper -q -n install curl python3; "
       f"else dnf -q -y install python3 {'crypto-policies-scripts' if setting else ''}; fi && exit; sleep 5; done; exit 1", timeout=900)
    if setting:
        sh("docker", "exec", at, "sh", "-c", setting)
    return {what: checks(at, run) for what, run in RUN.items()}


CA: dict[str, str] = {}


def measure() -> dict:
    if sh("docker", "ps", "-aq", "--filter", f"name={TAG}-"):
        raise SystemExit(f"containers named {TAG}-... exist: another run, or what is left of one")
    with cf.ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda i: sh("docker", "pull", "-q", "--platform", "linux/amd64", i), sorted({s["image"] for s in shipped.SERVERS.values()} | {x[0] for x in shipped.PROGRAMS.values()} | {shipped.SYSTEMS[n][0] for n in shipped.SYSTEMS}) if PULL else []))
    with tempfile.TemporaryDirectory() as t:
        (Path(t) / "Dockerfile").write_text("FROM debian:trixie-slim\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl python3 curl iproute2 ethtool >/dev/null\n", encoding="utf-8")
        sh("docker", "build", "-q", "-t", IMAGE, t)
        sh("docker", "network", "create", TAG)
        try:
            sh("docker", "run", "-d", "--name", ASKS, "--network", TAG, "--cap-add", "NET_ADMIN", IMAGE, "sleep", "7200")
            sh("docker", "cp", "-q", str(HERE / "servers" / "asks.py"), f"{ASKS}:/asks.py")
            sh("docker", "exec", ASKS, "sh", "-c", f"ip link set dev eth0 mtu 1500; ethtool -K eth0 tso off gso off gro off; tc qdisc add dev eth0 root netem delay {DELAY}ms")
            sh("docker", "exec", ASKS, "sh", "-c", MAKE + "".join(f"make {s.replace(' ', '-')} {k}\n" + (f"seed {s}\n" if s.startswith("ML") else "") for s, k in KEYS.items()) + "cross ML-DSA-65\nrm */ca.key */r.csr */e\n")
            sh("docker", "cp", "-q", f"{ASKS}:/keys", f"{t}/keys")
            labs = {}
            for folder in Path(t, "keys").iterdir():
                name, _, form = folder.name.partition(".")
                labs[name.replace("ECDSA-", "ECDSA "), form] = folder
                shutil.copytree(HERE / "servers", folder / "servers")
                # The servers do not run as root, and the keys are this run's own: everybody may read them.
                for f in (folder, *folder.rglob("*")):
                    f.chmod(0o755 if f.is_dir() else 0o644)
            pems = {s: tuple((labs[s, ""] / f"tls.{x}").read_text(encoding="utf-8").strip() for x in ("crt", "key")) for s in KEYS}
            CA.update({s: (labs[s, ""] / "ca.crt").read_text(encoding="utf-8").strip() for s in KEYS})
            for port, folder in SHOWS.items():
                sh("docker", "exec", "-d", ASKS, "sh", "-c", f"openssl s_server -accept {port} -cert /keys/{folder}/tls.crt -key /keys/{folder}/tls.key -www >/dev/null 2>&1 </dev/null")
            there = [(n, what) for n in shipped.SYSTEMS for what in shipped.MAIL if (n, what) not in shipped.NOT_PACKAGED]
            with cf.ThreadPoolExecutor(6) as ex:
                servers = {n: ex.submit(server, n, labs) for n in shipped.SERVERS}
                mails = {i: ex.submit(mail, *i, pems) for i in there}
                vpns = {n: ex.submit(vpn, n, pems) for n in VPN}
                runtimes = {n: ex.submit(runtime, n, f"{t}/keys") for n in shipped.PROGRAMS}
                systems = {n: ex.submit(system, n, f"{t}/keys") for n in shipped.SYSTEMS}
                got = {"delay_ms": DELAY, "servers": {n: j.result() for n, j in servers.items()}, "mail": {n: {w: mails[n, w].result() if (n, w) in mails else None for w in shipped.MAIL} for n in shipped.SYSTEMS}, "openvpn": {n: j.result() for n, j in vpns.items()},
                       "runtimes": {n: j.result() for n, j in runtimes.items()}, "systems": {n: j.result() for n, j in systems.items()}}
            return got
        finally:
            sh("docker", "rm", "-f", "-v", *sh("docker", "ps", "-aq", "--filter", f"name={TAG}-").split(), check=False)
            sh("docker", "network", "rm", TAG, check=False)
            sh("docker", "image", "rm", "-f", IMAGE, check=False)


PULL = True


def outcome(record: dict) -> dict:
    """What a new run must find again. Not the versions, nor the words of an error."""
    drop = lambda d: {k: v for k, v in d.items() if k not in ("version", "library", "says")}  # noqa: E731
    few = lambda a: {k: v[:3] for k, v in a.items()}  # noqa: E731  the bytes of an ECDSA signature vary
    return {"servers": {n: {**drop(s), "client": s["client"] and drop(s["client"]), "answers": few(s["answers"]), "names_root": s.get("names_root", [])[:3]} for n, s in record["servers"].items()},
            "mail": {f"{n}, {w}": m and {**drop(m), "answers": few(m["answers"])} for n, of in record["mail"].items() for w, m in of.items()}, "openvpn": {n: v["trips"] for n, v in record["openvpn"].items()},
            "runtimes": {n: drop(v) for n, v in record["runtimes"].items()}, "systems": record["systems"]}


def main() -> int:
    global PULL
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    ap.add_argument("--no-pull", action="store_true", help="with the images that this machine has")
    a = ap.parse_args()
    PULL = not a.no_pull
    got = measure()
    now = outcome(got)
    for kind, of in now.items():
        for n, x in of.items():
            print(f"{kind:8} {n}: {json.dumps(x)}")
    if a.write:
        a.write.write_text(json.dumps({"measured": datetime.date.today().isoformat(), **got}, separators=(",", ":")) + "\n", encoding="utf-8")
    if a.check:
        then = outcome(json.loads(a.check.read_text(encoding="utf-8")))
        bad = [f"DIFFERS {n}: {now[k].get(n)}, recorded {then[k].get(n)}" for k in now for n in {**then[k], **now[k]} if then[k].get(n) != now[k].get(n)]
        print("\n".join(bad) or "as recorded")
        return bool(bad)
    return 0


if __name__ == "__main__":
    sys.exit(main())
