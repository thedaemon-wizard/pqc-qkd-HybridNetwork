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
Last, web servers, databases and brokers from their official images, as they come but for a port and the certificate (servers/).
MySQL and MariaDB make a certificate of their own, Caddy is told not to ask for one and gets no administration port, and NATS begins with the handshake.
And the mail servers that the systems package, Postfix, Exim and Dovecot, with TLS switched on (mail/): what each takes, and what it offers when a mail leaves it.

--write records it, --check compares it with a record. Needs Docker and the network; four to ten minutes, nearly all of
it the packages, the images and the first start of the databases.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import datetime
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# dpkg syncs every file to the disk, which takes minutes on a busy one and does nothing for a container that is thrown away.
APT = ("export DEBIAN_FRONTEND=noninteractive; echo force-unsafe-io > /etc/dpkg/dpkg.cfg.d/lab; apt-get -qq update && "
       "apt-get -qq install -y --no-install-recommends openssl openssh-server openssh-client nginx apache2 curl python3")
# dnf stays with a mirror that sends a kilobyte a second: on 2027-01-01 one held Fedora up for 15 minutes on a runner of CI. Below this rate it takes the next.
DNF = ("grep -q minrate /etc/dnf/dnf.conf || printf '\\nminrate=200k\\ntimeout=20\\n' >> /etc/dnf/dnf.conf; "
       "dnf -q -y install openssl openssh-server openssh-clients nginx httpd mod_ssl python3")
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
#: How the TLS library beside a server tells its version, in an image that may have neither `openssl` nor `strings`. An image with two needs `libcrypto`, the one it uses. Go is built in and does not. Of
#: Java's version the first three numbers.
LIBRARY = {"OpenSSL": """p='OpenSSL [0-9][0-9.]* [0-9]* [A-Z][a-z][a-z] 20[0-9][0-9]'
for f in $(find ${LIBCRYPTO:-/} -name 'libcrypto.so.*' -type f 2>/dev/null); do { grep -ao "$p" "$f" || grep -o "$p" "$f"; } 2>/dev/null | head -n 1 | cut -d' ' -f2; done | sort -u""", "Java": "java -version 2>&1 | sed -n '1s/[^0-9]*\\([0-9]*[.][0-9]*[.][0-9]*\\).*/\\1/p'"}
#: What a server that is started from Kafka's image needs to be one node with TLS (its own docker examples).
KAFKA = {"NODE_ID": "1", "PROCESS_ROLES": "broker,controller", "LISTENERS": "SSL://:9093,PLAINTEXT://:9092,CONTROLLER://:29093", "ADVERTISED_LISTENERS": "SSL://localhost:9093,PLAINTEXT://localhost:9092", "CONTROLLER_LISTENER_NAMES": "CONTROLLER",
         "LISTENER_SECURITY_PROTOCOL_MAP": "CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT,SSL:SSL", "CONTROLLER_QUORUM_VOTERS": "1@localhost:29093", "INTER_BROKER_LISTENER_NAME": "PLAINTEXT", "SSL_KEYSTORE_TYPE": "PKCS12",
         "SSL_KEYSTORE_FILENAME": "tls.p12", "SSL_KEYSTORE_CREDENTIALS": "kafka.pass", "SSL_KEY_CREDENTIALS": "kafka.pass", "SSL_CLIENT_AUTH": "none", "OFFSETS_TOPIC_REPLICATION_FACTOR": "1"}
MYSQL = {"env": {"MYSQL_ROOT_PASSWORD": "lab"}, "starttls": "mysql", "port": 3306, "version": "mysqld --version | sed 's/.*Ver \\([^ ]*\\).*/\\1/'", "library": "OpenSSL"}
MARIADB = {"env": {"MARIADB_ROOT_PASSWORD": "lab"}, "starttls": "mysql", "port": 3306, "version": "mariadbd --version | sed 's/.*Ver \\([^ -]*\\).*/\\1/'", "library": "OpenSSL"}
MONGODB = {"args": "--tlsMode requireTLS --tlsCertificateKeyFile /lab/both.pem --tlsCAFile /lab/tls.crt --tlsAllowConnectionsWithoutCertificates", "port": 27017, "version": "mongod --version | sed -n 's/^db version v//p'", "library": "OpenSSL"}
REDIS = "{0}-server --port 0 --tls-port 6379 --tls-cert-file /lab/tls.crt --tls-key-file /lab/tls.key --tls-auth-clients no"
PG = {"files": {"servers/postgres.sh": "/docker-entrypoint-initdb.d/lab.sh"}, "env": {"POSTGRES_PASSWORD": "lab"}, "starttls": "postgres", "port": 5432, "version": "postgres --version | cut -d' ' -f3", "library": "OpenSSL"}
PG_SET = "X25519MLKEM768:X25519:prime256v1"
#: Name -> its official image and what makes it serve TLS with the lab's certificate: files put in its place, the environment, a command. MySQL and MariaDB make a certificate of their own.
SERVERS: dict[str, dict] = {
    "nginx": {"image": "nginx", "files": {"servers/nginx.conf": "/etc/nginx/conf.d/lab.conf"}, "port": 8443, "version": "nginx -v 2>&1 | sed 's#.*/##'", "library": "OpenSSL"},
    "Apache httpd": {"image": "httpd", "port": 443, "version": "httpd -v | sed -n 's#.*Apache/\\([^ ]*\\).*#\\1#p'", "library": "OpenSSL",
                     "run": "cp /lab/tls.crt conf/server.crt; cp /lab/tls.key conf/server.key; sed -i -e 's/^#\\(Include .*httpd-ssl.conf\\)/\\1/' -e 's/^#\\(LoadModule .*mod_ssl.so\\)/\\1/' -e 's/^#\\(LoadModule .*mod_socache_shmcb.so\\)/\\1/' conf/httpd.conf; exec httpd-foreground"},
    "HAProxy": {"image": "haproxy", "run": "exec haproxy -f /lab/servers/haproxy.cfg", "port": 8443, "version": "haproxy -v | sed -n 's/^HAProxy version \\([^ -]*\\).*/\\1/p'", "library": "OpenSSL"},
    "Caddy": {"image": "caddy", "run": "exec caddy run --config /lab/servers/Caddyfile", "port": 8443, "version": "caddy version | sed 's/^v//; s/ .*//'", "library": "Go"},
    "Traefik": {"image": "traefik", "run": "exec traefik --entrypoints.lab.address=:8443 --providers.file.filename=/lab/servers/traefik.yml", "port": 8443, "version": "traefik version | sed -n 's/^Version: *//p'", "library": "Go"},
    "Tomcat": {"image": "tomcat", "port": 8443, "version": "echo $TOMCAT_VERSION", "library": "OpenSSL", "through": "Tomcat Native",
               "run": "sed -i 's#</Service>#<Connector port=\"8443\" SSLEnabled=\"true\"><SSLHostConfig><Certificate certificateFile=\"/lab/tls.crt\" certificateKeyFile=\"/lab/tls.key\"/></SSLHostConfig></Connector></Service>#' conf/server.xml; exec catalina.sh run"},
    "PostgreSQL 17": {**PG, "image": "postgres:17"},
    "PostgreSQL 18": {**PG, "image": "postgres:18"},
    "PostgreSQL 19": {**PG, "image": "postgres:19"},
    "PostgreSQL 19, ML-KEM added": {**PG, "image": "postgres:19", "env": {**PG["env"], "LAB_GROUPS": PG_SET}, "set": f"ssl_groups = '{PG_SET}'"},
    "MySQL 8.4": {**MYSQL, "image": "mysql:8.4"},
    "MySQL": {**MYSQL, "image": "mysql"},
    "MariaDB 11.8": {**MARIADB, "image": "mariadb:11.8"},
    "MariaDB": {**MARIADB, "image": "mariadb"},
    "MongoDB 8.0": {**MONGODB, "image": "mongo:8.0"},
    "MongoDB": {**MONGODB, "image": "mongo"},
    "Redis 8.2": {"image": "redis:8.2", "run": f"exec {REDIS.format('redis')}", "port": 6379, "version": "redis-server --version | sed 's/.*v=\\([^ ]*\\).*/\\1/'", "library": "OpenSSL"},
    "Redis": {"image": "redis", "run": f"exec {REDIS.format('redis')}", "port": 6379, "version": "redis-server --version | sed 's/.*v=\\([^ ]*\\).*/\\1/'", "library": "OpenSSL"},
    "Valkey": {"image": "valkey/valkey", "run": f"exec {REDIS.format('valkey')}", "port": 6379, "version": "valkey-server --version | sed 's/.*v=\\([^ ]*\\).*/\\1/'", "library": "OpenSSL"},
    "RabbitMQ": {"image": "rabbitmq", "files": {"servers/rabbitmq.conf": "/etc/rabbitmq/conf.d/90-lab.conf"}, "port": 5671, "version": "echo $RABBITMQ_VERSION", "library": "OpenSSL", "through": "Erlang/OTP", "libcrypto": "/opt/openssl"},
    "Mosquitto": {"image": "eclipse-mosquitto", "run": "exec mosquitto -c /lab/servers/mosquitto.conf", "port": 8883, "version": "mosquitto -h | sed -n '1s/mosquitto version //p'", "library": "OpenSSL"},
    "NATS": {"image": "nats:alpine", "run": "exec nats-server -c /lab/servers/nats.conf", "port": 4222, "version": "nats-server --version | sed 's/.*v//'", "library": "Go"},
    "Kafka": {"image": "apache/kafka", "files": {"tls.p12": "/etc/kafka/secrets/tls.p12", "servers/kafka.pass": "/etc/kafka/secrets/kafka.pass"}, "env": {f"KAFKA_{k}": v for k, v in KAFKA.items()}, "port": 9093, "version": "ls /opt/kafka/libs | sed -n 's/^kafka-clients-\\(.*\\).jar/\\1/p'", "library": "Java"},
}
#: Mail servers, as each of the systems packages them (mail/serve.sh). The repositories of Red Hat's public images have Postfix alone, and Amazon's no Exim.
MAIL = ("Postfix", "Exim", "Dovecot")
NOT_PACKAGED = {("RHEL 9", "Exim"), ("RHEL 9", "Dovecot"), ("RHEL 9, DEFAULT:PQ", "Exim"), ("RHEL 9, DEFAULT:PQ", "Dovecot"), ("RHEL 10", "Exim"), ("RHEL 10", "Dovecot"), ("Amazon Linux 2023", "Exim")}
#: The list of its own that Postfix has, set to what 3.11 has by default. A list of names alone would take the X25519 share that 3.11 sends, and never ask.
POSTFIX_SET = "tls_eecdh_auto_curves = ?X25519MLKEM768:DEFAULT"
#: Programs with which a mail is read, and the systems that package one of them (mail/read.sh).
READERS = {"thunderbird": "Thunderbird", "neomutt": "NeoMutt", "mutt": "Mutt", "fetchmail": "fetchmail", "isync": "isync"}
READ_ON = ("Ubuntu 22.04", "Ubuntu 24.04", "Ubuntu 26.04", "Debian 12", "Debian 13", "openSUSE Leap 16.0", "Fedora 45")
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
    # the key of the run's own sshd is made anew each time; it is still not for a log
    said = re.sub(r"-----BEGIN.*?-----END [A-Z ]+-----\s*", "(this run's key)", " ".join(cmd), flags=re.S)[:160]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        raise SystemExit(f"{said} ...\nnot done after {timeout} s") from None
    if check and r.returncode:
        raise SystemExit(f"{said} ...\n{r.stdout[-800:]}{r.stderr[-800:]}")
    return r.stdout


def host(name: str) -> str:
    return f"{TAG}-{re.sub('[^a-z0-9]+', '-', name.lower())}"


def packages_had(name: str, command: str, timeout: int) -> str:
    try:
        return sh("docker", "exec", host(name), "sh", "-c", command, timeout=timeout)
    except SystemExit as e:
        raise Unreachable(" ".join(str(e).split())[-600:]) from None


def start(name: str, key: tuple[str, str]) -> dict:
    image, packages, setting = SYSTEMS[name]
    sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", host(name), "--network", TAG, image, "sleep", "1800")
    packages_had(name, f"for i in 1 2 3; do ({packages}) >/lab.log 2>&1 && break; sleep 5; done; command -v sshd >/dev/null || {{ tail -n 20 /lab.log; exit 1; }}", 600)
    said = sh("docker", "exec", "-e", f"KEY={key[0]}", "-e", f"PUB={key[1]}", host(name), "sh", "-c", f"{setting or ':'} >/dev/null 2>&1; {SETUP}")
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
    group = re.search(r"Negotiated TLS1\.3 group: (\S+)", said) or re.search(r"(?:Server|Peer) Temp Key: (?:ECDH, )?([^,\n]+)", said)
    return None if not group or "Cipher is (NONE)" in said else {"X25519": "x25519", "prime256v1": "secp256r1"}.get(group[1], group[1])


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


def answered(name: str, port: int, starttls: str = "", tries: int = 100, more: str = "") -> str:
    """The group the server on `port` of `name` takes from the reference's client."""
    for _ in range(tries):
        if group := negotiated(sh("docker", "exec", host(REFERENCE), "sh", "-c", f"timeout 5 openssl s_client -connect {host(name)}:{port} -tls1_3 {starttls and '-starttls ' + starttls} {more} 2>&1 </dev/null", check=False)):
            return group
        time.sleep(0.1)
    raise SystemExit(f"{name}: nothing answers TLS 1.3 on {port}\n" + sh("docker", "exec", host(name), "sh", "-c", "tail -n 20 /lab/*.log", check=False)[-1500:] + sh("docker", "logs", "--tail", "20", host(name), check=False)[-1500:])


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


def mail(system: str, what: str, port: int, crt: str, key: str) -> dict:
    """A mail server of a system: the group it takes from the reference's client, and from one that names ML-KEM and sends X25519's share alone, as Postfix 3.11
    does; and the group that its own mail to the reference gets. Dovecot, where mail is read, only answers. Postfix is asked once more with POSTFIX_SET."""
    image, _, setting = SYSTEMS[system]
    name, peer = f"{system} {what}", host(REFERENCE)
    sh("docker", "run", "-d", "--platform", "linux/amd64", "--name", host(name), "--network", TAG, "-e", f"CRT={crt}", "-e", f"KEY={key}", image, "sleep", "1800")
    sh("docker", "exec", host(name), "sh", "-c", "mkdir -p /lab; printf '%s\n' \"$CRT\" >/lab/tls.crt; printf '%s\n' \"$KEY\" >/lab/tls.key")
    sh("docker", "cp", "-q", str(HERE / "mail"), f"{host(name)}:/lab/mail")
    if setting:
        sh("docker", "exec", host(name), "sh", "-c", f"for i in 1 2 3; do dnf -q -y install crypto-policies-scripts && break; sleep 5; done; {setting}")
    said = sh("docker", "exec", host(name), "sh", "/lab/mail/serve.sh", what.lower(), peer, str(port)).split(None, 1)
    got = {"version": said[0], "library": said[1].strip() if len(said) > 1 else None}
    if what == "Dovecot":
        return {**got, "receives": answered(name, 993)}
    got |= both_ways(name, port)
    if what == "Postfix":
        # Before 3.10 Postfix does not know such a name, and would be left with its finite-field groups alone.
        known = tuple(map(int, got["version"].split(".")[:2])) >= (3, 10)
        if known:
            sh("docker", "exec", host(name), "sh", "-c", f"postconf -e '{POSTFIX_SET}' 'relayhost = [{peer}]:{port + 200}'; postfix stop; postfix start", check=False)
        got["added"] = both_ways(name, port + 200) if known else None
    return got


def both_ways(name: str, port: int) -> dict:
    """What a running mail server takes, and what it offers when a mail leaves it for `port` of the reference."""
    peer, log = host(REFERENCE), f"/lab/{port}.log"
    got = {"receives": answered(name, 25, "smtp"), "receives_named": answered(name, 25, "smtp", more="-groups 'X25519MLKEM768:*X25519'")}
    sh("docker", "exec", "-d", peer, "sh", "-c", f"openssl s_server -accept {port + 100} -cert /lab/tls.crt -key /lab/tls.key -www -msg >{log} 2>&1 </dev/null & python3 -I /lab/mail/relay.py {port} {port + 100} >/lab/{port}.relay 2>&1")
    sh("docker", "exec", peer, "sh", "-c", f"for _ in $(seq 100); do grep -q ACCEPT {log} && grep -q ready /lab/{port}.relay && exit; sleep 0.1; done; exit 1")
    sh("docker", "exec", host(name), "sh", "-c", "printf 'Subject: lab\n\nlab\n' | sendmail -i -f a@lab.example b@lab.example")
    sh("docker", "exec", peer, "sh", "-c", f"for _ in $(seq 300); do grep -q 'Handshake.*ServerHello' {log} && exit; sleep 0.1; done; cat {log} /lab/{port}.relay >&2; exit 1")
    messages = sh("docker", "exec", peer, "cat", log)
    return {**got, "sends": chosen(messages), "shares": client_hello(messages)[1]}


def readers(system: str, port: int) -> dict:
    """The mail readers of a system: the group that each gets from the reference's server, and the groups of which it sends a share."""
    name, peer, found = host(system), host(REFERENCE), {}
    sh("docker", "cp", "-q", str(HERE / "mail"), f"{name}:/lab/mail")
    for i, line in enumerate(packages_had(system, "sh /lab/mail/read.sh install", 900).splitlines()):
        what, version, library = line.split()
        at, log = port + i, f"/lab/{port + i}.log"
        sh("docker", "exec", "-d", peer, "sh", "-c", f"openssl s_server -accept {at} -cert /lab/tls.crt -key /lab/tls.key -www -msg >{log} 2>&1 </dev/null")
        sh("docker", "exec", peer, "sh", "-c", f"for _ in $(seq 100); do grep -q ACCEPT {log} && exit; sleep 0.1; done; exit 1")
        sh("docker", "exec", "-d", name, "sh", "/lab/mail/read.sh", what, peer, str(at))
        sh("docker", "exec", peer, "sh", "-c", f"for _ in $(seq 1200); do grep -q 'Handshake.*ServerHello' {log} && exit; sleep 0.1; done; exit 1", check=False)
        messages = sh("docker", "exec", peer, "cat", log)
        if "ServerHello" not in messages:
            raise SystemExit(f"{system}: {what} {version} did not connect\n" + sh("docker", "exec", name, "tail", "-c", "800", "/lab/read.log", check=False))
        found[READERS[what]] = {"version": version, "library": library, "tls": chosen(messages), "shares": client_hello(messages)[1]}
    return {n: found.get(n) for n in READERS.values()}


def server(name: str, lab: Path) -> dict:
    """A server from its official image, as it comes but for a port and the certificate: its version and the group it uses with the reference."""
    s = SERVERS[name]
    command = ("--entrypoint", "sh", s["image"], "-c", s["run"]) if "run" in s else (s["image"], *s.get("args", "").split())
    sh("docker", "create", "--platform", "linux/amd64", "--name", host(name), "--network", TAG, *(x for k, v in s.get("env", {}).items() for x in ("-e", f"{k}={v}")), *command)
    sh("docker", "cp", "-q", str(lab), f"{host(name)}:/lab")
    for file, place in s.get("files", {}).items():
        sh("docker", "cp", "-q", str(lab / file), f"{host(name)}:{place}")
    sh("docker", "start", host(name))
    group = answered(name, s["port"], s.get("starttls", ""), 600)
    said = sh("docker", "run", "--rm", "--platform", "linux/amd64", "-e", f"LIBCRYPTO={s.get('libcrypto', '/')}", "--entrypoint", "sh", s["image"], "-c", f"{s['version']}; {LIBRARY.get(s['library'], ':')}").split()
    if len(said) != (2 if s["library"] in LIBRARY else 1):
        raise SystemExit(f"{name}: not one version of the server and one of its library, but {said}")
    return {"version": said[0], "library": " ".join((s["library"], *said[1:])), "through": s.get("through"), "set": s.get("set"), "tls": group}


class Unreachable(Exception):
    """A distributor's packages could not be had. That says nothing about the key exchange of its system."""


def each(ex: cf.Executor, work, names, missing: dict[str, str], most: int) -> dict:
    """work(name) for every name; a system whose packages cannot be had goes to `missing`, and too many of them end the run."""
    jobs, out = {n: ex.submit(work, n) for n in names}, {}
    for n, job in jobs.items():
        try:
            out[n] = job.result()
        except Unreachable as e:
            missing[n] = str(e)
    if len(missing) > most or REFERENCE in missing:
        raise SystemExit("not measured, as packages could not be had; this does not say that anything has changed:\n" + "\n".join(f"{n}: {why}" for n, why in missing.items()))
    return out


def measure(most: int = 0) -> dict:
    """most: for how many systems the packages may be missing. What is then not in the answer is named in its `missing`."""
    missing: dict[str, str] = {}
    if sh("docker", "ps", "-aq", "--filter", f"name={TAG}-"):
        raise SystemExit(f"containers named {TAG}-... exist: another run, or what is left of one")
    # `docker run` is content with the image that this machine has from weeks ago.
    with cf.ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda i: sh("docker", "pull", "-q", "--platform", "linux/amd64", i), sorted({x[0] for x in (*SYSTEMS.values(), *PROGRAMS.values())} | {x["image"] for x in SERVERS.values()})))
    sh("docker", "network", "create", TAG)
    try:
        # A key for this run alone, made in the first image that has ssh-keygen.
        made = sh("docker", "run", "--rm", "--platform", "linux/amd64", "fedora:45", "sh", "-c",
                  "dnf -q -y install openssh >/dev/null 2>&1; ssh-keygen -q -t ed25519 -N '' -C lab -f /k; cat /k; echo =====; cat /k.pub").split("=====")
        with cf.ThreadPoolExecutor(len(SYSTEMS)) as ex:
            systems = each(ex, lambda n: start(n, (made[0].strip(), made[1].strip())), SYSTEMS, missing, most)
        with cf.ThreadPoolExecutor(8) as ex:
            pairs = list(ex.map(lambda p: meet(*p), [(c, s) for c in systems for s in systems]))
        for p in pairs:
            groups, shares = p.pop("hello")
            if systems[p["client"]].setdefault("tls_groups", groups) != groups or systems[p["client"]].setdefault("tls_shares", shares) != shares:
                raise SystemExit(f"{p['client']} offers other groups to {p['server']}")
        crt, key = (sh("docker", "exec", host(REFERENCE), "cat", f"/lab/tls.{x}").strip() for x in ("crt", "key"))
        with cf.ThreadPoolExecutor(6) as ex:
            for n, what in zip(systems, ex.map(lambda i: shipped_with(i[1], 5000 + 10 * i[0]), enumerate(systems)), strict=True):
                systems[n]["programs"] = what
            programs = dict(zip(PROGRAMS, ex.map(lambda i: program(i[1], 6000 + i[0], crt, key), enumerate(PROGRAMS)), strict=True))
        with tempfile.TemporaryDirectory() as t, cf.ThreadPoolExecutor(6) as ex:
            lab = Path(t) / "lab"
            shutil.copytree(HERE / "servers", lab / "servers")
            p12 = "openssl pkcs12 -export -in /lab/tls.crt -inkey /lab/tls.key -passout pass:changeit -name lab | base64"
            for file, data in (("tls.crt", crt), ("tls.key", key), ("both.pem", f"{crt}\n{key}"), ("tls.p12", base64.b64decode(sh("docker", "exec", host(REFERENCE), "sh", "-c", p12)))):
                (lab / file).write_bytes(data if isinstance(data, bytes) else f"{data}\n".encode())
            # The servers do not run as root, and the key is this run's own: everybody may read it.
            for f in (lab, *lab.rglob("*")):
                f.chmod(0o755 if f.is_dir() else 0o644)
            servers = dict(zip(SERVERS, ex.map(lambda n: server(n, lab), SERVERS), strict=True))
        sh("docker", "cp", "-q", str(HERE / "mail"), f"{host(REFERENCE)}:/lab/mail")
        there = [(n, what) for n in systems for what in MAIL if (n, what) not in NOT_PACKAGED]
        with cf.ThreadPoolExecutor(6) as ex:
            found = dict(zip(there, ex.map(lambda i: mail(*i[1], 7000 + i[0], crt, key), enumerate(there)), strict=True))
        mails = {n: {what: found.get((n, what)) for what in MAIL} for n in systems}
        with cf.ThreadPoolExecutor(len(READ_ON)) as ex:
            read = each(ex, lambda n: readers(n, 8000 + 20 * READ_ON.index(n)), [n for n in READ_ON if n in systems], missing, most)
        return {"systems": systems, "pairs": pairs, "reference": REFERENCE, "programs": programs, "servers": servers, "mail": mails, "postfix_set": POSTFIX_SET, "readers": read, **({"missing": missing} if missing else {})}
    finally:
        sh("docker", "rm", "-f", "-v", *(host(n) for n in (*SYSTEMS, *PROGRAMS, *SERVERS)), *(host(f"{n} {what}") for n in SYSTEMS for what in MAIL), check=False)
        sh("docker", "network", "rm", TAG, check=False)


def library_has_kem(library: str) -> bool:
    """OpenSSL has ML-KEM from 3.5 and Java 25 from 25.0.5; Go is built in, and all here have it (`libraryHasKem` of shippedPairs.ts)."""
    name, _, version = library.partition(" ")
    return tuple(int(x) for x in version.split(".") if x) >= {"OpenSSL": (3, 5), "Java": (25, 0, 5)}.get(name, ())


def outcome(record: dict) -> dict:
    """What a new run must find again: who gets which key exchange, and what each system and program offers. Not the versions."""
    offers = ("set", "has_pq_policy", "ssh_client", "ssh_server", "tls_groups", "tls_shares")
    return {"systems": {n: {**{k: s[k] for k in offers}, **{f"its {p}": x["tls"] for p, x in s["programs"].items()}} for n, s in record["systems"].items()}, "pairs": record["pairs"],
            "programs": {n: {k: v for k, v in p.items() if k != "version"} for n, p in record["programs"].items()},
            "servers": {n: (s["tls"], library_has_kem(s["library"])) for n, s in record.get("servers", {}).items()},
            "mail": {n: {what: m and {k: v for k, v in m.items() if k not in ("version", "library")} for what, m in mails.items()} for n, mails in record.get("mail", {}).items()},
            "readers": {n: {what: r and (r["tls"], r["shares"]) for what, r in of.items()} for n, of in record.get("readers", {}).items()}}


def without(record: dict, got: dict) -> dict:
    """The record's outcome less what the run names as missing. Anything else that the run does not have stays in, and then differs."""
    def there(kind: str, name: str) -> bool:
        return name in got[kind] or name not in got.get("missing", {})
    return {k: [p for p in v if there("systems", p["client"]) and there("systems", p["server"])] if k == "pairs" else {n: x for n, x in v.items() if there(k, n)} for k, v in record.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--check", type=Path)
    how.add_argument("--write", type=Path)
    ap.add_argument("--may-miss", type=int, default=0, metavar="N", help="compare the others where the packages of up to N systems cannot be had")
    a = ap.parse_args()
    if a.write and a.may_miss:
        ap.error("a record is of all systems")
    got = measure(a.may_miss)
    for n, why in got.get("missing", {}).items():
        print(f"::warning::{n} was not measured, or not all of it: its packages could not be had ({why[-300:]})")
    for n, s in got["systems"].items():
        print(f"{n:20} {s['system']}, OpenSSL {s['openssl']}, OpenSSH {s['openssh']}; " + ", ".join(f"{p} {x['version']} {x['tls']}" for p, x in s["programs"].items()))
    for n, p in got["programs"].items():
        print(f"{n:20} {p['version']}, as the client {p['client']}, as the server {p['server']}")
    for n, s in got["servers"].items():
        print(f"{n:28} {s['version']}, {s['library']}: {s['tls']}")
    for n, mails in got["mail"].items():
        print(f"{n:20} " + "; ".join(f"{what} {m['version']}" + (f" ({m['library']})" if m["library"] else "") + f" receives {m['receives']}" + (f", sends {m['sends']}" if "sends" in m else "") for what, m in mails.items() if m))
    for n, of in got["readers"].items():
        print(f"{n:20} mail read with " + "; ".join(f"{what} {r['version']} ({r['library']}) {r['tls']}" for what, r in of.items() if r))
    for p in got["pairs"]:
        print(f"{p['client']:20} -> {p['server']:20} TLS {p['tls']:16} SSH {p['ssh']}{'  (ssh warns)' if p['ssh_warned'] else ''}")
    if a.write:
        a.write.write_text(re.sub(r"\[\n\s+([^\[\]{}]*?)\n\s+\]", lambda m: "[" + re.sub(r"\n\s+", " ", m[1]) + "]", json.dumps({"measured": datetime.date.today().isoformat(), **got}, indent=1)) + "\n", encoding="utf-8")
    if a.check:
        then, now = without(outcome(json.loads(a.check.read_text(encoding="utf-8"))), got), outcome(got)
        for kind in ("systems", "programs", "servers", "mail", "readers"):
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
