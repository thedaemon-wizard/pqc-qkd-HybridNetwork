#!/usr/bin/env python3
"""ML-DSA SSH host keys between OpenSSH 10.7p2, Go's x/crypto/ssh v0.62.0, wolfSSH 1.6.0 and russh 0.67.1 with
RustCrypto's ssh-key 0.7.0 (checklist row 4.4m.1).

    python3 tools/ssh-mldsa/matrix.py run --openssh PREFIX --xcrypto PEER --wolfssh PEER --russh PEER
        [--wolfssh-renamed PEER] --work DIR [--expected TSV]
    python3 tools/ssh-mldsa/matrix.py compare RESULTS_JSONL EXPECTED_TSV

`run` asks each implementation which ML-DSA host key algorithms it has (`ssh -Q HostKeyAlgorithms`, x/crypto's
ssh.SupportedAlgorithms, wolfSSH's default list, russh's Preferred::DEFAULT) and holds the answers to the ones pinned
below; makes a host key of each of them with that implementation's own key generation, and an Ed25519 user key with
ssh-keygen; has ssh-keygen, x/crypto and russh each read the others' composite private key files back to their public
keys; then, for every client, server and algorithm, starts the server on 127.0.0.1 and runs the client
against it. A side that has the algorithm offers it alone; a side that lacks it offers every ML-DSA host key algorithm
it has, so that the handshake fails as it would between real configurations, on no common host key algorithm. A cell
where neither side has the algorithm is not run. The key exchange is mlkem768x25519-sha256 (RFC 10042) alone on every
side: it is not what is tested. The client must accept the host key only if it is the one pinned for the server,
authenticate with the user key, run one command and read its line back. Four more runs pin each client to another key
of the algorithm it is offered, and must fail at the host key. With --wolfssh-renamed, a wolfSSH 1.6.0 built with one
string changed, its composite's name ssh-mldsa44-ed25519@openssh.com to the IANA name ssh-mldsa44-ed25519
(tools/ssh-mldsa/build.sh), meets OpenSSH, x/crypto and russh with that composite both ways, its server holding the key
ssh-keygen made: an experiment, to see whether the name is all that keeps wolfSSH's composite from theirs. Nothing
connects anywhere but 127.0.0.1.

The results go to DIR/results.jsonl and as a table to stdout (and to $GITHUB_STEP_SUMMARY when set); with --expected,
each cell is held to the expected outcome, as `compare` does: one FAIL line for each cell that is not as expected.
"""
from __future__ import annotations

import argparse
import getpass
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

KEX = "mlkem768x25519-sha256"
COMMAND = "echo ssh-mldsa-check"
NAMES = {"openssh": "OpenSSH 10.7p2", "xcrypto": "Go x/crypto/ssh v0.62.0", "wolfssh": "wolfSSH 1.6.0",
         "russh": "russh 0.67.1", "wolfssh-renamed": "wolfSSH 1.6.0 with its composite renamed ssh-mldsa44-ed25519"}
IMPLS = ["openssh", "xcrypto", "wolfssh", "russh"]
# The ML-DSA host key algorithms each one has, without certificate forms, as read from its source at the pinned
# version (OpenSSH myproposal.h, ssh-mldsa-eddsa.c and ssh-mldsa-ecdsa.c; x/crypto ssh/mldsa.go; wolfSSH src/internal.c; russh
# src/negotiation.rs, Preferred::DEFAULT, with its key-mldsa feature, and ssh-key src/algorithm.rs) and checked
# against what each one says it has before anything runs.
IMPLEMENTS = {
    "openssh": ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"],
    "xcrypto": ["ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", "ssh-mldsa44-ed25519"],
    "wolfssh": ["ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", "ssh-mldsa44-ed25519@openssh.com",
                "ssh-mldsa44-es256@wolfssl.com", "ssh-mldsa65-es256@wolfssl.com", "ssh-mldsa65-ed25519@wolfssl.com",
                "ssh-mldsa87-es384@wolfssl.com", "ssh-mldsa87-ed448@wolfssl.com"],
    "russh": ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"],
}
ALGORITHMS = ["ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", "ssh-mldsa44-ed25519", "ssh-mldsa87-p384",
              "ssh-mldsa44-ed25519@openssh.com",
              "ssh-mldsa44-es256@wolfssl.com", "ssh-mldsa65-es256@wolfssl.com", "ssh-mldsa65-ed25519@wolfssl.com",
              "ssh-mldsa87-es384@wolfssl.com", "ssh-mldsa87-ed448@wolfssl.com"]
# Each client pinned to another key of an algorithm it and the server share: (client, server, algorithm, whose key).
PIN_CHECKS = [("openssh", "xcrypto", "ssh-mldsa44-ed25519", "openssh"),
              ("xcrypto", "wolfssh", "ssh-mldsa-65", "xcrypto"),
              ("wolfssh", "xcrypto", "ssh-mldsa-87", "wolfssh"),
              ("russh", "openssh", "ssh-mldsa44-ed25519", "russh")]
# The renamed wolfSSH and the other three, with the composite: (client, server).
RENAMED = [("openssh", "wolfssh-renamed"), ("xcrypto", "wolfssh-renamed"), ("russh", "wolfssh-renamed"),
           ("wolfssh-renamed", "openssh"), ("wolfssh-renamed", "xcrypto"), ("wolfssh-renamed", "russh")]
OUTCOMES = {"ok", "no-common-host-key-algorithm", "host-key-not-pinned", "not-run"}


def mldsa_host_key_algorithms(lines: str) -> list[str]:
    """The ML-DSA host key algorithms in a list, certificate and X.509 forms left out."""
    return [a for a in lines.split() if "mldsa" in a and "cert" not in a and not a.startswith("x509v3-")]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(log: Path, pattern: str, proc: subprocess.Popen, seconds: float = 20) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        if log.exists() and re.search(pattern, log.read_text(errors="replace"), re.M):
            return
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    raise SystemExit(f"the server did not start ({pattern!r}):\n{log.read_text(errors='replace') if log.exists() else ''}")


class Lab:
    def __init__(self, args: argparse.Namespace):
        self.openssh = Path(args.openssh).resolve()
        self.ssh = self.openssh / "bin" / "ssh"
        self.keygen = self.openssh / "bin" / "ssh-keygen"
        self.sshd = self.openssh / "sbin" / "sshd"
        self.xcrypto = str(Path(args.xcrypto).resolve())
        self.wolfssh = str(Path(args.wolfssh).resolve())
        self.russh = str(Path(args.russh).resolve())
        self.renamed = str(Path(args.wolfssh_renamed).resolve()) if args.wolfssh_renamed else None
        self.work = Path(args.work).resolve()
        self.keys = self.work / "keys"
        self.logs = self.work / "logs"
        self.captures = self.work / "captures"
        self.user = getpass.getuser()
        for d in (self.keys, self.logs, self.captures):
            d.mkdir(parents=True, exist_ok=True)
        self.run_no = 0

    def out(self, cmd: list[str]) -> str:
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout

    def check_lists(self) -> None:
        said = {
            "openssh": mldsa_host_key_algorithms(self.out([str(self.ssh), "-Q", "HostKeyAlgorithms"])),
            "xcrypto": mldsa_host_key_algorithms(self.out([self.xcrypto, "list"])),
            "wolfssh": mldsa_host_key_algorithms(self.out([self.wolfssh, "list"])),
            "russh": mldsa_host_key_algorithms(self.out([self.russh, "list"])),
        }
        for impl in IMPLS:
            if sorted(said[impl]) != sorted(IMPLEMENTS[impl]):
                raise SystemExit(f"{NAMES[impl]} has {said[impl]}, the matrix expects {IMPLEMENTS[impl]}")
            print(f"{NAMES[impl]} has the ML-DSA host key algorithms {', '.join(said[impl])}")
        if self.renamed:
            renamed = mldsa_host_key_algorithms(self.out([self.renamed, "list"]))
            want = [a.replace("ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa44-ed25519") for a in IMPLEMENTS["wolfssh"]]
            if sorted(renamed) != sorted(want):
                raise SystemExit(f"the renamed wolfSSH has {renamed}, not {want}")
            print(f"the renamed wolfSSH has the ML-DSA host key algorithms {', '.join(renamed)}")

    def key(self, impl: str, algo: str) -> tuple[Path, Path]:
        stem = self.keys / f"{impl}-{algo}"
        return stem.with_name(stem.name + ".key"), stem.with_name(stem.name + ".pub")

    def make_keys(self) -> None:
        user = self.keys / "user"
        subprocess.run([str(self.keygen), "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(user)], check=True)
        for impl in IMPLS:
            for algo in IMPLEMENTS[impl]:
                priv, pub = self.key(impl, algo)
                if impl == "openssh":
                    subprocess.run([str(self.keygen), "-q", "-t", algo.removeprefix("ssh-"), "-N", "", "-C", "", "-f",
                                    str(priv)], check=True)
                    priv.with_suffix(".key.pub").rename(pub)
                else:
                    peer = {"xcrypto": self.xcrypto, "wolfssh": self.wolfssh, "russh": self.russh}[impl]
                    subprocess.run([peer, "keygen", algo, str(priv), str(pub)], check=True)
                if pub.read_text().split()[0] != algo:
                    raise SystemExit(f"{pub} is not a {algo} key")
        # The composites' key files cross over: each of ssh-keygen, x/crypto and russh reads the private keys the others
        # wrote, of each composite that both have, and makes the public key the writer wrote.
        readers = {"openssh": lambda f: [str(self.keygen), "-y", "-f", str(f)],
                   "xcrypto": lambda f: [self.xcrypto, "pubof", str(f)],
                   "russh": lambda f: [self.russh, "pubof", str(f)]}
        crossed = []
        for algo in ("ssh-mldsa44-ed25519", "ssh-mldsa87-p384"):
            have = [i for i in readers if algo in IMPLEMENTS[i]]
            for reader, writer in itertools.permutations(have, 2):
                priv, pub = self.key(writer, algo)
                if self.out(readers[reader](priv)).split()[:2] != pub.read_text().split()[:2]:
                    raise SystemExit(f"{NAMES[reader]} does not read {NAMES[writer]}'s {algo} private key to its public key")
            crossed.append(f"{algo} by {len(have)}")
        print(f"private key files read by each other implementation that has the algorithm, each to the writer's public key: {', '.join(crossed)}")

    # --- servers ---------------------------------------------------------------------------------------------------

    def start_server(self, impl: str, keys: list[str]) -> tuple[subprocess.Popen, int, Path]:
        """The server with the host keys of the algorithms keys, offering those algorithms alone."""
        port = free_port()
        self.run_no += 1
        log = self.logs / f"server-{self.run_no:03d}-{impl}.log"
        # The renamed wolfSSH serves the composite key ssh-keygen made: wolfSSH's own is named the old way.
        privs = [str(self.key("openssh" if impl == "wolfssh-renamed" else impl, a)[0]) for a in keys]
        if impl == "openssh":
            conf = self.logs / f"sshd-{self.run_no:03d}.conf"
            conf.write_text("\n".join([
                "ListenAddress 127.0.0.1", f"Port {port}", *[f"HostKey {p}" for p in privs],
                f"HostKeyAlgorithms {','.join(keys)}", f"KexAlgorithms {KEX}", "PubkeyAuthentication yes",
                f"AuthorizedKeysFile {self.keys / 'user.pub'}", "PubkeyAcceptedAlgorithms ssh-ed25519",
                "PasswordAuthentication no", "KbdInteractiveAuthentication no", "StrictModes no",
                "PerSourcePenalties no", f"PidFile {self.logs / f'sshd-{self.run_no:03d}.pid'}", "LogLevel DEBUG1", ""]))
            cmd = [str(self.sshd), "-D", "-e", "-f", str(conf)]
            ready = rf"Server listening on 127\.0\.0\.1 port {port}"
        elif impl == "xcrypto":
            cmd = [self.xcrypto, "server", str(port), str(self.keys / "user.pub"), str(self.captures), NAMES[impl], *privs]
            ready = r"^Go x/crypto/ssh, listening$"
        elif impl == "russh":
            cmd = [self.russh, "server", str(port), str(self.keys / "user.pub"), *privs]
            ready = r"^russh 0\.67\.1, listening$"
        else:
            peer = self.renamed if impl == "wolfssh-renamed" else self.wolfssh
            cmd = [peer, "server", str(port), ",".join(keys), str(self.keys / "user.pub"), *privs]
            ready = r"^wolfSSH 1\.6\.0, listening$"
        f = log.open("w")
        proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        wait_for(log, ready, proc)
        return proc, port, log

    # --- clients ---------------------------------------------------------------------------------------------------

    def run_client(self, impl: str, server: str, port: int, offers: list[str], pinned_pub: Path) -> dict:
        self.run_no += 1
        user_key = self.keys / "user"
        if impl == "openssh":
            known = self.logs / f"known_hosts-{self.run_no:03d}"
            algo, blob = pinned_pub.read_text().split()[:2]
            known.write_text(f"[127.0.0.1]:{port} {algo} {blob}\n")
            cmd = [str(self.ssh), "-v", "-F", "/dev/null", "-p", str(port), "-o", f"HostKeyAlgorithms={','.join(offers)}",
                   "-o", f"KexAlgorithms={KEX}", "-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null",
                   "-o", "StrictHostKeyChecking=yes", "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no", "-o",
                   f"IdentityFile={user_key}", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o",
                   "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "ConnectTimeout=10",
                   f"{self.user}@127.0.0.1", COMMAND]
        elif impl == "xcrypto":
            cmd = [self.xcrypto, "client", str(port), ",".join(offers), str(pinned_pub), self.user, str(user_key),
                   COMMAND, str(self.captures), NAMES[server]]
        elif impl == "russh":
            cmd = [self.russh, "client", str(port), ",".join(offers), str(pinned_pub), self.user, str(user_key),
                   COMMAND, str(self.captures), NAMES[server]]
        else:
            peer = self.renamed if impl == "wolfssh-renamed" else self.wolfssh
            cmd = [peer, "client", str(port), ",".join(offers), str(pinned_pub), self.user, str(user_key),
                   str(self.keys / "user.pub"), COMMAND]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
            text, code = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired as e:
            text, code = (e.stdout or "") + (e.stderr or "") + "\ntimed out", -1
        (self.logs / f"client-{self.run_no:03d}-{impl}-to-{server}.log").write_text(text)
        return classify(impl, server, code, text)


# What wolfSSH_GetText(WOLFSSH_TEXT_KEX_ALGO) says for mlkem768x25519-sha256 (src/ssh.c), which is not the name.
WOLFSSH_KEX_TEXT = {"ECDH-CURVE25519-MLKEM768": KEX}
EXPECTED_LINE = {"openssh": "ssh-mldsa-check", "xcrypto": f"Go x/crypto/ssh ran: {COMMAND}",
                 "wolfssh": f"wolfSSH 1.6.0 ran: {COMMAND}", "wolfssh-renamed": f"wolfSSH 1.6.0 ran: {COMMAND}",
                 "russh": f"russh 0.67.1 ran: {COMMAND}"}


def classify(client: str, server: str, code: int, text: str) -> dict:
    """The client's outcome from its exit status and its own words."""
    lines = text.splitlines()
    read = [l.removeprefix("read: ") for l in lines if client == "openssh" or l.startswith("read: ")]
    host_alg = kex = ""
    for l in lines:
        if m := re.match(r"debug1: kex: host key algorithm: (\S+)", l) or re.match(r"host key algorithm: (\S+)", l):
            host_alg = m.group(1)
        if m := re.match(r"debug1: kex: algorithm: (\S+)", l) or re.match(r"kex: (\S+)", l):
            kex = m.group(1)
        if m := re.match(r"kex text: (\S+)", l):
            kex = WOLFSSH_KEX_TEXT.get(m.group(1), m.group(1))
    if code == 0 and EXPECTED_LINE[server] in read:
        return {"outcome": "ok", "detail": f"read back: {EXPECTED_LINE[server]}", "host_key_algorithm": host_alg,
                "kex": kex}
    patterns = [
        ("no-common-host-key-algorithm", r"no matching host key type found|no common algorithm for host key"
                                         r"|cannot match key algo with peer \(-1051\)|No common Key algorithm"),
        ("host-key-not-pinned", r"Host key verification failed|the host key is not the pinned one"),
    ]
    for outcome, pattern in patterns:
        if m := re.search(pattern, text):
            detail = next((l for l in lines if re.search(pattern, l)), m.group(0)).strip()
            detail = re.sub(r"127\.0\.0\.1 port \d+", "127.0.0.1", detail)
            return {"outcome": outcome, "detail": detail, "host_key_algorithm": host_alg, "kex": kex}
    tail = [l for l in lines if l.strip() and not l.startswith("debug")][-1:] or ["(no output)"]
    return {"outcome": f"other (exit {code})", "detail": tail[0].strip(), "host_key_algorithm": host_alg, "kex": kex}


def run(args: argparse.Namespace) -> int:
    lab = Lab(args)
    lab.check_lists()
    lab.make_keys()
    results = []
    for server in IMPLS:
        for algo in ALGORITHMS:
            has = algo in IMPLEMENTS[server]
            server_offers = [algo] if has else IMPLEMENTS[server]
            clients = [c for c in IMPLS if has or algo in IMPLEMENTS[c]]
            for c in IMPLS:
                if c not in clients:
                    results.append({"client": c, "server": server, "algorithm": algo, "outcome": "not-run",
                                    "detail": "neither side has the algorithm"})
            if not clients:
                continue
            proc, port, _ = lab.start_server(server, server_offers)
            pinned = lab.key(server, server_offers[0])[1]
            try:
                for c in clients:
                    offers = [algo] if algo in IMPLEMENTS[c] else IMPLEMENTS[c]
                    r = lab.run_client(c, server, port, offers, pinned)
                    if r["outcome"] == "ok" and r.get("host_key_algorithm") not in ("", algo):
                        r = {**r, "outcome": "other (wrong algorithm)",
                             "detail": f"negotiated {r['host_key_algorithm']}, not {algo}"}
                    if r["outcome"] == "ok" and r.get("kex") not in ("", KEX):
                        r = {**r, "outcome": "other (wrong kex)", "detail": f"key exchange {r['kex']}"}
                    results.append({"client": c, "server": server, "algorithm": algo, "client_offers": offers,
                                    "server_offers": server_offers, **r})
            finally:
                proc.terminate()
                proc.wait(timeout=10)
    for client, server, algo, whose in PIN_CHECKS:
        proc, port, _ = lab.start_server(server, [algo])
        try:
            r = lab.run_client(client, server, port, [algo], lab.key(whose, algo)[1])
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        results.append({"client": client, "server": server, "algorithm": f"{algo}, pinned to {NAMES[whose]}'s key",
                        "client_offers": [algo], "server_offers": [algo], **r})
    if lab.renamed:
        algo = "ssh-mldsa44-ed25519"
        for client, server in RENAMED:
            proc, port, _ = lab.start_server(server, [algo])
            try:
                r = lab.run_client(client, server, port, [algo], lab.key("openssh" if server == "wolfssh-renamed"
                                                                         else server, algo)[1])
            finally:
                proc.terminate()
                proc.wait(timeout=10)
            results.append({"client": client, "server": server, "algorithm": algo, "client_offers": [algo],
                            "server_offers": [algo], **r})
    out = lab.work / "results.jsonl"
    out.write_text("".join(json.dumps(r) + "\n" for r in results))
    table(results)
    if args.expected:
        return compare(out, Path(args.expected))
    return 0


def table(results: list[dict]) -> None:
    lines = ["| Client | Server | Host key algorithm | Outcome | Detail |", "|---|---|---|---|---|"]
    for r in results:
        if r["outcome"] == "not-run":
            continue
        lines.append(f"| {NAMES[r['client']]} | {NAMES[r['server']]} | `{r['algorithm']}` | {r['outcome']} | "
                     f"{r['detail'].replace('|', '/')} |")
    text = "\n".join(lines) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("### ML-DSA SSH host keys: OpenSSH 10.7p2, Go x/crypto/ssh v0.62.0, wolfSSH 1.6.0, russh 0.67.1\n\n"
                    + text + "\n")


def read_expected(path: Path) -> dict[tuple[str, str, str], str]:
    expected = {}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        client, server, algo, outcome = line.split("\t")[:4]
        if outcome not in OUTCOMES:
            raise SystemExit(f"{path}:{n}: unknown outcome {outcome!r}")
        expected[(client, server, algo)] = outcome
    return expected


def compare(results_path: Path, expected_path: Path) -> int:
    results = [json.loads(l) for l in results_path.read_text().splitlines() if l.strip()]
    expected = read_expected(expected_path)
    fails, seen, counts = [], set(), {}
    for r in results:
        k = (r["client"], r["server"], r["algorithm"])
        seen.add(k)
        want = expected.get(k)
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
        if want != r["outcome"]:
            fails.append(f"FAIL {k[0]} -> {k[1]}, {k[2]}: expected {want or 'no row'}, got {r['outcome']} ({r['detail']})")
    fails += [f"FAIL {k[0]} -> {k[1]}, {k[2]}: expected {v}, got no result" for k, v in expected.items() if k not in seen]
    for f in fails:
        print(f)
    print("; ".join(f"{n} {o}" for o, n in sorted(counts.items())) + f"; {len(fails)} not as expected, of {len(results)}")
    return 1 if fails else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--openssh", required=True)
    r.add_argument("--xcrypto", required=True)
    r.add_argument("--wolfssh", required=True)
    r.add_argument("--russh", required=True)
    r.add_argument("--wolfssh-renamed")
    r.add_argument("--work", required=True)
    r.add_argument("--expected")
    c = sub.add_parser("compare")
    c.add_argument("results")
    c.add_argument("expected")
    args = parser.parse_args()
    if args.cmd == "run":
        return run(args)
    return compare(Path(args.results), Path(args.expected))


if __name__ == "__main__":
    sys.exit(main())
