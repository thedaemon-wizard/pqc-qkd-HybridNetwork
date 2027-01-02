#!/usr/bin/env python3
"""Watch NetBird's post-quantum WireGuard pre-shared key between peers of the same release (CI job netbird-mlkem,
VERIFICATION_CHECKLIST row 3.7). An observation of NetBird alone: nothing in it is this repository's code, and it
touches none of the stack's lanes.

On one Docker network created --internal, so that nothing in it can reach any other host: the combined NetBird
server (management, signal, relay and STUN in one process; its image pinned by digest) and four peers of the
release's client, two in ML-KEM strict mode (--enable-pq-mlkem --pq-mlkem-strict) and two with ML-KEM off, the
default. Userspace WireGuard, read with `wg` over its UAPI socket. It then checks, and exits non-zero if any fails:

  (a) the two strict peers come up on one pre-shared key: each holds the same non-zero key for the other, the key's
      SHA-256 prefix is the fingerprint each logs when its ML-KEM exchange derives it (`pqkem: PSK derived`,
      `psk_fp`), there is a WireGuard handshake, and a ping answers;
  (b) after a WireGuard rekey (waited for: NetBird gives no way to force one), the key changes to another the two
      hold alike, both log it as a rotation over the data path, a handshake follows it, and a ping still answers;
      over the whole run the two logged the same sequence of fingerprints;
  (c) a peer with ML-KEM off cannot reach a strict peer: its pings are all lost, the two have no handshake, the
      strict peer holds a key for it that it does not hold, and the strict peer logs that it blocks it in strict
      mode; while the same peer reaches the other peer with ML-KEM off, with a handshake and a ping.

It never prints a key, a token or a password: only the 8-byte fingerprints NetBird itself logs. With --github it
also masks, in the job's log, the secrets it makes for the run (the relay secret, the store key, the owner's password)
and those the server returns (the owner's token and the setup key).

  python3 -I tools/netbird-mlkem/observe.py --netbird <client binary> --server-image <image@sha256:...> \
      --peer-image <tag> --work <dir> [--github] [--keep]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
NET = "nbmlkem"
SERVER = "nbmlkem-server"
CTL = "nbmlkem-ctl"
PEERS = {"a": "strict", "b": "strict", "c": "off", "d": "off"}
VERSION = "0.85.1"
IFACE = "wt0"
API = "http://netbird-server:80/api"
LOG_FIELDS = re.compile(r"\[([^\]]*)\]")


class Failed(Exception):
    pass


def run(*args: str, stdin: str | None = None, check: bool = True) -> str:
    p = subprocess.run(list(args), input=stdin, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise Failed(f"{' '.join(args[:4])} ... exited {p.returncode}: {p.stderr.strip()[-400:]}")
    return p.stdout


def dexec(name: str, *cmd: str, stdin: str | None = None, check: bool = True) -> str:
    return run("docker", "exec", *(["-i"] if stdin is not None else []), name, *cmd, stdin=stdin, check=check)


def peer(n: str) -> str:
    return f"nbmlkem-{n}"


def until(what: str, timeout: float, probe, every: float = 2.0):
    """Call probe() until it returns something truthy, or fail after timeout seconds."""
    end = time.monotonic() + timeout
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > end:
            raise Failed(f"timed out after {timeout:.0f} s waiting for {what}")
        time.sleep(every)


def fingerprint(psk_b64: str) -> str:
    """NetBird's pskFingerprint (client/internal/pqkem/convergence.go): hex of the first 8 bytes of SHA-256(psk)."""
    return hashlib.sha256(base64.b64decode(psk_b64)).hexdigest()[:16]


def wg_dump(name: str) -> dict:
    lines = dexec(name, "wg", "show", IFACE, "dump").splitlines()
    own = lines[0].split("\t")
    peers = {}
    for line in lines[1:]:
        f = line.split("\t")
        peers[f[0]] = {"psk": f[1], "endpoint": f[2], "handshake": int(f[4]), "rx": int(f[5]), "tx": int(f[6])}
    return {"public_key": own[1], "peers": peers}


def overlay_ip(name: str) -> str:
    out = dexec(name, "ip", "-4", "-o", "addr", "show", IFACE)
    return out.split()[3].split("/")[0]


def ping(src: str, dst_ip: str, count: int) -> int:
    """Packets received out of count."""
    out = dexec(src, "ping", "-n", "-c", str(count), "-W", "2", dst_ip, check=False)
    m = re.search(r"(\d+) received", out)
    return int(m.group(1)) if m else 0


def derived(name: str, remote_key: str) -> list[dict]:
    """The `pqkem: PSK derived` records a peer logged for one remote peer, in order, as dicts of their fields."""
    records = []
    for line in log_text(name).splitlines():
        if "pqkem: PSK derived" not in line:
            continue
        m = LOG_FIELDS.search(line)
        if not m:
            continue
        fields = dict(kv.split(": ", 1) for kv in m.group(1).split(", ") if ": " in kv)
        if fields.get("peer") == remote_key:
            records.append(fields)
    return records


def log_text(name: str) -> str:
    p = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
    return p.stdout + p.stderr


def pair(x: str, y: str, keys: dict) -> tuple[dict, dict]:
    """x's entry for y and y's entry for x, read one after the other."""
    return wg_dump(peer(x))["peers"][keys[y]], wg_dump(peer(y))["peers"][keys[x]]


def agreeing_pair(x: str, y: str, keys: dict) -> tuple[dict, dict]:
    """pair(), read again for a few seconds while the two keys differ: a rotation commits on the responder a round
    trip before the initiator, so two reads can straddle it. Two keys that still differ are returned as they are."""
    end = time.monotonic() + 10
    while True:
        ex, ey = pair(x, y, keys)
        if ex["psk"] == ey["psk"] or time.monotonic() > end:
            return ex, ey
        time.sleep(0.5)


def enrolled() -> bool:
    """Every peer has its interface up and lists the other three (lazily: installed, not yet connected)."""
    if not all(IFACE in dexec(peer(n), "ip", "-o", "link", check=False) for n in PEERS):
        return False
    return all(len(wg_dump(peer(n))["peers"]) == len(PEERS) - 1 for n in PEERS)


def check(cond: bool, what: str, results: list) -> None:
    results.append({"check": what, "ok": bool(cond)})
    print(("ok   " if cond else "FAIL ") + what, flush=True)
    if not cond:
        raise Failed(what)


def cleanup() -> None:
    for n in [*map(peer, PEERS), CTL, SERVER]:
        subprocess.run(["docker", "rm", "-f", n], capture_output=True)
    subprocess.run(["docker", "network", "rm", NET], capture_output=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--netbird", required=True, help="the client binary from the release archive")
    ap.add_argument("--server-image", required=True, help="netbirdio/netbird-server@sha256:...")
    ap.add_argument("--peer-image", required=True, help="the image built from Dockerfile.peer")
    ap.add_argument("--work", required=True, help="a directory for the setup key, the logs and summary.json")
    ap.add_argument("--github", action="store_true", help="mask the secrets in a GitHub Actions log")
    ap.add_argument("--keep", action="store_true", help="leave the containers running afterwards")
    args = ap.parse_args()

    if "@sha256:" not in args.server_image:
        raise SystemExit("--server-image must be pinned by digest")
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    netbird = str(Path(args.netbird).resolve())
    results: list[dict] = []
    summary: dict = {"client": VERSION, "server_image": args.server_image, "checks": results}
    started = time.monotonic()

    secret = {k: secrets.token_urlsafe(24) for k in ("relay", "password")}
    secret["store"] = base64.b64encode(secrets.token_bytes(32)).decode()
    if args.github:
        for v in secret.values():
            print(f"::add-mask::{v}", flush=True)

    cleanup()
    try:
        run("docker", "network", "create", "--internal", NET)
        net = json.loads(run("docker", "network", "inspect", NET))[0]
        check(net["Internal"] is True, "the job's network is internal: nothing on it reaches another host", results)

        run("docker", "run", "-d", "--name", SERVER, "--network", NET, "--network-alias", "netbird-server",
            "--tmpfs", "/var/lib/netbird", "-e", f"NB_AUTH_SECRET={secret['relay']}",
            "-e", f"NB_STORE_ENCRYPTION_KEY={secret['store']}", "-e", "NB_SETUP_PAT_ENABLED=true",
            "-e", "NB_DISABLE_GEOLOCATION=true", "-v", f"{HERE / 'config.yaml'}:/etc/netbird/config.yaml:ro",
            args.server_image, "--config", "/etc/netbird/config.yaml")
        run("docker", "run", "-d", "--name", CTL, "--network", NET, args.peer_image, "sleep", "infinity")
        until("the server's API", 90, lambda: dexec(CTL, "curl", "-sf", "-m", "2", f"{API}/instance", check=False))
        check(f"management server version {VERSION}" in log_text(SERVER),
              f"the server says it is management server version {VERSION}", results)

        body = json.dumps({"email": "owner@ci.invalid", "password": secret["password"], "name": "ci",
                           "create_pat": True, "pat_expire_in": 1})
        setup = json.loads(dexec(CTL, "curl", "-sS", "-m", "10", "-H", "Content-Type: application/json",
                                 "--data-binary", "@-", f"{API}/setup", stdin=body))
        pat = setup["personal_access_token"]
        if args.github:
            print(f"::add-mask::{pat}", flush=True)
        key = json.loads(dexec(
            CTL, "curl", "-sS", "-m", "10", "-H", "@-", "-H", "Content-Type: application/json", "--data-binary",
            json.dumps({"name": "ci", "type": "reusable", "expires_in": 3600, "auto_groups": [], "usage_limit": 0,
                        "ephemeral": False}),
            f"{API}/setup-keys", stdin=f"Authorization: Token {pat}\n"))["key"]
        if args.github:
            print(f"::add-mask::{key}", flush=True)
        key_file = work / "setup-key"
        key_file.write_text(key + "\n")
        key_file.chmod(0o600)

        for n, mode in PEERS.items():
            run("docker", "run", "-d", "--name", peer(n), "--hostname", f"peer-{n}", "--network", NET,
                "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
                "-v", f"{netbird}:/opt/netbird/netbird:ro", "-v", f"{HERE / 'peer.sh'}:/opt/netbird/peer.sh:ro",
                "-v", f"{key_file}:/run/nbmlkem/setup-key:ro", args.peer_image, "sh", "/opt/netbird/peer.sh", mode)
        version = dexec(peer("a"), "/opt/netbird/netbird", "version").strip()
        check(version == VERSION, f"the client says it is {VERSION}", results)

        until("every peer to list the other three", 120, enrolled)
        keys = {n: wg_dump(peer(n))["public_key"] for n in PEERS}
        ips = {n: overlay_ip(peer(n)) for n in PEERS}
        check(all("using userspace bind mode" in log_text(peer(n)) for n in PEERS),
              "every peer runs userspace WireGuard (wireguard-go), not the kernel's", results)
        for n in ("a", "b"):
            check("pqkem: enabled in strict mode (udp port 51833" in log_text(peer(n)),
                  f"peer {n} runs ML-KEM in strict mode, its service on UDP 51833 of its overlay address", results)
        for n in ("c", "d"):
            check("pqkem: enabled" not in log_text(peer(n)), f"peer {n} runs with ML-KEM off", results)

        # (a) Connections are lazy: the first packet brings the tunnel up.
        until("a ping from a to b to answer", 90, lambda: ping(peer("a"), ips["b"], 1) == 1, every=1)
        t_a = time.time()
        ab, ba = agreeing_pair("a", "b", keys)
        psk_ab, psk_ba = ab["psk"], ba["psk"]
        check(psk_ab != "(none)" and base64.b64decode(psk_ab) != bytes(32),
              "(a) a holds a non-zero pre-shared key for b", results)
        check(psk_ab == psk_ba, "(a) a and b hold the same pre-shared key for each other", results)
        fp0 = fingerprint(psk_ab)
        for n, remote in (("a", "b"), ("b", "a")):
            fps = [r.get("psk_fp") for r in derived(peer(n), keys[remote])]
            check(fp0 in fps, f"(a) the key's SHA-256 prefix is a fingerprint {n} logged for an ML-KEM derivation",
                  results)
        h0 = ab["handshake"]
        check(h0 > 0 and ba["handshake"] > 0, "(a) a and b have a WireGuard handshake", results)
        check(ping(peer("a"), ips["b"], 3) == 3, "(a) 3 of 3 pings from a to b answer", results)
        summary["a"] = {"fingerprint": fp0, "handshake": h0, "observed_at": int(t_a)}

        # Keep data flowing: on userspace WireGuard, NetBird rotates only for a peer with user data in the last 90 s
        # (rotationActivityWindow in client/internal/pqkem/manager.go).
        dexec(peer("a"), "sh", "-c", f"ping -n -q -i 1 {ips['b']} > /dev/null 2>&1 &")

        # (c) while (b) waits for a rekey. d, also off, first: c's networking works.
        until("a ping from c to d to answer", 90, lambda: ping(peer("c"), ips["d"], 1) == 1, every=1)
        dc, dd = wg_dump(peer("c")), wg_dump(peer("d"))
        check(dc["peers"][keys["d"]]["handshake"] > 0 and ping(peer("c"), ips["d"], 3) == 3,
              "(c) control: c and d, both with ML-KEM off, have a handshake and 3 of 3 pings answer", results)
        check(dc["peers"][keys["d"]]["psk"] == "(none)" and dd["peers"][keys["c"]]["psk"] == "(none)",
              "(c) control: c and d hold no pre-shared key for each other (classic WireGuard)", results)
        received = ping(peer("c"), ips["a"], 10)
        dc, da = wg_dump(peer("c")), wg_dump(peer("a"))
        check(received == 0, "(c) 0 of 10 pings from c (ML-KEM off) to a (strict) answer", results)
        check(dc["peers"][keys["a"]]["handshake"] == 0 and da["peers"][keys["c"]]["handshake"] == 0,
              "(c) c and a have no WireGuard handshake", results)
        check(dc["peers"][keys["a"]]["tx"] > 0, "(c) c did send WireGuard packets towards a", results)
        check(dc["peers"][keys["a"]]["psk"] == "(none)" and da["peers"][keys["c"]]["psk"] != "(none)",
              "(c) a holds a pre-shared key for c, which c does not hold", results)
        check(re.search(re.escape(keys["c"]) + r".*strict mode .* blocking peer traffic", log_text(peer("a")))
              is not None, "(c) a logs that strict mode blocks c's traffic until an ML-KEM key exists", results)
        summary["c"] = {"pings_to_a": f"{received}/10", "tx_to_a": dc["peers"][keys["a"]]["tx"]}

        # (b) First a rekey of the a-b session, then a key different from the one held at that rekey.
        def rekeyed():
            e = wg_dump(peer("a"))["peers"][keys["b"]]
            return e["handshake"] > h0 and (e["handshake"], e["psk"])

        h1, psk_at_rekey = until("a WireGuard rekey between a and b", 300, rekeyed)

        def rotated():
            pa = wg_dump(peer("a"))["peers"][keys["b"]]["psk"]
            pb = wg_dump(peer("b"))["peers"][keys["a"]]["psk"]
            return pa == pb and pa not in (psk_at_rekey, "(none)") and pa

        psk_r = until("the key to rotate after the rekey", 300, rotated)
        t_change = int(time.time())
        fp_r = fingerprint(psk_r)
        for n, remote in (("a", "b"), ("b", "a")):
            recs = [r for r in derived(peer(n), keys[remote]) if r.get("psk_fp") == fp_r]
            check(bool(recs) and recs[-1].get("kind") == "rotation" and recs[-1].get("via") == "data-path",
                  f"(b) {n} logged the new key as a rotation over the data path", results)
        check(fp_r not in (fp0, fingerprint(psk_at_rekey)), "(b) the key changed after the rekey", results)
        until("a handshake under the new key", 240, lambda: all(
            wg_dump(peer(x))["peers"][keys[y]]["handshake"] > t_change for x, y in (("a", "b"), ("b", "a"))))
        ab, ba = agreeing_pair("a", "b", keys)
        check(ab["psk"] == ba["psk"], "(b) after that handshake a and b still hold the same key", results)
        check(ping(peer("a"), ips["b"], 3) == 3, "(b) 3 of 3 pings from a to b answer after it", results)
        seq_a = [r.get("psk_fp") for r in derived(peer("a"), keys["b"])]
        seq_b = [r.get("psk_fp") for r in derived(peer("b"), keys["a"])]
        # The first key and the one after the rekey, and between them one more where the rekey came after a rotation: two minutes in most runs, and at once
        # where the peers shook hands again for the first key (CI, 2027-01-02).
        check(seq_a == seq_b and len(seq_a) >= 2,
              f"(b) a and b logged the same {len(seq_a)} fingerprints, in the same order", results)
        summary["b"] = {"rekey_handshake": h1, "rekey_after_s": h1 - h0, "fingerprint": fp_r,
                        "changed_by": t_change, "changed_after_rekey_s": t_change - h1, "derivations": len(seq_a),
                        "kinds": [r.get("kind") for r in derived(peer("a"), keys["b"])]}
        summary["seconds"] = round(time.monotonic() - started)
        return 0
    except Failed as e:
        summary["failed"] = str(e)
        print(f"FAIL {e}", flush=True)
        for n in [SERVER, *map(peer, PEERS)]:
            print(f"--- last lines of {n} ---")
            print("\n".join(log_text(n).splitlines()[-25:]))
        return 1
    finally:
        for n in [SERVER, *map(peer, PEERS)]:
            (work / f"{n}.log").write_text(log_text(n))
        (work / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
        print(json.dumps(summary, indent=1))
        if not args.keep:
            cleanup()


if __name__ == "__main__":
    sys.exit(main())
