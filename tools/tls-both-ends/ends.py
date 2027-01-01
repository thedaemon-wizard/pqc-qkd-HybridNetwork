"""One end of a TLS 1.3 connection with certificates at both ends; measure.py runs it in two containers, one for each end.

    ends.py make DIR            the keys and certificates: for each signature a root for the server's side and one for the client's
    ends.py server DIR          answers on one port for each case
    ends.py client DIR HOST N   connects N times for each case of the group that OPENSSL_CONF names, and prints one JSON line a case

What is counted comes from the kernel (TCP_INFO): the packets and bytes that each end had sent when the client had the answer to its first command, without those sent again. Two clocks are
the client's: from the SYN to the end of its own handshake, and to that answer. Of N runs the one with the median time to the answer is given. An end hands its messages to TCP as OpenSSL does, in pieces, or, in the cases "one
piece", a whole flight at a time. The certificates go with their root or alone: an end that has the other side's root alone cannot add its own.
"""
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

KEYS = {"ECDSA P-256": ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "ML-DSA-44": ["mldsa44"], "ML-DSA-65": ["mldsa65"], "ML-DSA-87": ["mldsa87"]}
WITH = {"ECDSA P-256": "X25519MLKEM768", "ML-DSA-44": "MLKEM512", "ML-DSA-65": "X25519MLKEM768", "ML-DSA-87": "MLKEM1024"}
CASES = [(signed, root, pieces) for signed in KEYS for root in (False, True) for pieces in (True, False)]
PORT, COMMAND, ANSWER = 4433, b"\x68\x04\x07\x00\x00\x00", b"\x68\x04\x0b\x00\x00\x00"   # IEC 60870-5-104's STARTDT act and con


def sh(*a: str) -> None:
    subprocess.run(a, check=True, capture_output=True)


def make(d: Path) -> None:
    for signed, key in KEYS.items():
        for end in ("server", "client"):
            n = f"{d}/{signed.replace(' ', '-')}-{end}"
            sh("openssl", "req", "-x509", "-newkey", *key, "-nodes", "-keyout", f"{n}-root.key", "-out", f"{n}-root.pem", "-subj", f"/CN=Test root {end}", "-days", "30", "-set_serial", "4097")
            sh("openssl", "req", "-newkey", *key, "-nodes", "-keyout", f"{n}.key", "-out", f"{n}.csr", "-subj", f"/CN={end}.example")
            sh("openssl", "x509", "-req", "-in", f"{n}.csr", "-CA", f"{n}-root.pem", "-CAkey", f"{n}-root.key", "-days", "30", "-set_serial", "4098", "-out", f"{n}-alone.pem")
            Path(f"{n}-and-root.pem").write_text(Path(f"{n}-alone.pem").read_text() + Path(f"{n}-root.pem").read_text())


def context(d: Path, end: str, signed: str, root: bool) -> ssl.SSLContext:
    mine, other = (f"{d}/{signed.replace(' ', '-')}-{e}" for e in (end, "client" if end == "server" else "server"))
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if end == "server" else ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version, c.check_hostname, c.verify_mode = ssl.TLSVersion.TLSv1_3, False, ssl.CERT_REQUIRED
    c.options |= 3 << 32   # SSL_OP_NO_TX_ and _RX_CERTIFICATE_COMPRESSION: a compressed certificate has another length with each key
    c.load_verify_locations(f"{other}-root.pem")
    c.load_cert_chain(f"{mine}-{'and-root' if root else 'alone'}.pem", f"{mine}.key")
    if end == "server":
        c.num_tickets = 0
    return c


def sent(s: socket.socket) -> dict:
    b = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    (again,), (packets,), (total, twice) = struct.unpack_from("=I", b, 100), struct.unpack_from("=I", b, 156), struct.unpack_from("=QQ", b, 200)
    return {"packets": packets - again, "bytes": total - twice, "again": again}   # again: sent twice, as the first answer took longer than TCP waits


class Whole:
    """TLS over a socket, a flight handed to TCP in one piece. `flights` has the lengths of the records of each."""

    def __init__(self, s: socket.socket, c: ssl.SSLContext, server: bool):
        self.s, self.into, self.out, self.flights = s, ssl.MemoryBIO(), ssl.MemoryBIO(), []
        self.tls = c.wrap_bio(self.into, self.out, server_side=server)
        self.run(self.tls.do_handshake)

    def run(self, f, *a):
        while True:
            try:
                got, done = f(*a), True
            except ssl.SSLWantReadError:
                done = False
            if flight := self.out.read():
                at, lengths = 0, []
                while at < len(flight):
                    lengths.append(5 + int.from_bytes(flight[at + 3:at + 5], "big"))
                    at += lengths[-1]
                self.flights.append(lengths)
                self.s.sendall(flight)
            if done:
                return got
            if not (data := self.s.recv(65536)):
                raise ConnectionError("closed")
            self.into.write(data)

    def recv(self, n: int) -> bytes:
        return self.run(self.tls.read, n)

    def sendall(self, b: bytes) -> None:
        self.run(self.tls.write, b)


def over(s: socket.socket, c: ssl.SSLContext, server: bool, pieces: bool):
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return c.wrap_socket(s, server_side=server) if pieces else Whole(s, c, server)


def serve(d: Path) -> None:
    def answer(door: socket.socket, c: ssl.SSLContext, pieces: bool) -> None:
        while True:
            s, _ = door.accept()
            try:
                t = over(s, c, True, pieces)
                raw = t if pieces else s
                t.recv(64)
                t.sendall(ANSWER)
                counted = sent(raw) | ({} if pieces else {"flights": t.flights})
                t.recv(64)
                t.sendall(json.dumps(counted).encode())
                t.recv(64)
            except (OSError, ConnectionError):
                pass
            finally:
                (t if pieces else s).close()
    for i, (signed, root, pieces) in enumerate(CASES):
        threading.Thread(target=answer, args=(socket.create_server(("", PORT + i), backlog=8), context(d, "server", signed, root), pieces), daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


def connect(d: Path, host: str, runs: int) -> None:
    group = os.environ["GROUP"]
    for i, (signed, root, pieces) in enumerate(CASES):
        if WITH[signed] != group:
            continue
        c, rows = context(d, "client", signed, root), []
        for _ in range(runs):
            began = time.monotonic()
            s = socket.create_connection((host, PORT + i))
            t = over(s, c, False, pieces)
            ready = time.monotonic() - began
            t.sendall(COMMAND)
            t.recv(64)
            answered, mine = time.monotonic() - began, sent(t if pieces else s) | ({} if pieces else {"flights": t.flights})
            t.sendall(b"count")
            rows.append((ready, answered, mine, json.loads(t.recv(1024))))
            (t if pieces else s).close()
        ready, answered, mine, theirs = sorted(rows, key=lambda r: r[1])[runs // 2]   # one run, the median by its answer: its counts belong to its times
        print(json.dumps({"signed": signed, "group": group, "root": root, "pieces": pieces, "setup_ms": round(1000 * ready, 1), "command_ms": round(1000 * answered, 1), "client": mine, "server": theirs}), flush=True)


if __name__ == "__main__":
    what, where = sys.argv[1], Path(sys.argv[2])
    if what == "make":
        make(where)
    elif what == "server":
        serve(where)
    else:
        connect(where, sys.argv[3], int(sys.argv[4]))
