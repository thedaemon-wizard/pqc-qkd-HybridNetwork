#!/usr/bin/env python3
"""Keep the ClientHello a TLS client sends to 127.0.0.1:PORT (checklist row 4.4g.25).

    python3 tools/s2n-tls/client_hello_capture.py PORT PROFILE OUT

Accepts one connection, reads handshake records (content type 22) until the first handshake message, a ClientHello,
is complete, and appends one JSON line to OUT: {"profile": PROFILE, "client_hello": "<hex of the handshake message>"}.
It then closes the connection without answering, so the client stops there. It prints "listening" once it accepts
connections. Standard library only; it reads the bytes and leaves their meaning to the page's own ClientHello reader
(src/lib/tls/groupChoiceMatchesS2n.test.ts).
"""
import json
import socket
import sys


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"the connection closed after {len(buf)} of {n} bytes")
        buf += chunk
    return buf


def main():
    port, profile, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    with socket.create_server(("127.0.0.1", port)) as listener:
        print("listening", flush=True)
        listener.settimeout(30)
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(10)
            message = b""
            while len(message) < 4 or len(message) < 4 + int.from_bytes(message[1:4], "big"):
                header = read_exact(conn, 5)
                if header[0] != 22:
                    raise SystemExit(f"record type {header[0]} before the ClientHello was complete")
                message += read_exact(conn, int.from_bytes(header[3:5], "big"))
            if message[0] != 1:
                raise SystemExit(f"handshake message type {message[0]}, not a ClientHello")
            message = message[: 4 + int.from_bytes(message[1:4], "big")]
    with open(out, "a", encoding="ascii") as f:
        f.write(json.dumps({"profile": profile, "client_hello": message.hex()}) + "\n")
    print(f"{profile}: a {len(message)}-byte ClientHello", flush=True)


if __name__ == "__main__":
    main()
