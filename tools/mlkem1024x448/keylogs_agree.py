#!/usr/bin/env python3
"""Two TLS 1.3 implementations' key logs of the same connections must hold the same secrets (checklist row 4.4g.46).

    python3 -I tools/mlkem1024x448/keylogs_agree.py CLIENT_NAME CLIENT_KEYLOG SERVER_NAME SERVER_KEYLOG COUNT

Each key log is in the NSS key log format (SSLKEYLOGFILE: `LABEL CLIENT_RANDOM SECRET`, lines starting with # left
out). The two ends of one connection share its client random. For every client random the client's log names, the
server's must name it too, with the same labels; and every secret must be the same on both sides: the five of TLS 1.3
(the client's and the server's handshake and application traffic secrets and the exporter secret, RFC 9846 section
7.1), each of which depends on the shared secret both ends computed. COUNT connections must be in the logs. Prints one
line per connection and a summary; exits 1 on the first difference. Standard library only; it compares the logs and
leaves every secret's meaning to the implementations that wrote them.
"""
import sys

LABELS = ["CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0",
          "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET"]


def read(path):
    out = {}
    with open(path, encoding="ascii") as f:
        for line in f:
            parts = line.split()
            if len(parts) != 3 or parts[0].startswith("#"):
                continue
            label, random, secret = parts
            out.setdefault(random.lower(), {})[label] = secret.lower()
    return out


def main():
    client_name, client_path, server_name, server_path, count = sys.argv[1:6]
    client, server = read(client_path), read(server_path)
    if len(client) != int(count):
        raise SystemExit(f"{client_name} logged {len(client)} connections, not {count}")
    for random, secrets in client.items():
        theirs = server.get(random)
        if theirs is None:
            raise SystemExit(f"FAIL {random[:16]}: {server_name} logged no connection with this client random")
        if sorted(secrets) != sorted(LABELS) or sorted(theirs) != sorted(LABELS):
            raise SystemExit(f"FAIL {random[:16]}: {client_name} logged {sorted(secrets)}, {server_name} {sorted(theirs)}")
        for label in LABELS:
            if secrets[label] != theirs[label]:
                raise SystemExit(f"FAIL {random[:16]}: {label} is not the same in the two logs")
        print(f"{random[:16]}: the {len(LABELS)} secrets are the same in {client_name}'s and {server_name}'s logs")
    n = len(client)
    print(f"{client_name} (client) and {server_name} (server): {n} connection{'' if n == 1 else 's'}, {len(LABELS)} secrets each, the same in both logs")


if __name__ == "__main__":
    main()
