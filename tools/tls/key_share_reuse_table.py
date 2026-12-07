#!/usr/bin/env python3
"""Prints, as a Markdown table, what each TLS 1.3 server in a CI job did with the three ClientHellos of
src/lib/tls/keyShareReuse.test.ts (checklist row 4.4g.24), from the JSON lines tools/tls/key_share_reuse.sh appends.

    python3 tools/tls/key_share_reuse_table.py JSONL

One row per server: what it answered to an x25519 share from a key of its own, to one that is the X25519 part of the
X25519MLKEM768 share, and to x25519 offered twice; "hybrid" is a ServerHello taking X25519MLKEM768, and a key log that
agrees is marked. It exits 1 if the file has no line.
"""
import json
import sys

KINDS = ("independent", "reused", "duplicate")


def main():
    rows = {}
    with open(sys.argv[1], encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                cell = r["outcome"] + (" (key log agrees)" if r.get("keylogAgrees") else "")
                rows.setdefault(r["peer"], {})[r["clientHello"]] = cell
    if not rows:
        sys.exit("no line")
    print("| Server | x25519 share from its own key | x25519 share = the hybrid's X25519 part | x25519 offered twice |")
    print("|---|---|---|---|")
    for peer, cells in rows.items():
        print(f"| {peer} | " + " | ".join(cells.get(k, "not run") for k in KINDS) + " |")


if __name__ == "__main__":
    main()
