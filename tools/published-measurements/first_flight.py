#!/usr/bin/env python3
"""Writes the published handshakes in the first-flight panel of `/tls` (checklist row 4.4g.59).

    python3 -I tools/published-measurements/first_flight.py --csv FILE [--write]

FILE is data/processed/e1_runs.csv of https://github.com/ahmadtabrani-uin/pq-quic-tls-handshake at commit 47e9332c, one row for
each handshake of the data set https://doi.org/10.5281/zenodo.24851873, data under CC BY 4.0. It is not in this repository. Its
SHA-256 is pinned. Without --write the JSON is printed.

Kept are the runs without loss at a round-trip time of 150 ms, the longest, over x25519 and X25519MLKEM768: for each certificate,
chain and program the median size of the server's flight as the capture has it, and the median of the handshake's time over the measured
round-trip time. The time runs from the client's first packet, the SYN or the first Initial, to its Finished.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import statistics
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/tls/publishedFlights.json"
SHA256 = "7b9250479c01462885b9749c664deb5ce2fd3872eff9712ca0299c2c6334bc3f"
RTT = "150"
STACKS = {"tls_ossl": "tcp", "quic_ngtcp2": "ngtcp2", "quic_ossl": "openssl"}
GROUPS = {"X25519": "x25519", "X25519MLKEM768": "X25519MLKEM768"}
SIGNED = {"ecdsa_p256": "ECDSA P-256", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}


def flights(file: Path) -> dict:
    data = file.read_bytes()
    if (got := hashlib.sha256(data).hexdigest()) != SHA256:
        raise SystemExit(f"{file.name}: SHA-256 {got}, not the pinned {SHA256}")
    cells: dict[tuple[str, str, int], dict[str, list[tuple[float, float]]]] = {}
    versions = {}
    for r in csv.DictReader(io.StringIO(data.decode("utf-8"))):
        if r["rtt_target_ms"] != RTT or r["loss_pct"] != "0" or r["kem"] not in GROUPS or r["mitigation"] != "none":
            continue
        if r["success"] != "1" or r["sig"] not in SIGNED or r["chain_len"] not in ("1", "2"):
            raise SystemExit(f"{r['run_id']}: not a finished handshake of a known kind")
        key = (GROUPS[r["kem"]], SIGNED[r["sig"]], int(r["chain_len"]))
        cells.setdefault(key, {}).setdefault(STACKS[r["stack"]], []).append((float(r["L_SF"]), float(r["t_hs_ms"]) / float(r["rtt_measured_ms"])))
        versions[STACKS[r["stack"]]] = r["impl_version"]
    out = []
    for (group, signed, certificates), by in sorted(cells.items()):
        if any(len(v) != 30 for v in by.values()) or len(by) != 3:
            raise SystemExit(f"{group} {signed} {certificates}: not 30 runs of each of three programs")
        out.append({"group": group, "signed": signed, "certificates": certificates, "bytes": round(statistics.median(b for b, _ in by["tcp"])),
                    "trips": {k: round(statistics.median(t for _, t in v), 2) for k, v in sorted(by.items())}})
    return {"doi": "10.5281/zenodo.24851873", "licence": "CC BY 4.0", "creators": "A. Tabrani, H. Ab Ghani, F. Nugroho, J. Saputro",
            "changes": "Medians of 30 handshakes each, without loss at a round-trip time of 150 ms.", "rtt_ms": int(RTT), "runs": 30, "versions": versions, "cells": out}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", type=Path, required=True)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    text = json.dumps(flights(a.csv), ensure_ascii=False, separators=(",", ":")) + "\n"
    if a.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
