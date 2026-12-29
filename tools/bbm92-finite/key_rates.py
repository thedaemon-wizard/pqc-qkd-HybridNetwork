#!/usr/bin/env python3
"""Reads the BBM92 key rates that another group's program found, for finiteProtocolRates.test.ts.

    python3 tools/bbm92-finite/key_rates.py --repo DIR [--write]

DIR is a checkout of https://github.com/JSS-root/BBM92_Finite_Key at the commit below (MIT licence, J. S. Sidhu). It is a
Mathematica program for the key length of Lim, Xu, Pan and Ekert, arXiv:2009.04882. Nothing is run here: the notebook
keeps the output of its author's own run, a plot of the best rate against the block length, and this reads the points out
of it. Mathematica stores them as compressed binary: a header, then the block lengths and the logarithms of the rates.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import struct
import sys
import zlib
from pathlib import Path

OUT = Path(__file__).with_name("key_rates.json")
COMMIT = "3a41ce8335dd79070b12bd3a1022d2b5da723f2b"
NOTEBOOK = "Solvers/BBM92_Opt.nb"
SHA256 = "5d8768d8ff11abd9e371484560c3d2f91f0d20517087aa39ffb2305ac8850f54"
# As the notebook sets them: the error rate, the leakage over its least, and eps = 10^-s with eps_cor = 10^-(s + 2).
SETTINGS = {"qber": 0.0455, "f": 1.19, "eps": 1e-6}
HEADER = 17


def points(notebook: str) -> list[dict]:
    packed = re.search(r'CompressedData\["\s*1:([A-Za-z0-9+/=\s]+)"\]', notebook).group(1)
    raw = zlib.decompress(base64.b64decode(re.sub(r"\s", "", packed)))
    if not raw.startswith(b"!boRe") or (len(raw) - HEADER) % 16:
        raise SystemExit("the plot's points are not stored as expected")
    pairs = struct.iter_unpack("<dd", raw[HEADER:])
    return [{"m": round(m), "rate": math.exp(log_rate)} for m, log_rate in pairs]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", type=Path, required=True, help="a checkout at the commit named in this file")
    ap.add_argument("--write", action="store_true", help=f"rewrite {OUT.name}")
    args = ap.parse_args()
    data = (args.repo / NOTEBOOK).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit(f"{NOTEBOOK} is not the file of commit {COMMIT}")
    rows = points(data.decode("utf-8"))
    text = json.dumps({"comment": f"Read by tools/bbm92-finite/key_rates.py from {NOTEBOOK} of JSS-root/BBM92_Finite_Key {COMMIT} (MIT).",
                       **SETTINGS, "rows": rows}, indent=1) + "\n"
    if args.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
