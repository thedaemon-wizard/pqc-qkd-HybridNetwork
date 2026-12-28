#!/usr/bin/env python3
"""Writes the finite-key lengths of SatQuMA, a second implementation of Lim et al., for tests/test_finite_key_against_satquma.py.

    .venv/bin/python tools/satquma/key_lengths.py --satquma DIR [--write]

DIR is a checkout of https://github.com/cnqo-qcomms/SatQuMA at the commit below (MIT licence, University of Strathclyde;
D. McArthur, J. S. Sidhu and others). Nothing of it is in this repository. Its `key_length` works out the counts of a
satellite pass and then Eqs. (1) to (5) of arXiv:1311.7129. Here it is given the counts instead: the three functions that
make them (`nxz`, `mXZ`, `mxz`) are replaced for the call, and everything after them runs as published, with its Hoeffding
bound and its "block" error correction. The counts are stored beside the results, so the test compares equal inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).with_name("key_lengths.json")
COMMIT = "feea3de05247772364f2469103c78e4434fea8cd"
# SHA-256 of the three files that are run, first the digest and then the file
FILES = (
    ("eb2a9461909e3ef152a6e9410a5a3fb255bf1b229720116f15670dcc1bf12dd1", "key/protocols/key_efficient_BB84.py"),
    ("d2759b98f0f7a82fb6c26afd8458f3852d060f4c0cd7e01b65f47160ef1e560e", "key/protocols/func_efficient_BB84.py"),
    ("7bee00ea18a3ec8bcc232600d4d5f7de68a9ed8ca8784217fc9f115afda8d4f6", "key/maths.py"),
)
NAMES = ("ell", "qber_X", "phi_X", "n_X", "n_Z", "m_X", "leak_EC", "s_X0", "s_X1", "v_Z1", "s_Z1")
F_EC, EPS_SEC, EPS_COR = 1.16, 1e-10, 1e-15

# length in km, pulses sent, basis choice, three intensities, their probabilities
SHIPPED = ((0.5, 0.1, 0.0), (0.70, 0.15, 0.15))
CASES = ([(km, 1e9, 0.5, *SHIPPED) for km in (0, 10, 25, 50, 75, 90)]
         + [(km, 1e10, 0.5, *SHIPPED) for km in (50, 100, 140)] + [(20, 1e8, 0.5, *SHIPPED), (50, 1e12, 0.5, *SHIPPED)]
         + [(km, 1e10, 0.9, (0.6, 0.2, 2e-4), (0.5, 0.3, 0.2)) for km in (10, 60, 120)])


def satquma_length(module, counts: dict, qx, mus, ps) -> dict:
    """SatQuMA's own `key_length` from the counts on: X first, then Z, as it asks for them."""
    column = {k: np.array(v, dtype=float).reshape(3, 1) for k, v in counts.items()}
    clicks, errors = iter((column["nX_k"], column["nZ_k"])), iter((column["mX_k"], column["mZ_k"]))
    module.nxz = lambda *_: next(clicks)
    module.mXZ = lambda *_: np.sum(next(errors), axis=0)
    module.mxz = lambda *_: column["mZ_k"]
    args = {"mu3": mus[2], "ls": 0.0, "dt": 0, "time0pos": 0, "Pec": 1e-7, "QBERI": 0.0, "Pap": 0.0, "FSeff": np.array([1.0]),
            "Npulse": 1.0, "boundFunc": "Hoeffding", "eps_c": EPS_COR, "eps_s": EPS_SEC, "num_zero": 1e-10,
            "errcorrFunc": "block", "fEC": F_EC, "NoPass": 1}
    return dict(zip(NAMES, map(float, module.key_length((qx, ps[0], ps[1], mus[0], mus[1]), args)), strict=False))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--satquma", type=Path, required=True, help="a checkout of SatQuMA at the commit named in this file")
    ap.add_argument("--write", action="store_true", help=f"rewrite {OUT.name}")
    args = ap.parse_args()
    for digest, name in FILES:
        if hashlib.sha256((args.satquma / name).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"{name} is not the file of commit {COMMIT}")
    sys.path[:0] = [str(args.satquma), str(ROOT / "services" / "bb84-kme")]
    module = importlib.import_module("key.protocols.key_efficient_BB84")
    skr = importlib.import_module("app.backends._skr")
    rows = []
    for km, pulses, qx, mus, ps in CASES:
        channel = skr.lim_counts_from_channel(N=pulses, qx=qx, mus=mus, ps=ps, Y0=1e-7, e_d=0.015,
                                              eta_total=skr.total_transmittance(0.2, 0.2, km))
        counts = {k: channel[k] for k in ("nX_k", "nZ_k", "mX_k", "mZ_k")}
        rows.append({"km": km, "pulses": pulses, "qx": qx, "mus": mus, "ps": ps, "counts": counts,
                     "satquma": satquma_length(module, counts, qx, mus, ps)})
    text = json.dumps({"comment": f"Written by tools/satquma/key_lengths.py with SatQuMA {COMMIT} (MIT).", "f_EC": F_EC,
                       "eps_sec": EPS_SEC, "eps_cor": EPS_COR, "rows": rows}, indent=1) + "\n"
    if args.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
