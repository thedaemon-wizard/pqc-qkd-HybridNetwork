#!/usr/bin/env python3
"""Writes the published IPsec set-ups behind the last panel but one of `/?tab=costs` (checklist row 4.3.32).

    python3 -I tools/published-measurements/sessions.py --zip FILE [--write]

FILE is the archive of "pqc-vpn-measurements: WireGuard and IPsec with ML-KEM-768 - measurement data and scripts", version
1.1.0 (2026), https://doi.org/10.5281/zenodo.25503812, data under CC BY 4.0. It is not in this repository: download it from that
record. Its MD5 is checked against the record's. Without --write the JSON is printed.

Of its 3,600 sessions the 1,800 of strongSwan 6.1.0 are read (ipsec_oturum.csv and ipsec+mlkem768_oturum.csv in nine
settings). `setup_ms` runs from `swanctl --initiate` to the first answered ping through the tunnel. On the "kayipli" (lossy)
line the client's side delays every packet by 20 ms and drops 1 %; the way back is untouched. The JSON keeps the
median without the delay, and every set-up on the lossy line in ms, sorted, for each MTU.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import statistics
import sys
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/costs/publishedSessions.json"
MD5 = "82b5c8cd2cfde13a6949e11d78594d5e"
KINDS = {"classical": "ipsec", "hybrid": "ipsec+mlkem768"}


def sessions(archive: Path) -> dict:
    data = archive.read_bytes()
    if (got := hashlib.md5(data).hexdigest()) != MD5:  # noqa: S324 -- the record publishes MD5 only
        raise SystemExit(f"{archive.name}: MD5 {got}, not the pinned {MD5}")
    out: dict = {"doi": "10.5281/zenodo.25503812", "version": "1.1.0", "licence": "CC BY 4.0", "creators": "S. Kırmızı, T. Köroğlu, Y. Cığır, T. Demirdelen",
                 "changes": "The set-up times of the IPsec sessions only: the median without the delay, and those on the lossy line sorted for each MTU.",
                 "strongswan": "6.1.0", "one_way_s": 0.02, "loss": 0.01}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for kind, test in KINDS.items():
            clean: list[float] = []
            lossy: dict[str, list[float]] = {}
            files = [n for n in z.namelist() if n.endswith(f"/{test}_oturum.csv") and "/raw/" in n]
            if len(files) != 9:
                raise SystemExit(f"{test}: {len(files)} settings, not 9")
            for name in files:
                for r in csv.DictReader(io.TextIOWrapper(z.open(name), encoding="utf-8")):
                    ms = float(r["setup_ms"])
                    if r["test"] != test or not 0 < ms < 60_000:
                        raise SystemExit(f"{name}: {r}")
                    if r["condition"] == "normal":
                        clean.append(ms)
                    elif r["condition"] == "kayipli":
                        lossy.setdefault(r["mtu"], []).append(ms)
                    else:
                        raise SystemExit(f"{name}: condition {r['condition']}")
            out[kind] = {"clean_runs": len(clean), "clean_median_ms": round(statistics.median(clean), 2),
                         "lossy_ms": {mtu: sorted(lossy[mtu]) for mtu in sorted(lossy, key=int)}}
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--zip", type=Path, required=True)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    text = json.dumps(sessions(a.zip), ensure_ascii=False, separators=(",", ":")) + "\n"
    if a.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
