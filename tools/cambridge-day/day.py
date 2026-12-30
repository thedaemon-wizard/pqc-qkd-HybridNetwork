#!/usr/bin/env python3
"""Writes the measured day behind /protocol-lab's "A day of the Cambridge network, measured and replayed" (row 4.4c.50).

    python3 -I tools/cambridge-day/day.py --data DIR [--write]

DIR holds 3b_1.txt to 3b_4.txt of "Data relating to Cambridge Quantum Network", University of Cambridge (2023),
https://doi.org/10.17863/CAM.44524, CC BY 4.0: the numbers behind Fig. 3(b) of Dynes et al., npj Quantum Inf. 5, 101
(2019). They are not in this repository: download them from that record. Their MD5 is checked against the values the
repository's interface gave on 2026-12-30, and every line is parsed as a time and a number or refused; two readings of
"--" are left out. Without --write the JSON is printed.

3b_1 is the number of keys in the store that TREL and CAPE share, about once a second for 24 hours. 3b_2 to 3b_4 are the
bytes sent so far through the one-time-pad tunnels TREL-CAPE, TREL-ENGI and ENGI-CAPE; the last is drawn 100,000 higher
in the paper and in the file. From these the JSON keeps
  store    the points where the store turns; between two of them the readings lie within 1.5 keys of a straight line,
           or the script stops
  refills  [second, "direct" or "ring", bytes]: a rise of the store, which must be of 190 keys or more, the tunnels whose count rose
           with it, and by how many bytes. The first is the filling of the empty store, which used all three tunnels.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/sim/protocolLab/cambridgeDay.json"
FILES = {"store": ("3b_1.txt", "93797c47754d460743c5f08df036b888"), "direct": ("3b_2.txt", "2df92bd7c8dcbd0589b063dbea939811"),
         "trel-engi": ("3b_3.txt", "13627b1f4ce2e720cfbb1c4b23005311"), "engi-cape": ("3b_4.txt", "7541e9fe9c877ce85e3c4b73d9507051")}


def read(directory: Path, name: str, md5: str) -> list[tuple[int, float]]:
    data = (directory / name).read_bytes()
    if (got := hashlib.md5(data).hexdigest()) != md5:  # noqa: S324 -- the repository publishes MD5 only
        raise SystemExit(f"{name}: MD5 {got}, not the pinned {md5}")
    out, start = [], datetime.datetime(2018, 3, 28, 13, 47, 20)
    for n, line in enumerate(data.decode("utf-8").splitlines()[1:], 2):
        when, _, value = line.partition("\t")
        if value.strip() == "--" or not line.strip():
            continue
        try:
            out.append((round((datetime.datetime.strptime(when.strip(), "%Y-%m-%d %H:%M:%S.%f") - start).total_seconds()), float(value)))
        except ValueError:
            raise SystemExit(f"{name} line {n}: not a time and a number") from None
    if any(b[0] < a[0] for a, b in zip(out, out[1:])):
        raise SystemExit(f"{name}: the times go back")
    return out


def rise(series: list[tuple[int, float]], a: int, b: int) -> int:
    """What a count of bytes grew by from second `a` to second `b`."""
    at = [v for t, v in series if a <= t <= b]
    return round(at[-1] - at[0]) if at else 0


def day(directory: Path) -> dict:
    s = {k: read(directory, *v) for k, v in FILES.items()}
    store = s["store"]
    first = next(i for i, (_, v) in enumerate(store) if v)                       # the empty store is filled
    points, refills = [store[0], store[first - 1]], []
    top = i = first
    while i < len(store):
        top = i
        while top + 1 < len(store) and store[top + 1][1] > store[top][1]:         # to the end of this rise
            top += 1
        if points[-1] != store[top]:
            points.append(store[top])
        a, b = points[-2][0], store[top][0]
        if store[top][1] - points[-2][1] < 190:
            raise SystemExit(f"second {b}: the store rose by {store[top][1] - points[-2][1]:.0f} keys only")
        got = {k: rise(s[k], a - 20, b + 30) for k in ("direct", "trel-engi", "engi-cape")}
        way = "all" if not refills else "direct" if got["direct"] else "ring"
        if not (got["direct"] if way != "ring" else got["trel-engi"] and got["engi-cape"]):
            raise SystemExit(f"second {b}: the store rose and no tunnel carried anything")
        refills.append([b, way, got["direct"] if way != "ring" else got["trel-engi"]])
        low = top
        while low + 1 < len(store) and store[low + 1][1] <= store[low][1]:        # to the lowest reading before the next rise
            low += 1
        full = max(j for j in range(top, low + 1) if store[j][1] == store[top][1])
        points += [store[j] for j in (full, low) if points[-1] != store[j]]
        i = low + 1
    worst = 0.0
    k = 0
    for t, v in store:
        while k + 2 < len(points) and points[k + 1][0] <= t:
            k += 1
        (ta, va), (tb, vb) = points[k], points[k + 1]
        worst = max(worst, abs(v - (va + (vb - va) * (t - ta) / (tb - ta))) if ta < t < tb else 0)
    if worst > 1.5:
        raise SystemExit(f"a reading lies {worst:.2f} keys from the line between two turns")
    return {
        "creators": "J. F. Dynes et al.", "title": "Data relating to Cambridge Quantum Network", "publisher": "University of Cambridge", "year": 2023,
        "doi": "10.17863/CAM.44524", "url": "https://doi.org/10.17863/CAM.44524", "licence": "CC BY 4.0",
        "licence_url": "https://creativecommons.org/licenses/by/4.0/",
        "changes": "the readings, one every one or two seconds, are replaced by the turning points of the store and by the time, the way and the bytes of each refill.",
        "article": {"reference": "Dynes et al., npj Quantum Inf. 5, 101 (2019), Fig. 3(b)", "doi": "10.1038/s41534-019-0221-4"},
        "began": "2018-03-28 13:47:20", "seconds": store[-1][0], "readings": len(store), "farthest_from_a_line_keys": round(worst, 2),
        "store": [[t, round(v)] for t, v in points], "refills": refills,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    d = day(args.data)
    text = json.dumps(d, ensure_ascii=False, separators=(",", ":")).replace('"store":', '\n"store":').replace('"refills":', '\n"refills":') + "\n"
    if args.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
