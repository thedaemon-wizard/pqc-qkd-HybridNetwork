#!/usr/bin/env python3
"""Writes the measured key rates behind /protocol-lab's "How much key must a store hold on a real link?" (row 4.4c.49).

    python3 -I tools/qkd-field-rate/key_store.py --data DIR [--write]

DIR holds to_plot.csv, described at the end, and data_T12.txt and data_COW.txt of J. Weiss, "Performance Assessment of Fiber-Optic Railway Infrastructure QKD
Testbed by Upper Bounded Deviation Method", Zenodo (2025), https://doi.org/10.5281/zenodo.15873852, CC BY 4.0. They are
not in this repository: download them from that record. Their SHA-256 is checked against the values pinned here (the
files as downloaded on 2026-12-28, whose MD5 sums were the ones Zenodo's interface gave), and every line is parsed as a
time and a number or refused. Without --write the JSON is printed.

A line is a time and the key rate relative to its mean. Neither the files nor the record's description says more, so two
things are this project's reading of the numbers:

1. A rate describes the time since the reading before it. Where an interval is a little longer or shorter than usual, the
   rate at its end is lower or higher in proportion (T12: 0.87 after 170 s and 1.03 after 140 s; COW: 0.67 after 170 s),
   and the rate at its start is not. Taken to hold until the next reading instead, the stores for 95 % of the mean rate
   would be 3.8 (T12) and 18.7 (COW) minutes where they are 3.0 and 20.3, with the gaps counted as kept.
2. An interval over 1.5 times the usual one (the median) is a gap, and what the link did in it is not known. The key is
   counted twice: as if the rate at the gap's end held for all of it ("kept"), and as if it held for one usual interval
   and the rest made no key ("none").

The store: a consumer takes a fixed share of the link's mean rate over the three weeks, and a store that starts full must
never run empty. It must hold the largest fall of (key made - key taken), given in minutes of what the consumer takes.
midday_percent is how far the mean rate from 10 to 16 h by the record's clock lies from the rest of the day's. The record
marks its times as UTC, but the article gives the same 1.26 % and 0.13 % for 10 am to 4 pm of a day that dawns at 7:30, so
its clock is taken to be local time.

The JSON has the key made up to each full hour and up to both ends of the fall that decides each store. The largest
fall over those points is therefore the one over every reading, so the page can compute it again.

to_plot.csv is dist-package.zip's fig-gen/data/qkd/to_plot.csv of G. Foletto et al., the data of arXiv:2611.12279v1, Zenodo
(2026), https://doi.org/10.5281/zenodo.24080253, data CC BY 4.0: 32 days of another link, a reading a second, already a
running mean. A line is the seconds since the first and the key rate per pulse. The same store is worked out from every
reading, a reading again describing the time since the one before; the record's 16 gaps of over a minute, 5.6 hours in all,
count as kept. The JSON has the key made by the end of each day and the stores.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import statistics
import sys
from pathlib import Path

OUT = (Path(__file__).resolve().parents[2]
       / "services" / "webui-frontend" / "src" / "lib" / "sim" / "protocolLab" / "fieldKeyRate.json")
FILES = {
    "t12": ("data_T12.txt", "d8befbb1f489204a870be8e8aeb8aca3203d422d0f86f0a63870c70a84e567b8"),
    "cow": ("data_COW.txt", "88ed99fac6122cc52b6d35c9b91e1d73e2cc1cd9996175c80b7eb824dbfc0dac"),
}
MONTH = ("to_plot.csv", "a93dc9cd5c5bcc7540fac041201542072bd738bc4c6dff84481040c00c11cb74")
LINE = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z\t(\d+(?:\.\d+)?)")
DEMANDS = range(50, 100)   # percent of the mean rate
GAP = 1.5                  # times the usual interval


def read(directory: Path, name: str, sha256: str) -> list[tuple[int, float]]:
    """(Unix time, relative rate) of each line, in the order of time."""
    data = (directory / name).read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise SystemExit(f"{name}: SHA-256 {got}, not the pinned {sha256}")
    readings = []
    for n, line in enumerate(data.decode("ascii").splitlines(), 1):
        m = LINE.fullmatch(line)
        if not m:
            raise SystemExit(f"{name} line {n}: not a time and a number")
        readings.append((int(datetime.datetime.fromisoformat(m[1] + "+00:00").timestamp()), float(m[2])))
    if any(b[0] <= a[0] for a, b in zip(readings, readings[1:])):
        raise SystemExit(f"{name}: the times do not increase")
    return readings


def key_made(readings: list[tuple[int, float]], usual: float, gaps_make_key: bool) -> list[tuple[float, float]]:
    """(seconds since the first reading, key made by then in seconds of the published mean rate), linear in between."""
    start, made = readings[0][0], 0.0
    points = [(0.0, 0.0)]
    for (before, _), (now, rate) in zip(readings, readings[1:]):
        covered = now - before
        if covered > GAP * usual and not gaps_make_key:
            covered = usual
            points.append((now - usual - start, made))
        made += rate * covered
        points.append((now - start, made))
    return points


def store(points: list[tuple[float, float]], share: float) -> tuple[float, float, float]:
    """The store in seconds of the demand, and when the fall that decides it starts and ends."""
    take = share * points[-1][1] / points[-1][0]
    high, high_at, worst = float("-inf"), 0.0, (0.0, 0.0, 0.0)
    for t, made in points:
        level = made - take * t
        if level > high:
            high, high_at = level, t
        if high - level > worst[0]:
            worst = (high - level, high_at, t)
    return worst[0] / take, worst[1], worst[2]


def at(points: list[tuple[float, float]], times: list[float]) -> list[float]:
    """The key made by each of the (increasing) times."""
    out, i = [], 1
    for t in times:
        while points[i][0] < t:
            i += 1
        (t0, k0), (t1, k1) = points[i - 1], points[i]
        out.append(round(k0 + (k1 - k0) * (t - t0) / (t1 - t0), 1))
    return out


def link(directory: Path, name: str, sha256: str) -> dict:
    readings = read(directory, name, sha256)
    intervals = [b[0] - a[0] for a, b in zip(readings, readings[1:])]
    usual = statistics.median(intervals)
    start, length = readings[0][0], readings[-1][0] - readings[0][0]
    curves = {way: key_made(readings, usual, way == "kept") for way in ("kept", "none")}
    stores = {way: [store(points, d / 100) for d in DEMANDS] for way, points in curves.items()}
    times = {0, length, *range(-start % 3600, length, 3600)}
    times |= {t for rows in stores.values() for _, *ends in rows for t in ends}
    times = sorted(times)
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    rates = [rate for _, rate in readings]
    midday, rest = ([rate for t, rate in readings if (10 <= t // 3600 % 24 < 16) is inside] for inside in (True, False))
    return {
        "file": name, "sha256": sha256, "readings": len(readings),
        "first": datetime.datetime.fromtimestamp(start, datetime.UTC).strftime(stamp),
        "last": datetime.datetime.fromtimestamp(readings[-1][0], datetime.UTC).strftime(stamp),
        "relative_sd_percent": round(100 * statistics.pstdev(rates) / statistics.fmean(rates), 2),
        "midday_percent": round(100 * (statistics.fmean(midday) / statistics.fmean(rest) - 1), 2),
        "usual_interval_s": int(usual), "gaps": sum(g > GAP * usual for g in intervals),
        "one_reading_missing": sum(abs(g - 2 * usual) <= 0.1 * usual for g in intervals),
        "t_s": [int(t) for t in times],
        "made_s": {way: at(points, times) for way, points in curves.items()},
        "store_min": {way: [round(s / 60, 2) for s, _, _ in rows] for way, rows in stores.items()},
    }


def month(directory: Path) -> dict:
    data = (directory / MONTH[0]).read_bytes()
    if hashlib.sha256(data).hexdigest() != MONTH[1]:
        raise SystemExit(f"{MONTH[0]} is not the pinned file")
    rows = [tuple(map(float, line.split(","))) for line in data.decode("ascii").splitlines()[1:]]
    made, points = 0.0, [(0.0, 0.0)]
    for (before, _), (now, rate) in zip(rows, rows[1:]):
        made += rate * (now - before)
        points.append((now, made))
    points = [(t, v * rows[-1][0] / made) for t, v in points]   # in seconds of the mean rate
    days = [d * 86400.0 for d in range(1, int(rows[-1][0] // 86400) + 1)] + [rows[-1][0]]
    return {
        "title": "Dataset and analysis workflow for 'Deploying QKD on the fiber links of the National Quantum Communication Infrastructure in Sweden'",
        "creators": ["Giulio Foletto", "Mira Abu Yahia", "Shreya Gouravaram Navalur", "Carlos Brotons Montoro", "Hilma Karlsson",
                     "Dena Karunianto Wibowo", "Pascal Lefebvre", "Katia Gallo"], "publisher": "Zenodo", "year": 2026,
        "doi": "10.5281/zenodo.24080253", "url": "https://doi.org/10.5281/zenodo.24080253", "article": "arXiv:2611.12279v1",
        "licence": "CC BY 4.0", "file": MONTH[0], "sha256": MONTH[1], "readings": len(rows),
        "t_s": [0, *(round(d) for d in days)],
        "made_s": [0, *at(points, days)],
        "store_min": [round(store(points, d / 100)[0] / 60, 2) for d in DEMANDS],
    }


def build(directory: Path) -> dict:
    return {
        "comment": ("Written by tools/qkd-field-rate/key_store.py from two files published under CC BY 4.0, as downloaded on "
                    "2026-12-28. t_s: seconds since the first reading. made_s: the key made by then, in seconds of the "
                    "published mean rate, if the link kept its rate through the gaps of the record and if it made none in them. "
                    "store_min: the store for each of demands_percent of the mean rate, in minutes of the demand."),
        "title": "Performance Assessment of Fiber-Optic Railway Infrastructure QKD Testbed by Upper Bounded Deviation Method",
        "creators": ["Jiri Weiss"], "publisher": "Zenodo", "year": 2025,
        "doi": "10.5281/zenodo.15873852", "url": "https://doi.org/10.5281/zenodo.15873852",
        "licence": "CC BY 4.0", "licence_url": "https://creativecommons.org/licenses/by/4.0/",
        "article": {
            "authors": "J. Weiss, M. Lucki, A. Gábris, K. Helisová, L. Boháč and J. Bouda",
            "title": "Performance assessment of fiber-optic railway infrastructure QKD testbed by upper bounded deviation method",
            "reference": "Quantum Inf. Process. 25, 187 (2026)", "doi": "10.1007/s11128-026-05215-z",
            # Its Table 1 and sections 4.1: the one fibre both systems were on, and what it says of the two key rates.
            "fibre_km": 45.696, "loss_db_1550nm": 9.23,
            "relative_sd_percent": {"t12": [5.26, 1.06], "cow": [10.11, 2.09]}, "midday_percent": {"t12": -1.26, "cow": -0.13},
        },
        "changes": ("The single readings are left out. In their place are sums of rate times time, up to each full hour and "
                    "up to the two ends of the stretch that decides each store, and the stores computed from every reading."),
        "demands_percent": list(DEMANDS),
        "links": {key: link(directory, *file) for key, file in FILES.items()},
        "month": month(directory),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", required=True, type=Path, help="a directory holding the three files")
    ap.add_argument("--write", action="store_true", help="rewrite the JSON the page reads")
    args = ap.parse_args()
    text = json.dumps(build(args.data), indent=1, ensure_ascii=False) + "\n"
    # A list of numbers on one line, not a line a number.
    text = re.sub(r"\[[\s\d.,]+\]", lambda m: re.sub(r"\s+", "", m[0]), text)
    if args.write:
        OUT.write_text(text, encoding="utf-8")
        print(f"wrote {OUT}")
    else:
        sys.stdout.write(text)
