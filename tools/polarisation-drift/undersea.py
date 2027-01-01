#!/usr/bin/env python3
"""Writes the measured turning behind /bb84's "On undersea lines the same setting lasts from an hour to a day" (checklist row 4.4d.18).

    .venv/bin/python -I tools/polarisation-drift/undersea.py --data DIR [--write]

DIR holds the five published files, of 3.2 to 3.9 GB each, which are not in this repository; their MD5 is pinned below. Each is of a line under the Mediterranean, named
here after its two ends, and was read at the second: Athens to Chania on Crete, Marseille to Genoa, Golfo Aranci on Sardinia to Rome, Haifa to Catania and Tel Aviv to Catania.
A. Mecozzi, "Data to reproduce the figures in the Optica paper ...", Zenodo (2026), https://doi.org/10.5281/zenodo.21397470, CC BY 4.0, version 2.

The transponders of these working submarine cables carry live traffic, and to read it they work out how the line turns the polarisation: the cable, its amplifiers,
its parts on land and the two ends together. The files have a reading every half second, of which an eighth to three tenths repeat the one before. They hold the turn as a vector: its direction is the axis on the
Poincare sphere, its length the angle (Jones.m in the same record). The record's text says that they hold Jones matrices; the files read on 2027-01-01 held this vector.

In places the files go on with the last turn, unchanged, and do not say so: for minutes or hours, for 60 days from 13 November 2025 on the line to Chania, where
the article's spectra end, for 43 days from 27 August on the one to Genoa, whose cable was cut by the article's account, for 40 from 1 November on the one from Tel Aviv and for 32 from 3 April 2026 on the one from Haifa. Readings
that repeat one turn for more than a minute are left out here as not measured; any limit from ten seconds to an hour gives nearly the same.

A receiver that took the whole turn back at one moment and then left its setting alone would, when a further turn by the angle A has come, read (1 - cos A)/3
of the bits wrong, on average over every polarisation that could be sent. That is kept by the age of the setting, over the whole record, each turn being the
mean of a minute; the error of single readings, each other than the one before it, is kept apart, as it has the noise of the receiver in it. For the replay the file has what has come since
the start, every ten minutes of two days: of all starts at midnight (UTC) the one whose error after 24 hours is the median. The errors after 12 and 24 hours are
also kept by the month of the setting, those around ten days later by the hour, and how often the line jumped: a minute after which more than JUMP per cent would
be read wrong, how many of these on a weekday (UTC), and the error after an hour without the hours that have one. Without --write it is printed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import scipy.io

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/sim/polarisationSea.json"
FILES = {
    "athens-chania": ("2025-04-29T000000Z-2026-07-01T000000Z_CHA_ATH.mat", "8edf340643d924956a197b0103279d94"),
    "marseille-genoa": ("2025-03-01T000000Z-2026-07-01T000000Z_GEN_MAR.mat", "05e292f9cc79b9cecb08c83a33ec1127"),
    "golfo-aranci-rome": ("2025-05-27T000000Z-2026-07-01T000000Z_ROM_GAR.mat", "ab801837d8e49b7aea513e8eaeae74b0"),
    "haifa-catania": ("2025-04-20T000000Z-2026-07-01T000000Z_CAT_HAI.mat", "973bae7a3eb414c3f4c199ef3ea3d01e"),
    "tel-aviv-catania": ("2025-03-03T000000Z-2026-07-01T000000Z_CAT_TAV.mat", "16dd5f2229110296b322d579409f5ccc"),
}
MINUTE, HOUR, DAY = 1, 60, 1440   # in minutes, as the turns are kept
AGES = [1, 2, 5, 10, 20, 30, 60, 120, 240, 360, 480, 720, 1080, 1440, 2160, 2880, 4320, 10080, 43200]
TEN_DAYS = range(228, 253)           # hours
SINGLE = [0.5, 1, 10, 60, 300]    # seconds
HELD = 60                         # seconds
JUMP = 5                          # per cent


def measured(phi: np.ndarray, t: np.ndarray) -> np.ndarray:
    """Which readings are not of a stretch of more than HELD seconds in which the turn does not change at all."""
    edge = np.flatnonzero(np.diff(np.concatenate([[0], (np.diff(phi, axis=0) == 0).all(axis=1).astype(np.int8), [0]])))
    keep = np.ones(len(t), bool)
    for a, b in zip(edge[::2], edge[1::2], strict=True):
        if t[b] - t[a] > HELD:
            keep[a : b + 1] = False
    return keep


def quaternions(phi: np.ndarray) -> np.ndarray:
    """The turn about phi by |phi|, as cos(half), sin(half) times the axis."""
    size = np.linalg.norm(phi, axis=1)
    scale = np.where(size > 0, np.sin(size / 2) / np.where(size > 0, size, 1), 0.5)
    return np.column_stack([np.cos(size / 2), phi * scale[:, None]])


def since(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """What the light goes through when b has come and the receiver still takes a back: the inverse of a after b, as quaternions."""
    w, x, y, z = a.T
    p, q, r, s = b.T
    return np.column_stack([w * p + x * q + y * r + z * s, w * q - x * p - y * s + z * r, w * r - y * p - z * q + x * s, w * s - z * p - x * r + y * q])


def wrong(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Per cent read wrong by a receiver set at a, when b has come, on average over every polarisation that could be sent: (1 - cos(angle)) / 3."""
    return 200 / 3 * (1 - np.minimum(1, np.einsum("ij,ij->i", a, b) ** 2))


def minutes(q: np.ndarray, t: np.ndarray) -> tuple[np.ndarray, float]:
    """The mean turn of every minute, nan where half of its readings or more are missing. A quaternion and its negative are the same turn: each is given the sign
    of the minute's first."""
    start = np.ceil(t[0] / 60) * 60
    k = np.floor((t - start) / 60).astype(np.int64)
    q, k = q[k >= 0], k[k >= 0]
    here, first, count = np.unique(k, return_index=True, return_counts=True)
    sign = np.where(np.einsum("ij,ij->i", q, np.repeat(q[first], count, axis=0)) < 0, -1.0, 1.0)
    mean = np.add.reduceat(q * sign[:, None], first, axis=0)
    out = np.full((k[-1] + 1, 4), np.nan)
    full = count > 60
    out[here[full]] = (mean / np.linalg.norm(mean, axis=1)[:, None])[full]
    return out, float(start)


def line(path: Path, md5: str) -> dict:
    with path.open("rb") as f:
        if (got := hashlib.file_digest(f, "md5").hexdigest()) != md5:
            raise SystemExit(f"{path.name}: MD5 {got}, not the pinned {md5}")
    d = scipy.io.loadmat(path, variable_names=["phi", "time"])
    t, phi = d["time"].ravel(), d["phi"]
    days, step, keep = float(t[-1] - t[0]) / 86400, float(np.median(np.diff(t))), measured(phi, t)
    fresh = np.concatenate([[True], (np.diff(phi, axis=0) != 0).any(axis=1)])[keep]
    t, q = t[keep], quaternions(phi[keep])
    single = []
    for v in SINGLE:
        n = round(v / step)
        near = (np.abs(t[n::7] - t[:-n:7] - v) < step) & fresh[n::7] & fresh[:-n:7]   # not across a gap, and two readings of their own
        single.append([v, round(float(wrong(q[:-n:7], q[n::7])[near].mean()), 3)])
    m, start = minutes(q, t)
    error = []
    for a in (x for x in AGES if x < len(m)):
        e = wrong(m[:-a], m[a:])
        e = e[~np.isnan(e)]
        error.append([a, *(round(float(v), 3) for v in (e.mean(), np.median(e), np.quantile(e, 0.9)))])
    month = np.array([dt.datetime.fromtimestamp(start + 60 * i, dt.UTC).month for i in range(0, len(m), DAY)]).repeat(DAY)[: len(m)]
    by_month = []
    for k in range(1, 13):
        after = [wrong(m[:-a], m[a:])[month[:-a] == k] for a in (DAY // 2, DAY)]
        by_month.append([round(float(np.nanmean(e)), 1) for e in after] if min(np.isfinite(e).sum() for e in after) > 5 * DAY else None)
    jump = wrong(m[:-1], m[1:]) > JUMP
    passed = np.concatenate([[0], np.cumsum(jump)])
    hour = wrong(m[:-HOUR], m[HOUR:])[passed[HOUR:] == passed[:-HOUR]]
    weekday = [dt.datetime.fromtimestamp(start + 60 * i, dt.UTC).weekday() < 5 for i in np.flatnonzero(jump)]
    lost = np.isnan(m[:, 0])
    starts = np.array([i for i in range(int((-start % 86400) // 60), len(m) - 2 * DAY, DAY) if not lost[i : i + 2 * DAY + 1].any()])
    after = wrong(m[starts], m[starts + DAY])
    i = int(starts[np.argsort(after)[len(after) // 2]])
    q0 = m[i:i + 1]
    return {
        "began": dt.datetime.fromtimestamp(t[0], dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "days": round(days, 1), "readings": len(t), "seconds_between": round(step, 3), "days_without_readings": round(float(lost.sum()) / DAY, 1),
        "longest_without_days": round(float(np.diff(t).max()) / 86400, 1),
        "single": single, "error": error, "by_hour": [round(float(np.nanmean(wrong(m[: -h * HOUR], m[h * HOUR :]))), 2) for h in range(1, 73)], "by_month": by_month,
        "ten_days_on": [round(float(np.nanmean(wrong(m[: -h * HOUR], m[h * HOUR :]))), 2) for h in TEN_DAYS if h * HOUR < len(m)],
        "jumps": {"number": len(weekday), "on_weekdays": sum(weekday), "hour_without": round(float(np.nanmean(hour)), 2)},
        "replay": {"began": dt.datetime.fromtimestamp(start + 60 * i, dt.UTC).strftime("%Y-%m-%dT%H:%MZ"), "turns": [[round(float(v), 4) for v in since(q0, m[j:j + 1])[0]] for j in range(i, i + 2 * DAY + 1, 10)]},
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    data = {
        "creator": "Antonio Mecozzi", "title": "Data to reproduce the figures in the Optica paper \"Earth-Scale Precursors of the Kamchatka Earthquake Revealed via Polarization Monitoring in Undersea Mediterranean Optical Fiber Links\"",
        "publisher": "Zenodo", "year": 2026, "doi": "10.5281/zenodo.21397470", "licence": "CC BY 4.0", "licence_url": "https://creativecommons.org/licenses/by/4.0/",
        "changes": "the turns were averaged over each minute; from these the file has the calculated error of a setting by its age, and the turn every ten minutes of two days.",
        "ages_minutes": AGES, "lines": {k: line(a.data / name, md5) for k, (name, md5) in FILES.items() if (a.data / name).exists() or a.write},
    }
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"
    if a.write:
        OUT.write_text(text, encoding="utf-8")
    sys.stdout.write(text if not a.write else f"{OUT}: {len(text)} bytes\n")


if __name__ == "__main__":
    main()
