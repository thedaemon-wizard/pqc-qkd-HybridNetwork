#!/usr/bin/env python3
"""Writes the measured drift behind /bb84's "The same sphere, measured in laid fibre" and "How often must Bob correct?" (checklist rows 4.4d.15 and 4.4d.16).

    .venv/bin/python -I tools/polarisation-drift/drift.py --data DIR [--write]

DIR holds three published files, which are not in this repository; their MD5 is pinned below:
  20.02.2025_to_26.02.2025_sund_to_ef-FZE-IOF_port-2.csv   T. Hühn, Sundhausen-Erfurt, 70 km, https://doi.org/10.5281/zenodo.17078970, CC BY 4.0
  29.11.2024_10d.csv                                       T. Hühn, Sundhausen-Nordhausen, 71 km, https://doi.org/10.5281/zenodo.15183223, CC BY 4.0
  10minutenwerte_extrema_wind_01270_20200101_20251231_hist.zip   the strongest gust in every ten minutes at Erfurt-Weimar, Deutscher Wetterdienst,
                                                           https://opendata.dwd.de/climate_environment/CDC/observations_germany/climate/10_minutes/extreme_wind/historical/, CC BY 4.0

Each of the two is what a polarimeter read at the far end of the fibre, several times a second: the three normalised Stokes parameters of the light, two
digits each, and its power. Readings with less than half the usual power are left out: twice, for 219 s and for 85 s, no light came through the second fibre,
and the parameters read then are noise. The readings of a second are averaged to a point on the sphere; the seconds without one are left out of every mean.

A receiver that set its polarisers by the light at one moment and left them there would read the state that arrives t seconds later wrong with
(1 - s(0).s(t))/2. The JSON keeps that error for thirteen ages of the setting: over the whole record, by the gusts and by the hour of the day. It keeps the
points of two whole hours, one every ten seconds, and for two ages the error at each single reading, which the averaging leaves out.

For a receiver that sets its polarisers anew every T seconds, by the mean of the second before, and reads every single reading until the next time, it keeps the
mean error and how it is spread over the ten-minute stretches of the record, for some twenty choices of the first moment: sorted and cut into forty equal
parts, the mean of each. And for three such T it keeps the mean error when Bob sets his polarisers by the mean of a longer or shorter stretch before (row 4.4d.17).

For what the light does within seconds, ten minutes at a time, less their mean and slope, are taken apart by frequency (Hann window). Each reading counts at its own time:
brought to even steps by straight lines, the first record would lose 18 % of its motion at 1 Hz and the second 6 % at 2 Hz. The JSON keeps the median spectrum of the ten-minute stretches by their strongest gust, as degrees on the sphere per square root of a hertz, the
frequencies at which it has a peak whatever the wind, and one minute of the stretch with the strongest gust (row 4.4d.17). Without --write it is printed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import functools
import hashlib
import json
import sys
import zipfile
from pathlib import Path

import numpy as np

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/sim/polarisationDrift.json"
LINES = {
    "sundhausen-erfurt": ("20.02.2025_to_26.02.2025_sund_to_ef-FZE-IOF_port-2.csv", "8c0ffdb68314953443dc098ca314e726", "10.5281/zenodo.17078970", 2025,
                          "Polarisation Drift Measurement on Darfiber Link Q-net-Q Testbed 4 Sundhausen-Erfurt 70km"),
    "sundhausen-nordhausen": ("29.11.2024_10d.csv", "3bac2ea35253b3f1480c394117e1cbee", "10.5281/zenodo.15183223", 2025,
                              "Polarisation Drift Measurement on Darfiber Link Q-net-Q Testbed 4 Sundhausen-Nordhausen 71km"),
}
WIND = ("10minutenwerte_extrema_wind_01270_20200101_20251231_hist.zip", "947f6faad6992c6e7a01945c0336c0c4")
AGES = (1, 2, 5, 10, 20, 30, 60, 120, 300, 600, 1200, 1800, 3600)
EVERY = (1, 2, 5, 10, 20, 30, 60, 120, 180, 240, 300, 600)
STRETCH = 600
LOOK, LOOK_EVERY = (1, 2, 3, 5, 10, 20, 30, 60, 120), (1, 10, 60)
#: About the readings a second of each record, whose half bounds the spectrum; and the points a second of the minute that is kept.
RATE = {"sundhausen-erfurt": (4, 4), "sundhausen-nordhausen": (16, 8)}
GUSTS = ((0, 3), (3, 6), (6, 9), (9, 99))
HOURS = {"day": range(9, 16), "night": (*range(20, 24), *range(6))}  # by the instrument's clock; the hours between are in neither
# The instrument's clock less UTC, taken as German winter time. In steps of ten minutes, the gusts and the first record agree best at 70 to 80 minutes; the
# second record does not tell.
CLOCK = dt.timedelta(hours=1)


def pinned(path: Path, md5: str) -> Path:
    h = hashlib.md5()  # noqa: S324 -- Zenodo publishes MD5
    with path.open("rb") as f:
        while block := f.read(1 << 22):
            h.update(block)
    if h.hexdigest() != md5:
        raise SystemExit(f"{path.name}: MD5 {h.hexdigest()}, not the pinned {md5}")
    return path


@functools.lru_cache(maxsize=1)
def readings(path: Path) -> tuple[dt.datetime, np.ndarray, np.ndarray, int]:
    """The first reading's time by the instrument's clock; the seconds since and the Stokes parameters of every reading with light; and how many had none."""
    when, rows = [], []
    with path.open(encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            c = line.split(";", 6)
            if line.startswith("20"):
                when.append(dt.datetime.strptime(c[0].strip(), "%Y-%m-%d %H:%M:%S.%f"))
                rows.append((float(c[2]), float(c[3]), float(c[4]), float(c[5].replace("*", "."))))  # "0*1941": the instrument marks an overflow
    start = when[0]
    t = np.array([(w - start).total_seconds() for w in when])
    s, power = np.array(rows)[:, :3], np.array(rows)[:, 3]
    if (np.diff(t) < 0).any() or np.diff(t).max() > 9 or abs(np.linalg.norm(s, axis=1) - 1).max() > 0.02:
        raise SystemExit(f"{path.name}: the times go back or have a gap, or a reading is not on the sphere")
    lit = power > np.median(power) / 2
    return start, t[lit], s[lit], int((~lit).sum())


def seconds(path: Path) -> tuple[dt.datetime, np.ndarray, np.ndarray, dict]:
    """The first reading's time; for every second since, the mean point on the sphere and the mean of its readings, which lies inside the sphere where they
    shake (nan where there is none); and counts."""
    start, t, s, dark = readings(path)
    k = t.astype(int)
    n = np.bincount(k, minlength=int(t[-1]) + 1)
    mean = np.stack([np.bincount(k, weights=s[:, i]) for i in range(3)], axis=1)
    mean[n == 0] = np.nan
    mean /= np.linalg.norm(mean, axis=1, keepdims=True)
    # Set by the mean of a second, as below, but read by each single reading `age` seconds later: what shakes within a second counts here.
    unit = s / np.linalg.norm(s, axis=1, keepdims=True)  # two digits each: up to a hundredth off the sphere
    single = {age: round(100 * float(np.nanmean((1 - np.clip((unit[k >= age] * mean[k[k >= age] - age]).sum(axis=1), -1, 1)) / 2)), 2) for age in (1, 10)}
    felt = np.stack([np.bincount(k, weights=unit[:, i]) for i in range(3)], axis=1) / np.where(n == 0, np.nan, n)[:, None]
    return start, mean, felt, {
        "seconds": len(mean), "readings": len(t) + dark, "readings_without_light": dark, "seconds_without_a_reading": int((n == 0).sum()), "single": single}


def gusts(path: Path) -> dict[dt.datetime, float]:
    """The strongest gust (m/s) by the start of its ten minutes, UTC. The service stamps it with their end ("during the previous 10 minutes")."""
    out = {}
    with zipfile.ZipFile(path) as z, z.open(next(n for n in z.namelist() if n.startswith("produkt"))) as f:
        for line in f:
            c = line.decode().split(";")
            if c[1][:4] in ("2024", "2025") and float(c[3]) >= 0:
                out[dt.datetime.strptime(c[1], "%Y%m%d%H%M") - dt.timedelta(minutes=10)] = float(c[3])
    return out


def wrong(points: np.ndarray, age: int) -> np.ndarray:
    return (1 - np.clip((points[age:] * points[:-age]).sum(axis=1), -1, 1)) / 2


def tracked(points: np.ndarray, felt: np.ndarray) -> dict:
    """The error (per cent) of a receiver that corrects every T seconds, by the ten minutes. `felt`: the mean of a second's readings, not brought back to the sphere."""
    second, last, by = np.arange(len(points)), len(points) // STRETCH, []
    for every in EVERY:
        ten = []
        for first in range(0, every, max(1, every // 20)):
            by_then = second - (second - first) % every - 1  # the second before the last correction
            e = np.where(by_then < 0, np.nan, (1 - (felt * points[by_then]).sum(axis=1)) / 2)
            ten += [float(np.nanmean(x)) for x in e[STRETCH:last * STRETCH].reshape(-1, STRETCH) if not np.isnan(x).all()]
        ten.sort()
        by.append([every, round(100 * float(np.mean(ten)), 3), [round(100 * float(part.mean()), 3) for part in np.array_split(ten, 40)]])
    return {"by": by}


def looked(points: np.ndarray, felt: np.ndarray) -> dict:
    """The mean error (per cent) of a receiver that corrects every T seconds by the mean light of the last so many seconds."""
    second, until = np.arange(len(points)), np.vstack([np.zeros(3), np.cumsum(np.nan_to_num(points), axis=0)])
    by = []
    for every in LOOK_EVERY:
        row = []
        for look in LOOK:
            errors = []
            for first in range(0, every, max(1, every // 10)):
                last = second - (second - first) % every  # the moment of the last correction
                sum_ = until[last] - until[np.maximum(last - look, 0)]
                with np.errstate(invalid="ignore"):
                    errors.append(np.nanmean(((1 - (felt * sum_ / np.linalg.norm(sum_, axis=1, keepdims=True)).sum(axis=1)) / 2)[STRETCH:]))
            row.append(round(100 * float(np.mean(errors)), 3))
        by.append([every, row])
    # With a correction every second: by where the light would be if it went on as in the last second.
    ahead = 2 * points[1:-1] - points[:-2]
    ahead /= np.linalg.norm(ahead, axis=1, keepdims=True)
    return {"look": list(LOOK), "by": by, "ahead": round(100 * float(np.nanmean(((1 - (felt[2:] * ahead).sum(axis=1)) / 2)[STRETCH - 2:])), 3)}


def sway(t: np.ndarray, s: np.ndarray, windows: list, rate: int, keep: int) -> dict:
    """The spectrum of the light's point on the sphere by the gusts, its peaks, and a minute of the strongest."""
    # The clock has hundredths of a second: with each reading in its slot of them, a fast Fourier transform is the sum over the readings at their own times.
    all_slots, hz = np.arange(100 * STRETCH) / 100, np.arange(STRETCH * rate // 2 + 1) / STRETCH
    power: dict = {g: [] for g in GUSTS}
    minute = None
    for _, at, gust in windows:
        a, b = np.searchsorted(t, (at, at + STRETCH - 0.005))
        if b - a < 0.6 * rate * STRETCH or np.diff(t[a:b]).max() > 2:
            continue
        x, y = t[a:b] - at, s[a:b]
        if minute is None or gust > minute[0]:
            unit = np.stack([np.interp(np.arange(60 * keep + 1) / keep, x, y[:, i]) for i in range(3)], axis=1)
            minute = (gust, at, [[round(float(v), 3) for v in row] for row in unit / np.linalg.norm(unit, axis=1, keepdims=True)])
        every, window = np.gradient(x), 0.5 - 0.5 * np.cos(2 * np.pi * x / STRETCH)
        y = y - np.polynomial.polynomial.polyval(x, np.polynomial.polynomial.polyfit(x, y, 1)).T
        # The times between two readings differ, and the slow part, many times as strong, would leak into the fast one: lines through the means of each second carry it,
        # and only what is left is summed over the readings.
        k = x.astype(int)
        count = np.bincount(k)
        mean = [np.bincount(k, weights=v)[count > 0] / count[count > 0] for v in (x, *y.T)]
        slow = np.stack([np.interp(all_slots, mean[0], v) for v in mean[1:]], axis=1)
        slot = slow * ((0.5 - 0.5 * np.cos(2 * np.pi * all_slots / STRETCH)) / 100)[:, None]
        at_reading = np.round(100 * x).astype(int)
        np.add.at(slot, at_reading, (y - slow[at_reading]) * (window * every)[:, None])
        power[next(g for g in GUSTS if g[0] <= gust < g[1])].append(2 * (np.abs(np.fft.rfft(slot, axis=0)[:len(hz)])**2).sum(axis=1) / (window**2 * every).sum())
    middle = {g: np.median(np.array(v), axis=0) for g, v in power.items() if v}
    edges = np.geomspace(0.01, 0.4 * rate, round(60 * np.log10(40 * rate)) + 1)
    of = np.digitize(hz, edges)
    bins = [k for k in range(1, len(edges)) if (of == k).any()]
    at, curves = [hz[of == k].mean() for k in bins], np.array([[np.degrees(np.sqrt(m[of == k].mean())) for k in bins] for m in middle.values()])
    # A peak, with each curve evened out over three steps: in the mean of the curves the highest within six steps (a quarter of its frequency) to both sides, and in every
    # one of them a fifth higher than between what stands ten steps away. Noise alone gave none in 180 trials. It is then found again in the steps of the spectrum itself.
    even = [np.exp(np.convolve(np.log(c), np.ones(3) / 3, "same")) for c in curves]
    mean, fine, peaks = np.log(even).mean(axis=0), np.convolve(np.log(np.array(list(middle.values()))).mean(axis=0), np.ones(9) / 9, "same"), []
    for i in range(11, len(at) - 11):
        if mean[i] == mean[i - 6:i + 7].max() and all(c[i] > 1.2 * np.sqrt(c[i - 10] * c[i + 10]) for c in even):
            close = np.flatnonzero(abs(hz / at[i] - 1) < 0.05)
            peaks.append(round(float(hz[close[fine[close].argmax()]]), 3))
    return {
        "hz": [float(f"{f:.3g}") for f in at], "peaks": peaks,
        "by": [{"from": g[0], "to": g[1], "stretches": len(power[g]), "deg_per_root_hz": [float(f"{v:.3g}") for v in c]} for g, c in zip(middle, curves, strict=True)],
        "minute": {"gust": minute[0], "at": minute[1], "points_per_second": keep, "points": minute[2]},
    }


def tens(start: dt.datetime, length: int, wind: dict[dt.datetime, float]) -> list[tuple[dt.datetime, int, float]]:
    """The ten-minute windows of the weather service: the time by the instrument's clock, the second of the record at which each begins, and its gust."""
    first = start.replace(minute=start.minute // 10 * 10, second=0, microsecond=0) + dt.timedelta(minutes=10)
    times = (first + dt.timedelta(minutes=10 * i) for i in range((length - AGES[-1]) // 600 - 1))
    return [(at, round((at - start).total_seconds()), gust) for at in times if (gust := wind.get(at - CLOCK)) is not None]


def line(start: dt.datetime, p: np.ndarray, felt: np.ndarray, counts: dict, wind: dict[dt.datetime, float]) -> dict:
    errors, windows = {a: wrong(p, a) for a in AGES}, tens(start, len(p), wind)
    after = {a: np.array([np.nanmean(errors[a][s:s + 600]) for _, s, _ in windows]) for a in AGES}
    g, clock = np.array([w[2] for w in windows]), np.array([w[0].hour for w in windows])

    def split(k: np.ndarray) -> dict:
        return {"windows": int(k.sum()), "error": [round(100 * float(after[a][k].mean()), 3) for a in AGES]}

    # The hour with the weakest gusts and the one with the strongest: six windows on end, with a reading at each of the points shown.
    six = [(float(g[i:i + 6].mean()), i) for i in range(len(g) - 5)
           if windows[i + 5][1] - windows[i][1] == 3000 and not np.isnan(p[windows[i][1]:windows[i][1] + 3601:10]).any()]
    hours = {name: {"began": windows[i][0].isoformat(" ", "minutes"), "gust": round(w, 1),
                    "points": [[round(float(x), 3) for x in v] for v in p[windows[i][1]:windows[i][1] + 3601:10]]} for name, (w, i) in (("calm", min(six)), ("windy", max(six)))}
    # Czegledi et al., Sci. Rep. 6, 21217 (2016), eq. 23: the mean of s(0).s(t) falls as exp(-8 pi dp t); dp by least squares over these ages.
    kept = np.array([1 - 2 * np.nanmean(errors[a]) for a in AGES])
    widths = np.geomspace(1e-7, 1e-2, 20001)
    width = float(widths[((np.exp(-8 * np.pi * widths[:, None] * np.array(AGES)) - kept) ** 2).sum(axis=1).argmin()])
    return {
        "began": start.isoformat(" ", "seconds"), **counts,
        "error": [[a, *(round(100 * float(v), 3) for v in (np.nanmean(e), np.nanmedian(e), np.nanpercentile(e, 90)))] for a, e in errors.items()],
        "linewidth_hz": float(f"{width:.3g}"),
        "gusts": {"correlation": round(float(np.corrcoef(g, after[10])[0, 1]), 2), "windows": len(g),
                  "by": [{"from": lo, "to": hi, "days": len({windows[i][0].date() for i in np.flatnonzero(k)}), **split(k)} for lo, hi in GUSTS if (k := (g >= lo) & (g < hi)).any()]},
        "day": {name: split(k) for name, h in HOURS.items() if (k := np.isin(clock, list(h))).any()},
        "tracked": tracked(p, felt),
        "looked": looked(p, felt),
        "hours": hours,
    }


def drift(directory: Path) -> dict:
    wind = gusts(pinned(directory / WIND[0], WIND[1]))
    lines = {}
    for name, (file, md5, doi, year, title) in LINES.items():
        path = pinned(directory / file, md5)
        start, points, felt, counts = seconds(path)
        lines[name] = {"creator": "Thomas Hühn", "title": title, "publisher": "Zenodo", "year": year, "doi": doi, **line(start, points, felt, counts, wind),
                       "sway": sway(*readings(path)[1:3], tens(start, len(points), wind), *RATE[name])}
    return {
        "licence": "CC BY 4.0", "licence_url": "https://creativecommons.org/licenses/by/4.0/",
        "changes": "readings without light are left out and the others averaged over each second; from these the file has the calculated error of a setting by its age, and two hours of each record with one point every ten seconds, and the error left by a correction every so many seconds. For the minute the readings were brought to even steps.",
        "wind": {"source": "Deutscher Wetterdienst (DWD), station Erfurt-Weimar (01270): the strongest gust in every ten minutes, m/s", "licence": "CC BY 4.0",
                 "url": "https://opendata.dwd.de/climate_environment/CDC/observations_germany/climate/10_minutes/extreme_wind/historical/", "changes": "joined to the readings by time"},
        "ages": list(AGES), "lines": lines,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    text = json.dumps(drift(args.data), ensure_ascii=False, separators=(",", ":")).replace('"sundhausen-', '\n"sundhausen-').replace('"hours":', '\n"hours":').replace('"sway":', '\n"sway":') + "\n"
    if args.write:
        OUT.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
