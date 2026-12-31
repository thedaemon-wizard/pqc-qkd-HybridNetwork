"""The measured drift of the polarisation on /bb84 (checklist row 4.4d.15): the script on light whose turn is known, and the file against the published records."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import math
import os
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")
ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "services/webui-frontend/src/lib/sim/polarisationDrift.json"


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("polarisation_drift", ROOT / "tools/polarisation-drift/drift.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(path: Path, start: dt.datetime, seconds: int, turn: float) -> Path:
    """Two readings a second of light that turns by `turn` degrees a second about the third axis, in the polarimeter's own form."""
    lines = ["\ufeffDevice : ;PAX1000IR2/M", "", "Time[date hh:mm:ss] ; Elapsed Time [hh:mm:ss:ms]; Normalized s 1 ; Normalized s 2 ; Normalized s 3 ; S 0 [mW]; "]
    for i in range(2 * seconds):
        a, t = math.radians(turn * i / 2), start + dt.timedelta(seconds=i / 2)
        lines.append(f"{t:%Y-%m-%d %H:%M:%S}.{t.microsecond // 10000:02d};0.00:00:00:000;{math.cos(a):.4f};{math.sin(a):.4f};0.00;0.19;")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def test_light_that_turns_steadily_gives_the_error_of_that_turn(script, tmp_path):
    start = dt.datetime(2025, 2, 20, 13, 28, 29)
    first, points, felt, counts = script.seconds(record(tmp_path / "x.csv", start, 4 * 3600, 0.05))
    assert (first, len(points)) == (start, 4 * 3600)
    assert counts == {"seconds": 4 * 3600, "readings": 8 * 3600, "readings_without_light": 0, "seconds_without_a_reading": 0, "single": {1: 0.0, 10: 0.0}}
    windy = start.replace(hour=15, minute=0, second=0)
    wind = {start.replace(minute=0, second=0) + dt.timedelta(minutes=10 * i) - script.CLOCK: 2.0 for i in range(40)}
    wind |= {windy + dt.timedelta(minutes=10 * i) - script.CLOCK: 10.0 for i in range(6)}
    got = script.line(first, points, felt, counts, wind)
    for age, mean, median, ninety in got["error"]:
        want = 100 * math.sin(math.radians(0.05 * age) / 2) ** 2
        assert max(abs(v - want) for v in (mean, median, ninety)) < 0.02, f"{age} s: {mean}, {median}, {ninety}, not {want:.2f}"
    assert got["hours"]["windy"]["began"] == "2025-02-20 15:00" and got["hours"]["windy"]["gust"] == 10.0
    assert [(g["from"], g["windows"]) for g in got["gusts"]["by"]][-1] == (9, 6)
    assert len(got["hours"]["calm"]["points"]) == 361
    assert {k: v["windows"] for k, v in got["day"].items()} == {"day": 15}, "13:30 to 15:50 by the instrument's clock; 16:00 and 16:10 are in neither"


def test_a_receiver_that_corrects_every_so_often_is_wrong_by_the_turn_since(script, tmp_path):
    """Light that turns steadily but for ten minutes in which it turns five times as fast, two readings a second, and three seconds without one."""
    start, hours, gone = dt.datetime(2025, 2, 20), 8, (5000, 5001, 5002)
    lines = record(tmp_path / "x.csv", start, 1, 0).read_text(encoding="utf-8").splitlines()[:3]
    second = np.arange(2 * hours * 3600) // 2
    angle = np.cumsum(np.where((second >= 3600) & (second < 4200), 0.25, 0.05)) / 2
    for i, (s, a) in enumerate(zip(second, np.radians(angle), strict=True)):
        if s not in gone:
            t = start + dt.timedelta(seconds=i / 2)
            lines.append(f"{t:%Y-%m-%d %H:%M:%S}.{t.microsecond // 10000:02d};0.00:00:00:000;{math.cos(a):.6f};{math.sin(a):.6f};0.00;0.19;")
    (tmp_path / "x.csv").write_text("\n".join(lines), encoding="utf-8")
    _, points, felt, counts = script.seconds(tmp_path / "x.csv")
    assert counts["seconds_without_a_reading"] == 3
    got = script.tracked(points, felt)["by"]
    assert [t for t, _, _ in got] == list(script.EVERY)
    middle = (angle[::2] + angle[1::2]) / 2
    for every, mean, parts in got:
        ten = []
        for first in range(0, every, max(1, every // 20)):
            # By hand: the angle of each reading less the middle of the second before the last correction.
            by_then = second - (second - first) % every - 1
            wrong = np.where(np.isin(second, gone) | np.isin(by_then, gone), np.nan, 100 * np.sin(np.radians(angle - middle[by_then]) / 2) ** 2)
            ten += [np.nanmean(wrong[1200 * k:1200 * k + 1200]) for k in range(1, 6 * hours)]
        by_size = [part.mean() for part in np.array_split(np.sort(ten), 40)]
        assert abs(mean - np.mean(ten)) < 0.002, f"every {every} s: {mean}, not {np.mean(ten):.3f}"
        assert np.abs(np.array(parts) - by_size).max() < 0.002, f"every {every} s"


def test_the_table_of_the_document_is_what_the_file_and_the_rate_give():
    """docs/keyrate.md, section 9.11, with the KME's own rate and the shipped settings."""
    spec = importlib.util.spec_from_file_location("skr", ROOT / "services/bb84-kme/app/backends/_skr.py")
    skr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(skr)
    section = (ROOT / "docs/keyrate.md").read_text(encoding="utf-8").split("### 9.11 ")[1].split("\n## ")[0]
    rows = [[c.strip() for c in line.strip("|").split("|")] for line in section.splitlines() if line.startswith("| ") and "%" in line]
    lines = json.loads(FILE.read_text(encoding="utf-8"))["lines"]

    def rate(e: float, km: int) -> float:
        return skr.asymptotic_skr_per_pulse(Y0=1e-7, eta_total=0.2 * 10 ** (-0.02 * km), e_d=e, mu=0.5, nu1=0.1, nu2=0.0, f_EC=1.16)

    want = []
    for i, (every, _, _) in enumerate(lines["sundhausen-erfurt"]["tracked"]["by"]):
        by = [(lines[n]["tracked"]["by"][i], km) for n, km in (("sundhausen-erfurt", 70), ("sundhausen-nordhausen", 71))]
        want.append([f"{every} s" if every < 60 else f"{every // 60} min", *(f"{b[1]:.2f} %" if b[1] < 1 else f"{b[1]:.1f} %" for b, _ in by),
                     *(f"{100 * sum(rate(0.015 + 0.97 * w / 100, km) for w in b[2]) / 40 / rate(0.015, km):.0f} %" for b, km in by)])
    assert rows == want


def test_seconds_without_a_reading_or_without_light_are_left_out(script, tmp_path):
    path = record(tmp_path / "x.csv", dt.datetime(2025, 2, 20), 20, 1)
    lines = path.read_text(encoding="utf-8").splitlines()
    for i in (11, 12):  # the fifth second: light that does not come through the fibre, and parameters of noise
        lines[i] = lines[i].rsplit(";", 2)[0].rsplit(";", 3)[0] + ";0.0000;0.0000;1.00;0.001;"
    path.write_text("\n".join(x for i, x in enumerate(lines) if i not in (7, 8)), encoding="utf-8")
    _, points, _, counts = script.seconds(path)
    assert np.isnan(points[2]).all() and np.isnan(points[4]).all() and not np.isnan(points[[0, 1, 3, 5]]).any()
    assert (counts["readings"], counts["readings_without_light"], counts["seconds_without_a_reading"]) == (38, 2, 2)
    assert abs(np.nanmean(script.wrong(points, 2)) - math.sin(math.radians(1)) ** 2) < 1e-6


def test_a_reading_off_the_sphere_or_a_gap_stops_the_script(script, tmp_path):
    path = record(tmp_path / "x.csv", dt.datetime(2025, 2, 20), 15, 1)
    good = path.read_text(encoding="utf-8")
    path.write_text(good.replace(";1.0000;0.0000;", ";0.5000;0.0000;"), encoding="utf-8")
    with pytest.raises(SystemExit, match="not on the sphere"):
        script.seconds(path)
    path.write_text("\n".join(x for i, x in enumerate(good.splitlines()) if not 4 <= i <= 23), encoding="utf-8")
    with pytest.raises(SystemExit, match="have a gap"):
        script.seconds(path)
    with pytest.raises(SystemExit, match="not the pinned"):
        script.pinned(path, "0" * 32)


def test_the_weather_service_names_the_end_of_its_ten_minutes(script, tmp_path):
    import zipfile
    with zipfile.ZipFile(tmp_path / "w.zip", "w") as z:
        z.writestr("produkt_x.txt", "STATIONS_ID;MESS_DATUM;  QN;FX_10;FNX_10;FMX_10;DX_10;eor\n 1270;202502201230;3; 7.5; 1;1;1;eor\n 1270;202502201240;3; -999; 1;1;1;eor\n")
    assert script.gusts(tmp_path / "w.zip") == {dt.datetime(2025, 2, 20, 12, 20): 7.5}


@pytest.mark.skipif("POLARISATION_DRIFT_DATA" not in os.environ, reason="POLARISATION_DRIFT_DATA does not name the directory of the published files")
def test_the_file_is_what_the_script_makes_of_the_published_ones(script):
    assert script.drift(Path(os.environ["POLARISATION_DRIFT_DATA"])) == json.loads(FILE.read_text(encoding="utf-8"))
