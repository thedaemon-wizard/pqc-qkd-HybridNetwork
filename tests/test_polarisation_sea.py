"""The undersea lines on /bb84 (checklist row 4.4d.18): the script on a line whose turn is known, and the file against the published records."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")
scipy_io = pytest.importorskip("scipy.io")
ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "services/webui-frontend/src/lib/sim/polarisationSea.json"
MIDNIGHT = 1_767_225_600  # 2026-01-01T00:00:00Z


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("undersea", ROOT / "tools/polarisation-drift/undersea.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rotation(v):
    """Rodrigues' formula: the matrix of a turn about v by |v|."""
    a = np.linalg.norm(v)
    k = np.cross(np.eye(3), v / a)
    return np.eye(3) + math.sin(a) * k + (1 - math.cos(a)) * k @ k


def test_a_turn_is_what_matrices_say_it_is(script):
    draw = np.random.default_rng(1)
    for _ in range(50):
        a, b = draw.normal(size=(2, 3))
        (qa, qb), m = script.quaternions(np.array([a, b])), rotation(a).T @ rotation(b)
        left = script.since(qa[None], qb[None])[0]
        angle = 2 * math.atan2(np.linalg.norm(left[1:]), left[0])
        assert np.allclose(rotation(left[1:] / np.linalg.norm(left[1:]) * angle), m)   # all nine entries: one sign wrong shows
        # over every polarisation: the mean of three directions at right angles
        assert script.wrong(qa[None], qb[None])[0] == pytest.approx(100 * (1 - np.trace(m) / 3) / 2)


def test_the_mean_of_a_minute_takes_a_turn_and_the_turn_the_other_way_round_for_the_same(script):
    """A turn by 200 degrees one way is one by 160 the other way, and the published vector jumps between the two."""
    axis, t = np.array([0.36, -0.48, 0.8]), MIDNIGHT + 0.5 * np.arange(241)
    angle = np.radians(np.where(np.arange(241) % 2, 200.0, -160.0))
    mean, _ = script.minutes(script.quaternions(angle[:, None] * axis), t)
    assert script.wrong(mean[:1], script.quaternions(np.radians([200.0])[:, None] * axis))[0] == pytest.approx(0, abs=1e-9)


def line(script, tmp_path, angle, still=(), lost=()):
    """Eight days of a line that turns about one axis by angle(hours since midnight). `still`: hours from and to in which the file repeats one turn; `lost`: in which it has none."""
    t = MIDNIGHT - 7000 + 0.5 * np.arange(8 * 172800)
    hours = (t - MIDNIGHT) / 3600
    a = angle(hours)
    for since, until in still:
        a[(hours >= since) & (hours < until)] = angle(np.array([since]))[0]
    keep = ~np.any([(hours >= s) & (hours < u) for s, u in lost], axis=0) if lost else np.ones(len(t), bool)
    path = tmp_path / "line.mat"
    scipy_io.savemat(path, {"time": t[keep][None], "phi": a[keep][:, None] * np.array([[0.36, -0.48, 0.8]])})
    with path.open("rb") as f:
        return script.line(path, hashlib.file_digest(f, "md5").hexdigest())


def test_a_line_that_swings_with_the_day_is_right_again_after_each_day(script, tmp_path):
    day = lambda h: 1.2 * np.sin(2 * np.pi * h / 24)  # noqa: E731
    got = line(script, tmp_path, day)
    assert got["by_hour"][23] == got["by_hour"][47] == 0 and got["days_without_readings"] == 0
    # Twelve hours on the angle has changed sign: the mean of (1 - cos(2.4 sin)) / 3 over a day, by hand.
    want = 100 * np.mean((1 - np.cos(2.4 * np.sin(np.linspace(0, 2 * np.pi, 100_001)[:-1]))) / 3)
    assert got["by_hour"][11] == pytest.approx(want, rel=0.03)
    assert got["by_month"][0][0] == pytest.approx(want, rel=0.1) and got["by_month"][5] is None
    assert got["replay"]["began"].endswith("T00:00Z")
    # The table's rows: the mean is that of the hours, and median and 90th percentile those of the same errors, by hand.
    after = 100 * (1 - np.cos(1.2 * (np.sin(2 * np.pi * (np.arange(1440) / 60 + 1) / 24) - np.sin(2 * np.pi * np.arange(1440) / 1440)))) / 3
    row = next(r for r in got["error"] if r[0] == 60)
    assert row[1:] == pytest.approx([after.mean(), np.median(after), np.quantile(after, 0.9)], rel=0.03) and row[1] == pytest.approx(got["by_hour"][0], abs=0.006)
    assert len(got["replay"]["turns"]) == 289 and got["replay"]["turns"][0] == [1, 0, 0, 0]


def test_the_two_days_of_the_replay_are_neither_the_best_nor_the_worst(script, tmp_path):
    """A line whose drift grows by the day: the error 24 hours after a midnight grows too, and the start that is taken is the middle one."""
    got = line(script, tmp_path, lambda h: 0.0002 * h**2)
    assert got["replay"]["began"] == "2026-01-04T00:00Z"   # of the starts 1 to 6 January; the two last days of the record leave none
    w = got["replay"]["turns"][24 * 6][0]
    assert 200 / 3 * (1 - w * w) == pytest.approx(100 * (1 - math.cos(0.0002 * (96**2 - 72**2))) / 3, rel=0.02)


def test_jumps_are_counted_with_the_day_of_the_week_and_taken_out_of_the_hour(script, tmp_path):
    # Two jumps of 0.8 rad: on Friday 2 January and on Sunday the 4th.
    got = line(script, tmp_path, lambda h: 1e-5 * h + 0.8 * (h >= 30) + 0.8 * (h >= 80))   # a line that stood quite still would count as not measured
    assert got["jumps"] == {"number": 2, "on_weekdays": 1, "hour_without": 0} and got["by_hour"][0] > 0


def test_what_the_file_repeats_while_the_line_is_down_is_not_counted_as_a_line_that_stands_still(script, tmp_path):
    """Both published files go on with the last turn for weeks. Counted, those would be weeks without an error."""
    steady = lambda h: 0.02 * h  # noqa: E731
    want = 100 * (1 - math.cos(0.02)) / 3
    down = [(50, 98)]
    for got in (line(script, tmp_path, steady, still=down), line(script, tmp_path, steady, lost=down)):
        assert got["days_without_readings"] == pytest.approx(2, abs=0.01)
        assert got["by_hour"][0] == pytest.approx(want, abs=0.006)
        assert dict(got["single"])[300] == pytest.approx(100 * (1 - math.cos(0.02 / 12)) / 3, abs=0.001)
    # A reading or a few that repeat are of a line that works.
    assert line(script, tmp_path, lambda h: 0.02 * np.round(h * 120) / 120)["days_without_readings"] == 0


def test_the_file_says_what_was_taken_and_from_whom():
    data = json.loads(FILE.read_text(encoding="utf-8"))
    assert (data["doi"], data["licence"], data["creator"]) == ("10.5281/zenodo.21397470", "CC BY 4.0", "Antonio Mecozzi") and data["changes"]
    assert data["doi"] in (ROOT / "docs/THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8") and data["doi"] in (ROOT / "docs/references.md").read_text(encoding="utf-8")


def test_the_table_and_the_sentences_of_the_document_are_what_the_two_files_give():
    """docs/keyrate.md, section 9.13."""
    section = (ROOT / "docs/keyrate.md").read_text(encoding="utf-8").split("### 9.13 ")[1].split("\n## ")[0]
    rows = [[c.strip() for c in row.strip("|").split("|")] for row in section.splitlines() if row.startswith("| ") and "%" in row]
    sea = json.loads(FILE.read_text(encoding="utf-8"))["lines"]
    land = json.loads(FILE.with_name("polarisationDrift.json").read_text(encoding="utf-8"))["lines"]
    ages = {"5 minutes": 5, "1 hour": 60, "12 hours": 720, "24 hours": 1440, "30 days": 43200}

    def says(v):
        return "" if v is None else f"{v:.2f} %" if v < 1 else f"{v:.1f} %"

    want = [[name, *(says(next(r[1] for r in x["error"] if r[0] == m)) for x in sea.values()),
             *(says(next((r[1] for r in x["error"] if r[0] == 60 * m), None)) for x in land.values())] for name, m in ages.items()]
    assert rows == want
    athens, marseille, rome, haifa, tel = sea.values()
    text = " ".join(section.split())

    def each(f):
        return [f(x) for x in sea.values()]

    lost, longest, noise = each(lambda x: x["days_without_readings"]), each(lambda x: x["longest_without_days"]), each(lambda x: x["single"][0][1])
    past = [next(h for h, e in enumerate(x["by_hour"], 1) if e > 11) for x in sea.values()]
    hours = haifa["by_hour"]
    dips = [i + 1 for i in range(1, 71) if hours[i] < min(hours[i - 1], hours[i + 1])]
    for n in (f"left out, {min(lost):.0f} to {max(lost):.0f} days of a file", f"at the longest for {min(longest):.0f} to {max(longest):.0f} days", f"the {marseille['longest_without_days']:.0f} days between Marseille and Genoa",
              f"{marseille['jumps']['number']} minutes", f"{marseille['jumps']['on_weekdays']} of them on weekdays", f"Rome {rome['jumps']['number']} and {rome['jumps']['on_weekdays']}.",
              f"is {marseille['jumps']['hour_without']:.2f} % and {rome['jumps']['hour_without']:.1f} %", f"passed after {', '.join(map(str, past[:4]))} and {past[4]} hours",
              f"lowest after {228 + athens['ten_days_on'].index(min(athens['ten_days_on']))} hours", f"{min(noise):.3f} % to {max(noise):.2f} % of the bits",
              f"greatest after 13 hours, {max(athens['by_hour'][:24]):.1f} %", f"June it is {athens['by_month'][5][0]:.1f} %, in January {athens['by_month'][0][0]:.1f} %",
              f"{min(each(lambda x: x['days'])):.0f} to {max(each(lambda x: x['days'])):.0f} days",
              f"rises to {max(hours[:12]):.1f} % after {hours.index(max(hours[:12])) + 1} hours and dips after {dips[0]}, {dips[1]} and {dips[2]}, the first time to {hours[dips[0] - 1]:.1f} %",
              f"from Tel Aviv the return is weaker, to {tel['by_hour'][18]:.1f} % after 19 hours", f"from the first to the third it is twice {(dips[2] - dips[0]) / 2} hours",
              f"{23.9345 / 2 / math.sin(math.radians(37.5)):.1f} hours at the latitude of Catania"):
        assert n in text, n
    assert athens["by_hour"].index(max(athens["by_hour"][:24])) == 12 and len(dips) == 3


@pytest.mark.skipif("POLARISATION_SEA_DATA" not in os.environ, reason="POLARISATION_SEA_DATA does not name the directory of the published files")
def test_the_file_is_what_the_script_makes_of_the_published_ones(script):
    data = json.loads(FILE.read_text(encoding="utf-8"))
    for name, (file, md5) in script.FILES.items():
        assert json.loads(json.dumps(script.line(Path(os.environ["POLARISATION_SEA_DATA"]) / file, md5))) == data["lines"][name]
