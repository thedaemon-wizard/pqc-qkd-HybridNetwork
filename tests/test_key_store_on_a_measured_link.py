"""/protocol-lab's "How much key must a store hold on a real link?": the JSON the page reads (checklist row 4.4c.49).

tools/qkd-field-rate/key_store.py writes it from three published files that are not in this repository. Held here without
them: the attribution CC BY 4.0 asks for, and the stored answers by a method the script does not use, a store of limited
size that is filled and emptied along the series. One of the stored size never runs empty, a slightly smaller one does.
With KEY_STORE_DATA naming a directory that holds the three files, the JSON must also be what the script writes from them.
"""
import importlib.util
import json
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("key_store", ROOT / "tools" / "qkd-field-rate" / "key_store.py")
key_store = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(key_store)
DATA = json.loads(key_store.OUT.read_text(encoding="utf-8"))
CURVES = [(key, way) for key in DATA["links"] for way in ("kept", "none")]


def runs_empty(size, t, made, take):
    level = size
    for i in range(1, len(t)):
        level = min(size, level + made[i] - made[i - 1] - take * (t[i] - t[i - 1]))
        if level < 0:
            return True
    return False


@pytest.mark.parametrize("key, way", CURVES)
def test_a_store_of_the_stored_size_is_enough_and_a_smaller_one_is_not(key, way):
    link = DATA["links"][key]
    t, made = link["t_s"], link["made_s"][way]
    assert len(DATA["demands_percent"]) == len(link["store_min"][way]) == 50
    for percent, minutes in zip(DATA["demands_percent"], link["store_min"][way]):
        take = percent / 100 * made[-1] / t[-1]
        assert not runs_empty((minutes + 0.02) * 60 * take, t, made, take), (percent, minutes)
        assert minutes < 0.02 or runs_empty((minutes - 0.02) * 60 * take, t, made, take), (percent, minutes)


@pytest.mark.parametrize("key", DATA["links"])
def test_the_series_covers_the_three_weeks_and_counting_no_key_in_a_gap_never_makes_more(key):
    link = DATA["links"][key]
    t, kept, none = link["t_s"], link["made_s"]["kept"], link["made_s"]["none"]
    assert (link["first"], link["last"][:10]) == ("2023-01-24T00:01:20Z", "2023-02-13")
    assert t[0] == 0 and all(b > a for a, b in zip(t, t[1:]))
    # Up to 0.1 s of rounding in each of the four numbers.
    assert all(k1 - k0 >= n1 - n0 - 0.21 for k0, k1, n0, n1 in zip(kept, kept[1:], none, none[1:]))
    assert abs(kept[-1] / t[-1] - 1) < 0.002  # the published rates are relative to their mean
    assert link["gaps"] > 0 and none[-1] < kept[-1]


@pytest.mark.parametrize("key", DATA["links"])
def test_the_readings_give_what_the_article_says_of_them(key):
    """Weiss et al., section 4.1: the relative standard deviation, and the mean rate from 10 am to 4 pm beside the rest of the day's."""
    article, link = DATA["article"], DATA["links"][key]
    mean, spread = article["relative_sd_percent"][key]
    assert abs(link["relative_sd_percent"] - mean) < spread
    assert link["midday_percent"] == article["midday_percent"][key]


def test_the_attribution_the_licence_asks_for_is_with_the_data():
    assert DATA["creators"] == ["Jiri Weiss"] and DATA["doi"] == "10.5281/zenodo.15873852"
    assert DATA["title"].startswith("Performance Assessment of Fiber-Optic Railway Infrastructure QKD Testbed")
    assert DATA["licence"] == "CC BY 4.0" and DATA["licence_url"] == "https://creativecommons.org/licenses/by/4.0/"
    assert DATA["changes"]
    assert {k: (v["file"], v["sha256"]) for k, v in DATA["links"].items()} == key_store.FILES
    for name in ("NOTICE", "docs/THIRD_PARTY_NOTICES.md"):
        for doi in (DATA["doi"], DATA["month"]["doi"]):
            assert doi in (ROOT / name).read_text(encoding="utf-8"), name


def test_a_changed_file_and_a_line_that_is_not_a_reading_are_refused(tmp_path):
    (tmp_path / "x.txt").write_text("2023-01-24T00:01:20Z\t1.0\n2023-01-24T00:04:00Z\tnan\n", encoding="ascii")
    with pytest.raises(SystemExit, match="not the pinned"):
        key_store.read(tmp_path, "x.txt", "0" * 64)
    import hashlib
    with pytest.raises(SystemExit, match="line 2: not a time and a number"):
        key_store.read(tmp_path, "x.txt", hashlib.sha256((tmp_path / "x.txt").read_bytes()).hexdigest())


def test_a_gap_counts_both_ways():
    # Readings each 100 s, then one after 300 s: kept, its rate of 0.5 holds for the 300 s; none, for the last 100 s.
    readings = [(0, 9.0), (100, 1.0), (200, 1.0), (500, 0.5)]
    assert key_store.key_made(readings, 100, True) == [(0, 0), (100, 100), (200, 200), (500, 350)]
    assert key_store.key_made(readings, 100, False) == [(0, 0), (100, 100), (200, 200), (400, 200), (500, 250)]
    # Taking 0.25 a second, half the mean of the second: 50 short after the 200 s without key, 200 s of the demand.
    assert key_store.store(key_store.key_made(readings, 100, False), 0.5) == (200, 200, 400)


def test_the_json_is_what_the_script_writes_from_the_published_files():
    directory = os.environ.get("KEY_STORE_DATA")
    if not directory:
        pytest.skip("the published files are not here: set KEY_STORE_DATA")
    assert key_store.build(Path(directory)) == DATA


def test_the_page_has_no_copy_of_the_published_files():
    assert not re.search(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\t", key_store.OUT.read_text(encoding="utf-8"))
