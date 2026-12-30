"""The measured day on /protocol-lab (checklist row 4.4c.50): the file the page reads, against the published one it was made from."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DAY = json.loads((ROOT / "services/webui-frontend/src/lib/sim/protocolLab/cambridgeDay.json").read_text(encoding="utf-8"))


def _script():
    spec = importlib.util.spec_from_file_location("cambridge_day", ROOT / "tools/cambridge-day/day.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_store_falls_and_is_filled_once_for_every_refill():
    store, refills = DAY["store"], DAY["refills"]
    rises = [b[0] for a, b in zip(store, store[1:]) if b[1] - a[1] > 190]
    assert rises == [t for t, _, _ in refills], "a refill without a rise of the store, or a rise without a refill"
    assert [w for _, w, _ in refills] == ["all"] + ["direct"] * 9 + ["ring"] * 142 + ["direct"] * 35
    assert DAY["farthest_from_a_line_keys"] <= 1.5
    assert DAY["licence"] == "CC BY 4.0" and DAY["changes"]


def test_a_refill_costs_the_same_bytes_whichever_way_it_goes():
    per_refill = {w: [b for _, way, b in DAY["refills"] if way == w] for w in ("direct", "ring")}
    means = [sum(v) / len(v) for v in per_refill.values()]
    assert abs(means[0] / means[1] - 1) < 0.002, means


@pytest.mark.skipif("CAMBRIDGE_DAY_DATA" not in os.environ, reason="CAMBRIDGE_DAY_DATA does not name the directory of the published files")
def test_the_file_is_what_the_script_makes_of_the_published_one():
    assert _script().day(Path(os.environ["CAMBRIDGE_DAY_DATA"])) == DAY
