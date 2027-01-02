"""The weekly run of tools/tls-both-ends/measure.py compares a line with the record by `differences` (checklist row 4.4g.60): another packet, byte or round trip
must show there, and a few milliseconds, another version or the other length of an ECDSA signature must not."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LINE = json.loads((ROOT / "services/webui-frontend/src/lib/tls/measuredBothEnds.json").read_text(encoding="utf-8"))["lines"][0]
spec = importlib.util.spec_from_file_location("tls_both_ends", ROOT / "tools/tls-both-ends/measure.py")
measure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measure)


@pytest.mark.parametrize("what", ["packets", "bytes", "setup_ms", "command_ms"])
def test_a_change_in_any_case_is_seen(what):
    for i, case in enumerate(LINE["cases"]):
        for end in ("client", "server") if what in ("packets", "bytes") else ("",):
            new = copy.deepcopy(LINE)
            at = new["cases"][i][end] if end else new["cases"][i]
            at[what] += {"packets": 1, "bytes": 13, "setup_ms": LINE["rtt_ms"], "command_ms": LINE["rtt_ms"]}[what]
            assert len(measure.differences(LINE, new)) == 1, (case["signed"], end, what)


def test_what_may_differ_is_not():
    new = copy.deepcopy(LINE)
    for case in new["cases"]:
        case["setup_ms"] += 9
        case["command_ms"] += 9
        if case["signed"].startswith("ECDSA"):
            case["client"]["bytes"] -= 2
    assert measure.differences(LINE, new) == []


def test_a_case_that_did_not_answer_is_seen():
    assert measure.differences(LINE, {**LINE, "cases": LINE["cases"][1:]})
