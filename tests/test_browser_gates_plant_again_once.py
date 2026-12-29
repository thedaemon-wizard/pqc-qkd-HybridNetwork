"""A planting the browser gates miss is made once more, and only once.

`scripts/protocol_lab_smoke.py` and `scripts/spa_tabs_smoke.py` first plant one of
each failure they look for and exit 2 unless they see each, so that a detector
which has stopped reporting cannot pass as a clean page. On 2026-11-29 a run
against the deployed page did not see the planted exception for 15 s while the
console error and the CSP violation came in, and the next run saw all three.
`plant_and_read` now plants a missed set once more and records why the first was
missed: whether the page had run its 0 ms timer, and how long it took to answer.
A needle never seen across both plantings still stops the run.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
NEED = {"exception": "planted exception", "console error": "planted console error",
        "CSP violation": "gate-test.invalid"}
SEEN = {"exception": "exception: Error: gate-test planted exception",
        "console error": "console.error: gate-test planted console error",
        "CSP violation": "csp: img-src blocked https://gate-test.invalid/planted.png"}


@pytest.fixture()
def plab(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))  # it imports csp_smoke beside it
    spec = importlib.util.spec_from_file_location("protocol_lab_smoke_under_test", SCRIPTS / "protocol_lab_smoke.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "PLANT_WAIT_S", 0.3)
    yield mod
    sys.modules.pop(spec.name, None)


class FakePage:
    """Reports, for each planting, the problems listed for it, then nothing."""

    def __init__(self, per_planting: list[list[str]], timer_ran: int = 0):
        self.per_planting = per_planting
        self.timer_ran = timer_ran
        self.plantings = 0
        self._pending: list[str] = []

    def plant(self) -> None:
        self.plantings += 1
        self._pending = list(self.per_planting[self.plantings - 1])

    def problems(self) -> list[str]:
        out, self._pending = self._pending, []
        return out

    def js(self, expression: str):
        assert "__plantedTimerRan" in expression, expression
        return self.timer_ran


def test_a_set_seen_at_once_is_planted_once(plab):
    page = FakePage([list(SEEN.values())])
    found, missing, note = plab.plant_and_read(page, page.plant, NEED)
    assert (missing, note, page.plantings) == ([], "", 1)
    assert set(SEEN.values()) <= set(found)


def test_a_missed_exception_is_planted_again_and_the_note_says_why(plab):
    page = FakePage([[SEEN["console error"], SEEN["CSP violation"]], [SEEN["exception"]]], timer_ran=0)
    found, missing, note = plab.plant_and_read(page, page.plant, NEED)
    assert missing == [] and page.plantings == 2
    assert note.startswith("exception not seen in 0 s") and "its 0 ms timer had not run" in note


def test_it_plants_no_more_than_twice_and_names_what_it_never_saw(plab):
    page = FakePage([[], []], timer_ran=1)
    found, missing, note = plab.plant_and_read(page, page.plant, NEED)
    assert plab.PLANT_TRIES == 2 and page.plantings == plab.PLANT_TRIES
    assert missing == list(NEED)
    assert note.count("not seen in") == 2 and "had run and thrown, but no exception event came in" in note


def test_a_needle_seen_once_counts_across_plantings(plab):
    """Each detector has to report at least once; it need not report on the same planting."""
    page = FakePage([[SEEN["exception"]], [SEEN["console error"], SEEN["CSP violation"]]])
    _, missing, note = plab.plant_and_read(page, page.plant, NEED)
    assert missing == [] and page.plantings == 2 and "console error, CSP violation not seen" in note


def test_an_event_that_comes_in_behind_a_reply_is_kept(plab):
    """Until 2026-12-29 what one read of the pipe held after the reply was dropped: a planted exception was missed now and then, and a real one could be."""
    chrome = plab.Chrome.__new__(plab.Chrome)
    here, there = os.pipe(), os.pipe()
    chrome._r, chrome._w, chrome._buf, chrome._id, chrome.events = here[0], there[1], b"", 0, []
    thrown = {"method": "Runtime.exceptionThrown", "params": {}}
    os.write(here[1], b"".join(json.dumps(m).encode() + b"\0" for m in ({"method": "Page.loadEventFired"}, {"id": 1, "result": {"ok": 1}}, thrown)))
    try:
        assert chrome.send("Runtime.evaluate") == {"ok": 1}
        assert [e["method"] for e in chrome.take()] == ["Page.loadEventFired", "Runtime.exceptionThrown"]
    finally:
        for fd in (*here, *there):
            os.close(fd)


def test_the_timer_counts_that_it_ran_before_it_throws(plab):
    js = plab.planted_timer_js("gate-test")
    assert js.startswith("window.__plantedTimerRan = 0;")
    assert js.index("__plantedTimerRan += 1") < js.index("throw new Error('gate-test planted exception')")


def test_both_gates_plant_through_it():
    for name in ("protocol_lab_smoke.py", "spa_tabs_smoke.py"):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "plant_and_read(" in text and "planted_timer_js(" in text, name
        assert "setTimeout(() => { throw new Error(" not in text, f"{name} still plants a timer of its own"
