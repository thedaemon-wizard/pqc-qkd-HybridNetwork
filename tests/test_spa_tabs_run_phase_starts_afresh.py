"""The every-tab gate's `run` phase checks a run from before its first block, whichever tabs are checked.

`scripts/spa_tabs_smoke.py --tabs /cv-qkd` checks one tab with every phase. The phases before
`run` then leave that tab open, with the three blocks `exports` stepped, and `Tabs.go` does
nothing for the tab it is already on: until 2026-12-13 the phase read "block 3" where it asks
for none, and failed on a page that was right. With every tab checked it passed, because
`inputs` ends on another tab. The phase now leaves the tab for the quiet one and reaches it
anew, which is what this holds, with a tab that only records where it is sent.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


@pytest.fixture()
def gate(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))  # it imports csp_smoke and protocol_lab_smoke beside it
    spec = importlib.util.spec_from_file_location("spa_tabs_smoke_under_test", SCRIPTS / "spa_tabs_smoke.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    yield mod
    sys.modules.pop(spec.name, None)


class RecordingTab:
    """Knows which tab it is on and where it was sent; draws no run, so the phase stops at its first reading."""

    def __init__(self, path: str):
        self.path = path
        self.sent: list[str] = []

    def call(self, fn: str, *args):
        assert fn == "at", fn
        return {"path": self.path}

    def go(self, href: str) -> None:
        # As Tabs.go: nothing happens for the tab it is already on.
        if href != self.path:
            self.sent.append(href)
            self.path = href

    def js(self, expression: str):
        return None  # no run figure


class Report:
    def __init__(self):
        self.checks: list[tuple[str, list[str]]] = []

    def check(self, name: str, bad: list[str], note: str = "") -> None:
        self.checks.append((name, bad))


def test_a_tab_already_open_is_left_and_reached_again(gate):
    assert list(gate.RUNS) == ["/cv-qkd", "/bb84"]
    for href, run in gate.RUNS.items():
        assert gate.QUIET != href
        tab, rep = RecordingTab(href), Report()
        gate.run_one(tab, rep, href, run, "No block yet")
        assert tab.sent == [gate.QUIET, href]
        # The phase went on to read the run, and said that this page draws none.
        assert rep.checks == [(f"{href}: the run", ["no run figure or no line that says where the run is"])]


def test_a_tab_reached_from_another_is_not_left_first(gate):
    tab, rep = RecordingTab("/pgp"), Report()
    gate.run_one(tab, rep, "/cv-qkd", gate.RUNS["/cv-qkd"], "No block yet")
    assert tab.sent == ["/cv-qkd"]
