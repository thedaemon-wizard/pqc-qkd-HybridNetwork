"""/qkd-protocols' continuous-variable view and its comparison, and the navigation's groups, held to what they quote.

The page's three views draw their curves through `src/lib/sim/qkdFamilies.ts`, which the
frontend's own tests hold to the two browser models. This file holds what is written
down in words to the Python references, which share no code with the browser:

  * the lengths the view, the comparison and docs/keyrate.md section 10.7 quote for
    GG02 (where the homodyne and the heterodyne curve end, over the model's own fibre
    and over the comparison's) are `tools/cvqkd_wdm.py`'s, and the discrete-variable
    ones `tools/protocol_rates.py`'s golden file's;
  * the idealised round's noise, one shot-noise unit for homodyne detection and two for
    heterodyne, gives the mutual information the reference gives at a transmittance of 1
    with no excess noise and a perfect receiver, and nothing to an eavesdropper;
  * the statement that the rate follows the channel's transmittance at high loss when
    there is no excess noise and reconciliation is perfect holds in the reference;
  * the navigation's table in docs/webui-pages.md is the one `src/lib/labMap.ts` draws,
    every route once, and App.tsx still lists the routes in the order the checklist's
    rows 4.1.x number them.
"""
from __future__ import annotations

import importlib.util
import json
import math
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "services" / "webui-frontend" / "src"
_spec = importlib.util.spec_from_file_location("cvqkd_wdm", ROOT / "tools" / "cvqkd_wdm.py")
cw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cw)

DV_GOLDEN = json.loads((SRC / "lib" / "sim" / "protocolRatesGolden.json").read_text(encoding="utf-8"))
FAMILIES = (SRC / "lib" / "sim" / "qkdFamilies.ts").read_text(encoding="utf-8")
CV_VIEW = (SRC / "components" / "QkdCvView.tsx").read_text(encoding="utf-8")
COMPARE_VIEW = (SRC / "components" / "QkdCompareView.tsx").read_text(encoding="utf-8")
LAB_MAP = (SRC / "lib" / "labMap.ts").read_text(encoding="utf-8")
APP = (SRC / "App.tsx").read_text(encoding="utf-8")
KEYRATE = (ROOT / "docs" / "keyrate.md").read_text(encoding="utf-8")
PAGES_DOC = (ROOT / "docs" / "webui-pages.md").read_text(encoding="utf-8")
CHECKLIST = (ROOT / "VERIFICATION_CHECKLIST.md").read_text(encoding="utf-8")

#: The fibre of the continuous-variable model's parameters, and the comparison's (the discrete-variable set's).
CV_FIBRE = cw.PAGE_DEFAULTS["alpha_db_per_km"]
DV_FIBRE = DV_GOLDEN["published_parameters"]["alpha"]


def _reach(detection: str, alpha: float) -> float:
    return cw.max_distance_km(dict(cw.PAGE_DEFAULTS, detection=detection, alpha_db_per_km=alpha), False)


def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", text)


# ---- the lengths the page and the documents quote ------------------------------------

def test_the_two_fibres_are_the_two_parameter_sets_own():
    assert CV_FIBRE == 0.21
    assert DV_FIBRE == 0.2
    # The view starts at the model's parameters with no classical channel, and the comparison moves the fibre alone.
    assert "Object.freeze({ ...PAGE_DEFAULTS, forwardChannels: 0, backwardChannels: 0 })" in FAMILIES
    assert "onFibre = (params: CvParams, alphaDbPerKm: number): CvParams => ({ ...params, alphaDbPerKm })" in FAMILIES


def test_where_gg02s_curves_end_is_the_references():
    own = {d: _reach(d, CV_FIBRE) for d in cw.DETECTIONS}
    compared = {d: _reach(d, DV_FIBRE) for d in cw.DETECTIONS}
    assert own == {"homodyne": 50.67, "heterodyne": 43.21}
    assert compared == {"homodyne": 53.21, "heterodyne": 45.37}
    # The view's table quotes the first pair, with the excess noise and the efficiency they are for.
    quoted = _squash("".join(re.findall(r'"([^"]*)"', CV_VIEW[CV_VIEW.index("const ANALYSES"):CV_VIEW.index("const drawOf")])))
    assert (f"the key ends at {own['homodyne']} km (homodyne) and {own['heterodyne']} km (heterodyne) of {CV_FIBRE} dB/km fibre"
            in quoted)
    assert (f"with {cw.PAGE_DEFAULTS['xi0']} SNU of excess noise and an efficiency of {cw.PAGE_DEFAULTS['beta']}" in quoted)
    # docs/keyrate.md section 10.7 quotes all four.
    section = KEYRATE[KEYRATE.index("### 10.7 The same rate on `/qkd-protocols`"):KEYRATE.index("## 11. References")]
    text = _squash(section)
    assert f"the homodyne curve ends at {own['homodyne']} km, as on `/cv-qkd`, and the heterodyne curve at {own['heterodyne']} km" in text
    assert f"{DV_FIBRE} dB/km in place of {CV_FIBRE}" in text
    assert f"to {compared['homodyne']} and {compared['heterodyne']} km" in text
    # docs/webui-pages.md quotes the view's pair.
    assert f"ending at {own['homodyne']} and {own['heterodyne']} km at the published parameters" in PAGES_DOC


def test_the_reach_moves_with_the_fibre_in_proportion():
    """The rate depends on the fibre through its transmittance alone, which is what section 10.7 says."""
    for d in cw.DETECTIONS:
        assert abs(_reach(d, DV_FIBRE) - _reach(d, CV_FIBRE) * CV_FIBRE / DV_FIBRE) < 0.02
    p = dict(cw.PAGE_DEFAULTS)
    for km in (5.0, 20.0, 40.0):
        t = cw.fibre_transmittance(CV_FIBRE, km)
        other_km = km * CV_FIBRE / DV_FIBRE
        assert math.isclose(cw.fibre_transmittance(DV_FIBRE, other_km), t, rel_tol=1e-12)
        assert math.isclose(cw.rate_at(dict(p, alpha_db_per_km=DV_FIBRE), other_km, False), cw.rate_at(p, km, False), rel_tol=1e-9)


def test_the_discrete_variable_lengths_the_comparison_quotes_are_the_golden_files():
    assert DV_GOLDEN["max_distance_km"] == {"bb84": 159.6, "bbm92": 310.8, "mdi": 232.1}
    row = next(l for l in CHECKLIST.splitlines() if l.startswith("| 4.4e.14 |"))
    for km in (*DV_GOLDEN["max_distance_km"].values(), _reach("homodyne", DV_FIBRE), _reach("heterodyne", DV_FIBRE)):
        assert str(km) in row, f"row 4.4e.14 does not give {km} km"


# ---- the idealised round ---------------------------------------------------------------

@pytest.mark.parametrize("v_a", [0.5, 4.0, 10.0, 40.0])
def test_the_idealised_rounds_noise_is_the_rate_models(v_a: float):
    """One unit of shot noise on a homodyne result and two on each heterodyne one, referred to the channel input:
    src/lib/sim/gg02Round.ts's measurementNoise, and section 10.7's Var(n) = 1 + chi_tot."""
    for detection, noise, quadratures in (("homodyne", 1.0, 1), ("heterodyne", 2.0, 2)):
        ideal = cw.gg02_terms(v_a, 1.0, 0.0, 1.0, 0.0, 1.0, detection)
        assert math.isclose(ideal["i_ab"], quadratures * 0.5 * math.log2(1 + v_a / noise), rel_tol=1e-12)
        # A channel without loss leaves an eavesdropper nothing.
        assert abs(ideal["chi_be"]) < 1e-12
        # chi_tot at these values is the detector's own noise, which is the noise less the state's unit.
        assert math.isclose(cw.detection_noise(detection, 1.0, 0.0), noise - 1.0, abs_tol=1e-15)
    assert 'export const measurementNoise = (detection: Detection): number => (detection === "homodyne" ? 1 : 2);' in (
        SRC / "lib" / "sim" / "gg02Round.ts").read_text(encoding="utf-8")


def test_the_information_section_10_7_quotes_is_the_references():
    hom = cw.gg02_terms(10.0, 1.0, 0.0, 1.0, 0.0, 1.0, "homodyne")["i_ab"]
    het = cw.gg02_terms(10.0, 1.0, 0.0, 1.0, 0.0, 1.0, "heterodyne")["i_ab"]
    assert f"{hom:.3f} and {het:.3f} bits per symbol at $`V_A = 10`$" in _squash(KEYRATE)
    assert (hom, het) == pytest.approx((0.5 * math.log2(11), math.log2(6)), rel=1e-12)


@pytest.mark.parametrize("detection", ["homodyne", "heterodyne"])
def test_the_rate_follows_the_transmittance_without_excess_noise_and_with_perfect_reconciliation(detection: str):
    """What the view's table says of this model at high loss, and that the published parameters end the key instead."""
    p = dict(cw.PAGE_DEFAULTS, detection=detection, xi0=0.0, beta=1.0)
    per_t = [cw.rate_at(p, km, False) / cw.fibre_transmittance(p["alpha_db_per_km"], km) for km in (100.0, 150.0, 200.0)]
    assert per_t[0] > 0.25
    assert abs(per_t[1] / per_t[0] - 1) < 0.01
    assert abs(per_t[2] / per_t[1] - 1) < 0.002
    assert cw.rate_at(dict(cw.PAGE_DEFAULTS, detection=detection), 100.0, False) == 0.0
    assert ("At high loss this model's rate follows the channel's transmittance while there is no excess noise and "
            "reconciliation is perfect") in _squash("".join(re.findall(r'"([^"]*)"', CV_VIEW)))


# ---- the comparison says what it is ------------------------------------------------------

def test_the_comparison_draws_no_curve_of_its_own():
    code = re.sub(r"/\*.*?\*/", "", COMPARE_VIEW, flags=re.S)
    for own in ("Math.log", "Math.exp", "Math.pow", "Math.sqrt", "gg02Rate(", "ratePoint(", "rateAt("):
        assert own not in code, f"the comparison computes with {own}"
    for through in ("dvCurves(dvKm, dvParams, relayShare, pF)", "cvCurve(d, cvKm, cvHere)", "dvReach(dvParams, relayShare, pF)",
                    "cvReach(cvHere)"):
        assert through in code, through
    # And the file all three views call has no formula either.
    families = re.sub(r"/\*.*?\*/", "", FAMILIES, flags=re.S)
    assert not re.search(r"Math\.(log|exp|pow|sqrt)", families)


# ---- the navigation ----------------------------------------------------------------------

def _nav_groups() -> list[tuple[str, list[str]]]:
    block = LAB_MAP[LAB_MAP.index("export const NAV_GROUPS"):LAB_MAP.index("export const NAV_ORDER")]
    groups = re.findall(r'\{ id: "\w+", title: "([^"]+)", routes: \[([^\]]*)\] \}', block)
    return [(title, re.findall(r'"(/[\w-]*)"', routes)) for title, routes in groups]


def _labels() -> dict[str, str]:
    return dict(re.findall(r'\{ to: "(/[\w-]*)",\s+label: "([^"]+)" \}', APP))


def test_the_navigation_lists_every_route_once():
    groups = _nav_groups()
    assert len(groups) == 8
    listed = [r for _, routes in groups for r in routes]
    routes = re.findall(r'<Route path="(/[\w-]*)" element=', APP)
    assert len(routes) == 18
    assert sorted(listed) == sorted(routes)
    assert len(set(listed)) == 18
    assert listed[0] == "/"


def test_the_navigation_table_in_the_documentation_is_the_one_drawn():
    labels = _labels()
    section = PAGES_DOC[PAGES_DOC.index("## Navigation"):PAGES_DOC.index("## Layout")]
    rows = re.findall(r"^\| ([^|]+?) \| ([^|]+?) \|$", section, re.M)
    documented = [(h, [x.strip() for x in pages.split(",")]) for h, pages in rows if h not in ("Heading", "---")]
    drawn = [(title, [labels[r] for r in routes]) for title, routes in _nav_groups()]
    # Overview is written with its address, the one route whose label does not suggest it.
    documented = [(h, [re.sub(r" \(`/`\)$", "", page) for page in pages]) for h, pages in documented]
    assert documented == drawn
    block = LAB_MAP[LAB_MAP.index("export const KIND_BADGE"):LAB_MAP.index("export interface NavGroup")]
    kinds = {quoted or bare: word for quoted, bare, word in re.findall(r'^  (?:"([^"]+)"|(\w+)): "([^"]+)",$', block, re.M)}
    assert kinds == {"running stack": "live", "simulation": "simulation", "model": "model", "in the browser": "in browser",
                     "diagram": "diagram", "checklist": "checklist", "record": "record"}
    for word in kinds.values():
        assert f"**{word}**" in section, f"the documentation does not give the badge {word!r}"


def test_app_lists_the_routes_in_the_order_the_checklist_numbers_them():
    """App.tsx's `nav` says its order is that of the checklist's rows 4.1.x; the navigation's order is labMap.ts's."""
    order = list(_labels())
    numbered = re.findall(r"^\| 4\.1\.(\d+) \| `(/[\w-]*)(\?tab=\w+)?` \|", CHECKLIST, re.M)
    assert [int(n) for n, *_ in numbered] == list(range(1, len(numbered) + 1))
    # The rows of the four pages that became tabs of `/` keep their numbers and name the tab.
    tabs = re.findall(r'\{ id: "(\w+)", title: "[^"]+", kind: "[^"]+", was: ', LAB_MAP)
    assert len(tabs) == 4
    assert sorted(route + tab for _, route, tab in numbered if tab) == sorted(f"/?tab={t}" for t in tabs)
    routes = [route for _, route, tab in numbered if not tab]
    assert routes == order, "every route has a row in 4.1, in App.tsx's order"
    assert "the order the checklist's rows 4.1.x number them in" in _squash(re.sub(r"\n\s*\* ?", " ", APP))
