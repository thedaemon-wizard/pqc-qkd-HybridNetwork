"""/cv-qkd's run with Bob's local oscillator generated at the receiver, its phase tracked from pilots.

tools/cvqkd_run.py's phase model (docs/keyrate.md section 10.10) is a model of the page's own
simulation, after Marie and Alleaume (2017), arXiv:1605.03642v2, Phys. Rev. A 95, 012316, and
the survey of Laudenbach et al. (2018), arXiv:1703.09278v3, Adv. Quantum Technol. 1, 1800011,
chapter 9.4; equation numbers as in those arXiv versions. The residual phase after pilot-based
correction adds excess noise 2 V_A (1 - exp(-V_est / 2)) (the first paper's Eq. (8)) at the
channel's input, with V_est the drift since the reference (its Eq. (18)) plus the estimation
variance of the references averaged (its Eq. (14); the survey's Eqs. (9.49) to (9.54)).

The thresholds were registered before either implementation's first run (2026-12-14; the
frozen text's SHA-256 is 5c5bdd60a697299b0aca60443393d68678880117d439c3a165972173cb2576a2,
kept outside the repository with the run's notes):

  1  with the option off (absent, or on: false) the run is the one without it, bit for bit;
  2  the small-V limit: relative difference to V_A V_est within V_est / 4, evaluated without
     the cancellation of 1 - exp(-V_est / 2) — at V_est = 1e-6 the double's resolution is
     0.04 % of this bound, so the implementation's own value is held to the bound plus
     2 eps / V_est and this file says so;
  3  the first paper's null-key statement, V_drift = 0.1 / V_A: xi_phase equals
     0.1 (1 - 0.025 / V_A) within 1 %;
  4  the mean of xi-hat over drawn blocks against xi + xi_phase within four standard errors
     (drawn in the browser's port, src/lib/sim/cvqkdPhase.test.ts, which shares no sampler
     with anything here);
  5  the expected finite rate with the option on is lower than without (strictly so where a
     key remains) and non-increasing as the linewidth grows — the strict form registered
     fails where the rate is 0 for every block, and the two tests say so rather than
     changing the registered wording;
  6  that rate equals the one at xi + xi_phase relative 1e-12;
  7  this reference against the browser's port through cvqkdPhaseGolden.json, relative 1e-9;
  8  xi_phase is strictly increasing in linewidth and pilot interval and strictly decreasing
     in the photons per reference and the references averaged.

All of these passed while V_error was four times too high for the photons it was given, since each holds
the model to its own closed forms. It was corrected on 2026-12-28; the thresholds are unchanged, and
tests/test_cvqkd_phase_against_published_values.py holds V_error to photon counts and published numbers.
"""

from __future__ import annotations

import importlib.util
import json
import math
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("cvqkd_run", ROOT / "tools" / "cvqkd_run.py")
cr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cr)

GOLDEN = json.loads(cr.PHASE_GOLDEN.read_text(encoding="utf-8"))
PREREGISTRATION_SHA256 = "5c5bdd60a697299b0aca60443393d68678880117d439c3a165972173cb2576a2"


def on(**kw) -> dict:
    return dict(cr.PHASE_DEFAULTS, on=True, **kw)


def page(detection: str = "homodyne") -> dict:
    return cr.page_link(detection)


def test_the_frozen_text_is_named():
    assert re.fullmatch(r"[0-9a-f]{64}", PREREGISTRATION_SHA256)


def test_the_golden_file_is_what_the_reference_writes():
    assert json.loads(json.dumps(cr.phase_golden())) == GOLDEN, "run: python3 tools/cvqkd_run.py --write"
    assert len(GOLDEN["cases"]) == 80
    assert len(GOLDEN["limits"]) == 4 and len(GOLDEN["null_key"]) == 4 and len(GOLDEN["rates"]) == 4


# ---- the closed forms ------------------------------------------------------------------

def test_the_variance_is_the_drift_plus_the_estimation_variance():
    link = page()
    m = on()
    v = cr.phase_variances(link, m)
    assert v["v_drift"] == pytest.approx(2 * math.pi * 1e4 * (10 / 1e9), rel=1e-15)
    chi = (1 - link["eta"]) / link["eta"] + link["v_el"] / link["eta"]
    assert v["chi"] == pytest.approx(chi, rel=1e-15)
    assert v["v_error"] == pytest.approx((chi + 1) / (10 * 4e3), rel=1e-15)  # E_R^2 = 4 n in shot-noise units
    assert v["v_est"] == pytest.approx(v["v_drift"] + v["v_error"], rel=1e-15)
    xi = cr.phase_excess(link, m)
    assert xi == pytest.approx(2 * link["v_a"] * (1 - math.exp(-v["v_est"] / 2)), rel=1e-15)


def test_heterodyne_receives_both_quadratures_in_its_chi():
    link = page("heterodyne")
    v = cr.phase_variances(link, on())
    assert v["chi"] == pytest.approx((2 - link["eta"]) / link["eta"] + 2 * link["v_el"] / link["eta"], rel=1e-15)


def test_the_small_V_limit_is_V_A_V_est_within_V_est_over_4():
    link = page()
    for row in GOLDEN["limits"]:
        v = row["v_est"]
        # the closed form without the cancellation of 1 - exp(-v / 2) at v = 1e-6
        exact = 2 * link["v_a"] * -math.expm1(-v / 2)
        assert abs(exact - link["v_a"] * v) / (link["v_a"] * v) <= v / 4
        # and the reference's own value, at a symbol rate that makes the drift v
        m = on(pilot_interval=1.0, pilot_photons=1e12, pilots_averaged=1e6,
               symbol_rate_hz=2 * math.pi * cr.PHASE_DEFAULTS["linewidth_hz"] / v)
        got = cr.phase_variances(link, m)["v_est"]
        assert abs(got - v) / v <= 1e-5
        xi = cr.phase_excess(link, m)
        resolution = 2 * math.ulp(1.0) / v
        assert abs(xi - link["v_a"] * got) / (link["v_a"] * got) <= v / 4 + resolution


def test_the_null_key_statement_gives_0_1_SNU_within_1_percent():
    for row in GOLDEN["null_key"]:
        assert abs(row["xi_phase"] - row["linear"]) / row["linear"] <= 0.01


def test_xi_phase_is_strictly_monotone_in_each_input():
    link = page()
    base = cr.phase_excess(link, on())
    assert cr.phase_excess(link, on(linewidth_hz=2e4)) > base
    assert cr.phase_excess(link, on(linewidth_hz=5e3)) < base
    assert cr.phase_excess(link, on(pilot_interval=20)) > base
    assert cr.phase_excess(link, on(pilot_interval=5)) < base
    assert cr.phase_excess(link, on(pilot_photons=2e3)) < base
    assert cr.phase_excess(link, on(pilots_averaged=20)) < base


# ---- the option off leaves the run as it was -------------------------------------------

def test_an_absent_model_is_the_defaults_with_the_option_off():
    assert cr.phase_of(None) == cr.PHASE_DEFAULTS
    assert cr.PHASE_DEFAULTS["on"] is False
    link = page()
    s = dict(cr.RUN_DEFAULTS)
    off = dict(s, phase=dict(cr.PHASE_DEFAULTS, on=False, linewidth_hz=9e9))
    assert cr.expected_finite_rate(link, off) == cr.expected_finite_rate(link, s)


# ---- the rate --------------------------------------------------------------------------

def test_the_rate_with_the_option_on_is_lower_where_a_key_remains():
    link = page()
    s = dict(cr.RUN_DEFAULTS)
    off = cr.expected_finite_rate(link, s)["rate"]
    got = cr.expected_finite_rate(link, dict(s, phase=on()))["rate"]
    assert 0 < got < off


def test_the_rate_does_not_rise_with_the_linewidth():
    link = page()
    s = dict(cr.RUN_DEFAULTS)
    rs = [cr.expected_finite_rate(link, dict(s, phase=on(linewidth_hz=row["linewidth_hz"])))["rate"]
          for row in GOLDEN["rates"]]
    assert all(b <= a for a, b in zip(rs, rs[1:]))
    assert rs[0] > rs[1]
    assert rs[2] == 0 and rs[3] == 0


def test_the_option_acts_as_raising_the_channels_excess_noise():
    link = page("heterodyne")
    m = on()
    raised = dict(link, xi=link["xi"] + cr.phase_excess(link, m))
    s = dict(cr.RUN_DEFAULTS, block_symbols=1e10)
    with_model = cr.expected_finite_rate(link, dict(s, phase=m))["rate"]
    without = cr.expected_finite_rate(raised, s)["rate"]
    assert abs(with_model - without) / max(without, 1e-12) <= 1e-12
    assert with_model > 0
