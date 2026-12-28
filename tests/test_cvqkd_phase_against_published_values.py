"""The phase model of /cv-qkd's tab A against photon counts, published numbers and a published figure (section 10.10).

1. What n photons are worth. The reference pulse is read by counting photons on the detectors, with no shot-noise unit
   in the drawing: V_error must be the variance of the phase read, within four standard errors (criterion of 2026-12-28).
   Until that day the code took E_R^2 of Marie and Alleaume's Eq. (14) for the pulse's mean photon number, and counted
   v_el once for heterodyne detection's two arms: V_error was four times what the counts give, and 3.3 times with
   v_el = 0.5. E_R is an amplitude in shot-noise units (Soh et al., arXiv:1503.04763, whose V_R it is, say so), where
   n photons have E_R^2 = 4 n.
2. Two published statements in photons, both found before this test was written: B. Qi et al., Phys. Rev. X 5, 041009
   (2015), arXiv:1503.00662, "about 0.001" for 1,000 photons at a heterodyne detector of 50 % efficiency; and the survey's
   phase-recovery noise (Laudenbach et al., arXiv:1703.09278v3, the last equation of its section on it),
   V_mod V_PT / (2 N n), for a pilot read by heterodyne detection. Qi et al.'s measurement with 100 photons is a
   weaker check: it excludes the old form and leaves the new one a range.
3. Marie and Alleaume's figure of the sequential design's key rate (arXiv:1605.03642v2), read from its vector drawing
   to 1.6 %. The criterion, 5 % at every point to 5 km before a curve's end and ends within 1 km, failed for all seven
   curves with the text's formulas as printed (1.8 times the drawn rate at 0 km). One definition was then varied at a
   time. With a rate per pulse sent, half of which are references, and the electronic noise v_el / G in place of Eq.
   (19)'s 2 v_el / G, the three curves at V_drift = 0.001 and 45 dB of modulator dynamics or more meet it: 109 points
   within 2.7 %. The other four do not, and what they assume was not found. The points hold both, so that a change shows.
"""
from __future__ import annotations

import math
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import cvqkd_run as cr  # noqa: E402

DRAWS = 400_000
LO_PHOTONS = 1e8


def _v_error(detection, eta, v_el, photons, averaged=1.0):
    link = {"detection": detection, "eta": eta, "v_el": v_el, "v_a": 10.0}
    return cr.phase_variances(link, dict(cr.PHASE_DEFAULTS, pilot_photons=photons, pilots_averaged=averaged))["v_error"]


def _homodyne(rng, photons, phase, eta, v_el):
    """The difference of the two detectors' photon counts behind a balanced splitter, over the shot noise's deviation."""
    signal = math.sqrt(photons) * complex(math.cos(phase), math.sin(phase))
    counts = [rng.poisson(eta * abs(signal + sign * math.sqrt(LO_PHOTONS)) ** 2 / 2, DRAWS) for sign in (1, -1)]
    return (counts[0] - counts[1]) / math.sqrt(eta * LO_PHOTONS) + rng.normal(0.0, math.sqrt(v_el), DRAWS)


@pytest.mark.parametrize("detection", ["homodyne", "heterodyne"])
@pytest.mark.parametrize("eta, v_el", [(1.0, 0.0), (0.6, 0.0), (0.6, 0.5)])
def test_v_error_is_the_variance_of_a_phase_read_from_counts(detection, eta, v_el):
    rng = np.random.default_rng(20261228)
    photons = 1000.0
    each = photons / 2 if detection == "heterodyne" else photons  # the split sends half of the pulse to each receiver
    # The second receiver's local oscillator is a quarter turn on.
    cosine, sine = (_homodyne(rng, each, phase, eta, v_el) for phase in (0.0, math.pi / 2))
    drawn = float(np.var(np.arctan2(sine, cosine)))
    assert abs(_v_error(detection, eta, v_el, photons) - drawn) <= 4 * drawn * math.sqrt(2 / DRAWS)


def test_the_published_statements_in_photons():
    assert _v_error("heterodyne", 0.5, 0.0, 1000.0) == pytest.approx(0.001, rel=1e-12)
    # Measured: 0.039 with 10,000 photons, 0.054 with 100, each to 0.001. A phase is corrected by the mean of two
    # references; whether the signal pulse was as weak, and the electronic noise then (0.83 SNU elsewhere in the
    # paper), is not said.
    rise, error = 0.054 - 0.039, 0.001 * math.sqrt(2)
    least = _v_error("heterodyne", 0.5, 0.0, 100.0) / 2
    assert least < rise < 3 * _v_error("heterodyne", 0.5, 0.83, 100.0) / 2
    assert 4 * least > rise + 3 * error  # the least the form before 2026-12-28 could give
    v_mod, n_averaged, photons = 10.0, 7.0, 300.0
    assert v_mod * _v_error("heterodyne", 1.0, 0.0, photons, n_averaged) == pytest.approx(v_mod / (2 * n_averaged * photons), rel=1e-12)


# V_drift, the modulator's dynamics (dB), km, the drawn rate, ours over it, and the V_A and E_R^2 that maximise ours.
FIGURE = [
    (0.001, 80, 0.00, 2.2230e-01, 0.985, 17.986, 71967),
    (0.001, 80, 32.21, 2.0555e-02, 0.978, 6.738, 92359),
    (0.001, 80, 59.35, 1.2649e-03, 1.024, 4.022, 133254),
    (0.001, 60, 0.00, 2.0880e-01, 0.981, 15.851, 6756),
    (0.001, 60, 31.20, 1.9921e-02, 0.987, 6.041, 8541),
    (0.001, 60, 57.57, 1.3466e-03, 0.979, 3.625, 12133),
    (0.001, 45, 0.00, 1.5750e-01, 0.995, 10.022, 955),
    (0.001, 45, 23.08, 2.4806e-02, 0.986, 4.617, 1100),
    (0.001, 45, 48.44, 1.8421e-03, 1.001, 2.570, 1467),
    (0.001, 30, 20.04, 3.4468e-03, 1.119, 1.319, 96),
    (0.2, 80, 0.00, 1.8712e-02, 1.076, 0.744, 13924),
    (0.2, 80, 19.02, 2.0880e-03, 1.855, 0.577, 18986),
]


def _individual_attacks(v_a, g, xi):
    """beta I(A:B) - I(B:E) of the paper's annex, Eve holding the receiver's noise; beta = 0.95."""
    v, chi = v_a + 1, (2 - g) / g + xi
    chi_e = g * (2 - xi) ** 2 / (math.sqrt(2 - 2 * g + g * xi) + math.sqrt(xi)) ** 2 + 1
    return 0.95 / 2 * math.log2((v + chi) / (1 + chi)) - math.log2(g * (v + chi) * (v + chi_e) / ((chi_e + 1) * (v + 1))) / 2


@pytest.mark.parametrize("v_drift, dynamics, km, drawn, ratio, v_a, e_r2", FIGURE)
def test_the_figure_of_the_sequential_design(v_drift, dynamics, km, drawn, ratio, v_a, e_r2):
    g = 0.7 * 10 ** (-0.02 * km)
    fixed = 0.01 + 0.01 / g  # technical and electronic noise, SNU at the input
    # The paper's chi is that of the whole line, so the "receiver" of the page's function is the line here.
    link = {"detection": "heterodyne", "eta": g, "v_el": g * fixed / 2, "v_a": v_a}
    model = {"linewidth_hz": v_drift / (2 * math.pi), "pilot_interval": 1.0, "symbol_rate_hz": 1.0, "pilot_photons": e_r2 / 4,
             "pilots_averaged": 1.0}
    rate = _individual_attacks(v_a, g, fixed + cr.phase_excess(link, model) + e_r2 * 10 ** (-dynamics / 10)) / 2
    assert rate / drawn == pytest.approx(ratio, abs=0.002)
    assert (abs(ratio - 1) <= 0.027) == (v_drift < 0.1 and dynamics >= 45)
