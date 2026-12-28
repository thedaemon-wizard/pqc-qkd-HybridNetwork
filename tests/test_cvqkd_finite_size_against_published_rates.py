"""The finite-size rate of /cv-qkd's tab A against rates other groups published (docs/keyrate.md section 10.6).

Two experiments of one laboratory print every number their finite-size rate needs, and state the formula, which is
Leverrier, Grosshans and Grangier's: f (1 - alpha)(1 - FER) [beta I(A:B) - chi(B:E) - Delta(n)], homodyne detection.

  Z  Y. Zhang et al., Phys. Rev. Lett. 125, 010502 (2020), arXiv:2001.02555, Table I: six fibres from 27.27 to 202.81 km,
     with the worst-case excess noise and the finite-size rate of each.
  G  Y. Zhang et al., Quantum Sci. Technol. 4, 035006 (2019), arXiv:1709.04618, appendices C and E: 48 blocks over the
     Guangzhou fibre, with the asymptotic and the finite-size rate of each. Eight of them are quoted here.

The criteria, written on 2026-12-28. The first two were seen by hand arithmetic to hold before they were written down,
the others were not:

  1  Z, worst-case excess noise: xi_max is the printed value to 0.0001, with the 1e12 symbols the paper states at
     202.81 km and one other number for the remaining five, whose block length it does not state (1e11 does it).
  2  G, asymptotic less finite rate, 1.658423906 kbit/s in every row: f (1 - alpha)(1 - FER) Delta(1e10) to 1e-6.
  3  Z, rate: the printed value lies in the range that half a unit in the last printed digit of the inputs leaves. At
     99.31 km it is 0.1 % below that range, and inside it once the printed rate's own rounding, 0.4 %, is counted, which
     the criterion had left out; the test counts it.
  4  G, rates: every row within 2 %.

Criterion 3 holds with the Holevo bound at the estimated transmittance and the worst-case noise. The run takes the
largest bound over the interval of t, by design, and is 5 % below the printed rate at 140.52 km, where that matters most.
Criterion 4 failed when the electronic noise was trusted (19 to 41 % too high): the paper's appendix C gives the mode
that carries it to Eve, and with that, as written there, the 48 rows agree to between 0.02 and 0.05 %.

A third source does not agree with itself: Fig. 3 of Jouguet et al. (2012), the last test here.
"""
from __future__ import annotations

import itertools
import math
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import cvqkd_run as cr  # noqa: E402
import cvqkd_wdm as wdm  # noqa: E402

EPS = 1e-10
PULSES = 5e6 * 0.9  # f (1 - alpha), pulses/s, in both papers

# Loss (dB), length (km), beta, frame error rate, V_A, xi, worst-case xi, v_el, rate (bit/s), and the symbols of a block.
# The rates are printed to three digits, or to a thousandth of a bit per second and better.
ZHANG_2020 = [
    (4.36, 27.27, 0.95, 0.5, 14.37, 0.0015, 0.0016, 0.1216, 2.78e5, 1e11),
    (8.29, 49.30, 0.95, 0.5, 14.14, 0.0033, 0.0037, 0.1881, 0.62e5, 1e11),
    (11.68, 69.53, 0.96, 0.1, 14.12, 0.0049, 0.0058, 0.2411, 4.28e4, 1e11),
    (15.89, 99.31, 0.96, 0.1, 14.53, 0.0063, 0.0085, 0.1893, 1.18e4, 1e11),
    (23.46, 140.52, 0.96, 0.1, 14.23, 0.0086, 0.0219, 0.2717, 318.85, 1e11),
    (32.45, 202.81, 0.98, 0.9, 7.65, 0.0081, 0.0383, 0.1523, 6.214, 1e12),
]
ETA_2020 = 0.6134

# Block, signal-to-noise ratio, beta, xi, v_el, asymptotic and finite rate (kbit/s); 11.62 dB, frame error rate 0.1.
GUANGZHOU = [
    (1, 0.030241, 0.949997, 0.042136, 0.392581912, 8.579503464, 6.921079558),
    (7, 0.030522, 0.95, 0.042205, 0.379741876, 8.658056183, 6.999632277),
    (13, 0.028429, 0.950264, 0.045778, 0.481301599, 5.914846678, 4.256422772),
    (19, 0.028431, 0.950198, 0.045295, 0.481217627, 6.165721806, 4.507297901),
    (25, 0.028312, 0.950236, 0.045654, 0.487436318, 5.936894638, 4.278470733),
    (31, 0.028482, 0.95007, 0.045612, 0.478548565, 6.00545574, 4.347031835),
    (37, 0.028073, 0.950348, 0.046308, 0.500088447, 5.520168261, 3.861744355),
    (43, 0.02827, 0.950066, 0.045812, 0.489642361, 5.825124611, 4.166700705),
]
ETA_2019, LOSS_2019, BLOCK_2019 = 0.612, 11.62, 1e10


def _link(loss, beta, v_a, xi, v_el, eta=ETA_2020):
    return {"detection": "homodyne", "v_a": v_a, "eta": eta, "v_el": v_el, "beta": beta, "xi": xi, "transmittance": 10 ** (-loss / 10)}


def _estimate(link, n):
    return cr.estimate(cr.expected_stats(link, n), link, EPS)


def _rate_at_the_estimates(link, n):
    """Bits per symbol with chi(B:E) at the estimated transmittance and the worst-case excess noise."""
    e = _estimate(link, n)
    i_ab = 0.5 * math.log2(1 + e["slope"] ** 2 * link["v_a"] / e["noise_var"])
    chi = wdm.gg02_terms(link["v_a"], link["transmittance"], e["xi_max"], link["eta"], link["v_el"], link["beta"], "homodyne")["chi_be"]
    return link["beta"] * i_ab - chi - cr.finite_size_delta(n, EPS, EPS)


def _rate_of_the_run(link, n):
    """The run's own rate for a block all of whose symbols serve the estimation and the key, as the papers' do."""
    split = {"kept": n, "symbols": n, "kept_pairs": n}
    return cr.finite_rate(_estimate(link, n), link, split, {"eps_smooth": EPS, "eps_pa": EPS})["rate"]


@pytest.mark.parametrize("loss, km, beta, fer, v_a, xi, worst, v_el, printed, n", ZHANG_2020)
def test_the_worst_case_excess_noise_is_the_printed_one(loss, km, beta, fer, v_a, xi, worst, v_el, printed, n):
    link = _link(loss, beta, v_a, xi, v_el)
    assert abs(_estimate(link, n)["xi_max"] - worst) <= 1e-4
    if km > 100:  # and it tells one block length from the next
        assert abs(_estimate(link, n / 10)["xi_max"] - worst) > 0.02


@pytest.mark.parametrize("loss, km, beta, fer, v_a, xi, worst, v_el, printed, n", ZHANG_2020)
def test_the_rate_is_the_printed_one_within_its_rounding(loss, km, beta, fer, v_a, xi, worst, v_el, printed, n):
    per_second = PULSES * (1 - fer)
    halves = itertools.product((-1, 1), repeat=6)
    box = [per_second * _rate_at_the_estimates(_link(loss + a * 0.005, beta + b * 5e-5, v_a + c * 0.005, xi + d * 5e-5,
                                                     v_el + e * 5e-5, ETA_2020 + f * 5e-5), n) for a, b, c, d, e, f in halves]
    half = 0.005 * 10 ** math.floor(math.log10(printed)) if printed > 1e3 else 0.0
    assert min(box) - half <= printed <= max(box) + half
    link = _link(loss, beta, v_a, xi, v_el)
    assert per_second * _rate_at_the_estimates(link, n) == pytest.approx(printed, rel=0.01)
    # The run's extra caution, and two controls: the electronic noise given to Eve, and no correction Delta(n).
    ours = per_second * _rate_of_the_run(link, n)
    assert ours / printed == pytest.approx({140.52: 0.948, 202.81: 0.974}.get(km, 1.0), abs=0.005)
    if km > 100:
        untrusted = _link(loss + 10 * math.log10(1 + v_el), beta, v_a, xi, 0.0)
        assert per_second * _rate_at_the_estimates(untrusted, n) < 0.99 * min(box)
        assert ours + per_second * cr.finite_size_delta(n, EPS, EPS) > 1.5 * max(box)


@pytest.mark.parametrize("block, snr, beta, xi, v_el, asymptotic, finite", GUANGZHOU)
def test_the_field_trials_blocks(block, snr, beta, xi, v_el, asymptotic, finite):
    kilobits = PULSES * (1 - 0.1) / 1e3
    correction = kilobits * cr.finite_size_delta(BLOCK_2019, EPS, EPS)
    assert asymptotic - finite == pytest.approx(correction, rel=1e-6)
    t = 10 ** (-LOSS_2019 / 10)
    v_a = snr * (1 + v_el + ETA_2019 * t * xi) / (ETA_2019 * t)
    assert v_a == pytest.approx(1.0005, abs=2e-4)  # the same modulation in every row, which the paper does not print
    theirs = {**_link(LOSS_2019, beta, v_a, xi, 0.0, ETA_2019), "transmittance": t / (1 + v_el)}
    rate = kilobits * cr.asymptotic_rate(theirs)
    assert rate == pytest.approx(asymptotic, rel=1e-3)
    assert rate - correction == pytest.approx(finite, rel=1.5e-3)
    trusted = kilobits * cr.asymptotic_rate(_link(LOSS_2019, beta, v_a, xi, v_el, ETA_2019))
    assert trusted > 1.15 * asymptotic


def test_jouguet_2012_figure_3_is_not_what_its_caption_gives():
    """Read from the figure's vector drawing in arXiv:1206.6357: at 0 km its asymptotic curve is at 0.6315 bit per pulse.

    That is above beta I(A:B) at the caption's V_A = 2.5, xi = 0.01, eta = 0.6, v_el = 0.01 and beta = 0.95, so no bound
    on Eve's information gives it. The finite curves are therefore no check of this code either way.
    """
    link = _link(0.0, 0.95, 2.5, 0.01, 0.01, 0.6)
    assert 0.95 * wdm.gg02_terms(2.5, 1.0, 0.01, 0.6, 0.01, 0.95, "homodyne")["i_ab"] < 0.622 < 0.6315
    assert cr.asymptotic_rate(link) == pytest.approx(0.889 * 0.6315, rel=2e-3)
    assert cr.asymptotic_rate({**link, "transmittance": 10**-2.4}) == pytest.approx(2.49 * 2.928e-4, rel=2e-3)
