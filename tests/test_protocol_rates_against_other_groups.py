"""/qkd-protocols's rates beside numbers this project did not make (docs/keyrate.md section 9.5).

MDI-QKD: the measured Z-basis gains of P. Chan, J. A. Slater, I. Lucio-Martinez, A. Rubenok and W. Tittel, "Modeling a
measurement-device-independent quantum key distribution system", arXiv:1204.0738, Table 2, with the detector of Table 1.
BBM92: the event-by-event simulation of I. Cvitić, D. Peraković and J. Bošnjak, Zenodo 25695147, CC BY 4.0, file
runs/A_full/l1s_validation.csv (five seeds of 0.2 s; its columns sifted_mc, sifted_ci95, qber_mc, qber_ci95). TNO's
formula is beside this one in tests/test_tno_asymptotic_rates_are_pinned.py, which runs where TNO is installed.
Decoy-state BB84: the best signal intensities of Ma, Qi, Zhao and Lo, arXiv:quant-ph/0503005v5, section III.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import protocol_rates as pr  # noqa: E402

# loss in dB, mean photon number of both senders, measured gain
CHAN_Z = [
    (9.0, 0.50, 1.667e-4), (9.0, 0.26, 5.01e-5), (9.0, 0.100, 7.3e-7),
    (13.6, 0.49, 5.57e-5), (13.6, 0.254, 1.47e-5), (13.6, 0.101, 2.72e-6),
    (18.2, 0.49, 2.02e-5), (18.2, 0.25, 5.1e-6), (18.2, 0.099, 9.2e-7),
    (22.7, 0.50, 1.07e-5), (22.7, 0.24, 3.01e-6), (22.7, 0.100, 4.07e-7),
    (27.2, 0.50, 2.94e-6), (27.2, 0.25, 7.1e-7), (27.2, 0.103, 1.31e-7),
]


def _gain_of_one_bell_state(loss_db, mu):
    """Half of the model's gain: their relay announces one of the two Bell states. The loss is split evenly, which moves
    the gain by less than 1 % at the lengths of their arms."""
    eta = 0.145 * 10 ** (-loss_db / 20)
    return pr.mdi_gain_rect(eta, eta, mu, mu, 1.83e-5, 0.0)[0] / 2


def test_the_mdi_gain_is_the_measured_one_with_nothing_fitted():
    ratio = {(loss, mu): _gain_of_one_bell_state(loss, mu) / q for loss, mu, q in CHAN_Z}
    # Two sets of rows leave the others in the table itself: at 22.7 dB the Z gain is 0.68 to 0.81 of the X gain, on the
    # other lines 0.46 to 0.59; and at 9.0 dB and 0.1 photons it is 0.05, one tenth, which looks like the exponent.
    odd = {k for k in ratio if k[0] == 22.7 or k == (9.0, 0.100)}
    assert all(0.87 < r < 1.02 for k, r in ratio.items() if k not in odd), ratio
    assert all(0.55 < ratio[k] < 0.80 for k in odd if k[0] == 22.7)
    assert ratio[9.0, 0.100] / 10 == pytest.approx(0.93, abs=0.02)


# km between the users, simulated coincidences a second in one basis with the 95 % interval, simulated QBER with its interval
CVITIC_BBM92 = [
    (0, 404126, 1685, 0.018557, 0.000737), (10, 256529, 783, 0.019647, 0.000833), (20, 162529, 494, 0.020537, 0.001128),
    (40, 64998, 411, 0.021329, 0.001711), (60, 26122, 550, 0.022130, 0.002103), (80, 10391, 371, 0.023981, 0.005838),
    (100, 4096, 178, 0.023453, 0.008766),
]


@pytest.mark.parametrize("km,coincidences,ci_c,qber,ci_q", CVITIC_BBM92)
def test_the_bbm92_gain_and_qber_are_those_of_a_simulation_event_by_event(km, coincidences, ci_c, qber, ci_q):
    eta = 0.8 * 10 ** (-(0.2 * km / 2 + 0.5) / 10)
    q, e = pr.bbm92_gain_qber(eta, eta, 0.01, 2 * 100 / 80e6, 0.015)
    assert 0.5 * 80e6 * q == pytest.approx(coincidences, abs=ci_c)
    assert e == pytest.approx(qber, abs=ci_q)


@pytest.mark.parametrize("f,published", [(1.0, 0.54), (1.22, 0.48)])
def test_the_best_signal_intensity_is_the_published_one(f, published):
    # The GYS experiment without background, for which the paper prints both numbers.
    best = pr.best_over(lambda mu: pr.bb84_rate(1e-3, mu, 0.0, 0.033, f))
    assert best[1] == pytest.approx(published, abs=0.006)
