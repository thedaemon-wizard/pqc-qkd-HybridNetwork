"""The decoy-state BB84 rate against a commercial system's published measurements (docs/keyrate.md section 3.1).

Data: J. Horgan et al., "QKD Network Characterisation and Coexistence Datasets with Standardised Performance Metrics and
Experimental Methods", Zenodo 21792844 (2026), CC BY 4.0, file characterisation_toshiba_production_full_sweep.csv: the
medians of QBER and SecureKeyRate_bps at each whole decibel of its attenuator. Nothing here was measured by this project.
The fit is that of J. Horgan, I. Dey, H. Bennouri and D. C. Kilper, arXiv:2611.26925v1, a preprint by three of the data
set's authors: Eq. (14), the asymptotic rate times a factor for the detectors' dead time, with the three values they set.
"""
import importlib.util
import math
from pathlib import Path

import numpy as np
import yaml
from scipy.optimize import least_squares

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("protocol_rates", ROOT / "tools" / "protocol_rates.py")
pr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pr)

# attenuation in dB, QBER, secret key rate in bit/s
SWEEP = np.array([
    (6, .0202, 2434401), (7, .0207, 1998029), (8, .0207, 1663336), (9, .0209, 1393608), (10, .0207, 1160784),
    (11, .0203, 941380), (12, .0218, 731420), (13, .0225, 582923), (14, .0222, 482376), (15, .0210, 416093),
    (16, .0212, 340160), (17, .0216, 270536), (18, .0222, 209514), (19, .0228, 167263), (20, .0239, 130329),
    (21, .0255, 107485), (22, .0266, 84424), (23, .0286, 66555), (24, .0321, 48596), (25, .0320, 38751),
    (26, .0356, 28173), (27, .0432, 18411), (28, .0473, 11844), (29, .0518, 7740), (30, .0584, 4210)])
LOSS, QBER, RATE = SWEEP.T
MU, E_D, F_EC, CLOCK_HZ = 0.5, 0.02, 1.16, 1e9        # the paper's "Analysis Method"; "GHz-clocked"
ETA = 1e-3                                            # a receiver efficiency: only its ratio to the background matters


def db(x):
    return 10 * np.log10(x)


MEASURED = db(RATE / CLOCK_HZ) + LOSS                 # key per pulse over the channel's transmittance, the paper's NNKR


def model(level, noise_loss, dead_time_loss=None):
    """NNKR in dB and QBER. `noise_loss`: where the background equals the signal; `dead_time_loss`: where dead time halves the count."""
    y0 = MU * ETA * 10 ** (-noise_loss / 10)
    kappa = math.exp(-MU) * (1 - pr.h2(E_D)) - F_EC * pr.h2(E_D)
    eta = ETA * 10 ** (-LOSS / 10)
    nnkr = level + db([pr.bb84_rate(e, MU, y0, E_D, F_EC) / (MU * e * kappa) for e in eta])
    if dead_time_loss is not None:
        nnkr = nnkr - db(1 + 10 ** ((dead_time_loss - LOSS) / 10))
    return nnkr, np.array([pr.bb84_terms(e, MU, y0, E_D)[1] for e in eta])


def fit(start):
    r = least_squares(lambda p: model(*p)[0] - MEASURED, start)
    return r.x, math.sqrt(np.mean(r.fun ** 2))


def test_the_published_fit_of_a_commercial_system_is_met():
    (level, noise, dead), rms = fit([-18.0, 40.0, 3.0])
    # Horgan et al., "Testbed Measurements": N0 = -18.3 dB, Ln = 41.4 dB, Ls = 4.3 dB, 0.28 dB rms
    assert abs(level + 18.3) < 0.1 and abs(noise - 41.4) < 0.5 and abs(dead - 4.3) < 0.3 and rms < 0.28


def test_without_dead_time_the_rate_is_too_high_at_low_loss():
    p, rms = fit([-18.0, 40.0])
    assert rms > 0.5
    assert 1.3 < 10 ** ((model(*p)[0][0] - MEASURED[0]) / 10) < 1.45


def test_at_the_shipped_defaults_dead_time_would_leave_half():
    """docs/keyrate.md section 7: the paper's Eq. (13) for two detectors, at config/qkd_params.yaml's own dead time."""
    c = yaml.safe_load((ROOT / "config" / "qkd_params.yaml").read_text(encoding="utf-8"))
    ph, src = c["physical"], c["source"]
    eta = ph["detector_efficiency"] * 10 ** (-ph["fiber_attenuation_db_per_km"] * ph["link_length_km"] / 10)
    clicks = sum(src[f"prob_{k}"] * (1 - math.exp(-src[f"intensity_{k}"] * eta)) for k in ("signal_mu", "decoy_1_nu1", "decoy_2_nu2"))
    per_detector = clicks * float(src["pulse_rate_hz"]) / 2
    assert abs(1 / (1 + per_detector * float(c["detector"]["dead_time_s"])) - 0.50) < 0.005


def test_the_qber_of_that_fit_follows_the_measured_one_and_falls_below_it_at_high_loss():
    p, _ = fit([-18.0, 40.0, 3.0])
    short = QBER - model(*p)[1]
    assert np.all(np.abs(short[LOSS <= 23]) < 0.002)
    assert np.all(short[LOSS >= 27] > 0.003) and np.all(np.abs(short) < 0.006)
