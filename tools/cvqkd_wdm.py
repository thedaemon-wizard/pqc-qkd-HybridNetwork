#!/usr/bin/env python3
"""Reference for /cv-qkd: GG02 next to classical channels in the same fibre.

The asymptotic key rate of Gaussian-modulated coherent states with reverse
reconciliation under collective attacks, with the receiver's efficiency and
electronic noise trusted, and the excess noise that spontaneous Raman scattering
from classical channels in the same fibre adds at the receiver, counted as the
eavesdropper's. docs/keyrate.md section 10 derives every formula here.

The browser port is services/webui-frontend/src/lib/sim/cvqkdWdm.ts. Both
reproduce services/webui-frontend/src/lib/sim/cvqkdWdmGolden.json, which this
file writes; tests/test_cvqkd_wdm.py holds this file to its sources and
cvqkdWdm.test.ts holds the port to the golden file.

Standard library only, so it can be read and run without the KME's environment.

    python3 tools/cvqkd_wdm.py --write   # rewrite the golden file
    python3 tools/cvqkd_wdm.py           # print it

Units: variances and excess noise in shot-noise units (SNU), the excess noise
referred to the channel input unless a name says otherwise; powers in watts in
the functions and dBm on the page; lengths in km; the Raman coefficient in
1/(km nm), as the sources quote it.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

GOLDEN = (
    Path(__file__).resolve().parent.parent
    / "services" / "webui-frontend" / "src" / "lib" / "sim" / "cvqkdWdmGolden.json"
)

PLANCK_J_S = 6.62607015e-34   # exact since the 2019 SI
LIGHT_M_PER_S = 299792458.0   # exact

DETECTIONS = ("homodyne", "heterodyne")
POWER_REFERENCES = ("launch", "received")


# ---- the key rate: Fossier et al. (2009), section II, and Qi et al. (2010), Eqs. (21)-(24) ----

def g(nu: float) -> float:
    """Entropy of a thermal state with symplectic eigenvalue nu, in bits: G((nu - 1)/2) in the sources.

    G(x) = (x + 1) log2(x + 1) - x log2 x with x = (nu - 1)/2, which is
    ((nu + 1)/2) log2((nu + 1)/2) - ((nu - 1)/2) log2((nu - 1)/2); the vacuum, nu = 1, has none.
    """
    if nu <= 1.0:
        return 0.0
    hi = (nu + 1.0) / 2.0
    lo = (nu - 1.0) / 2.0
    return hi * math.log2(hi) - (lo * math.log2(lo) if lo > 0.0 else 0.0)


def detection_noise(detection: str, eta: float, v_el: float) -> float:
    """The noise the receiver adds, referred to its input, in SNU (Fossier et al., section II A).

    Homodyne: [(1 - eta) + v_el] / eta. Heterodyne: [1 + (1 - eta) + 2 v_el] / eta,
    the 1 being the shot noise the second quadrature costs and v_el the electronic
    noise of each of its two homodyne arms.
    """
    if detection == "homodyne":
        return ((1.0 - eta) + v_el) / eta
    if detection == "heterodyne":
        return (1.0 + (1.0 - eta) + 2.0 * v_el) / eta
    raise ValueError(f"detection must be one of {DETECTIONS}, not {detection!r}")


def _pair(a: float, b: float) -> tuple[float, float]:
    """The two roots of x^2 - a x + b = 0, largest first, as squares of symplectic eigenvalues.

    The smaller is b over the larger, which keeps its digits when a^2 is far above 4b.
    """
    big = (a + math.sqrt(max(a * a - 4.0 * b, 0.0))) / 2.0
    return big, (b / big if big > 0.0 else 0.0)


#: Below this share of C^2, C^2 - 4D is taken to be at a double root (docs/keyrate.md section 10.1).
CLOSE_ROOTS = 1e-8


def _close_pair(diff: float, product: float) -> tuple[float, float]:
    """The squares of two symplectic eigenvalues from their difference and their product, largest first.

    Near a double root x^2 - C x + D = 0 cannot give them: C^2 - 4D is the difference of two nearly equal numbers,
    its rounding error a part in 1e16 of C^2, and its square root carries that error as a part in 1e8. Given
    lambda_3 - lambda_4 and lambda_3 lambda_4, each computed without that cancellation, they keep their digits, and
    at a double root they are equal: both 1 for a pure state, whose entropy is then 0 exactly.
    """
    big = (math.sqrt(diff * diff + 4.0 * product) + diff) / 2.0
    small = product / big
    return big * big, small * small


def gg02_terms(v_a: float, t: float, xi: float, eta: float, v_el: float, beta: float,
               detection: str = "homodyne") -> dict:
    """I(A:B), the Holevo bound chi(B:E) and the rate beta I(A:B) - chi(B:E), in bits per symbol.

    v_a: Alice's modulation variance; t: the channel's transmittance; xi: its excess
    noise referred to its input; eta and v_el: the receiver's efficiency and electronic
    noise, both trusted (Eve does not control the receiver); beta: the reconciliation
    efficiency. The rate is returned as computed, negative where there is no key.
    """
    v = v_a + 1.0
    chi_line = 1.0 / t - 1.0 + xi
    chi_det = detection_noise(detection, eta, v_el)
    chi_tot = chi_line + chi_det / t
    ratio = (v + chi_tot) / (1.0 + chi_tot)
    i_ab = math.log2(ratio) if detection == "heterodyne" else 0.5 * math.log2(ratio)

    a = v * v * (1.0 - 2.0 * t) + 2.0 * t + t * t * (v + chi_line) ** 2
    b = t * t * (v * chi_line + 1.0) ** 2
    l1, l2 = _pair(a, b)
    sb = math.sqrt(b)
    den = t * (v + chi_tot)
    if detection == "homodyne":
        c = (v * sb + t * (v + chi_line) + a * chi_det) / den
        d = sb * (v + sb * chi_det) / den
    else:
        c = (a * chi_det * chi_det + b + 1.0 + 2.0 * chi_det * (v * sb + t * (v + chi_line))
             + 2.0 * t * (v * v - 1.0)) / (den * den)
        d = ((v + sb * chi_det) / den) ** 2
    l3, l4 = _pair(c, d)
    if detection == "heterodyne" and c * c - 4.0 * d < CLOSE_ROOTS * c * c:
        # C - 2 sqrt(D) is a square, ((V - T(V + chi_line)) chi_het + sqrt(B) - 1)^2 / (T(V + chi_tot))^2, so
        # lambda_3 - lambda_4 needs no square root of C^2 - 4D; lambda_3 lambda_4 is sqrt(D). At T = 1 and xi = 0
        # both are 1 exactly, where the earlier form put lambda_3 a part in 1e8 above 1 and chi(B:E) up to 1.52e-7 bit below 0.
        l3, l4 = _close_pair(abs((v - t * (v + chi_line)) * chi_det + (sb - 1.0)) / den, (v + sb * chi_det) / den)
    chi_be = (g(math.sqrt(l1)) + g(math.sqrt(l2))) - (g(math.sqrt(l3)) + g(math.sqrt(l4)))
    return {"i_ab": i_ab, "chi_be": chi_be, "rate": beta * i_ab - chi_be}


def gg02_rate(v_a, t, xi, eta, v_el, beta, detection="homodyne") -> float:
    return gg02_terms(v_a, t, xi, eta, v_el, beta, detection)["rate"]


# ---- Raman noise: Kumar, Qin and Allaume (2015), Eqs. (5)-(7); Qi et al. (2010), Eqs. (5), (6), (15)-(17) ----

def fibre_transmittance(alpha_db_per_km: float, length_km: float) -> float:
    return 10.0 ** (-alpha_db_per_km * length_km / 10.0)


def photons_per_mode_per_watt_m(lambda_nm: float) -> float:
    """lambda^3 / (h c^2): photons per mode, at the receiver, from 1 W/m of Raman spectral density per wavelength.

    A spectral density p (W per unit wavelength) is p lambda^2 / c per hertz; divided by
    the photon energy h c / lambda that is p lambda^3 / (h c^2) photons per second per hertz,
    which is photons per temporal mode.
    """
    lam = lambda_nm * 1e-9
    return lam ** 3 / (PLANCK_J_S * LIGHT_M_PER_S ** 2)


def raman_at_receiver(length_km: float, alpha_db_per_km: float, lambda_nm: float, coefficient_per_km_nm: float,
                      forward_w: float, backward_w: float) -> tuple[float, float]:
    """Raman photons per mode reaching the receiver, both polarisations: (forward, backward).

    forward_w and backward_w are the summed launch powers of the classical channels that
    run with the quantum signal and against it. One coefficient for every channel, and the
    fibre's loss the same at every wavelength (Kumar et al., Eq. (6) without its 1/2):

        forward:  K beta P_f L e^(-alpha L)
        backward: K beta P_b (1 - e^(-2 alpha L)) / (2 alpha)

    The receiver's homodyne selects one polarisation and the noise is chaotic, so its
    variance at the receiver is 2 x 1/2 x this number (Eq. (5)): this number is also the
    excess noise at the receiver's input, before its own efficiency.
    """
    k = photons_per_mode_per_watt_m(lambda_nm)
    beta_si = coefficient_per_km_nm * 1e-3 * 1e9          # per km per nm -> per m per m
    length_m = length_km * 1e3
    alpha = alpha_db_per_km * math.log(10.0) / 10.0 / 1e3  # per metre
    forward = k * beta_si * forward_w * length_m * math.exp(-alpha * length_m)
    if alpha > 0.0:
        backward = k * beta_si * backward_w * (-math.expm1(-2.0 * alpha * length_m)) / (2.0 * alpha)
    else:
        backward = k * beta_si * backward_w * length_m
    return forward, backward


def raman_excess_noise(length_km, alpha_db_per_km, lambda_nm, coefficient_per_km_nm, forward_w, backward_w):
    """The same noise referred to the channel input, as xi is: the photons at the receiver over the fibre's
    transmittance (Kumar et al., Eq. (7); Qi et al., Eq. (24)). Returns (forward, backward)."""
    t = fibre_transmittance(alpha_db_per_km, length_km)
    f, b = raman_at_receiver(length_km, alpha_db_per_km, lambda_nm, coefficient_per_km_nm, forward_w, backward_w)
    return f / t, b / t


# ---- the page's parameters, and what it draws from them ----

# Qi, Zhu, Qian and Lo (2010), Table 2, as their Fig. 4 uses it: one non-adjacent
# classical channel at 0 dBm, the power defined at the fibre's output (their point B).
# The receiver's efficiency is the DEMUX's transmittance times Bob's, 0.71 x 0.6,
# both trusted (their Eq. (24) refers the noise to the input through both). The
# quantum wavelength of their simulation is not stated; 1550 nm here.
QI2010_FIG4 = {
    "detection": "homodyne", "v_a": 10.0, "eta": 0.426, "v_el": 0.01, "xi0": 0.01, "beta": 0.9,
    "alpha_db_per_km": 0.21, "lambda_nm": 1550.0, "raman_coefficient": 4e-9,
    "forward_channels": 1, "backward_channels": 0, "power_dbm": 0.0, "power_reference": "received",
}
PAGE_DEFAULTS = dict(QI2010_FIG4)
#: The length at which the page draws the rate against power and plays the replay.
PAGE_LENGTH_KM = 20.0
#: The replay's steps: the power per classical channel, in dBm.
REPLAY_POWERS_DBM = (-20.0, -15.0, -10.0, -5.0, 0.0, 5.0, 10.0)
CURVE_MAX_KM = 120.0
CURVE_STEP_KM = 1.0
POWER_MIN_DBM = -30.0
POWER_MAX_DBM = 20.0
POWER_STEP_DBM = 0.5
#: The longest fibre with key is given to a hundredth of a kilometre.
STEPS_PER_KM = 100


def dbm_to_w(dbm: float) -> float:
    return 1e-3 * 10.0 ** (dbm / 10.0)


def launch_power_w(p: dict, length_km: float) -> float:
    """Each channel's launch power: as set, or, when the power is set at the receiving end, that over the fibre."""
    if p["power_reference"] not in POWER_REFERENCES:
        raise ValueError(f"power_reference must be one of {POWER_REFERENCES}")
    w = dbm_to_w(p["power_dbm"])
    return w if p["power_reference"] == "launch" else w / fibre_transmittance(p["alpha_db_per_km"], length_km)


def raman_terms(p: dict, length_km: float) -> tuple[float, float]:
    """(forward, backward) Raman excess noise at the channel input for the page's parameters."""
    w = launch_power_w(p, length_km)
    return raman_excess_noise(length_km, p["alpha_db_per_km"], p["lambda_nm"], p["raman_coefficient"],
                              p["forward_channels"] * w, p["backward_channels"] * w)


def excess_noise(p: dict, length_km: float, with_classical: bool = True) -> float:
    if not with_classical:
        return p["xi0"]
    f, b = raman_terms(p, length_km)
    return p["xi0"] + f + b


def rate_at(p: dict, length_km: float, with_classical: bool = True) -> float:
    """The key rate in bits per symbol at this length, 0 where there is none."""
    t = fibre_transmittance(p["alpha_db_per_km"], length_km)
    r = gg02_rate(p["v_a"], t, excess_noise(p, length_km, with_classical), p["eta"], p["v_el"], p["beta"],
                  p["detection"])
    return r if r > 0.0 else 0.0


def max_distance_km(p: dict, with_classical: bool = True, top_km: float = 1000.0) -> float:
    """The end of the first stretch of fibre that gives key, from 0 km, to 1/STEPS_PER_KM km.

    A 1 km grid finds the first length without key, and bisection the end before it."""
    if rate_at(p, 0.0, with_classical) <= 0.0:
        return 0.0
    lo = 0.0
    hi = None
    step = 1.0
    x = step
    while x <= top_km:
        if rate_at(p, x, with_classical) <= 0.0:
            hi = x
            break
        lo = x
        x += step
    if hi is None:
        return top_km
    while (hi - lo) * STEPS_PER_KM > 0.25:
        mid = (lo + hi) / 2.0
        if rate_at(p, mid, with_classical) > 0.0:
            lo = mid
        else:
            hi = mid
    # A whole number of hundredths over 100, so the port computes the same double.
    return math.floor(lo * STEPS_PER_KM + 1e-9) / STEPS_PER_KM


NULL_KEY_REL_TOL = 1e-12


def null_key_excess_noise(p: dict, length_km: float) -> float | None:
    """The excess noise at the channel input at which the key ends at this length; None if there is no key at all.

    The rate falls as the excess noise rises (tests/test_cvqkd_wdm.py checks it on a
    grid), so there is one crossing and bisection finds it."""
    t = fibre_transmittance(p["alpha_db_per_km"], length_km)

    def rate(xi: float) -> float:
        return gg02_rate(p["v_a"], t, xi, p["eta"], p["v_el"], p["beta"], p["detection"])

    if rate(0.0) <= 0.0:
        return None
    lo, hi = 0.0, 1e-3
    while rate(hi) > 0.0:
        lo, hi = hi, hi * 2.0
        if hi > 1e6:
            return None
    for _ in range(200):
        if hi - lo <= NULL_KEY_REL_TOL * hi:
            break
        mid = (lo + hi) / 2.0
        if rate(mid) > 0.0:
            lo = mid
        else:
            hi = mid
    return lo


def max_power_dbm(p: dict, length_km: float) -> float | None:
    """The power per classical channel, at the page's reference point, at which the key ends at this length.

    The Raman noise is linear in that power, so this is the null-key excess noise less
    the system's own, over the Raman noise of one watt. None without classical channels,
    or where there is no key even without them."""
    if p["forward_channels"] + p["backward_channels"] <= 0:
        return None
    xi_max = null_key_excess_noise(p, length_km)
    if xi_max is None or xi_max <= p["xi0"]:
        return None
    one_watt = dict(p, power_dbm=30.0)
    f, b = raman_terms(one_watt, length_km)
    if f + b <= 0.0:
        return None
    return 10.0 * math.log10((xi_max - p["xi0"]) / (f + b) / 1e-3)


def plob_bound(t: float) -> float:
    """The repeaterless bound, -log2(1 - t) bits per channel use (Pirandola et al. 2017, Eq. (19))."""
    return -math.log2(1.0 - t) if 0.0 < t < 1.0 else math.inf


# ---- the golden file ----

def _rate_cases() -> list[dict]:
    cases = []
    for detection in DETECTIONS:
        for v_a, t, xi, eta, v_el, beta in [
            (10.0, 0.5, 0.01, 0.426, 0.01, 0.9),
            (4.0, 0.126, 0.01, 1.0, 0.0, 0.95),
            (4.71, 0.0096, 0.444e-3 / 0.0096, 0.685, 0.01899, 0.9373),
            (3.5, 0.3162, 0.03, 0.6, 0.003, 0.95),
            (2.0, 0.0316, 0.05, 0.8, 0.05, 0.98),
            (10.0, 0.9, 0.2, 0.5, 0.1, 0.9),
        ]:
            terms = gg02_terms(v_a, t, xi, eta, v_el, beta, detection)
            cases.append({"detection": detection, "v_a": v_a, "t": t, "xi": xi, "eta": eta, "v_el": v_el,
                          "beta": beta, **terms})
    return cases


def _raman_cases() -> list[dict]:
    cases = []
    for length_km, alpha, lam, coeff, fw, bw in [
        (25.0, 0.2, 1531.12, 3e-9, 1e-3, 0.0),
        (25.0, 0.2, 1531.12, 3e-9, 0.0, 1e-3),
        (31.85, 0.21, 1550.0, 4e-9, 1e-3 / fibre_transmittance(0.21, 31.85), 0.0),
        (80.0, 0.2, 1490.0, 2e-9, 5e-3, 2e-3),
        (1.0, 0.0, 1550.0, 3e-9, 1e-3, 1e-3),
    ]:
        f, b = raman_at_receiver(length_km, alpha, lam, coeff, fw, bw)
        fa, ba = raman_excess_noise(length_km, alpha, lam, coeff, fw, bw)
        cases.append({"length_km": length_km, "alpha_db_per_km": alpha, "lambda_nm": lam,
                      "raman_coefficient": coeff, "forward_w": fw, "backward_w": bw,
                      "at_receiver": [f, b], "at_input": [fa, ba]})
    return cases


def _page(p: dict) -> dict:
    lengths = [i * CURVE_STEP_KM for i in range(int(CURVE_MAX_KM / CURVE_STEP_KM) + 1)]
    curve = []
    for length in lengths:
        f, b = raman_terms(p, length)
        curve.append({"length_km": length, "rate_without": rate_at(p, length, False), "rate_with": rate_at(p, length),
                      "raman_forward": f, "raman_backward": b})
    n = int(round((POWER_MAX_DBM - POWER_MIN_DBM) / POWER_STEP_DBM))
    powers = [POWER_MIN_DBM + i * POWER_STEP_DBM for i in range(n + 1)]
    power_curve = [{"power_dbm": pw, "rate": rate_at(dict(p, power_dbm=pw), PAGE_LENGTH_KM)} for pw in powers]
    replay = []
    for pw in REPLAY_POWERS_DBM:
        q = dict(p, power_dbm=pw)
        f, b = raman_terms(q, PAGE_LENGTH_KM)
        replay.append({"power_dbm": pw, "raman_forward": f, "raman_backward": b,
                       "rate": rate_at(q, PAGE_LENGTH_KM)})
    return {
        "parameters": p, "length_km": PAGE_LENGTH_KM, "curve": curve, "power_curve": power_curve, "replay": replay,
        "max_distance_km": {"without": max_distance_km(p, False), "with": max_distance_km(p)},
        "null_key_excess_noise": null_key_excess_noise(p, PAGE_LENGTH_KM),
        "max_power_dbm": max_power_dbm(p, PAGE_LENGTH_KM),
    }


def qi2010_fig4() -> dict:
    """Qi et al. (2010), Fig. 4: the curves with no, one and 38 non-adjacent channels at 0 dBm, read from the figure."""
    model = {}
    doubled = {}
    for m in (0, 1, 38):
        q = dict(QI2010_FIG4, forward_channels=m)
        model[str(m)] = max_distance_km(q)
        if m:
            doubled[str(m)] = max_distance_km(dict(q, raman_coefficient=2 * q["raman_coefficient"]))
    return {
        "source": "B. Qi, W. Zhu, L. Qian, H.-K. Lo, New J. Phys. 12, 103042 (2010), Table 2 and Fig. 4; arXiv:1006.0726",
        "parameters": QI2010_FIG4,
        "read_from_figure": {
            "how": ("Pixel positions in the arXiv HTML rendering of Fig. 4 (695 x 522 px; the frame's 0 to 60 km "
                    "span 539 px, 0.11 km per px): the last pixel of each curve, and the no-channel curve's height "
                    "on its log axis at 10, 20 and 30 km."),
            "max_distance_km": {"0": 50.65, "1": 31.84, "38": 9.91},
            "rate_without_classical": {"10": 0.1747, "20": 0.05817, "30": 0.01937},
            "tolerance_km": 0.5, "tolerance_rate_relative": 0.05,
        },
        "model": {
            "max_distance_km": model,
            "rate_without_classical": {str(k): rate_at(QI2010_FIG4, float(k), False) for k in (10, 20, 30)},
        },
        "doubled_raman_coefficient": {"max_distance_km": doubled},
    }


#: Hajomer et al. (2025), Table 1, the 120 km row: heterodyne, the receiver's efficiency and
#: electronic noise trusted, the excess noise given at the channel's output.
HAJOMER2025_120KM = {"detection": "heterodyne", "v_a": 4.71, "t": 0.0096, "xi_at_output": 0.444e-3,
                     "eta": 0.685, "v_el": 18.99e-3, "beta": 0.9373, "symbol_rate_baud": 125e6}


def hajomer2025() -> dict:
    h = HAJOMER2025_120KM
    r = gg02_rate(h["v_a"], h["t"], h["xi_at_output"] / h["t"], h["eta"], h["v_el"], h["beta"], h["detection"])
    return {
        "source": ("A. A. E. Hajomer, I. Derkach, V. C. Usenko, U. L. Andersen, T. Gehring, Phys. Rev. Lett. 135, "
                   "170804 (2025), Table 1 and the text; arXiv:2502.17388v2"),
        "parameters": h, "reported_kbit_s": 48.3, "tolerance_relative": 0.01,
        "model_rate_bits_per_symbol": r, "model_kbit_s": r * h["symbol_rate_baud"] / 1e3,
    }


def kumar2015() -> dict:
    """Kumar, Qin and Alleaume (2015): the shape of their Eq. (6), and their section III's two numbers."""
    alpha = 0.2
    alpha_per_km = alpha * math.log(10.0) / 10.0
    f = raman_at_receiver(25.0, alpha, 1531.12, 3e-9, 1e-3, 0.0)[0]
    b = raman_at_receiver(25.0, alpha, 1531.12, 3e-9, 0.0, 1e-3)[1]
    return {
        "source": "R. Kumar, H. Qin, R. Alleaume, New J. Phys. 17, 043027 (2015), Eqs. (5)-(7), section III and Fig. 2b; arXiv:1412.1403",
        "forward_peak_km": 1.0 / alpha_per_km,
        "peak_over_plateau": 2.0 / math.e,
        "figure_2b": {
            "how": ("Pixel positions in the arXiv HTML rendering of Fig. 2b (1754 x 1240 px): the backward fit's "
                    "level from 77 to 80 km and the forward fit's highest point, for 8 mW and 5 mW."),
            "8_mW": {"backward_plateau": 0.01068, "forward_peak": 0.00754, "forward_peak_km": 21.7},
            "5_mW": {"backward_plateau": 0.00707, "forward_peak": 0.00505, "forward_peak_km": 20.6},
            "text": "in the forward scattering direction Raman noise reaches a maximum at 1/alpha ~ 21 km",
            "tolerance_ratio_relative": 0.05, "tolerance_peak_km": 1.5,
        },
        "section_iii": {
            "reported_forward": 1.3e-3, "reported_backward": 1.6e-3,
            "model_forward": f, "model_backward": b,
            "note": ("0 dBm, 25 km, 3e-9 /(km nm), 1531.12 nm, 0.2 dB/km, no DEMUX loss as section III assumes: "
                     "the model is about 10 % above both numbers, which the paper gives to two digits; with the 0.5 dB "
                     "add-drop loss of its section IV both round to the paper's."),
            "tolerance_relative": 0.12,
        },
    }


def golden() -> dict:
    return {
        "comment": ("Written by tools/cvqkd_wdm.py. Rates in bits per symbol; excess noise in shot-noise units, "
                    "referred to the channel input unless named at_receiver; powers in W."),
        "constants": {"planck_j_s": PLANCK_J_S, "light_m_per_s": LIGHT_M_PER_S},
        "rate_cases": _rate_cases(),
        "raman_cases": _raman_cases(),
        "page": _page(PAGE_DEFAULTS),
        "replay_powers_dbm": list(REPLAY_POWERS_DBM),
        "qi2010_fig4": qi2010_fig4(),
        "hajomer2025_table1_120km": hajomer2025(),
        "kumar2015": kumar2015(),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="rewrite the golden file")
    text = json.dumps(golden(), indent=1) + "\n"
    if ap.parse_args().write:
        GOLDEN.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
