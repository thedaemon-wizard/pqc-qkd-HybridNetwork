"""The improved two-way CV-QKD protocol in its continuous-mode form: the reference for /cv-qkd's third tab.

After Sun, Ma, Wang, Yu, Chen and Guo, "Continuous-Mode Analysis of Improved Two-Way CV-QKD", Symmetry 18, 382
(2026), doi:10.3390/sym18020382, with its equation numbers. The preprint, arXiv:2601.19348v1, has the same equations
under other numbers and other mode-matching coefficients in section 4. A model of the page's own simulation, not a
test of any device: nothing here is measured.

The protocol: both parties prepare continuous-mode coherent states; Bob sends his state to Alice; Alice
interferes it with her own state through a beam splitter of transmittance TA; Alice measures one output with
homodyne detection and sends the other back to Bob, who measures it with heterodyne detection (TB = 1/2). The
four mode-matching coefficients ηm_AA, ηm_AB, ηm_BA, ηm_BB (Table 1) are each the squared overlap of the state's
envelope ξ and the detector's effective envelope Ξ_DSP (Eq. (15)); σ_SNU (Eq. (8)) normalizes the receiver's shot
noise. This reference computes the mode-matching coefficients, σ_SNU, the covariance matrices' elements of the
ideal scenario (Eqs. (26)-(27)) and of finite-size adaptive normalization (Eqs. (29) and (39)), the finite-size bounds
t_min and σ_max² (Eqs. (22)-(23), z from Eqs. (24)-(25)), the mutual information I_AB (Eq. (41)) and Δ(n) (Eq. (17)).
The Holevo bound (Eqs. (42)-(49)) is evaluated on both covariance matrices: S(E) - S(E|xB,pB) from the symplectic
eigenvalues of the seven-mode covariance matrix (B2 and B1 split by Bob's heterodyne, A1 by Alice's, each adding a
vacuum mode, which is why Eq. (43) sums seven terms) after the gamma_k transform of Eqs. (45)-(46) with k of Eq.
(47), k = T sqrt(T_A) sqrt(ηm_BB) sqrt((V_B - 1)/(V_B + 1)), and the conditional covariance of Eq. (48), conditioned
on xB (B4) and pB (B6) with Eq. (45)'s output order B4,B3,B5,B6,A2,A1X,A1P (five modes left, Eq. (49)'s five
terms). A covariance matrix whose symplectic eigenvalues are not all at least 1 is not physical and gives None.
The ideal scenario is the paper's: perfect mode matching (ηm = 1, so I_AB of Eq. (41) with ηm_AB = 1) and the
asymptotic regime. The finite-size scenario uses Eqs. (22)-(23), sigma_max^2 = sigma^2 + z sigma^2 sqrt(2/m), and
Eq. (16): K_finite = (n/N) [β_R I_AB - (S_BE)_εPE - Δ(n)]. m and ε_PE are not given in the paper; m = N/2 and
ε_PE = 1e-10 are this repository's choices. The longest fibre with key in each scenario is found by bisection
on the length; at the paper's parameters it is 48.59 km ideal and 38.17 km practical (m = N/2), against the
48.27 km and 38.04 km the paper reports. With 0.97 for all four coefficients, as in the preprint, the practical one is
31.49 km, against its 31.38 km. tests/test_cvqkd_two_way.py builds the same state from first principles (two-mode
squeezed vacua, beam splitters and entangling-cloner channels) and checks the paper's Eq. (27) against it.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

GOLDEN = Path(__file__).resolve().parent.parent / "services" / "webui-frontend" / "src" / "lib" / "sim" / "cvqkdTwoWayGolden.json"

# The paper's section 4 parameters (V_A = V_B = 20, T_A = 0.8, ε = 0.1, β_R = 0.95, α = 0.2 dB/km, N = 1e8 and the
# mode-matching coefficients 0.97 over the fibre, AB and BA, and 0.995 within a station, AA and BB), with m = N/2 and
# ε_PE = 1e-10, which the paper does not give, and the page's own envelope model (σ_A, σ_B, σ_DSP) used only when etaSource is "envelopes".
DEFAULTS = {
    "VA": 20.0, "VB": 20.0, "TA": 0.8, "eps": 0.1, "beta": 0.95, "N": 1e8, "m": 5e7, "epsPe": 1e-10,
    "etaSource": "set", "etaLong": 0.97, "etaLocal": 0.995,
    "sigmaA": 1.0, "sigmaB": 1.0, "sigmaDsp": 0.78, "muLo": 1e4, "dtS": 1e-9, "gDsp": 1.0,
    "alphaDbPerKm": 0.2, "lengthKm": 20.0,
}

REPORTED = {"idealMaxKm": 48.27, "practicalMaxKm": 38.04, "oneWayMaxKm": 25.27, "advantagePct": 50,
            "excessNoiseRatioAt50Km": 3, "etaLong": 0.97, "etaLocal": 0.995, "N": 1e8,
            "tolerableEpsAt30KmAbove": 0.1, "oneWayTolerableEpsAt30Km": 0.08,
            "tolerableEpsAt50KmAbove": 0.05, "oneWayTolerableEpsAt50Km": 0.0182}


def transmittance(p: dict) -> float:
    return 10 ** (-p["alphaDbPerKm"] * p["lengthKm"] / 10)


def chi(T: float, eps: float) -> float:
    return (1 - T) / T + eps


def mode_matching(sigma_xi: float, sigma_dsp: float) -> float:
    return 2 * sigma_xi * sigma_dsp / (sigma_xi * sigma_xi + sigma_dsp * sigma_dsp)


def mode_coefficients(p: dict) -> dict:
    """Table 1's four coefficients: set directly, as the paper's simulations set them (one value for the two paths over
    the fibre, one for the two within a station), or computed from the page's Gaussian envelopes (Eq. (15) for two Gaussian envelopes)."""
    if p.get("etaSource", "set") == "set":
        return {"aa": p["etaLocal"], "ab": p["etaLong"], "ba": p["etaLong"], "bb": p["etaLocal"]}
    return {"aa": mode_matching(p["sigmaA"], p["sigmaDsp"]), "ab": mode_matching(p["sigmaA"], p["sigmaDsp"]),
            "ba": mode_matching(p["sigmaB"], p["sigmaDsp"]), "bb": mode_matching(p["sigmaB"], p["sigmaDsp"])}


def snu_normalization(p: dict) -> float:
    return math.sqrt((p["muLo"] / (p["dtS"] * p["dtS"])) * p["gDsp"] * p["gDsp"])


def z_of(eps_pe: float) -> float:
    lo, hi = 0.0, 10.0
    for _ in range(60):
        mid = (lo + hi) / 2
        v = 0.5 * math.erfc(mid / math.sqrt(2))
        if v > eps_pe / 2:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def finite_size_bounds(T: float, eps: float, p: dict) -> dict:
    z = z_of(p["epsPe"])
    sigma2 = 1 + T * eps
    t_min = math.sqrt(T) - z * math.sqrt(sigma2 / (p["m"] * p["VA"]))
    sigma_max2 = sigma2 + z * sigma2 * math.sqrt(2 / p["m"])
    return {"tMin": t_min, "sigmaMax2": sigma_max2, "z": z, "sigma2": sigma2}


def ideal_covariance_elements(T: float, p: dict, legs: tuple[float, float] | None = None) -> dict:
    """Eq. (27). With `legs` = (eps_f, eps_r), this page's assumption, not the paper's: the forward leg (Bob to Alice)
    and the return leg (Alice to Bob) each have their own excess noise referred to their input (a fibre that carries
    classical channels, whose Raman noise differs by direction). The forward leg's noise enters every term the mode
    sent by Bob carries (VA2, CB2A2 and the T T_A (V_B + chi) of VB2); the return leg's only VB2's other chi. Without
    `legs` both are p["eps"], as in the paper, and the result is the same to the last bit."""
    if legs is None:
        chi_f = chi_r = chi(T, p["eps"])
    else:
        chi_f, chi_r = chi(T, legs[0]), chi(T, legs[1])
    VB1 = p["VB"]
    VB2 = T * ((1 - p["TA"]) * p["VA"] + chi_r + T * p["TA"] * (p["VB"] + chi_f))
    VA2 = p["TA"] * p["VA"] + T * (1 - p["TA"]) * (p["VB"] + chi_f)
    VA1 = p["VA"]
    CB2B1 = T * math.sqrt(p["TA"] * (p["VB"] * p["VB"] - 1))
    CB1A2 = -math.sqrt(T * (1 - p["TA"]) * (p["VB"] * p["VB"] - 1))
    CB2A2 = math.sqrt(T * (1 - p["TA"]) * p["TA"]) * (p["VA"] - T * (p["VB"] + chi_f))
    CB2A1 = math.sqrt(T * (1 - p["TA"]) * (p["VA"] * p["VA"] - 1))
    CA2A1 = math.sqrt(p["TA"] * (p["VA"] * p["VA"] - 1))
    out = {"VB1": VB1, "VB2": VB2, "VA2": VA2, "VA1": VA1, "CB2B1": CB2B1, "CB1A2": CB1A2,
           "CB2A2": CB2A2, "CB2A1": CB2A1, "CA2A1": CA2A1}
    if legs is None:
        out["chi"] = chi_f
    else:
        out["chiF"], out["chiR"] = chi_f, chi_r
    return out


def fan_covariance_elements(t_min: float, sigma_max2: float, p: dict, eta: dict) -> dict:
    VB1 = p["VB"]
    VB2 = t_min * (1 - p["TA"]) * (eta["ab"] * p["VA"] + (1 - eta["ab"])) + (sigma_max2 - t_min) \
        + t_min * p["TA"] * (t_min * eta["bb"] * p["VB"] + t_min * (1 - eta["bb"]) + (sigma_max2 - t_min))
    VA2 = p["TA"] * (eta["aa"] * p["VA"] + (1 - eta["aa"])) \
        + (1 - p["TA"]) * (t_min * eta["ba"] * p["VB"] + t_min * (1 - eta["ba"]) + (sigma_max2 - t_min))
    VA1 = p["VA"]
    CB2B1 = t_min * math.sqrt(p["TA"] * eta["bb"] * (p["VB"] * p["VB"] - 1))
    CB1A2 = -math.sqrt(t_min * (1 - p["TA"]) * eta["ba"] * (p["VB"] * p["VB"] - 1))
    bracket = math.sqrt(eta["ab"] * eta["aa"]) * p["VA"] + math.sqrt(1 - eta["ab"]) * math.sqrt(1 - eta["aa"]) \
        - (t_min * math.sqrt(eta["bb"] * eta["ba"]) * p["VB"] + t_min * math.sqrt(1 - eta["bb"]) * math.sqrt(1 - eta["ba"])
           + sigma_max2 - t_min)
    CB2A2 = math.sqrt(t_min * (1 - p["TA"]) * p["TA"]) * bracket
    CB2A1 = math.sqrt(t_min * (1 - p["TA"]) * eta["ab"] * (p["VA"] * p["VA"] - 1))
    CA2A1 = math.sqrt(p["TA"] * eta["aa"] * (p["VA"] * p["VA"] - 1))
    return {"VB1": VB1, "VB2": VB2, "VA2": VA2, "VA1": VA1, "CB2B1": CB2B1, "CB1A2": CB1A2,
            "CB2A2": CB2A2, "CB2A1": CB2A1, "CA2A1": CA2A1}


def mutual_information(T: float, p: dict, eta_ab: float, legs: tuple[float, float] | None = None) -> float:
    """Eq. (41); with `legs` = (eps_f, eps_r), this page's assumption (see ideal_covariance_elements): the forward
    leg's chi is the one Alice's beam splitter passes on (T^2 T_A (chi + 1)), the return leg's the one added on the
    way back (T chi)."""
    if legs is None:
        chi_f = chi_r = chi(T, p["eps"])
    else:
        chi_f, chi_r = chi(T, legs[0]), chi(T, legs[1])
    num = T * T * p["TA"] * (chi_f + 1) + T * chi_r + 1 + T * (1 - p["TA"]) * (eta_ab * p["VA"] + 1 - eta_ab)
    den = T * T * p["TA"] * (chi_f + 1) + T * chi_r + 1 + T * (1 - p["TA"])
    return math.log2(num / den)


def delta_of(n: float) -> float:
    return 7 * math.sqrt(math.log2(2 / 1e-10) / n) + (2 / n) * math.log2(1 / 1e-10)



def scalar_covariance(e: dict) -> np.ndarray:
    """The four-mode covariance matrix Eq. (26)/(20) as an 8x8 scalar matrix, quadratures [xB2,pB2,xB1,pB1,xA2,pA2,xA1,pA1]."""
    g = np.zeros((8, 8))
    diag = [e["VB2"], e["VB2"], e["VB1"], e["VB1"], e["VA2"], e["VA2"], e["VA1"], e["VA1"]]
    for i, d in enumerate(diag):
        g[i, i] = d

    def pair(i: int, j: int, v: float) -> None:
        g[i, j] = v
        g[j, i] = v

    pair(0, 2, e["CB2B1"]); pair(1, 3, -e["CB2B1"])
    pair(0, 4, e["CB2A2"]); pair(1, 5, e["CB2A2"])
    pair(0, 6, e["CB2A1"]); pair(1, 7, -e["CB2A1"])
    pair(2, 4, e["CB1A2"]); pair(3, 5, -e["CB1A2"])
    pair(4, 6, e["CA2A1"]); pair(5, 7, -e["CA2A1"])
    return g


def seven_mode_covariance(e: dict) -> np.ndarray:
    """Eq. (14)'s 14x14 covariance matrix of the seven modes B2X,B2P,B1X,B1P,A2,A1X,A1P (after the heterodyne beam splitters)."""
    i2 = np.eye(2)
    c = np.zeros((14, 14))

    def block(i: int, j: int, b: np.ndarray) -> None:
        c[2 * i:2 * i + 2, 2 * j:2 * j + 2] = b
        c[2 * j:2 * j + 2, 2 * i:2 * i + 2] = b.T

    block(0, 0, (1 + e["VB2"]) / 2 * i2)
    block(1, 1, (1 + e["VB2"]) / 2 * i2)
    block(2, 2, (1 + e["VB1"]) / 2 * i2)
    block(3, 3, (1 + e["VB1"]) / 2 * i2)
    block(4, 4, e["VA2"] * i2)
    block(5, 5, (1 + e["VA1"]) / 2 * i2)
    block(6, 6, (1 + e["VA1"]) / 2 * i2)
    block(0, 1, (1 - e["VB2"]) / 2 * i2)
    c1 = np.diag([e["CB2B1"] / 2, -e["CB2B1"] / 2])
    block(0, 2, c1); block(0, 3, -c1); block(1, 2, -c1); block(1, 3, c1)
    c2 = e["CB2A2"] / math.sqrt(2) * i2
    block(0, 4, c2); block(1, 4, -c2)
    c3 = np.diag([e["CB2A1"] / 2, -e["CB2A1"] / 2])
    block(0, 5, c3); block(0, 6, -c3); block(1, 5, -c3); block(1, 6, c3)
    block(2, 3, (1 - e["VB1"]) / 2 * i2)
    c4 = np.diag([e["CB1A2"] / math.sqrt(2), -e["CB1A2"] / math.sqrt(2)])
    block(2, 4, c4); block(3, 4, -c4)
    c5 = np.diag([e["CA2A1"] / math.sqrt(2), -e["CA2A1"] / math.sqrt(2)])
    block(4, 5, c5); block(4, 6, -c5)
    block(5, 6, (1 - e["VA1"]) / 2 * i2)
    return c


def transformed_covariance(e: dict, T: float, TA: float, VB: float, eta_bb: float = 1.0) -> np.ndarray:
    """Eqs. (45)-(47): reorder Eq. (14) to B2X,B1X,B1P,B2P,A2,A1X,A1P, apply gamma_k to B2X/B1X and B1P/B2P, leave
    A2,A1X,A1P; k = T sqrt(T_A) sqrt(ηm_BB) sqrt((V_B - 1)/(V_B + 1)) (Eq. (47))."""
    c = seven_mode_covariance(e)
    perm = [0, 1, 4, 5, 6, 7, 2, 3, 8, 9, 10, 11, 12, 13]
    cin = c[np.ix_(perm, perm)]
    k = T * math.sqrt(TA) * math.sqrt(eta_bb) * math.sqrt((VB - 1) / (VB + 1))
    gk = np.array([[1, 0, -k, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, k, 0, 1]], float)
    u = np.zeros((14, 14))
    u[0:4, 0:4] = gk
    u[4:8, 4:8] = gk
    u[8:14, 8:14] = np.eye(6)
    return u @ cin @ u.T


def conditional_covariance(ab: np.ndarray) -> np.ndarray:
    """Eq. (48): modes B3,B5,A2,A1X,A1P conditioned on xB (x quadrature of B4) and pB (p quadrature of B6).
    Eq. (45)'s output order is B4,B3,B5,B6,A2,A1X,A1P, so B5 is [4,5] and B6 is [6,7]."""
    rem = [2, 3, 4, 5, 8, 9, 10, 11, 12, 13]
    b4 = [0, 1]
    b6 = [6, 7]
    c_b4 = ab[np.ix_(rem, b4)]
    c_b6 = ab[np.ix_(rem, b6)]
    gamma_b4 = ab[np.ix_(b4, b4)]
    gamma_b6 = ab[np.ix_(b6, b6)]
    xx = np.diag([1.0, 0.0])
    xp = np.diag([0.0, 1.0])
    return ab[np.ix_(rem, rem)] - c_b4 @ np.linalg.pinv(xx @ gamma_b4 @ xx) @ c_b4.T \
        - c_b6 @ np.linalg.pinv(xp @ gamma_b6 @ xp) @ c_b6.T


def symplectic_eigenvalues(gamma: np.ndarray, n_modes: int) -> list[float] | None:
    """The n positive symplectic eigenvalues of a 2n x 2n covariance matrix (eigenvalues of i Omega gamma); None if not physical."""
    omega = np.zeros((2 * n_modes, 2 * n_modes))
    for i in range(0, 2 * n_modes, 2):
        omega[i, i + 1] = 1.0
        omega[i + 1, i] = -1.0
    vals = np.linalg.eigvals(1j * omega @ gamma)
    out = []
    for x in vals:
        if abs(x.imag) > 1e-7:
            return None
        if x.real > 0:
            out.append(float(x.real))
    if len(out) != n_modes:
        return None
    return sorted(out)


def g_of(lam: float) -> float:
    if lam <= 1:
        return 0.0
    a = (lam + 1) / 2
    b = (lam - 1) / 2
    return a * math.log2(a) - b * math.log2(b)


def holevo_ideal(T: float, p: dict, legs: tuple[float, float] | None = None) -> dict | None:
    """Eqs. (42)-(49) on the ideal covariance matrix Eq. (26)-(27): S(E) - S(E|xB,pB); `legs` as in
    ideal_covariance_elements (Eve purifies both legs' noise, so the bound is still S(AB) - S(AB|xB,pB))."""
    e = ideal_covariance_elements(T, p, legs)
    l = symplectic_eigenvalues(scalar_covariance(e), 4)
    if l is None:
        return None
    ab = transformed_covariance(e, T, p["TA"], p["VB"])
    lc = symplectic_eigenvalues(conditional_covariance(ab), 5)
    if lc is None:
        return None
    se = sum(g_of(x) for x in l)
    sc = sum(g_of(x) for x in lc)
    return {"symplectic": l, "entropyE": se, "conditionalSymplectic": lc, "entropyCond": sc, "holevo": se - sc}


def holevo_fan(t_min: float, sigma_max2: float, p: dict, eta: dict) -> dict | None:
    """Eqs. (42)-(49) on the finite-size covariance matrix Eq. (29) and (39); None when that matrix is not physical."""
    e = fan_covariance_elements(t_min * t_min, sigma_max2, p, eta)
    l = symplectic_eigenvalues(scalar_covariance(e), 4)
    if l is None:
        return None
    ab = transformed_covariance(e, transmittance(p), p["TA"], p["VB"], eta["bb"])
    lc = symplectic_eigenvalues(conditional_covariance(ab), 5)
    if lc is None:
        return None
    se = sum(g_of(x) for x in l)
    sc = sum(g_of(x) for x in lc)
    return {"symplectic": l, "entropyE": se, "conditionalSymplectic": lc, "entropyCond": sc, "holevo": se - sc}

def summary(p: dict) -> dict:
    T = transmittance(p)
    eta = mode_coefficients(p)
    bounds = finite_size_bounds(T, p["eps"], p)
    ideal = ideal_covariance_elements(T, p)
    fan = fan_covariance_elements(bounds["tMin"] * bounds["tMin"], bounds["sigmaMax2"], p, eta)
    iab = mutual_information(T, p, eta["ab"])
    iab_ideal = mutual_information(T, p, 1.0)
    n = max(0.0, p["N"] - p["m"])
    delta = delta_of(n) if n > 0 else float("inf")
    holevo_ideal_v = holevo_ideal(T, p)
    holevo_fan_v = holevo_fan(bounds["tMin"], bounds["sigmaMax2"], p, eta)
    # The ideal scenario is perfect mode matching and the asymptotic regime: I_AB with ηm_AB = 1.
    ideal_rate = p["beta"] * iab_ideal - holevo_ideal_v["holevo"] if holevo_ideal_v else None
    finite_rate = (n / p["N"]) * (p["beta"] * iab - holevo_fan_v["holevo"] - delta) \
        if n > 0 and holevo_fan_v else None
    return {"T": T, "chi": chi(T, p["eps"]), "eta": eta, "sigmaSnu": snu_normalization(p), "bounds": bounds,
            "ideal": ideal, "fan": fan, "iab": iab, "iabIdeal": iab_ideal, "delta": delta, "holevoIdeal": holevo_ideal_v,
            "holevoFan": holevo_fan_v, "idealRate": ideal_rate, "finiteRate": finite_rate}


_WDM = None


def _wdm():
    """tools/cvqkd_wdm.py, the one-way model's reference beside this file, loaded by its path as the tests load this one."""
    global _WDM
    if _WDM is None:
        import importlib.util  # noqa: PLC0415
        spec = importlib.util.spec_from_file_location("cvqkd_wdm", Path(__file__).with_name("cvqkd_wdm.py"))
        _WDM = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_WDM)
    return _WDM


def ideal_rate_with_legs(p: dict, legs: tuple[float, float]) -> float | None:
    """This page's assumption, not the paper's: the ideal-scenario rate (perfect mode matching, asymptotic) when the
    forward and return legs have excess noise eps_f and eps_r referred to their inputs. None when not physical."""
    T = transmittance(p)
    h = holevo_ideal(T, p, legs)
    return None if h is None else p["beta"] * mutual_information(T, p, 1.0, legs) - h["holevo"]


def leg_raman(p: dict, wdm: dict) -> tuple[float, float]:
    """The Raman noise of each leg, referred to its input, from the classical channels in tab C's fibre (this page's
    assumption): `wdm` holds the shared section's channels in tools/cvqkd_wdm.py's keys, forward_channels running
    A to B and backward_channels B to A, as on tab A. The return leg (A to B) has forward_channels with it and
    backward_channels against it; the forward leg (B to A) the other way round. Length and loss are tab C's own.
    Returns (xi_f, xi_r)."""
    wd = _wdm()
    q = dict(wdm, alpha_db_per_km=p["alphaDbPerKm"])
    with_r, against_r = wd.raman_terms(q, p["lengthKm"])
    swapped = dict(q, forward_channels=wdm["backward_channels"], backward_channels=wdm["forward_channels"])
    with_f, against_f = wd.raman_terms(swapped, p["lengthKm"])
    return with_f + against_f, with_r + against_r


LENGTH_MAX_KM = 200.0
HALVINGS = 50


def rate_at(p: dict, scenario: str) -> float | None:
    """The ideal rate (ηm = 1, asymptotic) or the finite-size rate of Eq. (16) at p; None when the matrix is not physical."""
    T = transmittance(p)
    if scenario == "ideal":
        h = holevo_ideal(T, p)
        return None if h is None else p["beta"] * mutual_information(T, p, 1.0) - h["holevo"]
    eta = mode_coefficients(p)
    n = max(0.0, p["N"] - p["m"])
    if n <= 0:
        return None
    b = finite_size_bounds(T, p["eps"], p)
    h = holevo_fan(b["tMin"], b["sigmaMax2"], p, eta)
    return None if h is None else (n / p["N"]) * (p["beta"] * mutual_information(T, p, eta["ab"]) - h["holevo"] - delta_of(n))


def _bisect(f, lo: float, hi: float) -> float | None:
    if f(lo) <= 0 or f(hi) > 0:
        return None
    for _ in range(HALVINGS):
        mid = (lo + hi) / 2
        if f(mid) > 0:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def max_distance_km(p: dict, scenario: str) -> float | None:
    """The longest fibre with a positive rate in the ideal or finite-size scenario, by bisection on [0, 200] km;
    None when there is no key at 0 km or still key at 200 km."""
    def f(length: float) -> float:
        r = rate_at(dict(p, lengthKm=length), scenario)
        return -1.0 if r is None else r
    return _bisect(f, 0.0, LENGTH_MAX_KM)


def max_excess_noise(p: dict, length_km: float, scenario: str = "practical") -> float | None:
    """The most tolerable excess noise at a length (the paper's Fig. 5), by bisection on ε in [0, 1]."""
    def f(eps: float) -> float:
        r = rate_at(dict(p, lengthKm=length_km, eps=eps), scenario)
        return -1.0 if r is None else r
    return _bisect(f, 0.0, 1.0)


def one_eta(p: dict) -> dict:
    """The paper's Fig. 5 keeps the fibre's coefficient for all four, to compare with the one-way protocol fairly (section 4)."""
    return dict(p, etaLocal=p["etaLong"])


def golden() -> dict:
    cases = []
    for length in (0.0, 10.0, 20.0, 50.0):
        for va, vb, ta, eps in ((20.0, 20.0, 0.8, 0.1), (10.0, 20.0, 0.8, 0.1), (20.0, 20.0, 0.5, 0.2)):
            for source, value in (("set", (0.97, 0.995)), ("set", (0.9, 0.97)), ("envelopes", 0.78), ("envelopes", 1.0), ("envelopes", 0.6)):
                extra = {"etaSource": "set", "etaLong": value[0], "etaLocal": value[1]} if source == "set" else {"etaSource": "envelopes", "sigmaDsp": value}
                p = dict(DEFAULTS, lengthKm=length, VA=va, VB=vb, TA=ta, eps=eps, **extra)
                cases.append({"params": p, **summary(p)})
    fig5 = one_eta(DEFAULTS)
    reproduced = {"idealMaxKm": max_distance_km(DEFAULTS, "ideal"), "practicalMaxKm": max_distance_km(DEFAULTS, "practical"),
                  "tolerableEpsAt30Km": max_excess_noise(fig5, 30.0), "tolerableEpsAt50Km": max_excess_noise(fig5, 50.0)}
    # This page's assumption (not the paper's): each leg's own Raman noise from classical channels in the fibre.
    legs = []
    wdm = _wdm()
    for length in (5.0, 20.0, 40.0):
        for fwd, bwd, dbm, ref in ((1, 0, 0.0, "received"), (0, 1, 0.0, "received"), (1, 1, -5.0, "launch"), (3, 2, 2.0, "received")):
            p = dict(DEFAULTS, lengthKm=length)
            w = dict(wdm.PAGE_DEFAULTS, forward_channels=fwd, backward_channels=bwd, power_dbm=dbm, power_reference=ref)
            xi_f, xi_r = leg_raman(p, w)
            T = transmittance(p)
            lg = (p["eps"] + xi_f, p["eps"] + xi_r)
            h = holevo_ideal(T, p, lg)
            legs.append({"params": p,
                         "wdm": {"lambdaNm": w["lambda_nm"], "ramanCoefficient": w["raman_coefficient"],
                                 "forwardChannels": fwd, "backwardChannels": bwd, "powerDbm": dbm, "powerReference": ref},
                         "xiF": xi_f, "xiR": xi_r, "ideal": ideal_covariance_elements(T, p, lg),
                         "iabIdeal": mutual_information(T, p, 1.0, lg), "holevo": h["holevo"] if h else None,
                         "rate": ideal_rate_with_legs(p, lg)})
    return {"cases": cases, "reported": REPORTED, "reproduced": reproduced, "legs": legs}


def write_golden() -> None:
    GOLDEN.write_text(json.dumps(golden(), indent=1), encoding="utf-8")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    if a.write:
        write_golden()
        print(f"wrote {GOLDEN}")
    else:
        print(json.dumps(summary(DEFAULTS), indent=1)[:600])
