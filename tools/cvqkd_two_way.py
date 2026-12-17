"""The improved two-way CV-QKD protocol in its continuous-mode form: the reference for /cv-qkd's third tab.

After Sun, Ma, Wang, Yu, Chen and Guo, arXiv:2601.19348v1 (2026-01-27), "Continuous-mode Analysis of Improved
Two-way CV-QKD", equation numbers as in that arXiv version. A model of the page's own simulation, not a test of
any device: nothing here is measured.

The protocol: both parties prepare continuous-mode coherent states; Bob sends his state to Alice; Alice
interferes it with her own state through a beam splitter of transmittance TA; Alice measures one output with
homodyne detection and sends the other back to Bob, who measures it with heterodyne detection (TB = 1/2). The
four mode-matching coefficients ηm_AA, ηm_AB, ηm_BA, ηm_BB (Table 1) are each the squared overlap of the state's
envelope ξ and the detector's effective envelope Ξ_DSP (Eq. (6)); σ_SNU (Eq. (2)) normalizes the receiver's shot
noise. This reference computes the mode-matching coefficients, σ_SNU, the covariance matrices' elements of the
ideal scenario (Eqs. (17)-(18)) and of finite-size adaptive normalization (Eqs. (20)-(21)), the finite-size bounds
t_min and σ_max² (Eqs. (13)-(14), z from Eqs. (15)-(16)), the mutual information I_AB (Eq. (23)) and Δ(n) (Eq. (8)).
The Holevo bound (Eqs. (24)-(31)) is evaluated on both covariance matrices: S(E) - S(E|xB,pB) from the symplectic
eigenvalues of the seven-mode covariance matrix after the gamma_k transform (Eqs. (27)-(29)) and the conditional
covariance of Eq. (30), conditioned on xB (B4) and pB (B6) with Eq. (27)'s output order B4,B3,B5,B6,A2,A1X,A1P.
Eq. (21)'s bracket and T_min = (t_min)^2 make the finite-size covariance matrix positive semidefinite, and Eq. (7)
multiplies all three terms by n/N: K_finite = (n/N) [β_R I_AB - (S_BE)_εPE - Δ(n)]. At the defaults the ideal
Holevo bound is 0.6469 bits/symbol, below β_R I_AB = 0.7392, and the ideal asymptotic rate is +0.0923; the
finite-size Holevo bound is 0.6778 bits/symbol and the finite-size rate is +0.0278 bits/symbol. The paper's
reported numerical points (48.27 km ideal, 31.38 km practical, 25.27 km one-way, about 24 % higher, about three
times the excess-noise tolerance at 50 km) are shown as the authors report them.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

GOLDEN = Path(__file__).resolve().parent.parent / "services" / "webui-frontend" / "src" / "lib" / "sim" / "cvqkdTwoWayGolden.json"

DEFAULTS = {
    "VA": 20.0, "VB": 20.0, "TA": 0.8, "eps": 0.1, "beta": 0.95, "N": 1e8, "m": 5e7, "epsPe": 1e-10,
    "sigmaA": 1.0, "sigmaB": 1.0, "sigmaDsp": 0.78, "muLo": 1e4, "dtS": 1e-9, "gDsp": 1.0,
    "alphaDbPerKm": 0.2, "lengthKm": 20.0,
}

REPORTED = {"idealMaxKm": 48.27, "practicalMaxKm": 31.38, "oneWayMaxKm": 25.27, "advantagePct": 24,
            "excessNoiseRatioAt50Km": 3, "modeMatching": 0.97, "N": 1e8}


def transmittance(p: dict) -> float:
    return 10 ** (-p["alphaDbPerKm"] * p["lengthKm"] / 10)


def chi(T: float, eps: float) -> float:
    return (1 - T) / T + eps


def mode_matching(sigma_xi: float, sigma_dsp: float) -> float:
    return 2 * sigma_xi * sigma_dsp / (sigma_xi * sigma_xi + sigma_dsp * sigma_dsp)


def mode_coefficients(p: dict) -> dict:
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
    sigma_max2 = sigma2 + z * math.sqrt(2 * sigma2 / p["m"])
    return {"tMin": t_min, "sigmaMax2": sigma_max2, "z": z, "sigma2": sigma2}


def ideal_covariance_elements(T: float, p: dict) -> dict:
    chi_v = chi(T, p["eps"])
    VB1 = p["VB"]
    VB2 = T * ((1 - p["TA"]) * p["VA"] + chi_v + T * p["TA"] * (p["VB"] + chi_v))
    VA2 = p["TA"] * p["VA"] + T * (1 - p["TA"]) * (p["VB"] + chi_v)
    VA1 = p["VA"]
    CB2B1 = T * math.sqrt(p["TA"] * (p["VB"] * p["VB"] - 1))
    CB1A2 = -math.sqrt(T * (1 - p["TA"]) * (p["VB"] * p["VB"] - 1))
    CB2A2 = math.sqrt(T * (1 - p["TA"]) * p["TA"]) * (p["VA"] - T * (p["VB"] + chi_v))
    CB2A1 = math.sqrt(T * (1 - p["TA"]) * (p["VA"] * p["VA"] - 1))
    CA2A1 = math.sqrt(p["TA"] * (p["VA"] * p["VA"] - 1))
    return {"VB1": VB1, "VB2": VB2, "VA2": VA2, "VA1": VA1, "CB2B1": CB2B1, "CB1A2": CB1A2,
            "CB2A2": CB2A2, "CB2A1": CB2A1, "CA2A1": CA2A1, "chi": chi_v}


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


def mutual_information(T: float, p: dict, eta_ab: float) -> float:
    chi_v = chi(T, p["eps"])
    num = T * T * p["TA"] * (chi_v + 1) + T * chi_v + 1 + T * (1 - p["TA"]) * (eta_ab * p["VA"] + 1 - eta_ab)
    den = T * T * p["TA"] * (chi_v + 1) + T * chi_v + 1 + T * (1 - p["TA"])
    return math.log2(num / den)


def delta_of(n: float) -> float:
    return 7 * math.sqrt(math.log2(2 / 1e-10) / n) + (2 / n) * math.log2(1 / 1e-10)



def scalar_covariance(e: dict) -> np.ndarray:
    """The four-mode covariance matrix Eq. (17)/(20) as an 8x8 scalar matrix, quadratures [xB2,pB2,xB1,pB1,xA2,pA2,xA1,pA1]."""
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
    """Eq. (5)'s 14x14 covariance matrix of the seven modes B2X,B2P,B1X,B1P,A2,A1X,A1P (after the heterodyne beam splitters)."""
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


def transformed_covariance(e: dict, T: float, VB: float) -> np.ndarray:
    """Eqs. (27)-(29): reorder Eq. (5) to B2X,B1X,B1P,B2P,A2,A1X,A1P, apply gamma_k to B2X/B1X and B1P/B2P, leave A2,A1X,A1P."""
    c = seven_mode_covariance(e)
    perm = [0, 1, 4, 5, 6, 7, 2, 3, 8, 9, 10, 11, 12, 13]
    cin = c[np.ix_(perm, perm)]
    k = T * math.sqrt(e["TA"] if "TA" in e else 0.0) * math.sqrt((VB - 1) / (VB + 1))  # TA is not in e; caller passes it below
    return cin, k


def transformed_covariance_with_ta(e: dict, T: float, TA: float, VB: float) -> np.ndarray:
    cin, _ = transformed_covariance(e, T, VB)
    k = T * math.sqrt(TA) * math.sqrt((VB - 1) / (VB + 1))
    gk = np.array([[1, 0, -k, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, k, 0, 1]], float)
    u = np.zeros((14, 14))
    u[0:4, 0:4] = gk
    u[4:8, 4:8] = gk
    u[8:14, 8:14] = np.eye(6)
    return u @ cin @ u.T


def conditional_covariance(ab: np.ndarray) -> np.ndarray:
    """Eq. (30): modes B3,B5,A2,A1X,A1P conditioned on xB (x quadrature of B4) and pB (p quadrature of B6).
    Eq. (27)'s output order is B4,B3,B5,B6,A2,A1X,A1P, so B5 is [4,5] and B6 is [6,7]."""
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


def holevo_ideal(T: float, p: dict) -> dict | None:
    """Eqs. (24)-(31) on the ideal covariance matrix Eq. (17)-(18): S(E) - S(E|xB,pB)."""
    e = ideal_covariance_elements(T, p)
    l = symplectic_eigenvalues(scalar_covariance(e), 4)
    if l is None:
        return None
    ab = transformed_covariance_with_ta(e, T, p["TA"], p["VB"])
    lc = symplectic_eigenvalues(conditional_covariance(ab), 5)
    if lc is None:
        return None
    se = sum(g_of(x) for x in l)
    sc = sum(g_of(x) for x in lc)
    return {"symplectic": l, "entropyE": se, "conditionalSymplectic": lc, "entropyCond": sc, "holevo": se - sc}


def holevo_fan(t_min: float, sigma_max2: float, p: dict, eta: dict) -> dict | None:
    """Eqs. (24)-(31) on the finite-size covariance matrix Eq. (20)-(21); None when that matrix is not physical."""
    e = fan_covariance_elements(t_min * t_min, sigma_max2, p, eta)
    l = symplectic_eigenvalues(scalar_covariance(e), 4)
    if l is None:
        return None
    ab = transformed_covariance_with_ta(e, transmittance(p), p["TA"], p["VB"])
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
    n = max(0.0, p["N"] - p["m"])
    delta = delta_of(n) if n > 0 else float("inf")
    holevo_ideal_v = holevo_ideal(T, p)
    holevo_fan_v = holevo_fan(bounds["tMin"], bounds["sigmaMax2"], p, eta)
    ideal_rate = p["beta"] * iab - holevo_ideal_v["holevo"] if holevo_ideal_v else None
    finite_rate = (n / p["N"]) * (p["beta"] * iab - holevo_fan_v["holevo"] - delta) \
        if n > 0 and holevo_fan_v else None
    return {"T": T, "chi": chi(T, p["eps"]), "eta": eta, "sigmaSnu": snu_normalization(p), "bounds": bounds,
            "ideal": ideal, "fan": fan, "iab": iab, "delta": delta, "holevoIdeal": holevo_ideal_v,
            "holevoFan": holevo_fan_v, "idealRate": ideal_rate, "finiteRate": finite_rate}


def golden() -> dict:
    cases = []
    for length in (0.0, 10.0, 20.0, 50.0):
        for va, vb, ta, eps in ((20.0, 20.0, 0.8, 0.1), (10.0, 20.0, 0.8, 0.1), (20.0, 20.0, 0.5, 0.2)):
            for sigma_dsp in (0.78, 1.0, 0.6):
                p = dict(DEFAULTS, lengthKm=length, VA=va, VB=vb, TA=ta, eps=eps, sigmaDsp=sigma_dsp)
                cases.append({"params": p, **summary(p)})
    return {"cases": cases, "reported": REPORTED}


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
