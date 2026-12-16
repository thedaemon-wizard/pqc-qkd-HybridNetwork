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
The Holevo bound (Eqs. (24)-(31)) needs symplectic eigenvalues and the conditional matrix of Eq. (30); that part is
not reproduced here. The paper's reported numerical points (48.27 km ideal, 31.38 km practical, 25.27 km one-way,
about 24 % higher, about three times the excess-noise tolerance at 50 km) are shown as the authors report them.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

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
    arg = T * (1 - p["TA"]) * p["TA"] * (p["VB"] - T * (p["VB"] + chi_v))
    CB2A2 = math.sqrt(max(arg, 0.0))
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
    bracket = math.sqrt(eta["ab"] * eta["aa"] * p["VA"]) + math.sqrt(1 - eta["ab"]) * math.sqrt(1 - eta["aa"]) \
        - (t_min * math.sqrt(eta["bb"] * eta["ba"] * p["VB"]) + t_min * math.sqrt(1 - eta["bb"]) * math.sqrt(1 - eta["ba"])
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


def summary(p: dict) -> dict:
    T = transmittance(p)
    eta = mode_coefficients(p)
    bounds = finite_size_bounds(T, p["eps"], p)
    ideal = ideal_covariance_elements(T, p)
    fan = fan_covariance_elements(bounds["tMin"], bounds["sigmaMax2"], p, eta)
    iab = mutual_information(T, p, eta["ab"])
    n = max(1.0, p["N"] - p["m"])
    return {"T": T, "chi": chi(T, p["eps"]), "eta": eta, "sigmaSnu": snu_normalization(p), "bounds": bounds,
            "ideal": ideal, "fan": fan, "iab": iab, "delta": delta_of(n)}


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
