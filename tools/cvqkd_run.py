#!/usr/bin/env python3
"""Reference for /cv-qkd's run: parameter estimation and the finite-size key rate.

A block of Gaussian-modulated coherent states is cut into the symbols disclosed
for parameter estimation and those kept for the key. From the disclosed pairs
(x, y) of the normal linear model y = t x + z this file computes the estimators
of t and of the variance of z, their confidence bounds, the transmittance and
the excess noise they give, and the finite-size key rate under collective
attacks with reverse reconciliation and a trusted receiver. docs/keyrate.md
section 10.6 derives every formula here from

  A. Leverrier, F. Grosshans, P. Grangier, Phys. Rev. A 81, 062343 (2010),
     arXiv:1005.0339 (Eqs. (4), (10), (17), (20) to (22), (24), (30));
  P. Jouguet, S. Kunz-Jacques, E. Diamanti, A. Leverrier, Phys. Rev. A 86,
     032309 (2012), arXiv:1206.6357 (Eqs. (20), (22), (23), (26) to (29), (33)),

the equation numbers being those of the arXiv versions, and says where it
departs from the first: the Holevo bound used is the largest over the whole
confidence interval of t, not its value at the interval's lower end.

The browser port is services/webui-frontend/src/lib/sim/cvqkdRun.ts. Both
reproduce services/webui-frontend/src/lib/sim/cvqkdRunGolden.json, which this
file writes; tests/test_cvqkd_run.py holds this file to its closed forms by
drawing blocks with NumPy, and cvqkdRun.test.ts holds the port to the golden
file and draws its own.

The rate's two halves, I(A:B) and the Holevo bound, are those of
tools/cvqkd_wdm.py, which this file imports. NumPy is needed only by the two
functions that draw; the golden file is written with the standard library.

    python3 tools/cvqkd_run.py --write   # rewrite the golden file
    python3 tools/cvqkd_run.py           # print it

Units: variances and excess noise in shot-noise units (SNU), the excess noise
referred to the channel input; a rate in bits per symbol sent.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvqkd_wdm as wdm  # noqa: E402  (the rate's two halves and the page's parameters)

GOLDEN = (
    Path(__file__).resolve().parent.parent
    / "services" / "webui-frontend" / "src" / "lib" / "sim" / "cvqkdRunGolden.json"
)

#: dim H_X of Leverrier et al.'s Eq. (4): 2 for a raw key encoded on bits, the 7 of their Eq. (32).
KEY_DIMENSION = 2
#: The Holevo bound is evaluated at this many equal steps across the interval of t, ends included.
WORST_CASE_STEPS = 64
#: Leverrier et al.'s choice for their figures (Eq. (33)), at the shortest block of those figures.
RUN_DEFAULTS = {"block_symbols": 1e8, "disclosed_fraction": 0.5, "eps_pe": 1e-10, "eps_smooth": 1e-10, "eps_pa": 1e-10}


def quadratures_per_symbol(detection: str) -> int:
    """Real values Bob keeps per symbol: one quadrature (homodyne) or both (heterodyne)."""
    if detection not in wdm.DETECTIONS:
        raise ValueError(f"detection must be one of {wdm.DETECTIONS}, not {detection!r}")
    return 2 if detection == "heterodyne" else 1


def linear_model(link: dict) -> tuple[float, float]:
    """(t, sigma^2) of y = t x + z for one measured quadrature.

    t^2 = eta T for homodyne detection (Jouguet et al., Eq. (20)) and eta T / 2
    for each quadrature of heterodyne detection, whose signal is split in two;
    sigma^2 = 1 + v_el + t^2 xi in both, the 1 being the shot noise.
    """
    slope = math.sqrt(link["eta"] * link["transmittance"] / quadratures_per_symbol(link["detection"]))
    return slope, 1.0 + link["v_el"] + slope * slope * link["xi"]


def link_at(p: dict, length_km: float, with_classical: bool = True) -> dict:
    """The link at one fibre length for the page's parameters (tools/cvqkd_wdm.py's dict)."""
    return {
        "detection": p["detection"], "v_a": p["v_a"], "eta": p["eta"], "v_el": p["v_el"], "beta": p["beta"],
        "transmittance": wdm.fibre_transmittance(p["alpha_db_per_km"], length_km),
        "xi": wdm.excess_noise(p, length_km, with_classical),
    }


def block_split(s: dict, detection: str) -> dict:
    """Symbols disclosed (m) and kept (n), and the pairs each gives; at least one symbol on each side."""
    symbols = round(s["block_symbols"])
    disclosed = min(symbols - 1, max(1, round(s["disclosed_fraction"] * symbols)))
    k = quadratures_per_symbol(detection)
    return {"symbols": symbols, "disclosed": disclosed, "kept": symbols - disclosed,
            "disclosed_pairs": k * disclosed, "kept_pairs": k * (symbols - disclosed)}


# ---- the normal quantile: Wichura (1988), Algorithm AS 241, PPND16 ----

def normal_quantile(p: float) -> float:
    """The p-quantile of the standard normal distribution, 0 < p < 1."""
    if not 0.0 < p < 1.0:
        raise ValueError(f"p must be inside (0, 1), not {p!r}")
    q = p - 0.5
    if abs(q) <= 0.425:
        r = 0.180625 - q * q
        num = (((((((2.5090809287301226727e3 * r + 3.3430575583588128105e4) * r + 6.7265770927008700853e4) * r
                   + 4.5921953931549871457e4) * r + 1.3731693765509461125e4) * r + 1.9715909503065514427e3) * r
                + 1.3314166789178437745e2) * r + 3.387132872796366608) * q
        den = (((((((5.2264952788528545610e3 * r + 2.8729085735721942674e4) * r + 3.9307895800092710610e4) * r
                   + 2.1213794301586595867e4) * r + 5.3941960214247511077e3) * r + 6.8718700749205790830e2) * r
                + 4.2313330701600911252e1) * r + 1.0)
        return num / den
    r = math.sqrt(-math.log(p if q <= 0.0 else 1.0 - p))
    if r <= 5.0:
        r -= 1.6
        num = (((((((7.74545014278341407640e-4 * r + 2.27238449892691845833e-2) * r + 2.41780725177450611770e-1) * r
                   + 1.27045825245236838258) * r + 3.64784832476320460504) * r + 5.76949722146069140550) * r
                + 4.63033784615654529590) * r + 1.42343711074968357734)
        den = (((((((1.05075007164441684324e-9 * r + 5.47593808499534494600e-4) * r + 1.51986665636164571966e-2) * r
                   + 1.48103976427480074590e-1) * r + 6.89767334985100004550e-1) * r + 1.67638483018380384940) * r
                + 2.05319162663775882187) * r + 1.0)
    else:
        r -= 5.0
        num = (((((((2.01033439929228813265e-7 * r + 2.71155556874348757815e-5) * r + 1.24266094738807843860e-3) * r
                   + 2.65321895265761230930e-2) * r + 2.96560571828504891230e-1) * r + 1.78482653991729133580) * r
                + 5.46378491116411436990) * r + 6.65790464350110377720)
        den = (((((((2.04426310338993978564e-15 * r + 1.42151175831644588870e-7) * r + 1.84631831751005468180e-5) * r
                   + 7.86869131145613259100e-4) * r + 1.48753612908506148525e-2) * r + 1.36929880922735805310e-1) * r
                + 5.99832206555887937690e-1) * r + 1.0)
    x = num / den
    return -x if q < 0.0 else x


def normal_upper_quantile(p: float) -> float:
    """z with an upper tail of p. Taken from the lower tail, which keeps its digits at p = 5e-11."""
    return -normal_quantile(p)


# ---- parameter estimation: Leverrier et al. Eqs. (20)-(22); Jouguet et al. Eqs. (22)-(23), (28)-(29) ----

def expected_stats(link: dict, pairs: float) -> dict:
    """The sums the disclosed pairs have on average (Leverrier et al., Eq. (24))."""
    slope, noise_var = linear_model(link)
    return {"pairs": pairs, "sxx": pairs * link["v_a"], "sxy": pairs * slope * link["v_a"],
            "syy": pairs * (slope * slope * link["v_a"] + noise_var)}


def estimate(stats: dict, link: dict, eps_pe: float) -> dict:
    """The estimates and their bounds from the sums of the disclosed pairs.

    t-hat = sum(x y) / sum(x^2) and sigma-hat^2 = sum((y - t-hat x)^2) / m, the
    maximum-likelihood estimators; t-hat is normal about t with variance
    sigma^2 / sum(x^2), and m sigma-hat^2 / sigma^2 is chi-squared with m - 1
    degrees of freedom, independent of it. The bounds are the sources' normal
    approximations for many pairs, each one-sided at eps_PE / 2:

        t_min, t_max = t-hat -/+ z sqrt(sigma-hat^2 / (m V_A))
        sigma^2_min, sigma^2_max = sigma-hat^2 -/+ z sigma-hat^2 sqrt(2 / m)

    T-hat = k t-hat^2 / eta (k quadratures per symbol) and
    xi-hat = (sigma-hat^2 - 1 - v_el) / t-hat^2, with the shot noise and the
    electronic noise taken as calibrated, which Jouguet et al. estimate too.
    """
    k = quadratures_per_symbol(link["detection"])
    pairs, sxx, sxy, syy = stats["pairs"], stats["sxx"], stats["sxy"], stats["syy"]
    slope = sxy / sxx
    noise_var = (syy - sxy * sxy / sxx) / pairs
    z = normal_upper_quantile(eps_pe / 2.0)
    d_slope = z * math.sqrt(noise_var / (pairs * link["v_a"]))
    d_noise = z * noise_var * math.sqrt(2.0) / math.sqrt(pairs)
    slope_min, slope_max = slope - d_slope, slope + d_slope
    noise_var_min, noise_var_max = noise_var - d_noise, noise_var + d_noise
    calibrated = 1.0 + link["v_el"]

    def t_of(t: float) -> float:
        return k * t * t / link["eta"]

    if slope_min > 0.0:
        xi_max = (noise_var_max - calibrated) / (slope_min ** 2 if noise_var_max >= calibrated else slope_max ** 2)
    else:
        xi_max = None
    if noise_var_min >= calibrated:
        xi_min = (noise_var_min - calibrated) / slope_max ** 2
    elif slope_min > 0.0:
        xi_min = (noise_var_min - calibrated) / slope_min ** 2
    else:
        xi_min = None
    return {
        "pairs": pairs, "slope": slope, "noise_var": noise_var, "v_a": sxx / pairs,
        "transmittance": t_of(slope), "xi": (noise_var - calibrated) / (slope * slope),
        "z": z, "slope_min": slope_min, "slope_max": slope_max,
        "noise_var_min": noise_var_min, "noise_var_max": noise_var_max,
        "transmittance_min": t_of(slope_min) if slope_min > 0.0 else 0.0, "transmittance_max": t_of(slope_max),
        "xi_max": xi_max, "xi_min": xi_min,
    }


# ---- the rate: Leverrier et al. Eqs. (4) and (10); Jouguet et al. Eq. (33) ----

def finite_size_delta(kept_pairs: float, eps_smooth: float, eps_pa: float) -> float:
    """Delta(n) of Leverrier et al.'s Eq. (4) for n raw-key values, in bits per value."""
    return ((2 * KEY_DIMENSION + 3) * math.sqrt(math.log2(2.0 / eps_smooth) / kept_pairs)
            + (2.0 / kept_pairs) * math.log2(1.0 / eps_pa))


def holevo_at(link: dict, slope: float, noise_var: float) -> float:
    """The Holevo bound for a slope and a noise variance, the transmittance held to 1 and the excess noise to 0."""
    k = quadratures_per_symbol(link["detection"])
    t = min(1.0, k * slope * slope / link["eta"])
    xi = max(0.0, (noise_var - 1.0 - link["v_el"]) / (slope * slope))
    return wdm.gg02_terms(link["v_a"], t, xi, link["eta"], link["v_el"], link["beta"], link["detection"])["chi_be"]


def finite_rate(e: dict, link: dict, split: dict, s: dict) -> dict:
    """(n/N) [beta I(x:y) - S(y:E) - Delta(n)], in bits per symbol sent.

    I(x:y) is taken at the estimates, as what reconciliation works on. S(y:E)
    is the largest Holevo bound in the confidence region: at the largest noise
    variance, since the bound rises with it at every t, and across the interval
    of t at WORST_CASE_STEPS equal steps, since it rises with t at lower
    transmittance and falls at higher. chi_corner is its value at the interval's
    lower end, which is what Leverrier et al.'s Eq. (19) uses.

    With heterodyne detection a symbol gives two raw-key values, so the
    correction per symbol is twice Delta of twice the kept symbols.
    """
    k = quadratures_per_symbol(link["detection"])
    i_ab = (k / 2.0) * math.log2(1.0 + e["slope"] ** 2 * link["v_a"] / e["noise_var"])
    delta = k * finite_size_delta(split["kept_pairs"], s["eps_smooth"], s["eps_pa"])
    kept_share = split["kept"] / split["symbols"]
    if not e["slope_min"] > 0.0:
        return {"i_ab": i_ab, "chi_corner": None, "chi_worst": None, "worst_at": None, "delta": delta,
                "kept_share": kept_share, "per_kept": None, "corner_rate": None, "rate": 0.0, "reason": "slope"}
    chis = [holevo_at(link, e["slope_min"] + i * (e["slope_max"] - e["slope_min"]) / WORST_CASE_STEPS, e["noise_var_max"])
            for i in range(WORST_CASE_STEPS + 1)]
    chi_worst = max(chis)
    per_kept = link["beta"] * i_ab - chi_worst - delta
    positive = per_kept > 0.0 and math.isfinite(per_kept)
    return {
        "i_ab": i_ab, "chi_corner": chis[0], "chi_worst": chi_worst, "worst_at": chis.index(chi_worst) / WORST_CASE_STEPS,
        "delta": delta, "kept_share": kept_share, "per_kept": per_kept,
        "corner_rate": kept_share * (link["beta"] * i_ab - chis[0] - delta),
        "rate": kept_share * per_kept if positive else 0.0, "reason": None if positive else "rate",
    }


def expected_finite_rate(link: dict, s: dict) -> dict:
    """The rate when the estimators take their expected values: k_1 of Leverrier et al.'s Eq. (30)."""
    split = block_split(s, link["detection"])
    return finite_rate(estimate(expected_stats(link, split["disclosed_pairs"]), link, s["eps_pe"]), link, split, s)


def asymptotic_rate(link: dict) -> float:
    """beta I(A:B) - chi(B:E) at the link's own parameters, as tools/cvqkd_wdm.py computes it."""
    return wdm.gg02_rate(link["v_a"], link["transmittance"], link["xi"], link["eta"], link["v_el"], link["beta"],
                         link["detection"])


# ---- the draws (NumPy), for tests/test_cvqkd_run.py ----

def draw_pairs(rng, link: dict, symbols: int) -> dict:
    """The sums of the disclosed pairs of one block, every symbol drawn: Alice's two quadratures,
    Bob's choice of one (homodyne) or his measurement of both (heterodyne), and the noise."""
    slope, noise_var = linear_model(link)
    x_a = rng.normal(0.0, math.sqrt(link["v_a"]), symbols)
    p_a = rng.normal(0.0, math.sqrt(link["v_a"]), symbols)
    if link["detection"] == "homodyne":
        pick = rng.integers(0, 2, symbols)
        kept = x_a * (pick == 0) + p_a * (pick == 1)
        y = slope * kept + rng.normal(0.0, math.sqrt(noise_var), symbols)
        return {"pairs": symbols, "sxx": float(kept @ kept), "sxy": float(kept @ y), "syy": float(y @ y)}
    y_x = slope * x_a + rng.normal(0.0, math.sqrt(noise_var), symbols)
    y_p = slope * p_a + rng.normal(0.0, math.sqrt(noise_var), symbols)
    return {"pairs": 2 * symbols, "sxx": float(x_a @ x_a + p_a @ p_a), "sxy": float(x_a @ y_x + p_a @ y_p),
            "syy": float(y_x @ y_x + y_p @ y_p)}


def draw_stats(rng, link: dict, pairs: int) -> dict:
    """The same sums drawn at once from their own distributions.

    sum(x^2) is V_A chi^2(pairs). Given x, sum(x z) is normal with variance
    sigma^2 sum(x^2), and sum(z^2) is sigma^2 times the square of that normal,
    standardised, plus a chi^2(pairs - 1) independent of both: z splits into its
    part along x and the rest.
    """
    slope, noise_var = linear_model(link)
    sxx = link["v_a"] * rng.chisquare(pairs)
    u = rng.normal()
    sxz = math.sqrt(sxx * noise_var) * u
    szz = noise_var * (u * u + (rng.chisquare(pairs - 1) if pairs > 1 else 0.0))
    return {"pairs": pairs, "sxx": float(sxx), "sxy": float(slope * sxx + sxz),
            "syy": float(slope * slope * sxx + 2.0 * slope * sxz + szz)}


# ---- the golden file ----

def _links() -> list[dict]:
    """Links the golden cases are computed at: the page's defaults along the fibre, and receivers and noises about them."""
    qi = dict(wdm.QI2010_FIG4)
    out = []
    for detection in wdm.DETECTIONS:
        p = dict(qi, detection=detection)
        out += [link_at(p, length_km, True) for length_km in (0.0, 5.0, 10.0, 20.0, 30.0)]
        out.append(link_at(p, 20.0, False))
    out += [
        # Jouguet et al.'s Fig. 3: V_A = 2.5, xi = 0.01, eta = 0.6, v_el = 0.01, 0.2 dB/km, beta = 0.95, at 25 and 50 km.
        {"detection": "homodyne", "v_a": 2.5, "eta": 0.6, "v_el": 0.01, "beta": 0.95, "transmittance": 10 ** -0.5, "xi": 0.01},
        {"detection": "homodyne", "v_a": 2.5, "eta": 0.6, "v_el": 0.01, "beta": 0.95, "transmittance": 10 ** -1.0, "xi": 0.01},
        # A perfect receiver, as Leverrier et al.'s figures take it, and a noisy one.
        {"detection": "homodyne", "v_a": 5.0, "eta": 1.0, "v_el": 0.0, "beta": 0.8, "transmittance": 0.5, "xi": 0.005},
        {"detection": "heterodyne", "v_a": 20.0, "eta": 0.8, "v_el": 0.1, "beta": 0.95, "transmittance": 0.05, "xi": 0.02},
        {"detection": "heterodyne", "v_a": 1.0, "eta": 0.3, "v_el": 0.5, "beta": 0.9, "transmittance": 0.9, "xi": 0.0},
    ]
    return out


def _settings() -> list[dict]:
    return [
        dict(RUN_DEFAULTS),
        dict(RUN_DEFAULTS, block_symbols=1e4),
        dict(RUN_DEFAULTS, block_symbols=1e6),
        dict(RUN_DEFAULTS, block_symbols=1e12),
        dict(RUN_DEFAULTS, block_symbols=1e9, disclosed_fraction=0.1, eps_pe=1e-6, eps_smooth=1e-8, eps_pa=1e-12),
        dict(RUN_DEFAULTS, block_symbols=3e7, disclosed_fraction=0.9, eps_pe=1e-2, eps_smooth=1e-4, eps_pa=1e-2),
    ]


def _expected_cases() -> list[dict]:
    """Each link with each setting, by their places in the two lists above."""
    out = []
    for i, link in enumerate(_links()):
        for j, s in enumerate(_settings()):
            split = block_split(s, link["detection"])
            e = estimate(expected_stats(link, split["disclosed_pairs"]), link, s["eps_pe"])
            slope, noise_var = linear_model(link)
            out.append({"link": i, "settings": j, "slope": slope, "noise_var": noise_var, "estimates": e,
                        "rate": finite_rate(e, link, split, s), "asymptotic": asymptotic_rate(link)})
    return out


def _stats_cases() -> list[dict]:
    """Estimates and rates from sums that are not the expected ones: each sum of a block moved by a few of its
    standard deviations, as a block's own would be."""
    out = []
    moves = [(1.5, -0.7, 2.1), (-2.2, 1.1, -1.4), (0.3, 2.5, -2.6)]
    links, all_settings = _links(), _settings()
    for i in range(0, len(links), 4):
        link = links[i]
        for j in (0, 1, 3):
            s = all_settings[j]
            split = block_split(s, link["detection"])
            pairs = split["disclosed_pairs"]
            slope, noise_var = linear_model(link)
            for a, b, c in moves:
                sxx = link["v_a"] * (pairs + a * math.sqrt(2.0 * pairs))
                sxz = math.sqrt(sxx * noise_var) * b
                szz = noise_var * (b * b + (pairs - 1) + c * math.sqrt(2.0 * (pairs - 1)))
                stats = {"pairs": pairs, "sxx": sxx, "sxy": slope * sxx + sxz,
                         "syy": slope * slope * sxx + 2.0 * slope * sxz + szz}
                e = estimate(stats, link, s["eps_pe"])
                out.append({"link": i, "settings": j, "stats": stats, "estimates": e,
                            "rate": finite_rate(e, link, split, s)})
    return out


def _page() -> dict:
    """What the page draws at its defaults: the expected finite-size rate against length, and the block sizes' rates at 20 km."""
    p = dict(wdm.QI2010_FIG4)
    lengths = [float(x) for x in range(0, 121)]
    blocks = [1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12]
    link20 = link_at(p, 20.0, True)
    return {
        "params": p, "settings": dict(RUN_DEFAULTS), "lengths_km": lengths,
        "finite_with_classical": [expected_finite_rate(link_at(p, x, True), RUN_DEFAULTS)["rate"] for x in lengths],
        "finite_without_classical": [expected_finite_rate(link_at(p, x, False), RUN_DEFAULTS)["rate"] for x in lengths],
        "asymptotic_with_classical": [max(asymptotic_rate(link_at(p, x, True)), 0.0) for x in lengths],
        "at_20_km": {
            "link": link20, "asymptotic": asymptotic_rate(link20), "block_symbols": blocks,
            "rate": [expected_finite_rate(link20, dict(RUN_DEFAULTS, block_symbols=n))["rate"] for n in blocks],
            "per_kept": [expected_finite_rate(link20, dict(RUN_DEFAULTS, block_symbols=n))["per_kept"] for n in blocks],
        },
    }


def golden() -> dict:
    return {
        "_": "Written by tools/cvqkd_run.py --write. cvqkdRun.test.ts holds the browser port to it.",
        "quantiles": [{"upper_tail": p, "z": normal_upper_quantile(p)}
                      for p in (0.4, 0.25, 0.05, 0.005, 5e-4, 5e-5, 5e-7, 5e-9, 5e-11, 5e-13, 1e-20, 1e-300)],
        "delta": [{"kept_pairs": n, "eps_smooth": a, "eps_pa": b, "delta": finite_size_delta(n, a, b)}
                  for n in (50.0, 5e3, 5e7, 1e8, 5e11, 1e12) for a, b in ((1e-10, 1e-10), (1e-6, 1e-2), (1e-2, 1e-12))],
        "links": _links(),
        "settings": _settings(),
        "expected": _expected_cases(),
        "from_stats": _stats_cases(),
        "page": _page(),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="rewrite the golden file")
    text = json.dumps(golden(), indent=1) + "\n"
    if ap.parse_args().write:
        GOLDEN.write_text(text, encoding="utf-8")
        print(f"wrote {GOLDEN}")
    else:
        print(text, end="")
