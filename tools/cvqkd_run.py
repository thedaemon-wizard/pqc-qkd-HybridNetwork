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

    python3 tools/cvqkd_run.py --write   # rewrite the golden files
    python3 tools/cvqkd_run.py           # print the first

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

    Sums that carry "sx" and "sy" (the receiver model's, below) are centred on
    their own means first; sums without them are the zero-mean ones.
    """
    k = quadratures_per_symbol(link["detection"])
    pairs, sxx, sxy, syy = stats["pairs"], stats["sxx"], stats["sxy"], stats["syy"]
    if stats.get("sx") is not None and stats.get("sy") is not None:
        # The receiver model's sums: central moments, as Qin et al.'s Eqs. (1) to (4) take them.
        sx, sy = stats["sx"], stats["sy"]
        sxx, sxy, syy = sxx - sx * sx / pairs, sxy - sx * sy / pairs, syy - sy * sy / pairs
    slope = sxy / sxx
    noise_var = (syy - sxy * sxy / sxx) / pairs
    z = normal_upper_quantile(eps_pe / 2.0)
    # A receiver driven to its limit can leave centred sums with no spread, and rounding then a negative
    # variance: its square root is not a number, as it is in the browser's port, and no bound holds.
    d_slope = z * (math.sqrt(noise_var / (pairs * link["v_a"])) if noise_var >= 0.0 else math.nan)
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
    # Where a receiver driven to its limit leaves no spread (the receiver model), the argument can round to zero or below:
    # then, as in the browser's port, I(A:B) is not a number, and the block has no bounded slope to give key from.
    num, den = e["slope"] ** 2 * link["v_a"], e["noise_var"]
    if den != 0.0:
        arg = 1.0 + num / den
    else:   # JavaScript's division by zero, which the port does
        arg = math.nan if num == 0.0 or math.isnan(num) else 1.0 + math.copysign(math.inf, num) * math.copysign(1.0, den)
    i_ab = (k / 2.0) * (math.log2(arg) if arg > 0.0 else (-math.inf if arg == 0.0 else math.nan))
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
    phase = phase_of(s.get("phase"))
    link = dict(link, xi=link["xi"] + phase_excess(link, phase)) if phase["on"] else link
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


# ---- Bob's receiver outside its linear range (docs/keyrate.md section 10.9) ----
#
# A model of the run's own simulated receiver, after H. Qin, R. Kumar, V. Makarov and
# R. Alleaume, Phys. Rev. A 98, 012312 (2018), arXiv:1805.01620v2, and H. Qin,
# R. Kumar and R. Alleaume, Phys. Rev. A 94, 012325 (2016), arXiv:1511.01007v1 (equation
# numbers as in those arXiv versions). Per measured quadrature
#
#     y = t x + D + z,   z ~ N(0, 1 + v_el + t^2 (xi + xi_E)),   y_c = clip(y, -alpha, alpha)
#
# (the 2018 paper's Eq. (9) with alpha_1 = -alpha_2 = alpha; the 2016 paper's Eq. (8)),
# estimated from central moments (their Eqs. (1)-(4) and (2)-(7)), and checked by the
# 2016 paper's "radical post-selection" (Sec. VIII b): a block is discarded if any of
# Bob's values is outside +-(alpha - CHECK_MARGIN). The browser port is
# services/webui-frontend/src/lib/sim/cvqkdReceiver.ts with the block in cvqkdRun.ts.

#: beta of the 2016 paper's Sec. VIII b, the check's margin inside the linear range: the page's choice.
CHECK_MARGIN = 3.0
#: The 2018 paper's Sec. V A: alpha_1 = -alpha_2 = 20 sqrt(N0).
PAPER_LINEAR_RANGE = 20.0
#: The least excess noise an intercept and resend adds, the 2018 paper's xi_IR (Sec. V B).
INTERCEPT_RESEND_NOISE = 2.0
#: The page's default offset, which hiding_offset recomputes at the page's defaults.
PAGE_DEFAULT_OFFSET = 18.57
RECEIVER_DEFAULTS = {"on": False, "linear_range": PAPER_LINEAR_RANGE, "offset": PAGE_DEFAULT_OFFSET,
                     "added_noise": INTERCEPT_RESEND_NOISE}

RECEIVER_GOLDEN = GOLDEN.parent / "cvqkdReceiverGolden.json"
PHASE_GOLDEN = GOLDEN.parent / "cvqkdPhaseGolden.json"


def normal_cdf(x: float) -> float:
    """Phi(x), from the C library's erfc."""
    if x == -math.inf:
        return 0.0
    if x == math.inf:
        return 1.0
    return 0.5 * math.erfc(-x / math.sqrt(2.0))


def normal_tail(x: float) -> float:
    return normal_cdf(-x)


def normal_pdf(x: float) -> float:
    return math.exp(-0.5 * x * x) / math.sqrt(2.0 * math.pi) if math.isfinite(x) else 0.0


def normal_interval(a: float, b: float) -> float:
    """P(a < U < b), from whichever tails keep the digits."""
    if not b > a:
        return 0.0
    if a >= 0.0:
        return normal_tail(a) - normal_tail(b)
    if b <= 0.0:
        return normal_cdf(b) - normal_cdf(a)
    return 1.0 - normal_cdf(a) - normal_tail(b)


def _pow_pdf(x: float, n: int) -> float:
    if not math.isfinite(x):
        return 0.0
    p = normal_pdf(x)
    return 0.0 if p == 0.0 else (1.0 if n == 0 else x ** n) * p


def partial_moments(a: float, b: float, j_max: int) -> list[float]:
    """M_j(a, b), the integral from a to b of u^j phi(u) du: M_j = (j-1) M_{j-2} + a^{j-1} phi(a) - b^{j-1} phi(b)."""
    m = [normal_interval(a, b), normal_pdf(a) - normal_pdf(b)]
    for j in range(2, j_max + 1):
        m.append((j - 1) * m[j - 2] + _pow_pdf(a, j - 1) - _pow_pdf(b, j - 1))
    return m


def pair_model(link: dict, model: dict) -> dict:
    """y = t x + D + z per measured quadrature, with the added noise in z, and the limit."""
    k = quadratures_per_symbol(link["detection"])
    slope = math.sqrt(link["eta"] * link["transmittance"] / k)
    return {"v_a": link["v_a"], "slope": slope,
            "noise_var": 1.0 + link["v_el"] + slope * slope * (link["xi"] + model["added_noise"]),
            "offset": model["offset"], "linear_range": model["linear_range"]}


def pair_moments(p: dict) -> dict:
    """The closed-form moments of one pair (x, y_c) and of the five terms a block sums.

    x = beta (y - D) + r, beta = t V_A / s^2, r ~ N(0, V_A sigma^2 / s^2) independent of y, and
    y_c is -alpha below the limit, y between and +alpha above, so E[x^a w^c] (w = y_c - E[y_c])
    is a sum of partial moments of the normal density over the three parts.
    """
    s2 = p["slope"] ** 2 * p["v_a"] + p["noise_var"]
    s = math.sqrt(s2)
    lo_lim, hi_lim = -p["linear_range"], p["linear_range"]
    a, b = (lo_lim - p["offset"]) / s, (hi_lim - p["offset"]) / s
    low, mid, high = partial_moments(-math.inf, a, 8), partial_moments(a, b, 8), partial_moments(b, math.inf, 8)
    mu = ((lo_lim * low[0] if low[0] > 0 else 0.0) + (hi_lim * high[0] if high[0] > 0 else 0.0)
          + p["offset"] * mid[0] + s * mid[1])
    d_lo, d_hi, d_mid = lo_lim - mu, hi_lim - mu, p["offset"] - mu

    def g(j: int, c: int) -> float:
        inner = sum(math.comb(c, i) * d_mid ** (c - i) * s ** i * mid[j + i] for i in range(c + 1))
        tails = (d_lo ** c * low[j] if low[0] > 0 else 0.0) + (d_hi ** c * high[j] if high[0] > 0 else 0.0)
        return s ** j * (tails + inner)

    beta = p["slope"] * p["v_a"] / s2
    r2 = p["v_a"] * p["noise_var"] / s2
    r_moment = [1.0, 0.0, r2, 0.0, 3.0 * r2 * r2]

    def e(aa: int, c: int) -> float:
        return sum(math.comb(aa, j) * beta ** j * r_moment[aa - j] * g(j, c) for j in range(aa + 1) if r_moment[aa - j] != 0.0)

    v_a = p["v_a"]
    ew2, exw = e(0, 2), e(1, 1)
    means = [0.0, 0.0, v_a, exw, ew2]
    ex2w, exw2, ew3, ex3w, ex2w2, exw3, ew4 = e(2, 1), e(1, 2), e(0, 3), e(3, 1), e(2, 2), e(1, 3), e(0, 4)
    second = [
        [v_a, exw, 0.0, ex2w, exw2],
        [exw, ew2, ex2w, exw2, ew3],
        [0.0, ex2w, 3.0 * v_a * v_a, ex3w, ex2w2],
        [ex2w, exw2, ex3w, ex2w2, exw3],
        [exw2, ew3, ex2w2, exw3, ew4],
    ]
    cov = [[second[i][j] - means[i] * means[j] for j in range(5)] for i in range(5)]
    return {"y_var": s2, "inside": mid[0], "mean": mu, "variance": ew2, "covariance": exw, "means": means, "cov": cov}


def check_threshold(model: dict) -> float:
    return model["linear_range"] - CHECK_MARGIN


def outside_share(p: dict, threshold: float) -> float:
    """P(|y| > S): the limit, at alpha > S, moves no value across S."""
    s = math.sqrt(p["slope"] ** 2 * p["v_a"] + p["noise_var"])
    return normal_tail((threshold - p["offset"]) / s) + normal_cdf((-threshold - p["offset"]) / s)


def flag_chance(q: float, n: float) -> float:
    """1 - (1 - q)^n: the chance at least one of n values is outside, so that the check discards the block."""
    return 1.0 if q >= 1.0 else -math.expm1(n * math.log1p(-q))


def estimator_spread(m: dict, pairs: float, eta: float, v_el: float, k: int) -> dict:
    """T-hat, xi-hat, Var and Cov at the expected sums, and their delta-method standard deviations at `pairs` pairs."""
    big_a, big_b, big_c = m["means"][2], m["covariance"], m["variance"]
    c = big_c - 1.0 - v_el
    grads = {
        "transmittance": [-2.0 * k * big_b * big_b / (eta * big_a ** 3), 2.0 * k * big_b / (eta * big_a * big_a), 0.0],
        "xi": [2.0 * big_a * c / (big_b * big_b) - 1.0, -2.0 * c * big_a * big_a / big_b ** 3, big_a * big_a / (big_b * big_b)],
        "variance": [0.0, 0.0, 1.0],
        "covariance": [0.0, 1.0, 0.0],
    }
    sigma = [[m["cov"][i][j] for j in (2, 3, 4)] for i in (2, 3, 4)]

    def sd(gr: list[float]) -> float:
        v = sum(gr[i] * sigma[i][j] * gr[j] for i in range(3) for j in range(3))
        return math.sqrt(max(v, 0.0) / pairs)

    return {"transmittance": k * big_b * big_b / (eta * big_a * big_a), "xi": c * big_a * big_a / (big_b * big_b) - big_a,
            "variance": big_c, "covariance": big_b, "sd": {name: sd(gr) for name, gr in grads.items()}}


def true_asymptotic_rate(link: dict, model: dict) -> float:
    """beta I(A:B) - chi(B:E) of the channel as simulated, the added noise in it."""
    return wdm.gg02_rate(link["v_a"], link["transmittance"], link["xi"] + model["added_noise"], link["eta"], link["v_el"],
                         link["beta"], link["detection"])


def expected_receiver_block(link: dict, s: dict, model: dict) -> dict:
    """The receiver model's expected sums, the estimates and rate they give, and the check's chances."""
    split = block_split(s, link["detection"])
    pm = pair_model(link, model)
    m = pair_moments(pm)
    pairs = split["disclosed_pairs"]
    mu = m["mean"]
    stats = {"pairs": pairs, "sxx": pairs * m["means"][2], "sxy": pairs * m["covariance"],
             "syy": pairs * (m["variance"] + mu * mu), "sx": 0.0, "sy": pairs * mu}
    e = estimate(stats, link, s["eps_pe"])
    unchecked = finite_rate(e, link, split, s)
    q = outside_share(pm, check_threshold(model))
    true_rate = true_asymptotic_rate(link, model)
    kept_share = split["kept"] / split["symbols"]
    return {"moments": m, "estimates": e, "unchecked": unchecked, "outside_share": q,
            "flag_chance": flag_chance(q, quadratures_per_symbol(link["detection"]) * split["symbols"]),
            "true_asymptotic": true_rate, "true_allowed": kept_share * true_rate if true_rate > 0.0 else 0.0}


def hiding_offset(link: dict, s: dict, model: dict) -> float | None:
    """The least offset, to a hundredth, at which the expected excess-noise estimate is no more than the link's own.

    Searched up to the linear range plus four standard deviations of Bob's values, where all but
    about one in 30,000 of them are at the limit; None if no offset there does it.
    """
    def at(offset: float) -> float:
        return expected_receiver_block(link, s, dict(model, on=True, offset=offset))["estimates"]["xi"]

    if at(0.0) <= link["xi"]:
        return 0.0
    m = pair_moments(pair_model(link, dict(model, offset=0.0)))
    lo, hi = 0.0, model["linear_range"] + 4.0 * math.sqrt(m["y_var"])
    if not at(hi) <= link["xi"]:
        return None
    for _ in range(200):
        if hi - lo <= 1e-9:
            break
        mid = (lo + hi) / 2.0
        if at(mid) <= link["xi"]:
            hi = mid
        else:
            lo = mid
    d = math.ceil(hi * 100.0 - 1e-6) / 100.0
    while not at(d) <= link["xi"]:
        d = round(d * 100.0 + 1.0) / 100.0
    while d > 0.0 and at(round(d * 100.0 - 1.0) / 100.0) <= link["xi"]:
        d = round(d * 100.0 - 1.0) / 100.0
    return d


def paper_offset(r: float, eta: float, i_lo: float = 1e8, t_ext: float = 0.49) -> float:
    """D_ext = R sqrt(eta I_lo) (1 - 2 T_ext), the 2018 paper's Eq. (20), in sqrt(N0)."""
    return r * math.sqrt(eta * i_lo) * (1.0 - 2.0 * t_ext)


def qin2016_eq16_17(t: float, eta: float, v_a: float, v_el: float, delta: float, alpha: float, var_lin: float,
                    gain: float = 2.0, printed: bool = False) -> tuple[float, float]:
    """T-hat and xi-hat of the 2016 paper, Eqs. (16) and (17), with A and B of Eq. (18).

    As printed in arXiv:1511.01007v1, Eq. (17) has Var(X_Blin) (1 + A - B^2/pi); its Eq. (B14),
    put through Eqs. (16) and (7), and the limit it states after Eq. (18) give twice that.
    printed=True takes the printed form, which misses that limit.
    """
    a_ = math.erf((alpha - delta) / math.sqrt(2.0 * var_lin))
    b_ = math.exp(-(alpha - delta) ** 2 / (2.0 * var_lin))
    t_hat = t * gain / 8.0 * (1.0 + a_) ** 2
    first = (1.0 if printed else 2.0) * var_lin * (1.0 + a_ - b_ * b_ / math.pi)
    bracket = (first - 2.0 * math.sqrt(2.0 * var_lin / math.pi) * (alpha - delta) * a_ * b_
               + (alpha - delta) ** 2 * (1.0 - a_ * a_) - 4.0 - 4.0 * v_el)
    xi_hat = bracket / (eta * t * gain / 2.0 * (1.0 + a_) ** 2) - v_a
    return t_hat, xi_hat


# ---- the receiver model's draws (NumPy), for tests/test_cvqkd_receiver.py ----

def draw_receiver_pairs(rng, link: dict, model: dict, symbols: int) -> dict:
    """Every disclosed symbol of a block drawn, the limit applied, and the raw sums with sum(x) and sum(y)."""
    import numpy as np

    pm = pair_model(link, model)
    lim = model["linear_range"]
    sd_z = math.sqrt(pm["noise_var"])
    x_a = rng.normal(0.0, math.sqrt(link["v_a"]), symbols)
    p_a = rng.normal(0.0, math.sqrt(link["v_a"]), symbols)
    if link["detection"] == "homodyne":
        pick = rng.integers(0, 2, symbols)
        x = x_a * (pick == 0) + p_a * (pick == 1)
        y = np.clip(pm["slope"] * x + model["offset"] + rng.normal(0.0, sd_z, symbols), -lim, lim)
    else:
        x = np.concatenate([x_a, p_a])
        y = np.clip(pm["slope"] * x + model["offset"] + rng.normal(0.0, sd_z, 2 * symbols), -lim, lim)
    thr = check_threshold(model)
    return {"pairs": int(x.size), "sx": float(x.sum()), "sy": float(y.sum()), "sxx": float(x @ x),
            "sxy": float(x @ y), "syy": float(y @ y), "outside": int(np.count_nonzero(np.abs(y) > thr))}


def draw_receiver_sums(rng, link: dict, model: dict, pairs: int) -> dict:
    """The same sums drawn at once by the central limit theorem, and the count outside drawn from its binomial."""
    import numpy as np

    pm = pair_model(link, model)
    m = pair_moments(pm)
    cov = np.array(m["cov"])
    v = rng.multivariate_normal(np.array(m["means"]) * pairs, cov * pairs, method="eigh")
    sx, sw, sxx, sxw, sww = (float(t) for t in v)
    mu = m["mean"]
    q = outside_share(pm, check_threshold(model))
    return {"pairs": pairs, "sx": sx, "sy": pairs * mu + sw, "sxx": sxx, "sxy": sxw + mu * sx,
            "syy": sww + 2.0 * mu * sw + pairs * mu * mu, "outside": int(rng.binomial(pairs, q))}


# ---- the golden file ----

PHASE_DEFAULTS = {"on": False, "linewidth_hz": 1e4, "symbol_rate_hz": 1e9, "pilot_interval": 10.0,
                  "pilot_photons": 1e3, "pilots_averaged": 10.0}


def phase_of(m: dict | None) -> dict:
    """The phase model of a run's settings: the defaults where none is set."""
    return dict(PHASE_DEFAULTS) if m is None else m


def phase_variances(link: dict, m: dict) -> dict:
    """V_est and its parts (rad^2), and chi of Marie and Alleaume's Eq. (2), for a pulse meeting the receiver.

    chi counts v_el once for each homodyne arm, as their Eq. (19) and this file's linear_model do. Their Eq. (14)
    divides chi + 1 by E_R^2, the reference's squared amplitude in shot-noise units: a pulse of n photons has
    quadratures of mean square 4 n there, so E_R^2 = 4 n.
    """
    delta = quadratures_per_symbol(link["detection"])
    chi = delta * (1 + link["v_el"]) / link["eta"] - 1
    v_drift = 2 * math.pi * m["linewidth_hz"] * (m["pilot_interval"] / m["symbol_rate_hz"])
    v_error = (chi + 1) / (m["pilots_averaged"] * 4 * m["pilot_photons"])
    return {"v_drift": v_drift, "v_error": v_error, "v_est": v_drift + v_error, "chi": chi}


def phase_excess(link: dict, m: dict) -> float:
    """The excess noise the residual phase adds, at the channel's input (SNU): Marie and Alleaume's Eq. (8)."""
    return 2 * link["v_a"] * (1 - math.exp(-phase_variances(link, m)["v_est"] / 2))


def phase_golden() -> dict:
    cases = []
    for detection in wdm.DETECTIONS:
        for length_km in (0.0, 10.0, 20.0, 50.0):
            link = page_link(detection, length_km)
            for factor in (0.5, 2.0):
                for key in ("linewidth_hz", "symbol_rate_hz", "pilot_interval", "pilot_photons", "pilots_averaged"):
                    m = dict(PHASE_DEFAULTS, on=True, **{key: PHASE_DEFAULTS[key] * factor})
                    v = phase_variances(link, m)
                    cases.append({"link": link, "model": m, **v, "xi_phase": phase_excess(link, m)})
    limits = [{"v_est": v, "exact": 2 * 10.0 * (1 - math.exp(-v / 2)), "linear": 10.0 * v,
               "relative": abs(2 * 10.0 * (1 - math.exp(-v / 2)) - 10.0 * v) / (10.0 * v)}
              for v in (1e-6, 1e-5, 1e-4, 1e-3)]
    null_key = [{"v_a": va, "xi_phase": 2 * va * (1 - math.exp(-(0.1 / va) / 2)),
                 "linear": 0.1 * (1 - 0.025 / va)} for va in (1.0, 4.0, 10.0, 40.0)]
    rates = []
    for linewidth in (1e3, 1e4, 1e5, 1e6):
        link = page_link("homodyne", 20.0)
        s = dict(RUN_DEFAULTS)
        off = expected_finite_rate(link, s)
        on = expected_finite_rate(link, dict(s, phase=dict(PHASE_DEFAULTS, on=True, linewidth_hz=linewidth)))
        rates.append({"linewidth_hz": linewidth, "xi_phase": phase_excess(link, dict(PHASE_DEFAULTS, linewidth_hz=linewidth)),
                      "rate_off": off["rate"], "rate_on": on["rate"]})
    return {"_": "Written by tools/cvqkd_run.py --write. cvqkdPhase.test.ts holds the browser port to it.",
            "cases": cases, "limits": limits, "null_key": null_key, "rates": rates}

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


def page_link(detection: str = "homodyne", length_km: float = 20.0) -> dict:
    """The run's link at the page's defaults: Qi et al.'s receiver, the classical channel counted."""
    return link_at(dict(wdm.QI2010_FIG4, detection=detection), length_km, True)


#: The 2018 paper's Fig. 5 configuration (b), homodyne, eta of its Fig. 7's caption, V_A = 10 (its V_A is not stated).
PAPER_FIG5B = {"detection": "homodyne", "v_a": 10.0, "eta": 0.55, "v_el": 0.01, "beta": 0.95,
               "transmittance": 10 ** -0.525, "xi": 2.9134}


def _receiver_cases() -> list[dict]:
    """Links and models the golden cases of the receiver model are computed at."""
    out = []
    offsets = {0.0: (0.0, PAGE_DEFAULT_OFFSET, 20.0), 5.0: (0.0, 17.5, 19.0),
               20.0: (0.0, 10.0, 15.0, 17.5, PAGE_DEFAULT_OFFSET, 19.0, 20.0, 22.0, 26.0, -18.0)}
    for detection in wdm.DETECTIONS:
        for length_km, these in offsets.items():
            link = page_link(detection, length_km)
            for offset in these:
                out.append({"link": link, "model": dict(RECEIVER_DEFAULTS, on=True, offset=offset)})
        link = page_link(detection, 20.0)
        for alpha, noise in ((11.05, 0.0), (8.0, 0.0), (20.0, 0.0), (40.0, 2.0)):
            out.append({"link": link, "model": dict(RECEIVER_DEFAULTS, on=True, offset=0.0, linear_range=alpha, added_noise=noise)})
    for r in (0.11, 0.1274):
        out.append({"link": dict(PAPER_FIG5B), "model": {"on": True, "linear_range": PAPER_LINEAR_RANGE,
                                                          "offset": paper_offset(r, 0.55), "added_noise": 0.0}})
    return out


def receiver_golden() -> dict:
    settings = _settings()
    cases = []
    for c in _receiver_cases():
        link, model = c["link"], c["model"]
        pm = pair_model(link, model)
        m = pair_moments(pm)
        k = quadratures_per_symbol(link["detection"])
        row = {"link": link, "model": model, "moments": m,
               "outside_share": outside_share(pm, check_threshold(model)),
               "spread": estimator_spread(m, 5e7, link["eta"], link["v_el"], k),
               "true_asymptotic": true_asymptotic_rate(link, model), "blocks": []}
        for j in (0, 1, 3):
            e = expected_receiver_block(link, settings[j], model)
            row["blocks"].append({"settings": j, "estimates": e["estimates"], "unchecked": e["unchecked"],
                                  "flag_chance": e["flag_chance"], "true_allowed": e["true_allowed"]})
        cases.append(row)
    sums = []
    for c in _receiver_cases()[::7]:
        link, model = c["link"], c["model"]
        m = pair_moments(pair_model(link, model))
        pairs = block_split(settings[1], link["detection"])["disclosed_pairs"]
        for a, b in ((1.5, -0.7), (-2.2, 1.1)):
            mu = m["mean"]
            sx = a * math.sqrt(pairs * link["v_a"])
            sw = b * math.sqrt(pairs * max(m["variance"], 1e-300))
            stats = {"pairs": pairs, "sx": sx, "sy": pairs * mu + sw, "sxx": pairs * m["means"][2] * (1 + 0.01 * a),
                     "sxy": pairs * m["covariance"] * (1 + 0.01 * b) + mu * sx,
                     "syy": pairs * m["variance"] * (1 - 0.01 * a) + 2 * mu * sw + pairs * mu * mu}
            sums.append({"link": link, "stats": stats, "estimates": estimate(stats, link, settings[1]["eps_pe"])})
    return {
        "_": "Written by tools/cvqkd_run.py --write. cvqkdReceiver.test.ts holds the browser port to it.",
        "check_margin": CHECK_MARGIN,
        "normal_cdf": [{"x": x, "phi": normal_cdf(x)} for x in (-38.0, -30.0, -20.0, -10.5, -5.0, -2.0, -1.0, -0.5, 0.0, 0.3,
                                                                1.0, 2.5, 6.0, 10.0)],
        "erfc": [{"x": x, "erfc": math.erfc(x)} for x in (0.0, 0.1, 0.5, 1.0, 1.5, 1.99, 2.0, 2.01, 3.0, 5.0, 10.0, 20.0, 26.0,
                                                          -0.7, -3.0)],
        "partial_moments": [{"a": a, "b": b, "m": partial_moments(a, b, 8)}
                            for a, b in ((-30.0, 0.62), (-1.0, 1.0), (2.0, 40.0), (-5.0, -2.0), (0.5, 3.5))],
        "settings": settings[:4],
        "cases": cases,
        "from_stats": sums,
        "hiding_offset": {d: hiding_offset(page_link(d), dict(RUN_DEFAULTS), dict(RECEIVER_DEFAULTS, on=True))
                          for d in wdm.DETECTIONS},
        "paper_offsets": [{"r": r, "eta": eta, "offset": paper_offset(r, eta)} for r in (0.11, 0.1274) for eta in (0.55, 0.6)],
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="rewrite the golden files")
    text = json.dumps(golden(), indent=1) + "\n"
    receiver_text = json.dumps(receiver_golden(), indent=1) + "\n"
    phase_text = json.dumps(phase_golden(), indent=1) + "\n"
    if ap.parse_args().write:
        GOLDEN.write_text(text, encoding="utf-8")
        RECEIVER_GOLDEN.write_text(receiver_text, encoding="utf-8")
        PHASE_GOLDEN.write_text(phase_text, encoding="utf-8")
        print(f"wrote {GOLDEN}, {RECEIVER_GOLDEN} and {PHASE_GOLDEN}")
    else:
        print(text, end="")
