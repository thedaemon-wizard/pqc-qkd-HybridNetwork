"""/cv-qkd's run: the reference for parameter estimation and the finite-size rate, held to itself.

tools/cvqkd_run.py is the reference; cvqkdRun.test.ts holds the browser port to the
golden file it writes and draws blocks with the port's own generator. Here the
reference is checked with NumPy's generator, an implementation the port shares
nothing with:

  * the estimators of docs/keyrate.md section 10.6 are unbiased and spread as their
    closed forms say, and each confidence bound holds in its nominal share of blocks;
  * a block's sums drawn at once from their own distributions are distributed as the
    sums of every symbol drawn;
  * the finite-size rate is never above the asymptotic rate of tools/cvqkd_wdm.py,
    rises with the block, and is within 1 % of it per kept symbol at 1e12 symbols;
  * what the first source says in words of its own formulas holds of this file's;
  * where the Holevo bound rises and where it falls along t, which is why the rate
    takes the largest over the interval and not the value at its lower end.

The thresholds were written before the reference was first run against them
(2026-12-13): SE_LIMIT standard errors from each estimator's closed-form variance, a
binomial tolerance of SE_LIMIT standard errors on each coverage, the 0.1 % critical
value of the two-sample Kolmogorov-Smirnov statistic, and 1 % at 1e12 symbols. The
last was set knowing the closed form's value at the page's defaults; the others with
no draw seen.
"""

from __future__ import annotations

import importlib.util
import json
import math
import statistics
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("cvqkd_run", ROOT / "tools" / "cvqkd_run.py")
cr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cr)
wdm = cr.wdm

GOLDEN = json.loads(cr.GOLDEN.read_text(encoding="utf-8"))

SE_LIMIT = 4.0
KS_BLOCKS = 1000
KS_LIMIT = math.sqrt(-math.log(0.001 / 2.0) / 2.0) * math.sqrt(2.0 / KS_BLOCKS)   # 0.0872
KS_CONTROL_AT_LEAST = 0.3
CONVERGED_WITHIN = 0.01
SEED = 20261213

DEFAULTS = dict(cr.RUN_DEFAULTS)


def at_20(detection: str) -> dict:
    return cr.link_at(dict(wdm.QI2010_FIG4, detection=detection), 20.0, True)


def test_blocks_of_the_pages_generator_overlap_as_often_as_the_documentation_says():
    """docs/keyrate.md section 10.6: mulberry32 has one cycle, and a block's seed is only a place on it."""
    m, step = 1 << 32, 0x6D2B79F5
    run = (ROOT / "services/webui-frontend/src/lib/sim/cvqkdRun.ts").read_text(encoding="utf-8")
    for constant in ("0x9e3779b9", "0x21f0aaad", "0x735a2d97", "0x6d2b79f5"):
        assert constant in run, "the generator changed: count again, or drop the sentence"

    def place(index: int) -> int:
        x = (SEED + index * 0x9E3779B9) % m
        x = (x ^ x >> 16) * 0x21F0AAAD % m
        x = (x ^ x >> 15) * 0x735A2D97 % m
        return (x ^ x >> 15) * pow(step, -1, m) % m

    at = np.sort([place(i) for i in range(KS_BLOCKS)])
    gaps = (at[None, :] - at[:, None]) % m
    # cvqkdReceiverDraws.test.ts's blocks, 100,000 disclosed symbols: 7 draws a homodyne symbol, 8 a heterodyne one.
    pairs = [int((gaps < 100_000 * n).sum()) - KS_BLOCKS for n in (7, 8)]
    text = " ".join((ROOT / "docs/keyrate.md").read_text(encoding="utf-8").split())
    assert f"{pairs[0]} pairs of its 1,000 homodyne blocks overlap, and {pairs[1]} of its heterodyne ones" in text


def test_the_golden_file_is_what_the_reference_writes():
    assert json.loads(json.dumps(cr.golden())) == GOLDEN, "run: python3 tools/cvqkd_run.py --write"
    assert len(GOLDEN["links"]) == 17 and len(GOLDEN["settings"]) == 6
    assert len(GOLDEN["expected"]) == 17 * 6 and len(GOLDEN["from_stats"]) == 5 * 3 * 3


# ---- the pieces -------------------------------------------------------------------

@pytest.mark.parametrize("p", [0.4, 0.25, 0.05, 5e-3, 5e-5, 5e-7, 5e-9, 5e-11, 5e-13, 1e-20, 1e-300])
def test_the_normal_quantile_is_the_standard_librarys(p):
    """Python's statistics module has its own implementation of the same algorithm, in C."""
    theirs = -statistics.NormalDist().inv_cdf(p)
    assert cr.normal_upper_quantile(p) == pytest.approx(theirs, rel=1e-13)


def test_the_quantile_inverts_the_tail_the_sources_define():
    """(1 - erf(z / sqrt 2)) / 2 = eps_PE / 2, and "for eps_PE = 1e-10, one has z about 6.5" (Leverrier et al.)."""
    for eps in (1e-2, 1e-6, 1e-10):
        z = cr.normal_upper_quantile(eps / 2.0)
        assert math.erfc(z / math.sqrt(2.0)) / 2.0 == pytest.approx(eps / 2.0, rel=1e-9)
    assert 6.4 < cr.normal_upper_quantile(5e-11) < 6.5


def test_the_correction_is_the_first_sources():
    """Eq. (4) with dim H_X = 2, whose first term is Eq. (32)'s 7 sqrt(log2(2/eps)/n); and its Fig. 1 in words:
    "Delta(n) is larger than 0.01 for raw key sizes smaller than 1e7"."""
    assert 2 * cr.KEY_DIMENSION + 3 == 7
    n, eps = 1e8, 1e-10
    assert cr.finite_size_delta(n, eps, eps) == pytest.approx(
        7.0 * math.sqrt(math.log2(2.0 / eps) / n) + 2.0 / n * math.log2(1.0 / eps), rel=1e-15)
    for eps in (1e-6, 1e-8, 1e-10):
        assert cr.finite_size_delta(1e7, eps, eps) > 0.01
    assert cr.finite_size_delta(1e8, 1e-10, 1e-10) < 0.01


def test_the_effective_excess_noise_is_the_first_sources_eq_27():
    """Delta_m xi is about z sqrt(2) / (T sqrt(m)) (Eq. (27)), for a perfect receiver, as that paper takes it."""
    link = {"detection": "homodyne", "v_a": 1.0, "eta": 1.0, "v_el": 0.0, "beta": 0.8, "transmittance": 0.1, "xi": 0.01}
    for m in (1e8, 1e10, 1e12):
        e = cr.estimate(cr.expected_stats(link, m), link, 1e-10)
        eq27 = e["z"] * math.sqrt(2.0) / (link["transmittance"] * math.sqrt(m))
        assert e["xi_max"] - link["xi"] == pytest.approx(eq27, rel=0.01)


def test_the_linear_model_is_the_rates():
    """I(A:B) from the slope and the noise variance is tools/cvqkd_wdm.py's, for both detections, and the
    estimators at their expected values give back the transmittance and the excess noise."""
    for detection in wdm.DETECTIONS:
        for km in (0.0, 5.0, 20.0, 40.0, 80.0):
            link = cr.link_at(dict(wdm.QI2010_FIG4, detection=detection), km, True)
            split = cr.block_split(DEFAULTS, detection)
            e = cr.estimate(cr.expected_stats(link, 1e9), link, 1e-10)
            model = wdm.gg02_terms(link["v_a"], link["transmittance"], link["xi"], link["eta"], link["v_el"],
                                   link["beta"], detection)
            assert cr.finite_rate(e, link, split, DEFAULTS)["i_ab"] == pytest.approx(model["i_ab"], abs=1e-12)
            assert cr.holevo_at(link, e["slope"], e["noise_var"]) == pytest.approx(model["chi_be"], abs=1e-9)
            assert e["transmittance"] == pytest.approx(link["transmittance"], rel=1e-12)
            assert e["xi"] == pytest.approx(link["xi"], abs=1e-9)


def test_a_block_is_cut_with_a_symbol_on_each_side():
    assert cr.block_split(DEFAULTS, "homodyne") == {
        "symbols": 10 ** 8, "disclosed": 5 * 10 ** 7, "kept": 5 * 10 ** 7, "disclosed_pairs": 5 * 10 ** 7, "kept_pairs": 5 * 10 ** 7}
    assert cr.block_split(DEFAULTS, "heterodyne")["disclosed_pairs"] == 10 ** 8
    assert cr.block_split(dict(DEFAULTS, block_symbols=10, disclosed_fraction=0.0), "homodyne")["disclosed"] == 1
    assert cr.block_split(dict(DEFAULTS, block_symbols=10, disclosed_fraction=1.0), "homodyne")["kept"] == 1


# ---- the estimators, drawn with NumPy (gate i) --------------------------------------

def _estimates(link: dict, blocks: int, eps_pe: float, draw) -> list[dict]:
    rng = np.random.default_rng(SEED)
    return [cr.estimate(draw(rng), link, eps_pe) for _ in range(blocks)]


@pytest.mark.parametrize("detection", wdm.DETECTIONS)
@pytest.mark.parametrize("how", ["every symbol", "block sums"])
def test_each_estimator_is_within_four_standard_errors_of_the_true_value(detection, how):
    link = at_20(detection)
    k = cr.quadratures_per_symbol(detection)
    slope, noise_var = cr.linear_model(link)
    if how == "every symbol":
        symbols, blocks = 2000, 2000
        got = _estimates(link, blocks, 1e-10, lambda rng: cr.draw_pairs(rng, link, symbols))
    else:
        symbols, blocks = 500_000, 4000
        got = _estimates(link, blocks, 1e-10, lambda rng: cr.draw_stats(rng, link, k * symbols))
    pairs = k * symbols
    root = math.sqrt(blocks)
    sd_slope = math.sqrt(noise_var / (link["v_a"] * (pairs - 2)))
    sd_noise = noise_var * math.sqrt(2.0 * (pairs - 1)) / pairs
    sd_t = (k / link["eta"]) * 2.0 * slope * sd_slope
    sd_xi = math.hypot(sd_noise / slope ** 2, 2.0 * link["xi"] * sd_slope / slope)

    def mean(name: str) -> float:
        return float(np.mean([e[name] for e in got]))

    assert abs(mean("slope") - slope) <= SE_LIMIT * sd_slope / root
    assert abs(mean("noise_var") - noise_var) <= SE_LIMIT * sd_noise / root
    assert abs(mean("transmittance") - link["transmittance"]) <= SE_LIMIT * sd_t / root
    assert abs(mean("xi") - link["xi"]) <= SE_LIMIT * sd_xi / root
    assert abs(mean("v_a") - link["v_a"]) <= SE_LIMIT * link["v_a"] * math.sqrt(2.0 / pairs) / root
    # Their spread is the closed forms': the mean squared deviation within SE_LIMIT standard errors of the variance.
    for name, truth, sd in (("slope", slope, sd_slope), ("noise_var", noise_var, sd_noise)):
        spread = float(np.mean([(e[name] - truth) ** 2 for e in got]))
        assert abs(spread / sd ** 2 - 1.0) <= SE_LIMIT * math.sqrt(2.0 / blocks) * 1.05


@pytest.mark.parametrize("detection", wdm.DETECTIONS)
@pytest.mark.parametrize("eps_pe,each", [(0.1, 0.95), (0.01, 0.995)])
def test_each_bound_holds_in_its_nominal_share_of_blocks(detection, eps_pe, each):
    link = at_20(detection)
    slope, noise_var = cr.linear_model(link)
    blocks = 4000
    pairs = cr.quadratures_per_symbol(detection) * 500_000
    got = _estimates(link, blocks, eps_pe, lambda rng: cr.draw_stats(rng, link, pairs))

    def share(ok) -> float:
        return sum(1 for e in got if ok(e)) / blocks

    def tolerance(p: float) -> float:
        return SE_LIMIT * math.sqrt(p * (1.0 - p) / blocks)

    assert abs(share(lambda e: e["slope_min"] <= slope) - each) <= tolerance(each)
    assert abs(share(lambda e: e["slope_max"] >= slope) - each) <= tolerance(each)
    assert abs(share(lambda e: e["noise_var_max"] >= noise_var) - each) <= tolerance(each)
    assert abs(share(lambda e: e["noise_var_min"] <= noise_var) - each) <= tolerance(each)
    both = 1.0 - eps_pe
    t = link["transmittance"]
    assert abs(share(lambda e: e["transmittance_min"] <= t <= e["transmittance_max"]) - both) <= tolerance(both)
    # xi_max needs t_min and sigma^2_max to hold together: at least 1 - eps_PE by the union bound.
    assert share(lambda e: e["xi_max"] is not None and e["xi_max"] >= link["xi"]) >= both - tolerance(both)


# ---- drawing a block's sums at once (gate iii) --------------------------------------

def _ks(a, b) -> float:
    a, b = np.sort(np.asarray(a)), np.sort(np.asarray(b))
    grid = np.concatenate([a, b])
    return float(np.max(np.abs(np.searchsorted(a, grid, side="right") / a.size
                               - np.searchsorted(b, grid, side="right") / b.size)))


def _three(link: dict, draw, seed: int) -> dict[str, list[float]]:
    rng = np.random.default_rng(seed)
    es = [cr.estimate(draw(rng), link, 1e-10) for _ in range(KS_BLOCKS)]
    return {name: [e[name] for e in es] for name in ("slope", "noise_var", "v_a")}


def test_the_critical_value_is_the_one_stated():
    assert KS_LIMIT == pytest.approx(0.0872, abs=5e-5)
    assert _ks([1, 2, 3], [1, 2, 3]) == 0.0
    assert _ks([1, 2, 3], [4, 5, 6]) == 1.0


@pytest.mark.parametrize("detection", wdm.DETECTIONS)
def test_the_sums_drawn_at_once_are_distributed_as_every_symbol_drawn(detection):
    link = at_20(detection)
    symbols = 4000
    pairs = cr.quadratures_per_symbol(detection) * symbols
    every = _three(link, lambda rng: cr.draw_pairs(rng, link, symbols), SEED)
    at_once = _three(link, lambda rng: cr.draw_stats(rng, link, pairs), SEED + 1)
    for name in every:
        assert _ks(every[name], at_once[name]) < KS_LIMIT, name
    # The control: a link with 5 % more noise is told apart.
    slope, noise_var = cr.linear_model(link)
    noisier = dict(link, xi=link["xi"] + 0.05 * noise_var / slope ** 2)
    assert cr.linear_model(noisier)[1] / noise_var == pytest.approx(1.05, rel=1e-12)
    other = _three(noisier, lambda rng: cr.draw_stats(rng, noisier, pairs), SEED + 1)
    assert _ks(every["noise_var"], other["noise_var"]) > KS_CONTROL_AT_LEAST


# ---- the finite-size rate against the asymptotic one (gate ii) ----------------------

def test_the_finite_size_rate_is_never_above_the_kept_share_of_the_asymptotic_rate():
    checked = 0
    for detection in wdm.DETECTIONS:
        for v_a in (1.0, 2.5, 10.0, 40.0):
            for eta in (0.3, 0.426, 0.8, 1.0):
                for km in (0.0, 2.0, 5.0, 10.0, 20.0, 30.0, 50.0, 80.0):
                    for xi0 in (0.0, 0.005, 0.01, 0.05):
                        link = cr.link_at(dict(wdm.QI2010_FIG4, detection=detection, v_a=v_a, eta=eta, xi0=xi0), km, True)
                        limit = cr.asymptotic_rate(link)
                        for n in (1e4, 1e6, 1e8, 1e12):
                            for f in (0.1, 0.5, 0.9):
                                r = cr.expected_finite_rate(link, dict(DEFAULTS, block_symbols=n, disclosed_fraction=f))
                                assert r["rate"] <= r["kept_share"] * max(limit, 0.0)
                                if r["per_kept"] is not None:
                                    assert r["per_kept"] < limit
                                checked += 1
    assert checked == 2 * 4 * 4 * 8 * 4 * 4 * 3


@pytest.mark.parametrize("detection", wdm.DETECTIONS)
def test_it_rises_with_the_block_and_is_within_one_percent_at_1e12_symbols(detection):
    link = at_20(detection)
    limit = cr.asymptotic_rate(link)
    assert limit > 0.0
    per = [cr.expected_finite_rate(link, dict(DEFAULTS, block_symbols=10.0 ** x))["per_kept"] for x in range(4, 13)]
    assert all(b > a for a, b in zip(per, per[1:]))
    assert per[-1] < limit
    assert 1.0 - per[-1] / limit <= CONVERGED_WITHIN
    # Drawn blocks of 1e12 symbols: none above the asymptotic rate, each within the same 1 % per kept symbol.
    rng = np.random.default_rng(SEED)
    s = dict(DEFAULTS, block_symbols=1e12)
    split = cr.block_split(s, detection)
    for _ in range(500):
        r = cr.finite_rate(cr.estimate(cr.draw_stats(rng, link, split["disclosed_pairs"]), link, s["eps_pe"]), link, split, s)
        assert r["rate"] <= limit and r["per_kept"] < limit
        assert 1.0 - r["per_kept"] / limit <= CONVERGED_WITHIN


# ---- the worst case ------------------------------------------------------------------

def test_the_holevo_bound_rises_with_the_noise_at_every_slope():
    """So the largest bound in the confidence region is at the largest noise variance."""
    checked = 0
    for detection in wdm.DETECTIONS:
        k = cr.quadratures_per_symbol(detection)
        for v_a in (0.5, 2.0, 10.0, 50.0):
            for eta in (0.1, 0.426, 0.9, 1.0):
                for v_el in (0.0, 0.01, 0.3):
                    for t in (1.0, 0.9, 0.5, 0.1, 0.01, 0.001):
                        for xi in (0.0, 0.001, 0.01, 0.1, 1.0):
                            link = {"detection": detection, "v_a": v_a, "eta": eta, "v_el": v_el, "beta": 1.0,
                                    "transmittance": t, "xi": xi}
                            slope = math.sqrt(eta * t / k)
                            noise = 1.0 + v_el + slope * slope * xi
                            assert cr.holevo_at(link, slope, noise * (1.0 + 1e-5)) > cr.holevo_at(link, slope, noise)
                            checked += 1
    assert checked == 2 * 4 * 4 * 3 * 6 * 5


def test_along_the_slope_it_falls_at_high_transmittance_and_rises_at_low():
    """Leverrier et al.'s Eq. (18) takes the bound to fall as t rises at a fixed noise variance, and so evaluates
    it at the lower end of t (Eq. (19)). For Gaussian modulation that holds only at high transmittance, already
    for a perfect receiver and a channel with loss alone: at T = 0 Bob's values are shot noise, of which Eve
    knows nothing, and at T = 1 there is no Eve, so the bound is zero at both ends and rises from the first."""
    def sign(link: dict) -> int:
        slope, noise_var = cr.linear_model(link)
        step = slope * 1e-4
        d = cr.holevo_at(link, slope + step, noise_var) - cr.holevo_at(link, slope - step, noise_var)
        return 1 if d > 0 else -1

    loss_only = {"detection": "homodyne", "v_a": 10.0, "eta": 1.0, "v_el": 0.0, "beta": 1.0, "xi": 0.0}
    assert [sign(dict(loss_only, transmittance=t)) for t in (0.9, 0.5, 0.1, 0.01)] == [-1, 1, 1, 1]
    for detection in wdm.DETECTIONS:
        p = dict(wdm.QI2010_FIG4, detection=detection)
        assert sign(cr.link_at(p, 2.0, True)) == -1
        assert sign(cr.link_at(p, 20.0, True)) == 1
        # So at the page's defaults the largest bound is at the interval's lower end at 0 km and its upper end at 20 km.
        assert cr.expected_finite_rate(cr.link_at(p, 0.0, True), DEFAULTS)["worst_at"] == 0.0
        assert cr.expected_finite_rate(cr.link_at(p, 20.0, True), DEFAULTS)["worst_at"] == 1.0


def test_the_bound_used_is_never_below_the_corners():
    """So the rate is never above what the first source's recipe gives, and the corner's bound is itself never
    below the bound at the link's own parameters on these cases."""
    seen = 0
    for c in GOLDEN["expected"]:
        r = c["rate"]
        if r["chi_worst"] is None:
            continue
        seen += 1
        assert r["chi_worst"] >= r["chi_corner"]
        assert r["rate"] <= max(r["corner_rate"], 0.0)
        link = GOLDEN["links"][c["link"]]
        own = wdm.gg02_terms(link["v_a"], link["transmittance"], link["xi"], link["eta"], link["v_el"], link["beta"],
                             link["detection"])["chi_be"]
        assert r["chi_corner"] >= own
    assert seen >= 90


# ---- no key (gate iv) ----------------------------------------------------------------

def test_a_block_whose_worst_case_leaves_no_key_gives_none_and_says_why():
    link = at_20("homodyne")
    assert cr.asymptotic_rate(link) > 0.0
    short = cr.expected_finite_rate(link, dict(DEFAULTS, block_symbols=1e6))
    assert (short["rate"], short["reason"]) == (0.0, "rate") and short["per_kept"] < 0.0
    enough = cr.expected_finite_rate(link, DEFAULTS)
    assert enough["rate"] > 0.0 and enough["reason"] is None
    far = cr.link_at(dict(wdm.QI2010_FIG4), 200.0, False)
    none = cr.expected_finite_rate(far, dict(DEFAULTS, block_symbols=1e4))
    assert (none["rate"], none["reason"], none["chi_worst"]) == (0.0, "slope", None)


def test_more_excess_noise_never_gives_more_key():
    link = at_20("homodyne")
    rates = [cr.expected_finite_rate(dict(link, xi=xi), DEFAULTS)["rate"] for xi in (0.0, 0.01, 0.02, 0.04, 0.08, 0.16)]
    assert all(b <= a for a, b in zip(rates, rates[1:])) and rates[-1] == 0.0
