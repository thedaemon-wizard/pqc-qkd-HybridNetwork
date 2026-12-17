"""/cv-qkd's run with Bob's receiver outside its linear range: the reference, held to its sources.

tools/cvqkd_run.py's receiver model (docs/keyrate.md section 10.9) is a model of the run's
own simulated receiver, after Qin, Kumar, Makarov and Alleaume (2018), arXiv:1805.01620v2,
and Qin, Kumar and Alleaume (2016), arXiv:1511.01007v1, equation numbers as in those
arXiv versions. Here it is checked with NumPy's generator, which the browser's port shares
nothing with, and NumPy's own binomial and multivariate normal draws:

  * its closed form reduces to the 2016 paper's Eqs. (16) and (B14) where the lower limit
    takes no value, and the printed Eq. (17) misses the limit it states;
  * blocks drawn symbol by symbol, and drawn at once by the central limit theorem, have
    the closed form's means and spread, and are distributed alike;
  * it reproduces the 2018 paper's Fig. 5 from that figure's own linear-case numbers;
  * the linear-range check (the 2016 paper's Sec. VIII b) discards every block it is for,
    and the honest receiver's blocks it should not.

The thresholds were registered before either implementation of the model was first run
(2026-12-13; the frozen text's SHA-256 is f43e386b1def4668fb11b8ca047a445252a71605fa5e3bc5333e133a17ebd6bd,
kept outside the repository with the run's notes). What was seen before then is said where
it matters: the comparison of T-hat in the paper's Fig. 5(a) is not blind.
"""

from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("cvqkd_run", ROOT / "tools" / "cvqkd_run.py")
cr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cr)
wdm = cr.wdm

GOLDEN = json.loads(cr.RECEIVER_GOLDEN.read_text(encoding="utf-8"))

# ---- the thresholds, registered first ----
SE_LIMIT = 4.0
SPREAD_WITHIN = 0.10
KS_BLOCKS = 1000
KS_LIMIT = math.sqrt(-math.log(0.001 / 2.0) / 2.0) * math.sqrt(2.0 / KS_BLOCKS)   # 0.0872
KS_CONTROL_AT_LEAST = 0.9
SEED = 20261213
DEFAULTS = dict(cr.RUN_DEFAULTS)

# The 2018 paper's Fig. 5, its legends: R, T_i, xi_i (no limit) and T_r, xi_r (alpha = 20).
FIG5 = {
    "a": {"r": 0.11, "t_i": 0.29937, "xi_i": 2.7244, "t_r": 0.28944, "xi_r": 2.5813},
    "b": {"r": 0.1274, "t_i": 0.29794, "xi_i": 2.9134, "t_r": 0.16183, "xi_r": 0.036678},
}
FIG5_PAIRS = 1e7       # "statistical measurements are based on N = 10^7 simulation data"
FIG5_ETA = 0.55        # its Fig. 7's caption; Sec. V A says 0.6, with which T_r(b) cannot be reached
FIG5_V_EL = 0.01


def on(**kw) -> dict:
    return dict(cr.RECEIVER_DEFAULTS, on=True, **kw)


def config(name: str, detection: str = "homodyne") -> tuple[dict, dict]:
    """The registered configurations: P (the 2018 paper's Fig. 5(b)), Q and M (the page's link at 20 km)."""
    if name == "P":
        return dict(cr.PAPER_FIG5B), on(offset=cr.paper_offset(0.1274, 0.55), added_noise=0.0)
    if name == "Q":
        return cr.page_link(detection), on(offset=18.5)
    return cr.page_link(detection), on(offset=15.0)


def test_the_golden_file_is_what_the_reference_writes():
    assert json.loads(json.dumps(cr.receiver_golden())) == GOLDEN, "run: python3 tools/cvqkd_run.py --write"
    assert GOLDEN["check_margin"] == cr.CHECK_MARGIN == 3.0
    assert len(GOLDEN["cases"]) == 42 and len(GOLDEN["from_stats"]) == 12


# ---- the closed form ------------------------------------------------------------------

def test_the_partial_moments_are_the_integrals():
    """M_j(a, b) by the recursion against the integral of u^j phi(u), by Simpson's rule on a fine grid."""
    for a, b in ((-3.0, 0.62), (-1.0, 1.0), (0.5, 3.5), (-6.0, -2.0)):
        u = np.linspace(a, b, 200_001)
        w = np.ones_like(u)
        w[1:-1:2], w[2:-1:2] = 4.0, 2.0
        phi = np.exp(-0.5 * u * u) / math.sqrt(2.0 * math.pi)
        for j, m in enumerate(cr.partial_moments(a, b, 8)):
            assert m == pytest.approx(float(np.sum(w * u ** j * phi) * (u[1] - u[0]) / 3.0), rel=1e-9, abs=1e-14)


def test_without_a_limit_the_moments_are_the_linear_models():
    link = cr.page_link()
    pm = cr.pair_model(link, on(offset=7.0, linear_range=math.inf))
    m = cr.pair_moments(pm)
    s2 = pm["slope"] ** 2 * link["v_a"] + pm["noise_var"]
    assert m["inside"] == 1.0 and m["mean"] == pytest.approx(7.0, rel=1e-14)
    assert m["variance"] == pytest.approx(s2, rel=1e-13)
    assert m["covariance"] == pytest.approx(pm["slope"] * link["v_a"], rel=1e-13)
    # Gaussian fourth moments: Var(w^2) = 2 s^4, Var(x w) = V_A s^2 + Cov^2, Var(x^2) = 2 V_A^2.
    assert m["cov"][4][4] == pytest.approx(2.0 * s2 * s2, rel=1e-12)
    assert m["cov"][3][3] == pytest.approx(link["v_a"] * s2 + m["covariance"] ** 2, rel=1e-12)
    assert m["cov"][2][2] == pytest.approx(2.0 * link["v_a"] ** 2, rel=1e-12)


def test_it_reduces_to_the_2016_papers_eqs_16_and_b14_where_the_lower_limit_takes_nothing():
    """R2. The exact closed form against Eq. (16) and Eq. (17) read with (B14), where Phi((-alpha - D)/s) < 1e-15."""
    checked = 0
    for detection in ("homodyne",):
        for km in (5.0, 20.0, 40.0):
            link = cr.page_link(detection, km)
            for offset in (10.0, 15.0, 17.0, 18.0, 18.57, 19.0, 19.5, 20.0):
                model = on(offset=offset)
                pm = cr.pair_model(link, model)
                m = cr.pair_moments(pm)
                s2 = m["y_var"]
                if cr.normal_cdf((-model["linear_range"] - offset) / math.sqrt(s2)) >= 1e-15:
                    continue
                sp = cr.estimator_spread(m, 1.0, link["eta"], link["v_el"], 1)
                t_true, xi_true = link["transmittance"], link["xi"] + model["added_noise"]
                t16, xi16 = cr.qin2016_eq16_17(t_true, link["eta"], link["v_a"], link["v_el"], offset,
                                               model["linear_range"], s2)
                assert sp["transmittance"] == pytest.approx(t16, rel=1e-12), (km, offset)
                assert sp["xi"] == pytest.approx(xi16, rel=1e-12, abs=1e-12 * xi_true), (km, offset)
                checked += 1
    assert checked >= 20


def test_the_printed_eq_17_misses_the_limit_it_states():
    """As printed, Eq. (17) of arXiv:1511.01007v1 does not tend to the linear-case xi as alpha - D grows; read with (B14) it does."""
    link = cr.page_link()
    s2 = cr.pair_moments(cr.pair_model(link, on(offset=0.0, linear_range=math.inf)))["y_var"]
    xi_true = link["xi"] + 2.0
    _, printed = cr.qin2016_eq16_17(link["transmittance"], link["eta"], link["v_a"], link["v_el"], 0.0, 200.0, s2, printed=True)
    _, read = cr.qin2016_eq16_17(link["transmittance"], link["eta"], link["v_a"], link["v_el"], 0.0, 200.0, s2)
    assert read == pytest.approx(xi_true, rel=1e-12)
    assert abs(printed - xi_true) > 1.0


# ---- drawn blocks against the closed form (R3, R4) --------------------------------------

def _receiver_estimates(link: dict, model: dict, blocks: int, draw, seed: int) -> list[dict]:
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(blocks):
        st = draw(rng)
        e = cr.estimate(st, link, 1e-10)
        pairs = st["pairs"]
        e["variance"] = (st["syy"] - st["sy"] ** 2 / pairs) / pairs
        e["covariance"] = (st["sxy"] - st["sx"] * st["sy"] / pairs) / pairs
        out.append(e)
    return out


CONFIGS = [("P", "homodyne"), ("Q", "homodyne"), ("Q", "heterodyne"), ("M", "homodyne"), ("M", "heterodyne")]


@pytest.mark.parametrize("name,detection", CONFIGS)
@pytest.mark.parametrize("how", ["every symbol", "block sums"])
def test_drawn_blocks_have_the_closed_forms_means_and_spread(name, detection, how):
    """R3: 2,000 blocks; the mean within 4 standard errors, the spread within 10 % of the delta method's."""
    link, model = config(name, detection)
    k = cr.quadratures_per_symbol(detection)
    symbols = 20_000 if how == "every symbol" else 5_000_000
    pairs = k * symbols
    blocks = 2000
    if how == "every symbol":
        got = _receiver_estimates(link, model, blocks, lambda rng: cr.draw_receiver_pairs(rng, link, model, symbols), SEED)
    else:
        got = _receiver_estimates(link, model, blocks, lambda rng: cr.draw_receiver_sums(rng, link, model, pairs), SEED)
    m = cr.pair_moments(cr.pair_model(link, model))
    sp = cr.estimator_spread(m, pairs, link["eta"], link["v_el"], k)
    for name_ in ("transmittance", "xi", "variance", "covariance"):
        values = np.array([e[name_] for e in got])
        assert abs(values.mean() - sp[name_]) <= SE_LIMIT * sp["sd"][name_] / math.sqrt(blocks), (name_, values.mean(), sp[name_])
        if name_ in ("transmittance", "xi"):
            assert abs(values.std(ddof=1) / sp["sd"][name_] - 1.0) <= SPREAD_WITHIN, (name_, values.std(ddof=1), sp["sd"][name_])


def _ks(a, b) -> float:
    a, b = np.sort(np.asarray(a)), np.sort(np.asarray(b))
    grid = np.concatenate([a, b])
    return float(np.max(np.abs(np.searchsorted(a, grid, side="right") / a.size
                               - np.searchsorted(b, grid, side="right") / b.size)))


@pytest.mark.parametrize("detection", wdm.DETECTIONS)
def test_the_sums_drawn_at_once_are_distributed_as_every_symbol_drawn(detection):
    """R4: 100,000 disclosed symbols, 1,000 blocks each, configuration Q; the control is the option off."""
    link, model = config("Q", detection)
    symbols = 100_000
    pairs = cr.quadratures_per_symbol(detection) * symbols
    every = _receiver_estimates(link, model, KS_BLOCKS, lambda rng: cr.draw_receiver_pairs(rng, link, model, symbols), SEED)
    at_once = _receiver_estimates(link, model, KS_BLOCKS, lambda rng: cr.draw_receiver_sums(rng, link, model, pairs), SEED + 1)
    for name in ("transmittance", "xi", "variance"):
        assert _ks([e[name] for e in every], [e[name] for e in at_once]) < KS_LIMIT, name
    rng = np.random.default_rng(SEED + 2)
    off = [cr.estimate(cr.draw_pairs(rng, link, symbols), link, 1e-10)["xi"] for _ in range(KS_BLOCKS)]
    assert _ks(off, [e["xi"] for e in every]) > KS_CONTROL_AT_LEAST


# ---- the 2018 paper's Fig. 5 (R5) -------------------------------------------------------

def _fig5_link(panel: str, v_a: float, t_i: float | None = None, xi_i: float | None = None) -> dict:
    p = FIG5[panel]
    return {"detection": "homodyne", "v_a": v_a, "eta": FIG5_ETA, "v_el": FIG5_V_EL, "beta": 0.95,
            "transmittance": p["t_i"] if t_i is None else t_i, "xi": p["xi_i"] if xi_i is None else xi_i}


def _fig5_model(panel: str, eta: float = FIG5_ETA) -> dict:
    return on(offset=cr.paper_offset(FIG5[panel]["r"], eta), added_noise=0.0, linear_range=20.0)


def _clipped(link: dict, model: dict) -> dict:
    return cr.estimator_spread(cr.pair_moments(cr.pair_model(link, model)), FIG5_PAIRS, link["eta"], link["v_el"], 1)


def _fit_v_a(t_r: float, t_i: float, xi_i: float, eta: float = FIG5_ETA) -> float | None:
    """V_A in (0, 100] at which the closed-form T-hat of panel (b) is t_r; T-hat falls as V_A rises."""
    def t_hat(v_a: float) -> float:
        link = dict(_fig5_link("b", v_a, t_i, xi_i), eta=eta)
        return _clipped(link, _fig5_model("b", eta))["transmittance"]

    lo, hi = 1e-6, 100.0
    if not t_hat(lo) >= t_r >= t_hat(hi):
        return None
    for _ in range(200):
        mid = (lo + hi) / 2.0
        if t_hat(mid) > t_r:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def _pred(panel: str, what: str, xi_i: float, t_i: float, t_rb: float) -> float:
    v_a = _fit_v_a(t_rb, FIG5["b"]["t_i"], FIG5["b"]["xi_i"]) if panel == "a" else _fit_v_a(t_rb, t_i, xi_i)
    return _clipped(_fig5_link(panel, v_a, t_i, xi_i), _fig5_model(panel))[what]


def _se_comb(panel: str, what: str) -> tuple[float, float]:
    """The prediction and SE_comb: the estimator's own spread at 1e7 pairs, and its inputs' propagated."""
    p, b = FIG5[panel], FIG5["b"]
    args = [p["xi_i"], p["t_i"], b["t_r"]]
    pred = _pred(panel, what, *args)
    v_a = _fit_v_a(b["t_r"], b["t_i"], b["xi_i"])
    se_est = _clipped(_fig5_link(panel, v_a), _fig5_model(panel))["sd"][what]
    linear = cr.estimator_spread(cr.pair_moments(cr.pair_model(_fig5_link(panel, v_a), on(offset=0.0, added_noise=0.0,
                                                                                         linear_range=math.inf))),
                                 FIG5_PAIRS, FIG5_ETA, FIG5_V_EL, 1)
    se_inputs = [linear["sd"]["xi"], linear["sd"]["transmittance"],
                 _clipped(_fig5_link("b", v_a), _fig5_model("b"))["sd"]["transmittance"]]
    total = se_est ** 2
    for j, se in enumerate(se_inputs):
        h = 1e-5 * abs(args[j])
        up, down = list(args), list(args)
        up[j] += h
        down[j] -= h
        total += ((_pred(panel, what, *up) - _pred(panel, what, *down)) / (2.0 * h) * se) ** 2
    return pred, math.sqrt(total)


@pytest.mark.parametrize("panel,what,key", [("b", "xi", "xi_r"), ("a", "transmittance", "t_r"), ("a", "xi", "xi_r")])
def test_it_reproduces_the_2018_papers_fig_5(panel, what, key):
    """R5: V_A fitted to T_r of panel (b); the other three numbers within 4 SE_comb. T_r(a) is not blind."""
    pred, se = _se_comb(panel, what)
    paper = FIG5[panel][key]
    print(f"Fig. 5({panel}) {key}: paper {paper}, model {pred:.6g}, SE_comb {se:.3g}, {(paper - pred) / se:+.2f} SE")
    assert abs(paper - pred) <= SE_LIMIT * se


def test_the_fit_and_what_it_says():
    """With eta = 0.6 (Sec. V A) no V_A in (0, 100] reaches T_r(b); with 0.55 it is about 9.4 (reported, no threshold)."""
    b = FIG5["b"]
    assert _fit_v_a(b["t_r"], b["t_i"], b["xi_i"], eta=0.6) is None
    v_a = _fit_v_a(b["t_r"], b["t_i"], b["xi_i"])
    assert v_a is not None
    link = _fig5_link("a", v_a)
    t_hat = _clipped(link, _fig5_model("a"))["transmittance"]

    def rate(xi: float) -> float:
        return wdm.gg02_rate(v_a, t_hat, xi, FIG5_ETA, FIG5_V_EL, 0.95, "homodyne")

    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2.0
        lo, hi = (mid, hi) if rate(mid) > 0 else (lo, mid)
    print(f"fitted V_A {v_a:.4f}; xi_null at T_r(a) {lo:.4f} (the paper: 0.1013)")


# ---- the check (R7, R8, R9) -------------------------------------------------------------

def _flags(link: dict, model: dict, symbols: int, blocks: int, seed: int) -> int:
    """How many of `blocks` blocks of `symbols` symbols the check discards, reading every value of the block's.

    Up to a million disclosed symbols each of Bob's disclosed values is drawn: y = t x + D + z is
    normal of variance t^2 V_A + sigma^2, which is all the check reads of it; the others are
    counted from their binomial, as the page counts them.
    """
    rng = np.random.default_rng(seed)
    pm = cr.pair_model(link, model)
    thr = cr.check_threshold(model)
    q = cr.outside_share(pm, thr)
    sd = math.sqrt(pm["slope"] ** 2 * pm["v_a"] + pm["noise_var"])
    split = cr.block_split(dict(DEFAULTS, block_symbols=symbols), link["detection"])
    flagged = 0
    for _ in range(blocks):
        if split["disclosed"] <= 1_000_000:
            y = np.clip(model["offset"] + sd * rng.standard_normal(split["disclosed_pairs"]),
                        -model["linear_range"], model["linear_range"])
            outside = int(np.count_nonzero(np.abs(y) > thr))
        else:
            outside = int(rng.binomial(split["disclosed_pairs"], q))
        outside += int(rng.binomial(split["kept_pairs"], q))
        flagged += outside > 0
    return flagged


@pytest.mark.parametrize("name,detection", [("P", "homodyne"), ("default", "homodyne"), ("default", "heterodyne")])
@pytest.mark.parametrize("symbols", [10 ** 4, 10 ** 6, 10 ** 8, 10 ** 12])
def test_the_check_discards_every_block_it_is_for(name, detection, symbols):
    """R7: 2,000 seeds, at the 2018 paper's Fig. 5(b) and at the page's defaults with its default offset."""
    link, model = config("P") if name == "P" else (cr.page_link(detection), on())
    assert _flags(link, model, symbols, 2000, SEED) == 2000


def test_wherever_the_estimate_would_count_key_that_is_not_secret_the_check_discards_the_block():
    """R7's sweep: D from 0 to 30 by 0.05, the page's defaults (both detections) and the paper's Fig. 5(b)."""
    seen = 0
    for link, model in ((cr.page_link("homodyne"), on()), (cr.page_link("heterodyne"), on()), config("P")):
        for n in (1e6, 1e8, 1e10, 1e12):
            s = dict(DEFAULTS, block_symbols=n)
            for i in range(601):
                e = cr.expected_receiver_block(link, s, dict(model, offset=i * 0.05))
                if e["unchecked"]["rate"] > 0.0 and e["unchecked"]["rate"] > e["true_allowed"]:
                    seen += 1
                    assert e["flag_chance"] >= 1.0 - 1e-12, (link["detection"], n, i * 0.05)
    assert seen > 100


@pytest.mark.parametrize("detection", wdm.DETECTIONS)
@pytest.mark.parametrize("symbols", [10 ** 4, 10 ** 6, 10 ** 8, 10 ** 12])
def test_an_honest_receiver_with_a_limit_is_not_discarded(detection, symbols):
    """R8: no offset and no added noise, the page's defaults: 0 of 2,000 blocks (the closed form's chance is printed)."""
    link, model = cr.page_link(detection), on(offset=0.0, added_noise=0.0)
    chance = cr.expected_receiver_block(link, dict(DEFAULTS, block_symbols=symbols), model)["flag_chance"]
    print(f"{detection} {symbols:.0e}: P(flag) per block {chance:.3g}")
    assert chance < 1e-12
    assert _flags(link, model, symbols, 2000, SEED) == 0


def test_the_count_is_drawn_as_often_as_the_closed_form_says():
    """R8's sampler check: at the alpha where P(flag) = 0.5 (homodyne, 1e6 symbols), 4,000 blocks within 4 binomial SE."""
    link = cr.page_link()
    s = dict(DEFAULTS, block_symbols=1e6)
    lo, hi = 4.0, 20.0
    for _ in range(100):
        mid = (lo + hi) / 2.0
        chance = cr.expected_receiver_block(link, s, on(offset=0.0, added_noise=0.0, linear_range=mid))["flag_chance"]
        lo, hi = (mid, hi) if chance > 0.5 else (lo, mid)
    alpha = round(lo, 2)
    model = on(offset=0.0, added_noise=0.0, linear_range=alpha)
    p = cr.expected_receiver_block(link, s, model)["flag_chance"]
    assert alpha == 11.05 and 0.45 < p < 0.55
    # The block's values counted from their binomial, and each disclosed value drawn: 4,000 blocks each.
    rng = np.random.default_rng(SEED)
    q = cr.outside_share(cr.pair_model(link, model), cr.check_threshold(model))
    counted = sum(int(rng.binomial(10 ** 6, q)) > 0 for _ in range(4000))
    drawn = _flags(link, model, 10 ** 6, 4000, SEED + 1)
    print(f"alpha {alpha}: P(flag) {p:.4f}; counted {counted / 4000:.4f}, drawn {drawn / 4000:.4f}")
    for flagged in (counted, drawn):
        assert abs(flagged / 4000 - p) <= SE_LIMIT * math.sqrt(p * (1 - p) / 4000)


def test_the_pages_default_offset_hides_the_added_noise_and_its_sentence_holds():
    """R9 as run: the default is the hiding offset (see the report: the registered rule's offset is also checked)."""
    link = cr.page_link()
    assert cr.hiding_offset(link, DEFAULTS, on()) == cr.PAGE_DEFAULT_OFFSET == 18.57
    e = cr.expected_receiver_block(link, DEFAULTS, on())
    assert e["estimates"]["xi"] <= link["xi"] < e["estimates"]["xi"] + 0.05
    assert e["unchecked"]["rate"] > 0.0 >= e["true_asymptotic"]
    # The registered rule, the offset at which that rate is largest, is 20.87: its estimate is -46 SNU.
    best = max((cr.expected_receiver_block(link, DEFAULTS, on(offset=i / 100))["unchecked"]["rate"], i) for i in range(1700, 2300))
    assert best[1] == 2087 and best[0] > 0.0
    worst = cr.expected_receiver_block(link, DEFAULTS, on(offset=20.87))
    assert worst["estimates"]["xi"] < -40 and worst["true_asymptotic"] <= 0.0
