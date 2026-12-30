"""/cv-qkd's tab C, the improved two-way CV-QKD protocol: the reference, held to first principles and to its paper.

tools/cvqkd_two_way.py follows Sun, Ma, Wang, Yu, Chen and Guo, Symmetry 18, 382 (2026), with its equation
numbers. Here the entanglement-based scheme of its section 2.2 is built a second way, from first principles and
with none of the paper's closed forms: Bob's and Alice's two-mode squeezed vacua, the forward and return passes
through the same lossy channel as entangling-cloner attacks (an eavesdropper's two-mode squeezed vacuum mixed in
at a beam splitter of transmittance T, its variance chosen so the excess noise referred to the input is ε),
Alice's beam splitter of transmittance T_A, and Bob's and Alice's heterodynes as 50:50 beam splitters with a
vacuum. Bob's data processing x_B = x_B2 - k x_B1 and p_B = p_B2 + k p_B1 is applied as two QND gates, and the
Holevo bound is S(trusted) - S(trusted | x_B, p_B), the global state being pure.

What this checks:
  * the paper's Eq. (27) covariance matrix is the first-principles one, element by element;
  * the reference's ideal Holevo bound (Eqs. (42)-(49) on Eq. (26)) is the first-principles bound;
  * its I_AB of Eq. (41), with ηm_AB = 1, is the first-principles mutual information between Bob's (x_B, p_B)
    and Alice's heterodyne outcomes;
  * Eq. (23) is σ_max² = σ² + z σ² √(2/m) and Eq. (47)'s k carries √ηm_BB;
  * the longest fibre with key, ideal and practical, at the paper's section 4 parameters, against the 48.27 km
    and 38.04 km the paper reports (and its preprint's 31.38 km, with the preprint's coefficients), and the most tolerable excess noise at 30 and 50 km against its Fig. 5
    (m = N/2 and ε_PE = 1e-10 are this repository's choices; the paper gives neither).
"""

from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("cvqkd_two_way", ROOT / "tools" / "cvqkd_two_way.py")
tw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tw)

GOLDEN = json.loads(tw.GOLDEN.read_text(encoding="utf-8"))


# ---- a first-principles Gaussian state ------------------------------------------------------------------------

class Gaussian:
    """A covariance matrix over named modes, quadratures (x, p) per mode, vacuum = identity."""

    def __init__(self, names: list[str]):
        self.names = list(names)
        self.g = np.eye(2 * len(names))

    def i(self, name: str) -> int:
        return 2 * self.names.index(name)

    def add(self, name: str) -> None:
        n = len(self.names)
        g = np.eye(2 * (n + 1))
        g[: 2 * n, : 2 * n] = self.g
        self.g = g
        self.names.append(name)

    def tmsv(self, a: str, b: str, v: float) -> None:
        ia, ib, c = self.i(a), self.i(b), math.sqrt(v * v - 1)
        for k in (0, 1):
            self.g[ia + k, ia + k] = self.g[ib + k, ib + k] = v
        self.g[ia, ib] = self.g[ib, ia] = c
        self.g[ia + 1, ib + 1] = self.g[ib + 1, ia + 1] = -c

    def symplectic(self, s: np.ndarray) -> None:
        self.g = s @ self.g @ s.T

    def beam_splitter(self, a: str, b: str, tau: float) -> None:
        """a' = √τ a + √(1-τ) b, b' = -√(1-τ) a + √τ b."""
        s = np.eye(2 * len(self.names))
        ia, ib, t, r = self.i(a), self.i(b), math.sqrt(tau), math.sqrt(1 - tau)
        for k in (0, 1):
            s[ia + k, ia + k], s[ia + k, ib + k], s[ib + k, ia + k], s[ib + k, ib + k] = t, r, -r, t
        self.symplectic(s)

    def channel(self, signal: str, T: float, eps: float, tag: str) -> None:
        """An entangling cloner: excess noise ε referred to the input, so the output is T(V + χ), χ = (1-T)/T + ε."""
        w = 1 + T * eps / (1 - T)
        self.add("e" + tag)
        self.add("E" + tag)
        if w > 1:
            self.tmsv("e" + tag, "E" + tag, w)
        self.beam_splitter(signal, "E" + tag, T)

    def block(self, names: list[str]) -> np.ndarray:
        idx = sum(([self.i(n), self.i(n) + 1] for n in names), [])
        return self.g[np.ix_(idx, idx)]


def entropy(g: np.ndarray) -> float:
    n = g.shape[0] // 2
    omega = np.kron(np.eye(n), np.array([[0.0, 1.0], [-1.0, 0.0]]))
    nus = np.sort(np.abs(np.linalg.eigvals(1j * omega @ g)))[::2]
    return sum(((v + 1) / 2) * math.log2((v + 1) / 2) - ((v - 1) / 2) * math.log2((v - 1) / 2) for v in nus if v > 1 + 1e-12)


def first_principles(VA: float, VB: float, TA: float, T: float, eps: float, eps_r: float | None = None) -> dict:
    """The EB scheme of section 2.2: returns the four-mode covariance matrix (B2, B1, A2, A1), the Holevo bound
    and I_AB, from operations alone. With eps_r, the return leg has its own excess noise and eps is the forward
    leg's (this page's assumption for a fibre with classical channels)."""
    st = Gaussian(["B1", "B2", "A1", "Ap"])          # "B2" is Bob's travelling mode, B_out, then A_in, A_out, B2
    st.tmsv("B1", "B2", VB)
    st.tmsv("A1", "Ap", VA)
    st.channel("B2", T, eps, "1")                     # B_out -> A_in
    st.beam_splitter("B2", "Ap", TA)                  # A_out = √T_A A_in + √(1-T_A) A',  A2 = -√(1-T_A) A_in + √T_A A'
    st.channel("B2", T, eps if eps_r is None else eps_r, "2")   # A_out -> B2
    cm4 = st.block(["B2", "B1", "Ap", "A1"])
    s_e = entropy(cm4)
    for v in ("v1", "v2", "v3"):
        st.add(v)
    st.beam_splitter("B2", "v1", 0.5)                 # B2X, B2P
    st.beam_splitter("B1", "v2", 0.5)                 # B1X, B1P
    st.beam_splitter("A1", "v3", 0.5)                 # A1X, A1P
    k = T * math.sqrt(TA) * math.sqrt((VB - 1) / (VB + 1))
    s = np.eye(2 * len(st.names))
    b2x, b1x, b2p, b1p = st.i("B2"), st.i("B1"), st.i("v1"), st.i("v2")
    s[b2x, b1x] = -k                                  # x_B2X - k x_B1X, with p_B1X + k p_B2X its partner
    s[b1x + 1, b2x + 1] = k
    s[b2p + 1, b1p + 1] = k                           # p_B2P + k p_B1P, with x_B1P - k x_B2P its partner
    s[b1p, b2p] = -k
    st.symplectic(s)
    keep = ["B1", "v2", "Ap", "A1", "v3"]
    meas = [st.i("B2"), st.i("v1") + 1]
    ik = sum(([st.i(n), st.i(n) + 1] for n in keep), [])
    a, c, b = st.g[np.ix_(ik, ik)], st.g[np.ix_(ik, meas)], st.g[np.ix_(meas, meas)]
    s_cond = entropy(a - c @ np.linalg.inv(b) @ c.T)
    g = st.g

    def mi(ib: int, ia: int) -> float:
        return 0.5 * math.log2(g[ib, ib] / (g[ib, ib] - g[ib, ia] ** 2 / g[ia, ia]))

    iab = mi(st.i("B2"), st.i("A1")) + mi(st.i("v1") + 1, st.i("v3") + 1)
    return {"cm4": cm4, "holevo": s_e - s_cond, "iab": iab, "S_E": s_e}


PARAMS = [(20.0, 20.0, 0.8, 0.1), (10.0, 20.0, 0.8, 0.1), (20.0, 20.0, 0.5, 0.2), (12.0, 30.0, 0.65, 0.05)]
LENGTHS = [0.5, 10.0, 20.0, 35.0, 50.0]


@pytest.mark.parametrize("va,vb,ta,eps", PARAMS)
@pytest.mark.parametrize("length", LENGTHS)
def test_eq18_is_the_first_principles_covariance(va, vb, ta, eps, length):
    p = dict(tw.DEFAULTS, VA=va, VB=vb, TA=ta, eps=eps, lengthKm=length)
    T = tw.transmittance(p)
    fp = first_principles(va, vb, ta, T, eps)
    paper = tw.scalar_covariance(tw.ideal_covariance_elements(T, p))
    assert np.allclose(fp["cm4"], paper, rtol=1e-12, atol=1e-10)


@pytest.mark.parametrize("va,vb,ta,eps", PARAMS)
@pytest.mark.parametrize("length", LENGTHS)
def test_the_ideal_holevo_bound_and_mutual_information_are_the_first_principles_ones(va, vb, ta, eps, length):
    p = dict(tw.DEFAULTS, VA=va, VB=vb, TA=ta, eps=eps, lengthKm=length)
    T = tw.transmittance(p)
    fp = first_principles(va, vb, ta, T, eps)
    s = tw.summary(p)
    assert s["holevoIdeal"]["holevo"] == pytest.approx(fp["holevo"], rel=1e-9, abs=1e-11)
    assert s["iabIdeal"] == pytest.approx(fp["iab"], rel=1e-12)
    assert s["holevoIdeal"]["entropyE"] == pytest.approx(fp["S_E"], rel=1e-9)


# ---- this page's assumption: each leg with its own excess noise (a fibre that carries classical channels) ----------

LEGS = [(0.1, 0.1), (0.1, 0.13), (0.14, 0.1), (0.02, 0.2), (0.25, 0.0)]


@pytest.mark.parametrize("va,vb,ta,eps", PARAMS[:2])
@pytest.mark.parametrize("length", [0.5, 20.0, 50.0])
@pytest.mark.parametrize("eps_f,eps_r", LEGS)
def test_each_legs_noise_is_where_the_first_principles_covariance_puts_it(va, vb, ta, eps, length, eps_f, eps_r):
    p = dict(tw.DEFAULTS, VA=va, VB=vb, TA=ta, eps=eps, lengthKm=length)
    T = tw.transmittance(p)
    fp = first_principles(va, vb, ta, T, eps_f, eps_r)
    legs = tw.scalar_covariance(tw.ideal_covariance_elements(T, p, (eps_f, eps_r)))
    assert np.allclose(fp["cm4"], legs, rtol=1e-12, atol=1e-10)
    h = tw.holevo_ideal(T, p, (eps_f, eps_r))
    assert h["holevo"] == pytest.approx(fp["holevo"], rel=1e-9, abs=1e-11)
    assert tw.mutual_information(T, p, 1.0, (eps_f, eps_r)) == pytest.approx(fp["iab"], rel=1e-12)


def test_the_two_legs_are_not_interchangeable():
    """The forward leg's noise passes through Alice's beam splitter to her homodyne, the return leg's does not: swapping
    them changes A2's variance and the rate (a check that the assignment is not symmetric by construction)."""
    p = dict(tw.DEFAULTS)
    T = tw.transmittance(p)
    a, b = tw.ideal_covariance_elements(T, p, (0.02, 0.2)), tw.ideal_covariance_elements(T, p, (0.2, 0.02))
    assert a["VA2"] < b["VA2"]
    assert tw.ideal_rate_with_legs(p, (0.02, 0.2)) != pytest.approx(tw.ideal_rate_with_legs(p, (0.2, 0.02)), rel=1e-6)


def test_equal_legs_are_the_paper_to_the_last_bit():
    for length in LENGTHS:
        p = dict(tw.DEFAULTS, lengthKm=length)
        T = tw.transmittance(p)
        e = tw.ideal_covariance_elements(T, p)
        f = tw.ideal_covariance_elements(T, p, (p["eps"], p["eps"]))
        assert all(e[k] == f[k] for k in e if k != "chi")
        assert tw.ideal_rate_with_legs(p, (p["eps"], p["eps"])) == tw.rate_at(p, "ideal")


def test_each_legs_raman_noise_is_the_one_way_models_with_the_directions_swapped():
    wd = tw._wdm()
    p = dict(tw.DEFAULTS, lengthKm=25.0)
    for fwd, bwd in [(1, 0), (0, 1), (2, 3)]:
        w = dict(wd.PAGE_DEFAULTS, forward_channels=fwd, backward_channels=bwd, power_dbm=-3.0)
        xf, xr = tw.leg_raman(p, w)
        q = dict(w, alpha_db_per_km=p["alphaDbPerKm"])
        assert xr == sum(wd.raman_terms(q, 25.0))
        assert xf == sum(wd.raman_terms(dict(q, forward_channels=bwd, backward_channels=fwd), 25.0))
    none = dict(wd.PAGE_DEFAULTS, forward_channels=0, backward_channels=0)
    assert tw.leg_raman(p, none) == (0.0, 0.0)


def test_more_classical_power_never_raises_the_rate():
    wd = tw._wdm()
    p = dict(tw.DEFAULTS)
    rates = []
    for dbm in (-20.0, -10.0, 0.0, 5.0, 10.0):
        xf, xr = tw.leg_raman(p, dict(wd.PAGE_DEFAULTS, power_dbm=dbm, backward_channels=1))
        rates.append(tw.ideal_rate_with_legs(p, (p["eps"] + xf, p["eps"] + xr)))
    assert all(r is None or r <= q for q, r in zip(rates, rates[1:]))


def test_the_ideal_rate_is_perfect_mode_matching_and_the_finite_one_uses_the_set_coefficients():
    p = dict(tw.DEFAULTS)
    s = tw.summary(p)
    assert s["eta"] == {"aa": 0.995, "ab": 0.97, "ba": 0.97, "bb": 0.995}
    assert s["idealRate"] == pytest.approx(p["beta"] * s["iabIdeal"] - s["holevoIdeal"]["holevo"], rel=1e-14)
    assert s["iabIdeal"] > s["iab"]
    n = p["N"] - p["m"]
    assert s["finiteRate"] == pytest.approx((n / p["N"]) * (p["beta"] * s["iab"] - s["holevoFan"]["holevo"] - s["delta"]), rel=1e-14)


def test_eq23_and_eq47_are_the_papers():
    p = dict(tw.DEFAULTS)
    T = tw.transmittance(p)
    b = tw.finite_size_bounds(T, p["eps"], p)
    assert b["sigmaMax2"] == pytest.approx(b["sigma2"] + b["z"] * b["sigma2"] * math.sqrt(2 / p["m"]), rel=1e-15)
    e = tw.ideal_covariance_elements(T, p)
    # k grows with √ηm_BB: a smaller ηm_BB changes the transformed matrix exactly where gamma_k acts
    a1, a2 = tw.transformed_covariance(e, T, p["TA"], p["VB"], 1.0), tw.transformed_covariance(e, T, p["TA"], p["VB"], 0.81)
    assert not np.allclose(a1, a2)
    assert np.allclose(a1[8:, 8:], a2[8:, 8:])


def close(a, b, rel: float = 1e-9, path: str = "") -> list[str]:
    """Where two JSON values differ: numbers to a relative `rel` (the reference's eigenvalues come from numpy, whose
    last digits depend on the CPU and its BLAS), everything else exactly."""
    if isinstance(a, dict) and isinstance(b, dict):
        if a.keys() != b.keys():
            return [f"{path}: keys {sorted(a)} != {sorted(b)}"]
        return [d for k in a for d in close(a[k], b[k], rel, f"{path}.{k}")]
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return [f"{path}: length {len(a)} != {len(b)}"]
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in close(x, y, rel, f"{path}[{i}]")]
    if isinstance(a, bool) or isinstance(b, bool) or not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return [] if a == b else [f"{path}: {a!r} != {b!r}"]
    return [] if math.isclose(a, b, rel_tol=rel, abs_tol=1e-12) else [f"{path}: {a!r} != {b!r}"]


def test_the_golden_file_is_what_the_reference_writes():
    diffs = close(json.loads(json.dumps(tw.golden())), GOLDEN)
    assert not diffs, f"run: python3 tools/cvqkd_two_way.py --write; first differences: {diffs[:5]}"
    assert len(GOLDEN["cases"]) == 60


def test_the_longest_fibre_against_the_papers_reported_points():
    """The paper (section 4, Figs. 3 and 4) reports 48.27 km ideal and 38.04 km practical; the reference gives
    48.59 and 38.17 km at m = N/2 (the paper does not state m), within 1 % of each."""
    ideal = tw.max_distance_km(tw.DEFAULTS, "ideal")
    practical = tw.max_distance_km(tw.DEFAULTS, "practical")
    assert ideal == pytest.approx(48.589, abs=0.002)
    assert practical == pytest.approx(38.171, abs=0.002)
    assert abs(ideal - tw.REPORTED["idealMaxKm"]) / tw.REPORTED["idealMaxKm"] < 0.01
    assert abs(practical - tw.REPORTED["practicalMaxKm"]) / tw.REPORTED["practicalMaxKm"] < 0.01
    assert GOLDEN["reproduced"]["idealMaxKm"] == pytest.approx(ideal, rel=1e-9)
    assert GOLDEN["reproduced"]["practicalMaxKm"] == pytest.approx(practical, rel=1e-9)


def test_the_preprints_settings_give_the_preprints_distance():
    """arXiv:2601.19348v1 set all four coefficients to 0.97 and reported 31.38 km; the published version sets 0.97 over the
    fibre and 0.995 within a station and reports 38.04 km. One formula gives both, so neither number was fitted."""
    km = tw.max_distance_km(dict(tw.DEFAULTS, etaLong=0.97, etaLocal=0.97), "practical")
    assert km == pytest.approx(31.485, abs=0.002)
    assert abs(km - 31.38) / 31.38 < 0.01


def test_the_most_tolerable_excess_noise_against_the_papers_reported_points():
    """The paper (section 4, Fig. 5) reports a tolerable excess noise above 0.1 at 30 km and above 0.05 at 50 km for
    the improved two-way protocol, about three times the one-way protocol's 0.0182 at 50 km."""
    fig5 = tw.one_eta(tw.DEFAULTS)
    assert set(tw.mode_coefficients(fig5).values()) == {0.97}, "Fig. 5 keeps 0.97 for all four"
    at30 = tw.max_excess_noise(fig5, 30.0)
    at50 = tw.max_excess_noise(fig5, 50.0)
    assert at30 > tw.REPORTED["tolerableEpsAt30KmAbove"]
    assert at50 > tw.REPORTED["tolerableEpsAt50KmAbove"]
    assert 2.5 < at50 / tw.REPORTED["oneWayTolerableEpsAt50Km"] < 3.5
    assert sorted(GOLDEN["reproduced"]) == ["idealMaxKm", "practicalMaxKm", "tolerableEpsAt30Km", "tolerableEpsAt50Km"]
    assert GOLDEN["reproduced"]["tolerableEpsAt30Km"] == pytest.approx(at30, rel=1e-9)
    assert GOLDEN["reproduced"]["tolerableEpsAt50Km"] == pytest.approx(at50, rel=1e-9)


def test_the_finite_size_covariance_is_physical_at_the_paper_parameters():
    p = dict(tw.DEFAULTS)
    for length in (0.5, 10.0, 20.0, 31.0):
        s = tw.summary(dict(p, lengthKm=length))
        assert s["holevoFan"] is not None
        assert min(s["holevoFan"]["symplectic"]) >= 1 - 1e-9
