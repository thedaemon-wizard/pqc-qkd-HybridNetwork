"""The asymptotic two-decoy bound estimates the vacuum yield; it is not told it.

Ma, Qi, Zhao and Lo, PRA 72, 012326 (2005), arXiv:quant-ph/0503005v5, Eq. (18)
bounds the background yield from the two decoys' gains:

    Y0 >= Y0^L = max{ (nu1 Q_nu2 e^nu2 - nu2 Q_nu1 e^nu1) / (nu1 - nu2), 0 }

and Eq. (21), the lower bound on the single-photon yield, is written with that
Y0^L. Until 2026-12-12 `asymptotic_skr_per_pulse` and its TypeScript port put
the CONFIGURED dark-count yield into Eq. (21) instead -- a number Alice and Bob
do not have -- and the docs said so (docs/keyrate.md section 4, roadmap "Known
gaps"). With a vacuum decoy (nu2 = 0, the shipped setting) the two are the
same, since the vacuum decoy measures Y0 (Eq. (33)) and Eq. (18) "is tight";
with nu2 > 0 the configured value overstated Y1^L, and so the rate.

The "Y0 known" bound is not kept in the library: nothing shown on a page needs
it. It is rebuilt below, from the paper's equations, only to say by how much
the shipped number moved.

The second check is the one docs/keyrate.md promises: the finite-key rate of
section 5 (Lim et al., PRA 89, 022307 (2014)) already bounds the vacuum term
from decoy counts, s_0 in its Eq. (2). On the same expected counts, as the
block grows, s_0, s_1 and v_1 / s_1 must reach Y0^L, Y1^L and e1^U -- the
asymptotic bounds are that estimator's limit, which they were not at nu2 > 0
while Y1^L used the configured Y0.
"""
from __future__ import annotations

import importlib
import math

import pytest
from conftest import load_service_app

load_service_app("bb84-kme", "bb84_kme_app")
_skr = importlib.import_module("bb84_kme_app.backends._skr")

# The shipped channel (config/qkd_params.yaml), with its decoy nu1, at lengths
# along the fibre. Y0 = 100 Hz / 1 GHz.
ETA_D, ALPHA, Y0, E_D, MU, NU1, F_EC = 0.2, 0.2, 1e-7, 0.015, 0.5, 0.1, 1.16


def eta_at(L_km: float) -> float:
    return _skr.total_transmittance(ETA_D, ALPHA, L_km)


def gains(eta: float, nu2: float) -> tuple[float, float, float]:
    """(Q_mu, Q_nu1, Q_nu2) under the model, Ma et al. Eq. (10)."""
    q = lambda k: Y0 + 1.0 - math.exp(-eta * k)  # noqa: E731
    return q(MU), q(NU1), (q(nu2) if nu2 > 0 else Y0)


def y1_with_y0_known(eta: float, nu2: float, y0: float) -> float:
    """Eq. (21) with `y0` where Y0^L belongs: the bound as it stood before."""
    q_mu, q_n1, q_n2 = gains(eta, nu2)
    denom = MU * NU1 - MU * nu2 - NU1 ** 2 + nu2 ** 2
    return MU / denom * (q_n1 * math.exp(NU1) - q_n2 * math.exp(nu2)
                         - (NU1 ** 2 - nu2 ** 2) / MU ** 2 * (q_mu * math.exp(MU) - y0))


def rate_with_y0_known(eta: float, nu2: float) -> float:
    """The asymptotic rate as it stood before 2026-12-12, rebuilt here only."""
    q_mu = gains(eta, nu2)[0]
    e_mu = _skr.qber_Emu(Y0, eta, E_D, MU)
    y1 = max(y1_with_y0_known(eta, nu2, Y0), 0.0)
    if y1 <= 0:
        return 0.0
    q_n1, q_n2 = gains(eta, nu2)[1:]
    e_n1 = _skr.qber_Emu(Y0, eta, E_D, NU1)
    if nu2 > 0:
        e_n2 = _skr.qber_Emu(Y0, eta, E_D, nu2)
        e1 = (e_n1 * q_n1 * math.exp(NU1) - e_n2 * q_n2 * math.exp(nu2)) / ((NU1 - nu2) * y1)
    else:
        e1 = (e_n1 * q_n1 * math.exp(NU1) - 0.5 * Y0) / (y1 * NU1)
    e1 = max(0.0, min(0.5, e1))
    q1 = MU * math.exp(-MU) * y1
    return max(0.5 * (-q_mu * F_EC * _skr.H2(e_mu) + q1 * (1.0 - _skr.H2(e1))), 0.0)


def rate(L_km: float, nu2: float) -> float:
    return _skr.asymptotic_skr_per_pulse(Y0=Y0, eta_total=eta_at(L_km), e_d=E_D, mu=MU,
                                         nu1=NU1, nu2=nu2, f_EC=F_EC)


# --------------------------------------------------------------------------
# Eq. (18) itself
# --------------------------------------------------------------------------

@pytest.mark.parametrize("L_km", [0, 10, 100, 200, 250])
@pytest.mark.parametrize("nu2", [0.005, 0.01, 0.03, 0.05])
def test_the_vacuum_bound_is_eq_18(L_km, nu2):
    eta = eta_at(L_km)
    _, q_n1, q_n2 = gains(eta, nu2)
    want = max((NU1 * q_n2 * math.exp(nu2) - nu2 * q_n1 * math.exp(NU1)) / (NU1 - nu2), 0.0)
    got = _skr.vacuum_yield_lower_bound(Q_nu1=q_n1, Q_nu2=q_n2, nu1=NU1, nu2=nu2)
    assert got == pytest.approx(want, rel=1e-12, abs=0.0)
    b = _skr.two_decoy_bounds(Y0=Y0, eta_total=eta, e_d=E_D, mu=MU, nu1=NU1, nu2=nu2)
    assert b is not None and b[0] == got, "the rate's bounds do not use this Y0^L"


@pytest.mark.parametrize("L_km", [0, 50, 100, 150, 200, 250, 300])
@pytest.mark.parametrize("nu2", [0.0, 0.001, 0.01, 0.05, 0.09])
def test_the_vacuum_bound_never_exceeds_the_yield_it_bounds(L_km, nu2):
    """A LOWER bound: Eq. (18) drops terms that are all >= 0 (Y_i >= 0)."""
    _, q_n1, q_n2 = gains(eta_at(L_km), nu2)
    y0_l = _skr.vacuum_yield_lower_bound(Q_nu1=q_n1, Q_nu2=q_n2, nu1=NU1, nu2=nu2)
    assert 0.0 <= y0_l <= Y0 * (1 + 1e-12)


def test_a_vacuum_decoy_measures_the_yield_exactly():
    """At nu2 = 0 Eq. (18) is tight: the bound IS the vacuum's gain, bit for bit."""
    for L_km in (0, 10, 100, 250):
        b = _skr.two_decoy_bounds(Y0=Y0, eta_total=eta_at(L_km), e_d=E_D, mu=MU,
                                  nu1=NU1, nu2=0.0)
        assert b is not None and b[0] == Y0


def test_the_bound_is_crude_where_the_signal_dominates():
    """Not a defect, the paper's word ("a crude lower bound"): the multi-photon
    terms Eq. (18) drops, about nu1 nu2 eta, outweigh Y0 = 1e-7 until eta is
    small, so on the shipped channel Y0^L is 0 out to 150 km at nu2 = 0.01 and
    is 79 % of Y0 at 200 km, 98 % at 250 km."""
    def frac(L_km, nu2):
        _, q_n1, q_n2 = gains(eta_at(L_km), nu2)
        return _skr.vacuum_yield_lower_bound(Q_nu1=q_n1, Q_nu2=q_n2, nu1=NU1, nu2=nu2) / Y0
    assert frac(10, 0.01) == 0.0 and frac(150, 0.01) == 0.0
    assert frac(200, 0.01) == pytest.approx(0.788104, rel=1e-5)
    assert frac(250, 0.01) == pytest.approx(0.978343, rel=1e-5)
    assert frac(250, 0.05) == pytest.approx(0.889572, rel=1e-5)


# --------------------------------------------------------------------------
# What moved
# --------------------------------------------------------------------------

def test_the_shipped_vacuum_decoy_rate_did_not_move():
    for L_km in (0, 10, 50, 100, 150, 200, 250):
        assert rate(L_km, 0.0) == rate_with_y0_known(eta_at(L_km), 0.0)
    assert rate(10, 0.0) == pytest.approx(1.233366e-02, rel=1e-6)


# (L km, nu2, rate with the configured Y0 -- before, rate with Y0^L -- now)
MOVED = [
    (100, 0.01, 1.905062e-04, 1.904978e-04),
    (150, 0.01, 1.885854e-05, 1.885021e-05),
    (200, 0.01, 1.704991e-06, 1.703231e-06),
    (250, 0.01, 2.307261e-08, 2.289898e-08),
    (150, 0.05, 1.826599e-05, 1.825334e-05),
    (200, 0.05, 1.645394e-06, 1.632797e-06),
    (250, 0.05, 1.681210e-08, 1.547114e-08),
]


@pytest.mark.parametrize("L_km,nu2,before,after", MOVED)
def test_a_weak_second_decoy_now_costs_what_eq_18_says(L_km, nu2, before, after):
    """Lower, never higher, and by what Y0 - Y0^L is worth through Eq. (21)."""
    assert rate_with_y0_known(eta_at(L_km), nu2) == pytest.approx(before, rel=1e-6)
    assert rate(L_km, nu2) == pytest.approx(after, rel=1e-6)
    assert rate(L_km, nu2) < rate_with_y0_known(eta_at(L_km), nu2)


def test_the_cut_off_moves_in_by_metres():
    """Where the rate reaches zero: 253.51 km at nu2 = 0 (row 4.7.3, unchanged);
    at nu2 = 0.05, 252.44 km with the configured Y0 and 252.26 km with Y0^L."""
    def cut(f):
        lo, hi = 200.0, 300.0
        for _ in range(60):
            m = (lo + hi) / 2
            lo, hi = (m, hi) if f(m) > 0 else (lo, m)
        return lo
    assert cut(lambda L: rate(L, 0.0)) == pytest.approx(253.513, abs=0.002)
    assert cut(lambda L: rate_with_y0_known(eta_at(L), 0.05)) == pytest.approx(252.442, abs=0.002)
    assert cut(lambda L: rate(L, 0.05)) == pytest.approx(252.255, abs=0.002)


# --------------------------------------------------------------------------
# The finite-key estimators reach these bounds as the block grows
# --------------------------------------------------------------------------

BIG_N = 1e40        # Hoeffding's deviation is ~sqrt(n), so ~1e-14 of the counts
QX, PS = 0.5, [0.70, 0.15, 0.15]


def lim_limit(L_km: float, nu2: float) -> tuple[float, float, float]:
    """(s_X0 / (N qx^2 tau_0), s_X1 / (N qx^2 tau_1), v_Z1 / s_Z1) at BIG_N."""
    mus = [MU, NU1, nu2]
    c = _skr.lim_counts_from_channel(N=BIG_N, qx=QX, mus=mus, ps=PS, Y0=Y0,
                                     eta_total=eta_at(L_km), e_d=E_D)
    r = _skr.lim_key_length(nX_k=c["nX_k"], nZ_k=c["nZ_k"], mX_k=c["mX_k"],
                            mZ_k=c["mZ_k"], mus=mus, ps=PS, eps_sec=1e-10,
                            eps_cor=1e-15, f_EC=F_EC)
    scale = BIG_N * QX * QX
    return r["s_X0"] / (scale * r["tau_0"]), r["s_X1"] / (scale * r["tau_1"]), r["v_Z1"] / r["s_Z1"]


@pytest.mark.parametrize("L_km", [10, 150, 200, 250])
@pytest.mark.parametrize("nu2", [0.0, 0.01, 0.05])
def test_the_finite_key_estimators_reach_the_asymptotic_bounds(L_km, nu2):
    y0_l, y1_l, e1_u = _skr.two_decoy_bounds(Y0=Y0, eta_total=eta_at(L_km), e_d=E_D,
                                             mu=MU, nu1=NU1, nu2=nu2)
    s0, s1, e1 = lim_limit(L_km, nu2)
    assert s0 == pytest.approx(y0_l, rel=1e-8, abs=0.0)
    assert s1 == pytest.approx(y1_l, rel=1e-8)
    assert e1 == pytest.approx(e1_u, rel=1e-8)


def test_with_the_configured_y0_they_did_not():
    """At 200 km and nu2 = 0.01, where Y0^L = 0.79 Y0, the old Y1^L is not the
    finite-key estimator's limit: it is above it by 6.2 parts in ten thousand,
    which is Eq. (21)'s coefficient on Y0, mu / denom * (nu1^2 - nu2^2) / mu^2
    = 0.564, times Y0 - Y0^L = 2.12e-8, over Y1^L = 1.94e-5."""
    _, s1, _ = lim_limit(200, 0.01)
    old = y1_with_y0_known(eta_at(200), 0.01, Y0)
    y0_l, y1_l, _ = _skr.two_decoy_bounds(Y0=Y0, eta_total=eta_at(200), e_d=E_D,
                                          mu=MU, nu1=NU1, nu2=0.01)
    denom = MU * NU1 - MU * 0.01 - NU1 ** 2 + 0.01 ** 2
    assert old - y1_l == pytest.approx(MU / denom * (NU1 ** 2 - 0.01 ** 2) / MU ** 2 * (Y0 - y0_l),
                                       rel=1e-6)
    assert (old - s1) / s1 == pytest.approx(6.163e-04, rel=1e-3)
