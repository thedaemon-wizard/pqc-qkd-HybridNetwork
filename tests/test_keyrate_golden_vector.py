"""Golden-vector tests for the decoy-state BB84 key-rate model.

The same closed-form model is implemented THREE times in this repository:

    services/bb84-kme/app/backends/_skr.py        (the backends' reference)
    services/webui-frontend/src/lib/sim/keyrate.ts (the client-side port)
    tools/precompute_keyrate_table_fallback.py    (the offline table builder)

Nothing previously pinned any of them to a published number, so all three could
drift together and stay "consistent" while being wrong.

The vector below is the standard GYS parameter set worked through Ma, Qi, Zhao
and Lo, *Practical decoy state for quantum key distribution*, Phys. Rev. A 72,
012326 (2005) -- equations 5, 10, 11 and the GLLP rate. Values are quoted to
the precision the derivation gives.
"""

from __future__ import annotations

import importlib
import math

import pytest
from conftest import load_service_app

load_service_app("bb84-kme", "bb84_kme_app")
_skr = importlib.import_module("bb84_kme_app.backends._skr")

# --- GYS parameter set, at zero fibre length -------------------------------
# eta is the total transmittance: at L = 0 the fibre term 10^(-alpha*L/10) is
# unity, so eta = eta_Bob = 0.045.
ETA = 0.045
Y0 = 1.7e-6          # dark-count yield
E_D = 0.033          # detector misalignment
MU = 0.48            # signal intensity
F_EC = 1.22          # error-correction efficiency
Q_SIFT = 0.5         # basis-reconciliation factor for symmetric BB84

# Expected values (Ma et al. 2005, GYS worked example).
EXP_Q_MU = 2.13701e-2
EXP_E_MU = 3.3037e-2
EXP_Q1 = 1.33670e-2
EXP_E1 = 3.3017e-2
EXP_RATE = 2.555e-3

REL_TOL = 1e-4


def test_transmittance_is_unity_at_zero_length():
    assert _skr.total_transmittance(ETA, 0.20, 0.0) == pytest.approx(ETA, rel=1e-12)


def test_transmittance_matches_fibre_attenuation_law():
    """eta = eta_d * 10^(-alpha L / 10); 0.2 dB/km over 50 km is 10 dB of loss."""
    got = _skr.total_transmittance(1.0, 0.20, 50.0)
    assert got == pytest.approx(0.1, rel=1e-12)


def test_gain_matches_published_value():
    """Q_mu = Y0 + 1 - exp(-eta mu)   (Ma et al. eq. 10)."""
    got = _skr.gain_Qmu(Y0, ETA, MU)
    assert got == pytest.approx(EXP_Q_MU, rel=REL_TOL), (
        f"Q_mu = {got:.6e}, published {EXP_Q_MU:.6e}"
    )


def test_qber_matches_published_value():
    """E_mu = [e_0 Y0 + e_d (1 - exp(-eta mu))] / Q_mu, with e_0 = 1/2 (eq. 11)."""
    got = _skr.qber_Emu(Y0, ETA, E_D, MU)
    assert got == pytest.approx(EXP_E_MU, rel=REL_TOL), (
        f"E_mu = {got:.6e}, published {EXP_E_MU:.6e}"
    )


def test_binary_entropy_reference_points():
    # H2(x) = -x log2 x - (1-x) log2 (1-x)
    assert _skr.H2(0.5) == pytest.approx(1.0, rel=1e-12)
    # At the classic ~11 % BB84 threshold, H2 = 0.4999159...
    #   0.11 * 3.184425 + 0.89 * 0.168123 = 0.499916
    assert _skr.H2(0.11) == pytest.approx(0.4999160, rel=1e-6)
    assert _skr.H2(0.01) == pytest.approx(0.0807931, rel=1e-6)
    # Symmetric about 1/2.
    assert _skr.H2(0.3) == pytest.approx(_skr.H2(0.7), rel=1e-12)
    # Outside (0,1) the entropy is defined as 0 rather than raising.
    assert _skr.H2(0.0) == 0.0
    assert _skr.H2(1.0) == 0.0


def test_gllp_rate_reproduces_published_value():
    """The asymptotic GLLP rate, with perfect (infinite) decoy estimation.

    With infinitely many decoy states the single-photon yield and error rate
    are known exactly:
        Y1 = Y0 + eta,   e1 = (e_0 Y0 + e_d eta) / Y1,   Q1 = Y1 mu exp(-mu)
    so this exercises the rate expression itself, independently of the
    two-decoy bound tested below.
    """
    Q_mu = _skr.gain_Qmu(Y0, ETA, MU)
    E_mu = _skr.qber_Emu(Y0, ETA, E_D, MU)

    Y1 = Y0 + ETA
    e1 = (0.5 * Y0 + E_D * ETA) / Y1
    Q1 = Y1 * MU * math.exp(-MU)

    assert Q1 == pytest.approx(EXP_Q1, rel=REL_TOL), f"Q1 = {Q1:.6e}"
    assert e1 == pytest.approx(EXP_E1, rel=REL_TOL), f"e1 = {e1:.6e}"

    rate = Q_SIFT * (-Q_mu * F_EC * _skr.H2(E_mu) + Q1 * (1.0 - _skr.H2(e1)))
    assert rate == pytest.approx(EXP_RATE, rel=1e-3), (
        f"R = {rate:.6e} bits/pulse, published {EXP_RATE:.6e}. "
        "A mismatch here is in the asymptotic core, not the decoy estimator."
    )


def test_two_decoy_bound_is_below_infinite_decoy_rate():
    """The two-decoy estimate is a LOWER bound, so it must not exceed the ideal.

    A two-decoy result above the infinite-decoy rate would mean the bound is
    unsound -- exactly the kind of sign or algebra error this guards.
    """
    Q_mu = _skr.gain_Qmu(Y0, ETA, MU)
    E_mu = _skr.qber_Emu(Y0, ETA, E_D, MU)
    Y1 = Y0 + ETA
    e1 = (0.5 * Y0 + E_D * ETA) / Y1
    ideal = Q_SIFT * (
        -Q_mu * F_EC * _skr.H2(E_mu) + Y1 * MU * math.exp(-MU) * (1.0 - _skr.H2(e1))
    )

    two_decoy = _skr.asymptotic_skr_per_pulse(
        Y0=Y0, eta_total=ETA, e_d=E_D, mu=MU, nu1=0.05, nu2=0.0, f_EC=F_EC,
    )

    assert 0.0 < two_decoy <= ideal, (
        f"two-decoy {two_decoy:.6e} must lie in (0, {ideal:.6e}]"
    )


def test_rate_decreases_with_distance():
    """Monotonicity: more fibre, less key. Guards against a sign error in eta."""
    rates = [
        _skr.asymptotic_skr_per_pulse(
            Y0=Y0,
            eta_total=_skr.total_transmittance(0.2, 0.20, L),
            e_d=E_D, mu=MU, nu1=0.05, nu2=0.0, f_EC=F_EC,
        )
        for L in (0.0, 25.0, 50.0, 100.0)
    ]
    assert rates == sorted(rates, reverse=True), rates


def test_rate_is_zero_when_qber_exceeds_the_bound():
    """Above ~11 % QBER no secret key may be produced."""
    rate = _skr.asymptotic_skr_per_pulse(
        Y0=Y0, eta_total=ETA, e_d=0.20, mu=MU, nu1=0.05, nu2=0.0, f_EC=F_EC,
    )
    assert rate == 0.0


def test_more_pulses_never_lowers_the_finite_key_rate():
    """Replaces test_finite_key_penalty_shrinks_with_block_size.

    `finite_key_penalty` no longer exists. It was a channel-independent
    constant subtracted from a rate, and the shape it produced -- a straight
    ~25 km per decade of N with no saturation -- would have claimed key past
    500 km at N = 1e30, beyond the distance where the asymptotic GLLP rate is
    identically zero. Its ratio-of-sqrt assertion could only ever have checked
    that sqrt is sqrt.

    The property worth keeping is monotonicity, which is physical: more data
    can never reduce the extractable key. It now has to hold for the real Lim
    et al. estimator, where N enters through the detection counts and the decoy
    inversion rather than as a single additive term -- a much harder thing to
    satisfy by accident.
    """
    eta = _skr.total_transmittance(0.2, 0.2, 50.0)
    rates = [
        _skr.skr_finite(Y0=1e-7, eta_total=eta, e_d=0.015, mu=0.5, nu1=0.1,
                        nu2=0.0, f_EC=1.16, eps=1e-10, N=int(10 ** e))
        for e in range(7, 14)
    ]
    assert rates == sorted(rates), rates
    assert rates[-1] > rates[0], "the rate did not grow with N at all"


# --- Ma et al.'s own numerical example, arXiv:quant-ph/0503005v5 ------------
# Section 3.6 and Figure 2: the Vacuum+Weak protocol on the GYS parameters of
# its Table 1 (alpha 0.21 dB/km, e_detector 3.3 %, Y0 1.7e-6, eta_Bob 0.045)
# with mu = 0.48 and f(e) = 1.22. These go through `two_decoy_bounds`, so they
# hold the Vacuum+Weak path of the shipped estimator -- Y0^L = Q_vacuum
# (Eqs. (18) and (33)), Y1^L by Eq. (34), e1^U by Eq. (37) -- to the paper's
# figures, not to a copy of its formulas.
GYS_ALPHA = 0.21


def _gys_eta(L_km: float) -> float:
    return _skr.total_transmittance(ETA, GYS_ALPHA, L_km)


@pytest.mark.parametrize("L_km", [40.0, 140.0])
def test_vacuum_weak_bounds_deviate_as_section_3_6_reports(L_km):
    """"Even at nu/mu = 25%, the deviation is only 3.5%. The estimate for e1 is
    slightly worse. The deviation will go to 16.8% when nu/mu = 25%." (Ma et al.
    section 3.6; Eqs. (29) and (30), against Y1 = Y0 + eta and Eq. (9)'s e1).
    Its Figure 1 draws 40 km and 140 km and says they "do not change much with
    fiber length": beta_Y1 is 3.51 % and 3.46 %, beta_e1 16.78 % and 14.55 %
    here, so the 16.8 % is read at 40 km."""
    eta = _gys_eta(L_km)
    y0_l, y1_l, e1_u = _skr.two_decoy_bounds(Y0=Y0, eta_total=eta, e_d=E_D, mu=MU,
                                             nu1=0.25 * MU, nu2=0.0)
    assert y0_l == Y0, "a vacuum decoy measures Y0 (Eq. (33))"
    y1 = Y0 + eta
    e1 = (0.5 * Y0 + E_D * eta) / y1
    beta_y1 = (y1 - y1_l) / y1
    beta_e1 = (e1_u - e1) / e1
    assert beta_y1 == pytest.approx(0.035, abs=0.0006)
    if L_km == 40.0:
        assert beta_e1 == pytest.approx(0.168, abs=0.0006)
    else:
        assert 0.14 < beta_e1 < 0.168


def _cut_off(rate_at) -> float:
    lo, hi = 100.0, 200.0
    for _ in range(60):
        m = (lo + hi) / 2
        lo, hi = (m, hi) if rate_at(m) > 0 else (lo, m)
    return lo


def test_vacuum_weak_reach_is_figure_2s():
    """Figure 2: "our Vacuum+Weak decoy method, Eq. (42), with mu = 0.48,
    nu1 = 0.05 and nu2 = 0 ... its maximal distance is 140.55km", against
    "a maximal secure distance of 142.05km" for infinitely many decoys. Here
    140.62 km and 142.02 km: within 0.1 km of both, and the gap between them,
    1.4 km against the paper's 1.5, has the paper's sign and size."""
    vw = _cut_off(lambda L: _skr.asymptotic_skr_per_pulse(
        Y0=Y0, eta_total=_gys_eta(L), e_d=E_D, mu=MU, nu1=0.05, nu2=0.0, f_EC=F_EC))

    def ideal(L):
        eta = _gys_eta(L)
        q_mu = _skr.gain_Qmu(Y0, eta, MU)
        e_mu = _skr.qber_Emu(Y0, eta, E_D, MU)
        y1 = Y0 + eta
        e1 = (0.5 * Y0 + E_D * eta) / y1
        return Q_SIFT * (-q_mu * F_EC * _skr.H2(e_mu) + y1 * MU * math.exp(-MU) * (1 - _skr.H2(e1)))

    inf = _cut_off(ideal)
    assert vw == pytest.approx(140.55, abs=0.1), f"Vacuum+Weak reaches {vw:.3f} km"
    assert inf == pytest.approx(142.05, abs=0.1), f"infinite decoys reach {inf:.3f} km"
    assert 1.2 < inf - vw < 1.7
