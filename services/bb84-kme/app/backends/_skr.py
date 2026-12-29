"""Shared SKR helpers: the asymptotic decoy-state bound of Lo-Ma-Chen (PRL 94,
230504 (2005), arXiv:quant-ph/0411004) with the channel model and two-decoy
bounds of Ma et al. (PRA 72, 012326 (2005), arXiv:quant-ph/0503005v5, whose
equation numbers this file uses), as docs/keyrate.md cites them, and the Lim
et al. 2014 finite-key analysis (PRA 89, 022307, arXiv:1311.7129).

Used by every backend that needs a science-grounded channel model, OR a
secret-key-rate sanity check, without invoking heavy simulators.
"""
from __future__ import annotations

import math
from collections.abc import Sequence


def H2(x: float) -> float:
    return -x * math.log2(x) - (1 - x) * math.log2(1 - x) if 0.0 < x < 1.0 else 0.0


def total_transmittance(eta_d: float, alpha_db_per_km: float, L_km: float) -> float:
    return eta_d * 10 ** (-alpha_db_per_km * L_km / 10.0)


def gain_Qmu(Y0: float, eta_total: float, intensity: float) -> float:
    """Q_μ = Y0 + 1 - exp(-η·μ)  (Ma et al., PRA 72, 012326 (2005), Eq. 10; docs/keyrate.md)."""
    return Y0 + 1.0 - math.exp(-eta_total * intensity)


def qber_Emu(Y0: float, eta_total: float, e_d: float, intensity: float) -> float:
    """E_μ = [Y0/2 + e_d·(1 - exp(-η·μ))] / Q_μ  (Ma et al. 2005, Eq. 11)."""
    q = gain_Qmu(Y0, eta_total, intensity)
    if q <= 0.0:
        return 0.5
    return (Y0 / 2.0 + e_d * (1.0 - math.exp(-eta_total * intensity))) / q


def vacuum_yield_lower_bound(*, Q_nu1: float, Q_nu2: float, nu1: float, nu2: float) -> float:
    """Y_0^L, the lower bound on the vacuum yield that the two decoys give.

    Ma, Qi, Zhao and Lo, PRA 72, 012326 (2005), arXiv:quant-ph/0503005v5,
    Eq. (18), from nu1 x (16) - nu2 x (17):

        Y0 >= Y0^L = max{ (nu1 Q_nu2 e^nu2 - nu2 Q_nu1 e^nu1) / (nu1 - nu2), 0 }

    "where the equality sign will hold when nu2 = 0": with a vacuum decoy,
    Q_nu2 is Q_vacuum = Y0 (Eq. (33)), the background rate measured directly,
    and the bound is that measurement. That case returns Q_nu2 itself rather
    than the quotient, which equals it algebraically, so a shipped nu2 = 0 is
    bit-identical to before. Inputs are the gains Alice and Bob observe;
    nothing here reads the configured dark-count yield.
    """
    if nu2 == 0.0:
        return Q_nu2
    return max((nu1 * Q_nu2 * math.exp(nu2) - nu2 * Q_nu1 * math.exp(nu1)) / (nu1 - nu2), 0.0)


def two_decoy_bounds(
    *, Y0: float, eta_total: float, e_d: float, mu: float, nu1: float, nu2: float,
) -> tuple[float, float, float] | None:
    """(Y0^L, Y1^L, e1^U) from the gains and error rates the three intensities show.

    Ma, Qi, Zhao and Lo, PRA 72, 012326 (2005), arXiv:quant-ph/0503005v5
    (equation numbers are v5's): Y0^L by Eq. (18), Y1^L by Eq. (21), e1^U by
    Eq. (25); at nu2 = 0 these are the Vacuum+Weak forms, Eqs. (33), (34) and
    (37). None where the bounds give no key: outside the validity condition
    Eq. (15), or with Y1^L <= 0.

    `Y0` is the channel's dark-count yield, and it is used ONLY to model the
    gains and error rates the intensities would show (Eqs. (10) and (11)). The
    bounds read those observables alone. Until 2026-12-12 the Y1 bound took the
    configured Y0 directly where Eq. (21) has Y0^L -- an input a real protocol
    does not have -- which at nu2 > 0 overstated Y1^L and so the rate; at
    nu2 = 0 the vacuum decoy measures Y0 itself and nothing changed. In the
    limit of many pulses these are what the finite-key estimators below reach
    on the same expected counts (s_0, s_1 and v_1 / s_1 of Lim et al.):
    tests/test_asymptotic_bound_estimates_the_vacuum_yield.py.
    """
    Q_mu = gain_Qmu(Y0, eta_total, mu)
    Q_nu1 = gain_Qmu(Y0, eta_total, nu1)
    Q_nu2 = gain_Qmu(Y0, eta_total, nu2) if nu2 > 0 else Y0
    E_nu1 = qber_Emu(Y0, eta_total, e_d, nu1)
    if nu1 <= 0 or mu - nu1 <= 0:
        return None
    # Ma et al. Eq. (15), the validity condition for the two-decoy bounds:
    #
    #     0 <= nu2 < nu1     and     nu1 + nu2 < mu
    #
    # Testing `denom <= 0` is NOT equivalent. denom factorises as
    # (nu1 - nu2) * (mu - nu1 - nu2), so it is also POSITIVE when BOTH factors
    # are negative -- i.e. when both halves of Eq. (15) are violated at once.
    # Reachable through the editable nu2 field on /physics: mu = 0.5,
    # nu1 = 0.1, nu2 = 0.45 gives denom = +0.0175, sails past the old guard,
    # and returned 1.4912e-02 against a legitimate 1.2334e-02 -- a 21 %
    # overestimate with no theorem behind it, displayed as a secret-key rate.
    if not (0.0 <= nu2 < nu1 and nu1 + nu2 < mu):
        return None
    # Eq. (21)'s denominator is the GENERAL two-decoy form. It previously read
    # `mu * nu1 - nu1 * nu1`, which is that expression with nu2 = 0 substituted
    # -- while the numerator kept its (nu1^2 - nu2^2) term, so the two halves
    # assumed different nu2. Correct at the shipped default (nu2 = 0.0) and
    # wrong above it, which is why 301 tests passed: every case pinned
    # nu2 = 0.0. The optimiser grid in config/qkd_params.yaml does search
    # nu2 = 0.01, and /physics exposes nu2 as an editable field.
    denom = mu * nu1 - mu * nu2 - nu1 * nu1 + nu2 * nu2
    if denom <= 0:      # unreachable given Eq. (15) above; kept as a divisor guard
        return None
    # Eq. (18). Y0 enters Eq. (21) with a net PLUS sign, through
    # -(nu1^2 - nu2^2)/mu^2 * (Q_mu e^mu - Y0), so its LOWER bound is the
    # sound substitution (the second inequality of Eq. (20)).
    Y0_L = vacuum_yield_lower_bound(Q_nu1=Q_nu1, Q_nu2=Q_nu2, nu1=nu1, nu2=nu2)
    Y1_L = (mu / denom) * (
        Q_nu1 * math.exp(nu1) - Q_nu2 * math.exp(nu2)
        - (nu1 * nu1 - nu2 * nu2) / (mu * mu) * (Q_mu * math.exp(mu) - Y0_L)
    )
    Y1_L = max(Y1_L, 0.0)
    if Y1_L <= 0 or nu1 <= 0:
        return None
    # Ma et al. Eq. (25), the GENERAL two-decoy bound:
    #
    #     e1 <= (E_nu1 Q_nu1 e^nu1 - E_nu2 Q_nu2 e^nu2) / ((nu1 - nu2) Y1^L)
    #
    # This previously used the Vacuum+Weak form -- Eq. (37), which substitutes
    # nu2 = 0 and e0 = 1/2 -- while Y1_L above had already been corrected to
    # the general nu2 form. So the two halves of the same rate assumed
    # different nu2, the mirror image of the defect fixed on the denominator.
    # It erred OPTIMISTIC: at the optimiser's own grid point nu2 = 0.01 the
    # rate came out +0.15 % high, and +0.70 % at nu2 = 0.05.
    #
    # At nu2 = 0 the two forms coincide exactly: the vacuum decoy's error rate
    # is e0 = 1/2 (Eq. (33)), so E_nu2 Q_nu2 = e0 Y0^L, and Eq. (37) is written
    # that way. No Y0 appears in the general form at all.
    if nu2 > 0:
        E_nu2 = qber_Emu(Y0, eta_total, e_d, nu2)
        e1_num = E_nu1 * Q_nu1 * math.exp(nu1) - E_nu2 * Q_nu2 * math.exp(nu2)
        e1_U = e1_num / ((nu1 - nu2) * Y1_L)
    else:
        e1_U = (E_nu1 * Q_nu1 * math.exp(nu1) - 0.5 * Y0_L) / (Y1_L * nu1)
    return Y0_L, Y1_L, max(0.0, min(0.5, e1_U))


def asymptotic_skr_per_pulse(
    *, Y0: float, eta_total: float, e_d: float, mu: float, nu1: float, nu2: float,
    f_EC: float,
) -> float:
    """Two-decoy lower bound on the asymptotic SKR (per pulse).

    The rate of Lo, Ma and Chen, PRL 94, 230504 (2005), arXiv:quant-ph/0411004,
    Eq. (11), with q = 1/2 for BB84 -- Ma et al.'s Eq. (26) -- with Q1^L =
    mu e^-mu Y1^L (Ma et al. Eq. (22)) and the bounds of `two_decoy_bounds`.
    """
    bounds = two_decoy_bounds(Y0=Y0, eta_total=eta_total, e_d=e_d, mu=mu, nu1=nu1, nu2=nu2)
    if bounds is None:
        return 0.0
    _, Y1_L, e1_U = bounds
    Q_mu = gain_Qmu(Y0, eta_total, mu)
    E_mu = qber_Emu(Y0, eta_total, e_d, mu)
    Q1 = mu * math.exp(-mu) * Y1_L
    rate = 0.5 * (-Q_mu * f_EC * H2(E_mu) + Q1 * (1.0 - H2(e1_U)))
    return max(rate, 0.0)


# ===========================================================================
# Finite-key analysis: Lim, Curty, Walenta, Xu, Zbinden,
# "Concise security bounds for practical decoy-state quantum key distribution",
# PRA 89, 022307 (2014), arXiv:1311.7129. Main text Eqs. (1)-(5), supplementary
# Eqs. (1)-(14).
#
# WHAT THIS REPLACED, and why it had to go
# -----------------------------------------
# The previous implementation was one line:
#
#     def finite_key_penalty(N, eps):
#         return math.sqrt(2.0 / N) * math.sqrt(math.log2(2.0 / eps))
#
# subtracted from the asymptotic per-pulse rate. Four independent faults:
#
#  1. MIS-CITED. Credited to arXiv:2511.21253 (Mizutani, Kawakami, Kato,
#     Quantum Sci. Technol. 11, 015010), which contains no such term -- it uses
#     Kato's inequality with explicit union bounds and models a PASSIVE
#     receiver, which is not this channel.
#  2. WRONG CONSTANT. sqrt(2/N)*sqrt(log2(2/eps)) is 2x the two-sided Hoeffding
#     deviation with log2 substituted for ln: 2.402x too large. Hoeffding
#     inversion never produces a base-2 log.
#  3. WRONG VARIABLE, WRONG PLACE. N is pulses SENT. The statistics live in the
#     DETECTION counts -- at 100 km, Q_mu = 1e-3, so n ~ 5e5 against N = 1e9.
#     And being channel-independent it never entered the decoy inversion, where
#     near-cancelling differences over small denominators amplify the deviation
#     by one to two orders of magnitude. That amplification is the DOMINANT
#     finite-size effect in decoy BB84 and was entirely absent.
#  4. NOT A BOUND IN EITHER DIRECTION. Optimistic on the statistics, pessimistic
#     on the rate, so it could not be defended as conservative. It zeroed the
#     key at 93 km where Lim et al. extract key past 135 km with n_X = 1e4.
#
# The tell: sqrt(2/N) gives a straight ~25 km per decade of N with NO
# saturation, so at N = 1e30 it claims key past 500 km -- beyond the distance
# where the asymptotic GLLP rate is identically zero. The correct curve
# asymptotes to that wall and never crosses it. See
# tests/test_finite_key_is_lim_2014.py, which pins exactly that.
#
# CONVENTIONS THAT ARE EASY TO GET WRONG
# ---------------------------------------
# * `delta` uses NATURAL log; `gamma` has ln2 in the denominator and log2
#   inside. Mixing them is a silent few-percent error.
# * In Eq. (3) `s_0` enters with a net PLUS sign, so the LOWER bound from
#   Eq. (2) must be substituted. The 1-decoy protocol (Rusca et al. 2018
#   Eq. (4)) needs the UPPER bound; using that convention here inflates the key
#   and nothing fails loudly.
# * The deviation term uses the TOTAL n_X, identically for every intensity k --
#   Lim states this explicitly -- and is then divided by p_k. For a rare
#   intensity that delta/p_k amplification dominates everything.
# * eps_sec = 21 * eps. The 21 and the 6 in `6*log2(21/eps_sec)` are one pair;
#   Rusca's 1-decoy form uses 19, Wiesemann's uses 15 or 17. Mixing a divisor
#   from one paper with a constant from another is unsound.
# ===========================================================================

#: Lim supp. Eq. (14) with every epsilon set equal: eps_sec = 21 * eps.
LIM_EPS_DIVISOR = 21.0
#: Coefficient of log2(LIM_EPS_DIVISOR / eps_sec) in Eq. (1).
LIM_UNION_COEFF = 6.0


def hoeffding_delta(n: float, eps: float) -> float:
    """Lim supp. Eq. (1): delta(n, eps) = sqrt((n/2) ln(1/eps)).

    NATURAL log. This is the inversion of P[|S - E S| >= t] <= 2 exp(-2t^2/n).
    """
    if n <= 0.0 or not 0.0 < eps < 1.0:
        return 0.0
    return math.sqrt(0.5 * n * math.log(1.0 / eps))


def photon_number_tau(n: int, mus: Sequence[float], ps: Sequence[float]) -> float:
    """Lim supp. Eq. (3): tau_n = sum_k p_k e^-k k^n / n!.

    The probability Alice emits an n-photon state, averaged over her intensity
    choice. Depends on the intensity PROBABILITIES, which is why they cannot be
    left implicit.
    """
    return sum(p * math.exp(-k) * k ** n
               for k, p in zip(mus, ps, strict=True)) / math.factorial(n)


def sampling_gamma(eps_sec: float, b: float, c: float, d: float) -> float:
    """Lim Eq. (5) gamma -- random sampling WITHOUT replacement.

    Fung, Ma, Chau, PRA 81, 012318 (2010). This is the term the old penalty had
    no analogue of at all.

        gamma(a,b,c,d) = sqrt( (c+d)(1-b)b / (c d ln2)
                               * log2( (c+d)/(c d (1-b) b) * 21^2/a^2 ) )

    The 21^2 is present because this is the MAIN-TEXT form, which takes
    a = eps_sec directly; the supplementary form takes alpha_1 = eps_sec/21 and
    omits it. Passing eps_sec/21 here as well would double-count the divisor.
    """
    if c <= 0.0 or d <= 0.0 or not 0.0 < b < 1.0:
        return 0.5
    pre = (c + d) * (1.0 - b) * b / (c * d * math.log(2.0))
    arg = (c + d) / (c * d * (1.0 - b) * b) * (LIM_EPS_DIVISOR / eps_sec) ** 2
    if arg <= 1.0:
        return 0.0
    return math.sqrt(pre * math.log2(arg))


def _bracketed(n_k: float, n_tot: float, k: float, p_k: float,
               dev: float) -> tuple[float, float]:
    """(n^+_k, n^-_k), Lim main text immediately below Eq. (2).

        n^{+/-}_k = (e^k / p_k) * clip(0, n_tot, n_k +/- delta(n_tot, eps))

    The clip to [0, n_tot] is sound because the true count lies there. The paper
    does not print it, and SatQuMA, another implementation of the paper, has a
    different one (tests/test_finite_key_against_satquma.py).
    """
    scale = math.exp(k) / p_k
    return (scale * min(max(n_k + dev, 0.0), n_tot),
            scale * min(max(n_k - dev, 0.0), n_tot))


def _s0_s1(n_k: Sequence[float], mus: Sequence[float], ps: Sequence[float],
           eps: float, tau0: float, tau1: float) -> tuple[float, float, float]:
    """Lim Eqs. (2) and (3) for ONE basis. Returns (s_0, s_1, n_total)."""
    mu1, mu2, mu3 = mus
    n_tot = sum(n_k)
    dev = hoeffding_delta(n_tot, eps)          # the TOTAL, for every k alike
    n1p, _ = _bracketed(n_k[0], n_tot, mu1, ps[0], dev)
    n2p, n2m = _bracketed(n_k[1], n_tot, mu2, ps[1], dev)
    n3p, n3m = _bracketed(n_k[2], n_tot, mu3, ps[2], dev)

    # Eq. (2): vacuum events, LOWER bound.
    s0 = tau0 * (mu2 * n3m - mu3 * n2p) / (mu2 - mu3)
    s0 = min(max(s0, 0.0), n_tot)

    # Eq. (3): single-photon events, LOWER bound. s0 enters with a net PLUS
    # sign, so the lower bound above is the correct substitution -- see the
    # sign trap noted at the top of this section.
    den = mu1 * (mu2 - mu3) - mu2 ** 2 + mu3 ** 2
    if den <= 0.0:
        return s0, 0.0, n_tot
    s1 = (tau1 * mu1 * (n2m - n3p
                        - (mu2 ** 2 - mu3 ** 2) / mu1 ** 2 * (n1p - s0 / tau0))) / den
    return s0, min(max(s1, 0.0), n_tot), n_tot


def _v1(m_k: Sequence[float], mus: Sequence[float], ps: Sequence[float],
        eps: float, tau1: float) -> float:
    """Lim Eq. (4): single-photon BIT errors in Z, upper bound."""
    _, mu2, mu3 = mus
    m_tot = sum(m_k)
    dev = hoeffding_delta(m_tot, eps)
    m2p, _ = _bracketed(m_k[1], m_tot, mu2, ps[1], dev)
    _, m3m = _bracketed(m_k[2], m_tot, mu3, ps[2], dev)
    return max(0.0, tau1 * (m2p - m3m) / (mu2 - mu3))


def lim_key_length(*, nX_k: Sequence[float], nZ_k: Sequence[float],
                   mX_k: Sequence[float], mZ_k: Sequence[float],
                   mus: Sequence[float], ps: Sequence[float],
                   eps_sec: float, eps_cor: float, f_EC: float) -> dict:
    """Lim Eq. (1): the secret key LENGTH in bits, plus every intermediate.

    A LENGTH, not a rate. The old code subtracted a constant from a per-pulse
    rate, which no theorem licenses -- the rate is not an empirical mean of N
    bounded i.i.d. variables. Divide by the pulses sent to get a rate.

    Returns the diagnostics as well as `ell` because every one of them is a
    place this can go quietly wrong, and a caller that can only see the final
    scalar cannot tell a sign error from a channel that is genuinely too lossy.
    """
    eps = eps_sec / LIM_EPS_DIVISOR
    tau0 = photon_number_tau(0, mus, ps)
    tau1 = photon_number_tau(1, mus, ps)

    sX0, sX1, nX = _s0_s1(nX_k, mus, ps, eps, tau0, tau1)
    sZ0, sZ1, nZ = _s0_s1(nZ_k, mus, ps, eps, tau0, tau1)
    vZ1 = min(_v1(mZ_k, mus, ps, eps, tau1), sZ1)

    mX = sum(mX_k)
    leak_ec = nX * f_EC * H2(mX / nX) if nX > 0 else 0.0

    if sZ1 <= 0.0 or sX1 <= 0.0:
        phiX = 0.5
    else:
        b = vZ1 / sZ1
        phiX = min(0.5, b + sampling_gamma(eps_sec, b, sZ1, sX1))

    penalty = (LIM_UNION_COEFF * math.log2(LIM_EPS_DIVISOR / eps_sec)
               + math.log2(2.0 / eps_cor))
    ell_raw = sX0 + sX1 * (1.0 - H2(phiX)) - leak_ec - penalty
    return {
        "ell": max(0.0, ell_raw), "ell_raw": ell_raw,
        "n_X": nX, "n_Z": nZ, "m_X": mX, "m_Z": sum(mZ_k),
        "s_X0": sX0, "s_X1": sX1, "s_Z0": sZ0, "s_Z1": sZ1,
        "v_Z1": vZ1, "phi_X": phiX, "leak_EC": leak_ec,
        "tau_0": tau0, "tau_1": tau1, "eps_penalty_bits": penalty,
    }


def lim_counts_from_channel(*, N: float, qx: float, mus: Sequence[float],
                            ps: Sequence[float], Y0: float, eta_total: float,
                            e_d: float) -> dict:
    """Bridge the analytic channel model to the per-intensity counts Lim needs.

    IMPORTANT, and it must not be buried: these are EXPECTED counts, not
    observed ones. Lim's theorem is conditioned on the data of one run -- given
    the observed (n_{X,k}, m_{Z,k}), a key of length `ell` is eps_sec-secret.
    Substituting expectations yields ell(E[data]), which is neither E[ell] nor a
    bound on `ell` for any particular run; a real run lands below it about half
    the time.

    This IS the standard simulation convention -- Lim's own Fig. 1, Rusca's
    Fig. 1 and Wiesemann's Fig. 5 all do exactly this -- so it is defensible.
    But the output is an EXPECTED key length under a modelled channel, never an
    achieved one, and the eps_sec guarantee does not attach to it.

    Also note Hoeffding assumes independent trials. `dead_time_s` and
    `after_pulse_prob` in the shipped config correlate consecutive trials:
    skr_bps_from_config lowers the counts for the first and this channel model
    ignores the second; if a discrete-event backend ever supplies
    real counts, that assumption needs revisiting.
    """
    Q = [gain_Qmu(Y0, eta_total, k) for k in mus]
    E = [qber_Emu(Y0, eta_total, e_d, k) for k in mus]
    nX = [N * qx ** 2 * p * q for p, q in zip(ps, Q, strict=True)]
    nZ = [N * (1.0 - qx) ** 2 * p * q for p, q in zip(ps, Q, strict=True)]
    return {
        "nX_k": nX, "nZ_k": nZ,
        "mX_k": [n * e for n, e in zip(nX, E, strict=True)],
        "mZ_k": [n * e for n, e in zip(nZ, E, strict=True)],
        "Q_k": Q, "E_k": E,
    }


def skr_finite(*, Y0, eta_total, e_d, mu, nu1, nu2, f_EC, N, eps,
               qx: float = 0.5, p_mu: float = 0.70, p_nu1: float = 0.15,
               p_nu2: float = 0.15, eps_cor: float = 1.0e-15) -> float:
    """Finite-key secret-key rate per pulse SENT, via Lim et al. Eq. (1).

    `eps` is eps_sec. `N` is pulses SENT -- it appears in no bound, only in the
    final division; the statistics are driven by the detection counts.

    The intensity probabilities have defaults so existing callers keep working,
    but they are real physics: tau_1 depends on them, and so does the delta/p_k
    amplification that dominates the finite-size cost. Pass them from config.
    """
    # qx must be a probability. It was unvalidated, and because it enters as
    # qx^2 scaling the detection counts, a value above 1 inflates the key
    # without bound. Measured at the shipped 50 km config, where the detection
    # probability Q_mu is 9.95e-3:
    #
    #     basis_bias_pz   rate/pulse    bits/s @ 1 GHz
    #             0.5     4.7016e-04     470 k
    #             2.0     1.0178e-02     10.2 M   -- already exceeds Q_mu
    #            50.0     7.1922e+00     7.19 G   -- 723x the detections
    #
    # accepts_round() returned True for all of them, so the backend would have
    # minted keys against a rate claiming more secret bits than there were
    # detected photons. `source.basis_bias_pz` is in EDITABLE_PARAMS
    # (main.py:207) and the /physics input carries no min or max, so someone
    # typing "50" for "50 %" reaches this in one keystroke.
    if N <= 0 or not 0.0 < eps < 1.0 or not 0.0 < qx < 1.0:
        return 0.0
    if not 0.0 < eps_cor < 1.0:
        return 0.0
    ps_sum = p_mu + p_nu1 + p_nu2
    if not all(x > 0.0 for x in (p_mu, p_nu1, p_nu2)) or abs(ps_sum - 1.0) > 1e-9:
        # tau_n is a probability distribution over photon number and the
        # Hoeffding deviation is divided by p_k; neither means anything if the
        # intensity probabilities do not sum to 1, and a zero p_k divides by
        # zero outright.
        return 0.0
    mus, ps = (mu, nu1, nu2), (p_mu, p_nu1, p_nu2)
    if not (mu > nu1 + nu2 and nu1 > nu2 >= 0.0):
        return 0.0            # Lim's ordering, the analogue of Ma Eq. (15)
    counts = lim_counts_from_channel(N=N, qx=qx, mus=mus, ps=ps, Y0=Y0,
                                     eta_total=eta_total, e_d=e_d)
    res = lim_key_length(nX_k=counts["nX_k"], nZ_k=counts["nZ_k"],
                         mX_k=counts["mX_k"], mZ_k=counts["mZ_k"],
                         mus=mus, ps=ps, eps_sec=eps, eps_cor=eps_cor,
                         f_EC=f_EC)
    return res["ell"] / N


def drop_rate_for_simulator(*, Y0: float, eta_total: float, mu: float) -> float:
    """1 - Q_μ — usable directly as photonic loss probability for SimQN/SeQUeNCe."""
    return max(0.0, min(1.0, 1.0 - gain_Qmu(Y0, eta_total, mu)))


def dead_time_share(cfg, *, signals_of: float | None = None) -> float:
    """The share of the clicks that two detectors with `cfg.dead_time_s` register.

    Horgan et al., arXiv:2611.26925v1, Eq. (13): 1 / (1 + r t), with r the clicks
    one detector would register without dead time. The clicks are those of all
    three intensities, divided evenly between two detectors. With `signals_of`,
    every pulse is a signal of that intensity: the asymptotic rates count them so.
    """
    eta = total_transmittance(
        cfg.detector_efficiency, cfg.fiber_attenuation_db_per_km, cfg.link_length_km,
    )
    Y0 = cfg.dark_count_rate_hz / max(cfg.pulse_rate_hz, 1.0)
    pulses = ((1.0, signals_of),) if signals_of is not None else (
        (cfg.prob_signal_mu, cfg.intensity_signal_mu),
        (cfg.prob_decoy_1_nu1, cfg.intensity_decoy_1_nu1),
        (cfg.prob_decoy_2_nu2, cfg.intensity_decoy_2_nu2))
    clicks = sum(p * gain_Qmu(Y0, eta, k) for p, k in pulses)
    return 1.0 / (1.0 + clicks * cfg.pulse_rate_hz * cfg.dead_time_s / 2.0)


def skr_bps_from_config(cfg) -> float:
    """Secret-key rate in bits/second for a BackendConfig.

    Every backend previously derived `skr_bps` its own way, and none of them
    computed a secret-key rate:

        qutip            n_sifted / n_photons * pulse_rate     (sifting fraction)
        simqn            sifted / batch_size * pulse_rate      (sifting fraction)
        qkdnetsim_proxy  pulse_rate / 2                        (a constant)

    A sifting fraction is the proportion of pulses that survive basis
    reconciliation. The secret-key rate is what remains after error correction
    leaks f_EC * h2(E_mu) and privacy amplification removes Eve's information --
    always strictly smaller, and on the default configuration smaller by a
    factor of about 41. Reporting the former in a field named `skr_bps`
    overstates the project's headline result.

    This routes all three through the GLLP/Lo-Ma decoy-state model already in
    this module, which tests/test_keyrate_golden_vector.py pins to the
    published worked example (Ma et al. 2005, GYS parameters,
    R = 2.555e-3 bits/pulse). One implementation, one test.
    """
    eta = total_transmittance(
        cfg.detector_efficiency, cfg.fiber_attenuation_db_per_km, cfg.link_length_km,
    )
    Y0 = cfg.dark_count_rate_hz / max(cfg.pulse_rate_hz, 1.0)
    # `N` is pulses sent. Dead time removes the same share of every count, which
    # is the block that share of the pulses would give.
    share = dead_time_share(cfg)
    r_per_pulse = share * skr_finite(
        Y0=Y0, eta_total=eta, e_d=cfg.misalignment_error_ed,
        mu=cfg.intensity_signal_mu, nu1=cfg.intensity_decoy_1_nu1,
        nu2=cfg.intensity_decoy_2_nu2, f_EC=cfg.ec_efficiency_f,
        N=share * cfg.block_size_N, eps=cfg.security_epsilon,
        # Passed explicitly rather than left on the defaults: tau_n depends on
        # the intensity probabilities and the Hoeffding deviation is divided by
        # them, so defaults that silently disagree with the YAML would give a
        # rate for a protocol nobody is running.
        # `qx` is Lim's q_x: the probability of choosing the KEY basis, from
        # which the sifted key is extracted (his Sec. II -- "the secret key is
        # extracted from the events whereby Alice and Bob both choose the X
        # basis"). The config key is named `basis_bias_pz`, and the project has
        # never stated which basis carries its key; docs/keyrate.md maps the
        # same field to `q`, the SIFTING FACTOR, which is a third quantity
        # again (q = qx^2 here, not qx).
        #
        # All three readings coincide at the shipped 0.5, which is why nothing
        # noticed -- and why the "qx = 0.5 forces s_X1 == s_Z1" test cannot
        # catch a mix-up. They diverge fast: at 0.9 the key-basis and
        # complement readings differ by 106x.
        #
        # Passed as the key-basis probability, which is the reading that makes
        # `basis_bias_pz: 0.5  # symmetric BB84` mean what it says. The name
        # should be settled separately -- renaming a config key is a breaking
        # change for existing deployments and is not smuggled in here.
        qx=cfg.basis_bias_pz,
        p_mu=cfg.prob_signal_mu, p_nu1=cfg.prob_decoy_1_nu1,
        p_nu2=cfg.prob_decoy_2_nu2,
        eps_cor=cfg.correctness_epsilon,
    )
    return r_per_pulse * cfg.pulse_rate_hz


def accepts_round(qber: float, skr_bps: float, cfg) -> bool:
    """Should a round that produced bits be handed out as a secret key?

    Two conditions, not one. `qber < cfg.qber_threshold_abort` alone is not
    sufficient, and the gap between the two is a real band of distances.

    **`qber_threshold_abort` is 0.11, and 0.11 is the wrong number to stop at.**
    It is the Shor-Preskill bound -- the root of `1 - 2*h2(e) = 0`, computed
    independently here as **11.003 %** -- which holds for *ideal single photons
    with perfect error correction*. What this repository actually models is a
    decoy-state weak-coherent-pulse source with `f_EC = 1.16`, whose GLLP rate

        R = q * { -Q_mu * f_EC * h2(E_mu) + Q_1 * [1 - h2(e_1)] }

    reaches zero much earlier.

    **`skr_bps` here is the FINITE-KEY rate, not the asymptotic one.** Callers
    pass `skr_bps_from_config`, which calls `skr_finite`, so this predicate
    crosses zero 155 km before the asymptotic GLLP curve that `/physics` and
    `/verify` display. An earlier revision of this docstring quoted the
    asymptotic band, and the test that was supposed to pin it called
    `asymptotic_skr_per_pulse` directly -- so it passed while describing a band
    production never reaches. Measured on the shipped config (mu = 0.5,
    e_d = 0.015, f_EC = 1.16, N = 1e9, eps = 1e-10, detectors' dead time 45 ns)::

         L(km)     QBER    R_asym     R_finite   old pred   this pred
            90  0.01503  3.04e-04   1.66e-05    accept     accept
            93  0.01504  2.65e-04   9.33e-06    accept     accept
            98  0.01504  2.11e-04   1.55e-07    accept     accept
         98.11  0.01504  2.09e-04   0.000000    accept     REJECT   <-- here
           150  0.01548  1.90e-05   0.000000    accept     REJECT
           253  0.06495  3.29e-09   0.000000    accept     REJECT
           254  0.06705  0.000000   0.000000    accept     REJECT
           270  0.11237  0.000000   0.000000    abort      REJECT

    The band where the old QBER-only test accepted a zero-rate round is
    **98.1 km to 270 km at QBER 1.504 % to 11.0 %**, not the 254-270 km the
    earlier text claimed. The conclusion is unchanged and in fact stronger --
    the QBER test alone admits a far wider dead band than first measured.

    Note the two curves disagree by 155 km, which is itself worth knowing: the
    rate the product SHOWS is not the rate it ACCEPTS on. See the finite-key
    caveat on `skr_finite`. `simqn` -- the default backend -- returned a
    256-bit key there, `/verify` displayed `skr_bps: 0`, and both were reported
    as a healthy round. A key extracted at a rate the project's own model puts
    at zero carries no proven secrecy: privacy amplification has no entropy to
    draw on, so the output is a hash of bits Eve may hold entirely.

    `tno_backend.py` already had this right (`res["rate_per_pulse"] > 0.0 and
    qber < threshold`). This lifts that predicate to where the other two
    backends can share it rather than each re-deciding.

    Note `skr_bps` is a *modelled* rate from the configured physics, not a
    measurement of this round. That is the same quantity the UI displays, which
    is the point: the accept decision and the displayed rate can no longer
    disagree.
    """
    return skr_bps > 0.0 and qber < cfg.qber_threshold_abort
