"""The CV-QKD curves on /cv-qkd, held to their sources.

tools/cvqkd_wdm.py is the reference; cvqkdWdm.test.ts holds the browser port to the
golden file it writes. Here the reference itself is checked against what does not
use its own closed forms:

  * the key rate's two halves, Fossier et al. (2009), Eqs. (1), (3) and (15)-(17),
    against the covariance matrices of their Eqs. (8)-(14), built and conditioned
    numerically;
  * the Raman noise's closed forms, Kumar et al. (2015), Eq. (6), against the
    integral along the fibre they come from;
  * four papers' published numbers: the curves of Qi et al. (2010), Fig. 4, read
    from the figure; the 120 km key rate of Hajomer et al. (2025); the shape of
    Kumar et al.'s Raman noise, from their text and Fig. 2b; and the 11 km rate of
    Aldama et al. (2025), from the measured parameters of their Table 1;
  * the KME's own cvqkd backend, which is the special case of a perfect receiver;
  * near a double root of the heterodyne pair, the form the reference takes it in instead
    (docs/keyrate.md section 10.1), in 50-digit arithmetic, and the pure state's bound,
    which is 0 exactly.

A control for each source: a Raman coefficient twice the sources' moves Qi et al.'s
reach and Kumar et al.'s numbers outside their tolerances, and the two ways of
misreading Hajomer et al.'s table move its rate outside its own.
"""

from __future__ import annotations

import importlib
import importlib.util
import itertools
import json
import math
from pathlib import Path

import numpy as np
import pytest
from conftest import load_service_app

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("cvqkd_wdm", ROOT / "tools" / "cvqkd_wdm.py")
cw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cw)

GOLDEN = json.loads(cw.GOLDEN.read_text(encoding="utf-8"))


def test_the_golden_file_is_what_the_reference_writes():
    assert json.loads(json.dumps(cw.golden())) == GOLDEN, "run: python3 tools/cvqkd_wdm.py --write"


# ---- the closed forms against the covariance matrices -----------------------------

OMEGA2 = np.array([[0.0, 1.0], [-1.0, 0.0]])
Z = np.diag([1.0, -1.0])
I2 = np.eye(2)


def _symplectic_eigenvalues(gamma: np.ndarray) -> list[float]:
    n = gamma.shape[0] // 2
    omega = np.kron(np.eye(n), OMEGA2)
    ev = np.sort(np.abs(np.linalg.eigvals(1j * omega @ gamma)))
    return [float(x) for x in ev[::2]]


def _entropy(gamma: np.ndarray) -> float:
    return sum(cw.g(nu) for nu in _symplectic_eigenvalues(gamma))


def _two_mode(v: float, t: float, chi_line: float) -> np.ndarray:
    c = math.sqrt(t * (v * v - 1.0))
    return np.block([[v * I2, c * Z], [c * Z, t * (v + chi_line) * I2]])


def _by_matrices(v_a, t, xi, eta, v_el, detection):
    """I(A:B) and chi(B:E) from the state itself, as Fossier et al. build it in their Eqs. (8)-(14).

    Modes A, B, F0, G: Alice's half of an EPR pair of variance V, Bob's after the channel,
    and the EPR pair whose half F0 the receiver's beam splitter of transmission eta mixes
    in, its variance v giving the electronic noise (section II A). Then B is measured,
    by homodyne (x) or heterodyne, and A, F, G conditioned on it (Eq. (10))."""
    v = v_a + 1.0
    chi_line = 1.0 / t - 1.0 + xi
    ab = _two_mode(v, t, chi_line)
    s_e = _entropy(ab)  # Eve purifies A and B
    if detection == "homodyne":
        vv = 1.0 + v_el / (1.0 - eta)
    else:
        vv = 1.0 + 2.0 * v_el / (1.0 - eta)
    fg = np.block([[vv * I2, math.sqrt(vv * vv - 1.0) * Z], [math.sqrt(vv * vv - 1.0) * Z, vv * I2]])
    full = np.zeros((8, 8))
    full[:4, :4] = ab
    full[4:, 4:] = fg
    # B (indices 2, 3) and F0 (4, 5) through the beam splitter: B3 = sqrt(eta) B + sqrt(1 - eta) F0.
    y = np.eye(8)
    se, sr = math.sqrt(eta), math.sqrt(1.0 - eta)
    y[2:4, 2:4] = se * I2
    y[2:4, 4:6] = sr * I2
    y[4:6, 2:4] = -sr * I2
    y[4:6, 4:6] = se * I2
    out = y @ full @ y.T
    order = [0, 1, 4, 5, 6, 7, 2, 3]  # A, F, G, then B3
    out = out[np.ix_(order, order)]
    afg, sigma, b3 = out[:6, :6], out[:6, 6:], out[6:, 6:]
    if detection == "homodyne":
        h = np.diag([1.0 / b3[0, 0], 0.0])
    else:
        h = np.linalg.inv(b3 + I2)
    conditioned = afg - sigma @ h @ sigma.T
    chi_be = s_e - _entropy(conditioned)
    # I(A:B): Bob's measured quadrature against Alice's data, her heterodyne of A in this picture.
    a_b3 = out[np.ix_([0, 1, 6, 7], [0, 1, 6, 7])]
    gamma_a, s_ab, gamma_b = a_b3[:2, :2], a_b3[:2, 2:], a_b3[2:, 2:]
    b_given_a = gamma_b - s_ab.T @ np.linalg.inv(gamma_a + I2) @ s_ab
    if detection == "homodyne":
        i_ab = 0.5 * math.log2(gamma_b[0, 0] / b_given_a[0, 0])
    else:
        i_ab = math.log2((gamma_b[0, 0] + 1.0) / (b_given_a[0, 0] + 1.0))
    return i_ab, chi_be


@pytest.mark.parametrize("detection", cw.DETECTIONS)
@pytest.mark.parametrize("v_a, t, xi, eta, v_el", [
    (10.0, 0.5, 0.01, 0.426, 0.01),
    (4.71, 0.0096, 0.04625, 0.685, 0.01899),
    (3.5, 0.3162, 0.03, 0.6, 0.003),
    (2.0, 0.0316, 0.05, 0.8, 0.05),
    (10.0, 0.9, 0.2, 0.5, 0.1),
    (25.0, 0.1, 0.0, 0.95, 0.001),
])
def test_the_closed_forms_are_the_states_entropies(detection, v_a, t, xi, eta, v_el):
    i_ab, chi_be = _by_matrices(v_a, t, xi, eta, v_el, detection)
    terms = cw.gg02_terms(v_a, t, xi, eta, v_el, 1.0, detection)
    assert terms["i_ab"] == pytest.approx(i_ab, rel=1e-9, abs=1e-12)
    assert terms["chi_be"] == pytest.approx(chi_be, rel=1e-8, abs=1e-10)


def test_c_less_twice_the_root_of_d_is_the_square_the_reference_takes_lambda_3_less_lambda_4_from():
    """Heterodyne detection, Eq. (17): C - 2 sqrt(D) = ((V - T(V + chi_line)) chi_het + sqrt(B) - 1)^2 / den^2,
    den = T(V + chi_tot), so lambda_3 - lambda_4 is that over den with no square root of C^2 - 4D, which near a
    double root keeps only half the digits C and D have. Checked in 50-digit arithmetic, not with the form itself."""
    from decimal import Decimal, localcontext

    rng = np.random.default_rng(20261214)
    with localcontext() as ctx:
        ctx.prec = 50
        for _ in range(500):
            v_a, t, xi, eta, v_el = (rng.uniform(0.5, 40), rng.uniform(1e-3, 1), rng.uniform(0, 0.5),
                                     rng.uniform(0.3, 1), rng.uniform(0, 0.5))
            v, t, xi = Decimal(v_a) + 1, Decimal(t), Decimal(xi)
            chi_line = 1 / t - 1 + xi
            chi_het = Decimal(cw.detection_noise("heterodyne", eta, v_el))
            a = v * v * (1 - 2 * t) + 2 * t + t * t * (v + chi_line) ** 2
            b = t * t * (v * chi_line + 1) ** 2
            sb = b.sqrt()
            den = t * (v + chi_line + chi_het / t)
            c = (a * chi_het ** 2 + b + 1 + 2 * chi_het * (v * sb + t * (v + chi_line)) + 2 * t * (v * v - 1)) / den ** 2
            d = ((v + sb * chi_het) / den) ** 2
            square = (((v - t * (v + chi_line)) * chi_het + sb - 1) / den) ** 2
            assert abs((c - 2 * d.sqrt()) - square) <= Decimal("1e-40") * c


@pytest.mark.parametrize("detection", cw.DETECTIONS)
def test_the_pure_state_gives_eve_nothing_exactly(detection):
    """At T = 1 and xi = 0 the state is pure and chi(B:E) = 0: lambda_1 = lambda_2 = 1 and C^2 = 4D. Taken from
    C^2 - 4D, the heterodyne pair put lambda_3 a part in 1e8 above 1, and the bound was up to 1.52e-7 bit below 0;
    near a double root the reference takes it from lambda_3 - lambda_4 and is 0 at every point here."""
    for v_a in (0.5, 1.0, 2.0, 3.3, 4.71, 10.0, 20.0, 40.0, 123.4):
        for eta in (0.3, 0.426, 0.6, 0.685, 0.9, 1.0):
            for v_el in (0.0, 0.001, 0.01, 0.0313, 0.1, 0.5):
                assert cw.gg02_terms(v_a, 1.0, 0.0, eta, v_el, 1.0, detection)["chi_be"] == 0.0, (v_a, eta, v_el)


def test_a_double_root_away_from_the_pure_state_is_the_states_entropy():
    """At T = 1 with V = chi_het the heterodyne pair has a double root above 1 (lambda_3 = lambda_4 = sqrt(sqrt(D)));
    the form taken there gives the covariance matrices' bound."""
    for v_a, xi, eta, v_el in [(2.0, 0.05, 0.5, 0.0), (2.0, 0.2, 0.5, 0.0)]:  # chi_het = (1 + 0.5) / 0.5 = 3 = V
        assert cw.detection_noise("heterodyne", eta, v_el) == v_a + 1.0
        _i_ab, chi_be = _by_matrices(v_a, 1.0, xi, eta, v_el, "heterodyne")
        assert cw.gg02_terms(v_a, 1.0, xi, eta, v_el, 1.0, "heterodyne")["chi_be"] == pytest.approx(chi_be, rel=1e-12)


def test_a_perfect_receiver_is_the_kmes_backend():
    """With eta = 1 and no electronic noise, homodyne, the rate is the cvqkd backend's."""
    load_service_app("bb84-kme", "bb84_kme_app")
    backend = importlib.import_module("bb84_kme_app.backends.cvqkd_backend")
    for v_a in (2.0, 4.0, 10.0):
        for t in (0.9, 0.5, 0.126, 0.0316):
            for xi in (0.0, 0.01, 0.05, 0.2):
                for beta in (0.9, 0.95, 1.0):
                    ours = max(cw.gg02_rate(v_a, t, xi, 1.0, 0.0, beta, "homodyne"), 0.0)
                    theirs = backend.gg02_asymptotic_skr(V_A=v_a, T=t, xi=xi, beta=beta)
                    assert ours == pytest.approx(theirs, rel=1e-9, abs=1e-12), (v_a, t, xi, beta)


# ---- the Raman noise ---------------------------------------------------------------

def _integrated(length_km, alpha_db_per_km, lambda_nm, coeff, forward_w, backward_w, n=2000):
    """The noise at the receiver as the integral along the fibre that Eq. (6) closes, by Simpson's rule."""
    k = cw.photons_per_mode_per_watt_m(lambda_nm)
    beta = coeff * 1e6
    length = length_km * 1e3
    a = alpha_db_per_km * math.log(10.0) / 10.0 / 1e3
    h = length / n
    fwd = bwd = 0.0
    for i in range(n + 1):
        z = i * h
        w = 1 if i in (0, n) else (4 if i % 2 else 2)
        # Scattered at z: forward, it still has L - z to go; backward, it goes back the z it came.
        fwd += w * forward_w * math.exp(-a * z) * math.exp(-a * (length - z))
        bwd += w * backward_w * math.exp(-a * z) * math.exp(-a * z)
    return k * beta * fwd * h / 3, k * beta * bwd * h / 3


@pytest.mark.parametrize("case", GOLDEN["raman_cases"], ids=lambda c: f"{c['length_km']}km")
def test_the_raman_closed_forms_are_the_integral_along_the_fibre(case):
    got = cw.raman_at_receiver(case["length_km"], case["alpha_db_per_km"], case["lambda_nm"],
                               case["raman_coefficient"], case["forward_w"], case["backward_w"])
    want = _integrated(case["length_km"], case["alpha_db_per_km"], case["lambda_nm"],
                       case["raman_coefficient"], case["forward_w"], case["backward_w"])
    for g_, w_ in zip(got, want, strict=True):
        assert g_ == pytest.approx(w_, rel=1e-9, abs=1e-18)


def test_the_photon_count_per_mode_at_1550_nm():
    # (1.55e-6 m)^3 = 3.723875e-18 m^3 over h c^2 = 6.62607015e-34 J s x 8.98755179e16 m^2/s^2
    # = 5.9552149e-17: 0.06253133 photons per mode for 1 W per metre of wavelength.
    assert cw.photons_per_mode_per_watt_m(1550.0) == pytest.approx(0.06253133, rel=1e-6)


def test_the_noise_is_linear_in_power_and_channels_and_zero_without_them():
    p = dict(cw.PAGE_DEFAULTS, power_reference="launch")
    f0, b0 = cw.raman_terms(dict(p, forward_channels=1, backward_channels=1, power_dbm=0.0), 30.0)
    f1, b1 = cw.raman_terms(dict(p, forward_channels=3, backward_channels=2, power_dbm=10.0), 30.0)
    assert f1 == pytest.approx(30 * f0, rel=1e-12)
    assert b1 == pytest.approx(20 * b0, rel=1e-12)
    assert cw.raman_terms(dict(p, forward_channels=0, backward_channels=0), 30.0) == (0.0, 0.0)


def test_a_power_set_at_the_receiver_is_the_launch_power_less_the_fibre():
    p = dict(cw.PAGE_DEFAULTS, forward_channels=2, backward_channels=1)
    at_rx = cw.raman_terms(dict(p, power_reference="received", power_dbm=0.0), 40.0)
    t = cw.fibre_transmittance(p["alpha_db_per_km"], 40.0)
    launched = cw.raman_terms(dict(p, power_reference="launch", power_dbm=-10.0 * math.log10(t)), 40.0)
    assert at_rx == pytest.approx(launched, rel=1e-12)


# ---- the rate's shape --------------------------------------------------------------

@pytest.mark.parametrize("detection", cw.DETECTIONS)
def test_the_rate_falls_as_the_excess_noise_rises(detection):
    for t in (0.9, 0.3, 0.05):
        rates = [cw.gg02_rate(10.0, t, xi, 0.6, 0.02, 0.95, detection) for xi in np.linspace(0.0, 0.5, 101)]
        assert all(a > b for a, b in zip(rates, rates[1:], strict=False)), t


def test_the_rate_falls_with_length_and_with_power():
    p = cw.PAGE_DEFAULTS
    by_length = [cw.rate_at(p, x) for x in range(0, 32)]
    assert all(a > b for a, b in zip(by_length, by_length[1:], strict=False))
    by_power = [cw.rate_at(dict(p, power_dbm=d), 20.0) for d in range(-30, 9)]
    assert all(a > b for a, b in zip(by_power, by_power[1:], strict=False))


def test_the_null_key_noise_and_the_highest_power_are_where_the_key_ends():
    p = cw.PAGE_DEFAULTS
    xi = cw.null_key_excess_noise(p, 20.0)
    t = cw.fibre_transmittance(p["alpha_db_per_km"], 20.0)
    assert cw.gg02_rate(p["v_a"], t, xi * (1 - 1e-6), p["eta"], p["v_el"], p["beta"]) > 0
    assert cw.gg02_rate(p["v_a"], t, xi * (1 + 1e-6), p["eta"], p["v_el"], p["beta"]) <= 0
    top = cw.max_power_dbm(p, 20.0)
    assert cw.rate_at(dict(p, power_dbm=top - 1e-6), 20.0) > 0
    assert cw.rate_at(dict(p, power_dbm=top + 1e-6), 20.0) == 0
    assert cw.max_power_dbm(dict(p, forward_channels=0), 20.0) is None


def test_the_longest_fibre_is_where_the_key_ends():
    p = cw.PAGE_DEFAULTS
    for with_classical in (False, True):
        end = cw.max_distance_km(p, with_classical)
        assert cw.rate_at(p, end, with_classical) > 0
        assert cw.rate_at(p, end + 0.02, with_classical) == 0


# ---- the published numbers ---------------------------------------------------------

QI = GOLDEN["qi2010_fig4"]


@pytest.mark.parametrize("channels", ["0", "1", "38"])
def test_qi2010_fig4_reach(channels):
    """Qi et al. (2010), Fig. 4: the fibre at which each curve ends, read from the figure to 0.11 km a pixel."""
    read = QI["read_from_figure"]["max_distance_km"][channels]
    got = cw.max_distance_km(dict(cw.QI2010_FIG4, forward_channels=int(channels)))
    assert abs(got - read) <= QI["read_from_figure"]["tolerance_km"], (got, read)


@pytest.mark.parametrize("km", ["10", "20", "30"])
def test_qi2010_fig4_rate_without_classical_channels(km):
    read = QI["read_from_figure"]["rate_without_classical"][km]
    got = cw.rate_at(cw.QI2010_FIG4, float(km), with_classical=False)
    assert got == pytest.approx(read, rel=QI["read_from_figure"]["tolerance_rate_relative"])


@pytest.mark.parametrize("channels", ["1", "38"])
def test_a_doubled_raman_coefficient_misses_qi2010_fig4(channels):
    """The control: twice the sources' coefficient, as a source counting twice the noise would, leaves the figure."""
    read = QI["read_from_figure"]["max_distance_km"][channels]
    q = dict(cw.QI2010_FIG4, forward_channels=int(channels))
    got = cw.max_distance_km(dict(q, raman_coefficient=2 * q["raman_coefficient"]))
    assert abs(got - read) > 5 * QI["read_from_figure"]["tolerance_km"], (got, read)
    assert QI["doubled_raman_coefficient"]["max_distance_km"][channels] == got


HAJ = GOLDEN["hajomer2025_table1_120km"]


def _hajomer(xi_reading: str = "at the output", trusted: bool = True) -> float:
    h = cw.HAJOMER2025_120KM
    xi = h["xi_at_output"] / h["t"] if xi_reading == "at the output" else h["xi_at_output"]
    eta, v_el = (h["eta"], h["v_el"]) if trusted else (1.0, 0.0)
    return cw.gg02_rate(h["v_a"], h["t"], xi, eta, v_el, h["beta"], h["detection"]) * h["symbol_rate_baud"] / 1e3


def test_hajomer2025_120km_rate():
    """48.3 kbit/s, asymptotic, at 125 MBaud (the paper's text), with Table 1's 120 km row: heterodyne, the receiver trusted."""
    assert _hajomer() == pytest.approx(HAJ["reported_kbit_s"], rel=HAJ["tolerance_relative"])


@pytest.mark.parametrize("misreading", ["the excess noise as referred to the input", "the receiver untrusted"])
def test_misreading_hajomer2025_table1_misses_its_rate(misreading):
    got = (_hajomer(xi_reading="as is") if misreading.startswith("the excess")
           else _hajomer(trusted=False))
    assert abs(got / HAJ["reported_kbit_s"] - 1) > 2 * HAJ["tolerance_relative"], got


KUMAR = GOLDEN["kumar2015"]


def test_kumar2015_forward_noise_peaks_at_one_over_alpha():
    """'in the forward scattering direction Raman noise reaches a maximum at 1/alpha ~ 21 km'."""
    xs = np.arange(5.0, 40.0, 0.01)
    fwd = [cw.raman_at_receiver(x, 0.2, 1531.12, 3e-9, 1e-3, 0.0)[0] for x in xs]
    peak = float(xs[int(np.argmax(fwd))])
    assert peak == pytest.approx(KUMAR["forward_peak_km"], abs=0.01)
    assert abs(peak - 21.0) < KUMAR["figure_2b"]["tolerance_peak_km"]
    plateau = cw.raman_at_receiver(500.0, 0.2, 1531.12, 3e-9, 0.0, 1e-3)[1]
    assert max(fwd) / plateau == pytest.approx(KUMAR["peak_over_plateau"], rel=1e-6)


@pytest.mark.parametrize("power", ["8_mW", "5_mW"])
def test_kumar2015_fig2b_shape(power):
    """Their fits of Eq. (6): the forward peak over the backward plateau is 2/e, whatever the coefficient."""
    f = KUMAR["figure_2b"]
    read = f[power]
    assert read["forward_peak"] / read["backward_plateau"] == pytest.approx(
        KUMAR["peak_over_plateau"], rel=f["tolerance_ratio_relative"])
    assert abs(read["forward_peak_km"] - KUMAR["forward_peak_km"]) <= f["tolerance_peak_km"]


@pytest.mark.parametrize("coefficient, close", [(3e-9, True), (6e-9, False)])
def test_kumar2015_section_iii(coefficient, close):
    """0 dBm over 25 km: 'excess noise of ~1.3e-3 N0' forward and '~1.6e-3 N0' backward, to two digits.

    The model, with no DEMUX loss as section III assumes, is 10 % above both; twice the
    coefficient is not close at all."""
    s = KUMAR["section_iii"]
    f = cw.raman_at_receiver(25.0, 0.2, 1531.12, coefficient, 1e-3, 0.0)[0]
    b = cw.raman_at_receiver(25.0, 0.2, 1531.12, coefficient, 0.0, 1e-3)[1]
    within = (abs(f / s["reported_forward"] - 1) <= s["tolerance_relative"]
              and abs(b / s["reported_backward"] - 1) <= s["tolerance_relative"])
    assert within is close, (f, b)


# J. Aldama et al., Opt. Express 33, 8139 (2025), doi:10.1364/OE.550386, Table 1 as in arXiv:2412.03208v2. The authors' data
# files are CC BY-NC-ND 4.0 and are not used here.
# V_A, T, total excess noise at Bob (his efficiency included), eta, v_el: each printed to the third decimal
ALDAMA_TABLE1 = (2.778, 0.624, 0.027, 0.296, 0.013)
ALDAMA_BETA, ALDAMA_MBAUD, ALDAMA_KBIT_S = 0.95, 8.0, 156.0
ALDAMA_READINGS = {
    "as the paper defines it": lambda va, t, xb, eta, vel: (va, t, xb / (eta * t), eta, vel),
    "the efficiency untrusted": lambda va, t, xb, eta, vel: (va, eta * t, xb / (eta * t), 1.0, vel),
    "the whole receiver untrusted": lambda va, t, xb, eta, vel: (va, eta * t, (xb + 2 * vel) / (eta * t), 1.0, 0.0),
    "the noise as referred to the input": lambda va, t, xb, eta, vel: (va, t, xb, eta, vel),
    "the noise as at the channel's output": lambda va, t, xb, eta, vel: (va, t, xb / t, eta, vel),
}


def _aldama_range(reading):
    """The lowest and highest rate, kbit/s, over half a unit in the last printed digit of all five values."""
    corners = itertools.product(*[(x - 5e-4, x + 5e-4) for x in ALDAMA_TABLE1])
    rates = [1e3 * ALDAMA_MBAUD * cw.gg02_rate(*ALDAMA_READINGS[reading](*c), ALDAMA_BETA, "heterodyne") for c in corners]
    return min(rates), max(rates)


def test_aldama2025_rate_is_within_what_its_table_allows():
    """156 kbit/s, asymptotic, over 11 km. Nothing fitted; the printed digits leave 152 to 180, so this is a weak test of size."""
    low, high = _aldama_range("as the paper defines it")
    assert low < ALDAMA_KBIT_S < high
    assert high / low < 1.2


@pytest.mark.parametrize("reading", list(ALDAMA_READINGS)[1:])
def test_misreading_aldama2025_table1_misses_its_rate(reading):
    low, high = _aldama_range(reading)
    assert high < 0 or low > 2 * ALDAMA_KBIT_S, (low, high)
