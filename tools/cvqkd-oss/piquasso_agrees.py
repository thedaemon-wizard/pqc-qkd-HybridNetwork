"""Piquasso's Gaussian simulator against /cv-qkd's model of a symbol, its Wigner function and its rate (CI job
cvqkd-oss, checklist row 4.4l.15).

Piquasso 8.1.0 (Apache-2.0, github.com/Budapest-Quantum-Computing-Group/piquasso) simulates Gaussian states by
their mean and covariance matrix. Here it builds, from its own instructions, the state the page's model describes,
a coherent state through a channel of transmittance T and excess noise xi into a receiver of efficiency eta and
electronic noise v_el, and the lab's closed forms are held to what it holds and to what it draws.

The mapping, read in Piquasso's source and checked by every comparison below. Piquasso's quadratures are
x = sqrt(hbar / 2) (a + a^dagger); its xpxp_mean_vector is sqrt(2 hbar) (Re alpha, Im alpha); and its
xpxp_covariance_matrix is sigma_ij = <R_i R_j + R_j R_i> - 2 <R_i> <R_j>, TWICE the covariance of the quadratures,
hbar I for the vacuum. The lab's shot-noise units are x = a + a^dagger with the vacuum's variance 1. So with
Config(hbar=2), Piquasso's default,

    a symbol (x_A, p_A) is the coherent state alpha = (x_A + i p_A) / 2,
    mean_SNU = xpxp_mean_vector,    gamma_SNU = xpxp_covariance_matrix / 2,

and Piquasso's wigner_function, exp(-(r - mu)^T sigma^-1 (r - mu)) / (pi sqrt(det sigma)) for one mode, is the
page's exp(-|r - mu|^2 / (2 v)) / (2 pi v) with sigma = 2 v I, at the same coordinates. (For another hbar:
mean_SNU = mean sqrt(2 / hbar) and gamma_SNU = sigma / hbar.) A HomodyneMeasurement sample is then a value in
shot-noise units with the variance gamma_SNU. The lab's heterodyne value per quadrature is (x_B + x_vacuum) / sqrt 2,
half the signal's power to each arm: a HeterodyneMeasurement sample over sqrt 2.

The state:

    Vacuum -> Displacement(alpha) -> Attenuator(arccos sqrt T, N = T xi / (2 (1 - T)))        the channel
           -> Attenuator(arccos sqrt eta, N = v_el / (2 (1 - eta)))  for homodyne detection   the receiver
              Attenuator(arccos sqrt eta, N = v_el / (1 - eta))      for heterodyne detection

an attenuator mixing in a thermal state of 2N + 1 shot-noise units: for the receiver, half of the EPR pair of
variance 1 + v_el / (1 - eta) or 1 + 2 v_el / (1 - eta) of Fossier et al., J. Phys. B 42, 114014 (2009), section
II A. What is compared, the thresholds written down before the first comparison (2026-12-13):

  moments   Closed forms, to MOMENT_TOLERANCE: at the fibre's output the mean sqrt T (x_A, p_A) and the variance
            1 + T xi (the page's Wigner function, wignerSurface), and T V_A + 1 + T xi about the origin for the
            average over Alice's modulation (a thermal state of V_A / 2 photons through the same channel); after
            the receiver the mean sqrt(eta T) x_A and the variance that makes the measured value's
            tools/cvqkd_run.py's linear_model: t x_A and 1 + v_el + t^2 xi. Piquasso's wigner_function on the
            page's grid against the page's formula, to a relative MOMENT_TOLERANCE.
  rate      The entanglement-based state: a two-mode squeezed vacuum of variance V = V_A + 1 on (A, B), the
            channel on B, an EPR pair (F, G) of the receiver's variance, a Beamsplitter of transmission eta on
            (B, F), and Piquasso's own HomodyneMeasurement or HeterodyneMeasurement of B. From its covariance
            matrices, with NumPy's symplectic eigenvalues: chi(B:E) = S(AB) - S(AFG | b); and I(A:B) from B's
            variance with and without Piquasso's heterodyne measurement of A. Against tools/cvqkd_wdm.py's closed
            forms to RATE_TOLERANCE, the tolerance of the repository's own matrix test.
  samples   One symbol, SHOTS shots: the sample mean within SE_LIMIT standard errors of t x_A and the sample
            variance within SE_LIMIT standard errors of sigma^2, for both detections.
  symbols   Homodyne detection: BLOCKS blocks of SYMBOLS symbols, Alice's symbols and Bob's choice of quadrature
            drawn by NumPy, each symbol one Piquasso run of one shot; tools/cvqkd_run.py's estimate on each
            block, its four estimators within SE_LIMIT standard errors of the link's values.

Two things differ, and are pinned:

  1. Piquasso 8.1.0 draws general-dyne outcomes, heterodyne among them, with twice their covariance: its
     _get_generaldyne_samples samples normal(mean, sigma + hbar sigma_m) where the outcome's covariance is
     (sigma + hbar sigma_m) / 2. Seen in the source before the first run, then in the samples; fixed on Piquasso's
     main branch two days after 8.1.0 (Budapest-Quantum-Computing-Group/piquasso#663, 2026-11-25) and in no
     release yet. So the heterodyne samples' mean is held to the lab's, their variance to TWICE the lab's, and the
     lab's own variance must be outside the threshold; the estimators are not run on heterodyne samples. The state
     a heterodyne measurement leaves is right (the factor cancels), which is what "rate" uses.
  2. Its DeterministicGaussianChannel refuses the channel X = sqrt T I, Y = (1 - T + T xi) I, the same channel as
     the Attenuator above: its _validate tests Y - i Omega - i X Omega X^T >= 0 where its documentation, and
     complete positivity, have Y + i Omega - i X Omega X^T >= 0, which asks Y >= (1 + T) I of a loss in place of
     Y >= (1 - T) I. With Config(validate=False) it applies the channel and gives the Attenuator's state, to
     MOMENT_TOLERANCE.

The 200,000 shots first written down for "samples" are 20,000 here: Piquasso makes a state for every shot, 0.15 ms
each, and six states with two detections would have taken six minutes. The thresholds are unchanged.

    python -I tools/cvqkd-oss/piquasso_agrees.py [--page-export FILE] [--misread hbar-1] [--parts moments,rate,samples,symbols]

--misread reads Piquasso's numbers as if hbar were 1 while it runs with 2, as a control: the comparison must fail.
Exits 1 on any disagreement not pinned above.
"""

from __future__ import annotations

import argparse
import importlib.util
import math
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location("cvqkd_oss_lab", Path(__file__).resolve().parent / "lab.py")
lab = sys.modules.get("cvqkd_oss_lab") or importlib.util.module_from_spec(_spec)
if "cvqkd_oss_lab" not in sys.modules:
    sys.modules["cvqkd_oss_lab"] = lab
    _spec.loader.exec_module(lab)

SEED = 20261213
HBAR = 2.0
MOMENT_TOLERANCE = 1e-12
RATE_TOLERANCE = 1e-8
SE_LIMIT = 4.0
SHOTS = 20_000
BLOCKS = 40
SYMBOLS = 2_000
SYMBOLS_LINK = "A"
MISREADINGS = ("hbar-1",)


class Check:
    """Lines and failures of one part, and the largest difference it saw."""

    def __init__(self):
        self.lines: list[str] = []
        self.failures: list[str] = []
        self.worst = 0.0
        self.count = 0

    def close(self, what: str, got: float, want: float, tolerance: float) -> None:
        self.count += 1
        diff = abs(got - want) / max(1.0, abs(want))
        self.worst = max(self.worst, diff)
        if not diff <= tolerance:
            self.failures.append(f"FAIL {what}: {got!r} against {want!r}")

    def within(self, what: str, got: float, want: float, se: float) -> float:
        z = (got - want) / se
        line = f"{what}: {got:.6g} against {want:.6g}, {z:+.2f} standard errors"
        if abs(z) <= SE_LIMIT:
            self.lines.append("ok   " + line)
        else:
            self.failures.append("FAIL " + line)
        return z


def _receiver_excitation(link: dict) -> float:
    """The thermal excitation the receiver's attenuator mixes in: v_el / (2 (1 - eta)), twice that for heterodyne."""
    k = lab.run.quadratures_per_symbol(link["detection"])
    return k * link["v_el"] / (2.0 * (1.0 - link["eta"]))


def _channel(pq, link: dict):
    t = link["transmittance"]
    return pq.Attenuator(theta=math.acos(math.sqrt(t)), mean_thermal_excitation=t * link["xi"] / (2.0 * (1.0 - t)))


def _receiver(pq, link: dict):
    return pq.Attenuator(theta=math.acos(math.sqrt(link["eta"])), mean_thermal_excitation=_receiver_excitation(link))


def _displacement(pq, x_a: float, p_a: float):
    alpha = complex(x_a, p_a) / 2.0
    return pq.Displacement(r=abs(alpha), phi=math.atan2(alpha.imag, alpha.real))


class Reading:
    """Piquasso's numbers in shot-noise units; hbar_read is what they are read with (HBAR, but for the control)."""

    def __init__(self, hbar_read: float):
        self.mean_scale = math.sqrt(2.0 / hbar_read)
        self.hbar = hbar_read

    def mean(self, state):
        return state.xpxp_mean_vector * self.mean_scale

    def covariance(self, state):
        return state.xpxp_covariance_matrix / self.hbar


def moments(page: dict | None, reading: Reading) -> Check:
    import numpy as np
    import piquasso as pq

    check = Check()
    x_a, p_a = (float(v) for v in lab.GRID["symbol"])
    one = pq.GaussianSimulator(d=1, config=pq.Config(hbar=HBAR))
    unvalidated = pq.GaussianSimulator(d=1, config=pq.Config(hbar=HBAR, validate=False))
    refused = 0
    for index in range(len(lab.GRID["states"])):
        for detection in lab.DETECTIONS:
            link = lab.state(index, detection)
            t, xi, v_a, eta = link["transmittance"], link["xi"], link["v_a"], link["eta"]
            what = f"state {index}, {detection}"

            # At the fibre's output: one symbol's state, built two ways, and the average over the modulation.
            with pq.Program() as by_attenuator:
                pq.Q(0) | pq.Vacuum()
                pq.Q(0) | _displacement(pq, x_a, p_a)
                pq.Q(0) | _channel(pq, link)
            with pq.Program() as by_matrices:
                pq.Q(0) | pq.Vacuum()
                pq.Q(0) | _displacement(pq, x_a, p_a)
                pq.Q(0) | pq.DeterministicGaussianChannel(X=math.sqrt(t) * np.eye(2), Y=(1.0 - t + t * xi) * np.eye(2))
            with pq.Program() as averaged:
                pq.Q(0) | pq.Thermal([v_a / 2.0])
                pq.Q(0) | _channel(pq, link)
            out = one.execute(by_attenuator).state
            symbol_var = 1.0 + t * xi
            average_var = t * v_a + symbol_var
            centre = (math.sqrt(t) * x_a, math.sqrt(t) * p_a)
            for state, how in ((out, "the Attenuator"), (unvalidated.execute(by_matrices).state, "X and Y, unvalidated")):
                mean, cov = reading.mean(state), reading.covariance(state)
                check.close(f"{what}, fibre output by {how}, mean x", float(mean[0]), centre[0], MOMENT_TOLERANCE)
                check.close(f"{what}, fibre output by {how}, mean p", float(mean[1]), centre[1], MOMENT_TOLERANCE)
                check.close(f"{what}, fibre output by {how}, variance x", float(cov[0, 0]), symbol_var, MOMENT_TOLERANCE)
                check.close(f"{what}, fibre output by {how}, variance p", float(cov[1, 1]), symbol_var, MOMENT_TOLERANCE)
                check.close(f"{what}, fibre output by {how}, covariance", float(cov[0, 1]), 0.0, MOMENT_TOLERANCE)
            try:
                one.execute(by_matrices)
            except pq.api.exceptions.InvalidParameter:
                refused += 1
            else:
                check.failures.append(f"FAIL {what}: DeterministicGaussianChannel now accepts the loss as X and Y: "
                                      f"pinned difference 2 is gone; take the pin out")
            avg = one.execute(averaged).state
            check.close(f"{what}, the modulation's average, mean", float(np.abs(reading.mean(avg)).max()), 0.0, MOMENT_TOLERANCE)
            check.close(f"{what}, the modulation's average, variance", float(reading.covariance(avg)[0, 0]), average_var,
                        MOMENT_TOLERANCE)

            # The Wigner function on the page's grid, against the page's formula and, with the export, its values.
            exported = page["states"][index]["wigner"] if page else None
            points = int(lab.GRID["wigner_points"])
            reach = max(3.0 * math.sqrt(average_var), math.hypot(*centre) + 3.0 * math.sqrt(symbol_var))
            axis = [-reach + 2.0 * reach * i / (points - 1) for i in range(points)]
            if exported:
                for a, b in zip(axis, exported["axis"]):
                    check.close(f"{what}, the Wigner grid", a, b, MOMENT_TOLERANCE)
                check.close(f"{what}, the page's variance of one symbol", exported["symbol_var"], symbol_var, MOMENT_TOLERANCE)
                check.close(f"{what}, the page's variance of the average", exported["average_var"], average_var, MOMENT_TOLERANCE)
                check.close(f"{what}, the page's centre x", exported["centre"][0], centre[0], MOMENT_TOLERANCE)
                check.close(f"{what}, the page's centre p", exported["centre"][1], centre[1], MOMENT_TOLERANCE)
                axis = exported["axis"]
            # Read with another hbar, the coordinates and the density both change: W_SNU(r) = W(r / s) / s^2.
            s = reading.mean_scale * math.sqrt(HBAR / 2.0)
            for state, var, (x0, p0), key in ((out, symbol_var, centre, "symbol"), (avg, average_var, (0.0, 0.0), "average")):
                theirs = state.wigner_function(positions=[[x / s] for x in axis], momentums=[[p / s] for p in axis]) / (s * s)
                theirs = np.asarray(theirs).reshape(points, points)
                for i, x in enumerate(axis):
                    for j, p in enumerate(axis):
                        formula = math.exp(-((x - x0) ** 2 + (p - p0) ** 2) / (2.0 * var)) / (2.0 * math.pi * var)
                        got = float(theirs[j, i])   # Piquasso's rows are the momenta, as the page's are
                        check.count += 1
                        rel = abs(got - formula) / formula
                        check.worst = max(check.worst, rel if formula > 1e-250 else 0.0)
                        if formula > 1e-250 and rel > MOMENT_TOLERANCE:
                            check.failures.append(f"FAIL {what}, W of the {key} at ({x}, {p}): {got!r} against {formula!r}")
                        if exported:
                            # The page's rows are p and its columns x.
                            theirs_page = exported[key][j][i]
                            if abs(theirs_page - formula) > MOMENT_TOLERANCE * formula:
                                check.failures.append(f"FAIL {what}, the page's W of the {key} at ({x}, {p})")

            # After the receiver: the linear model of the measured value.
            with pq.Program() as received:
                pq.Q(0) | pq.Vacuum()
                pq.Q(0) | _displacement(pq, x_a, p_a)
                pq.Q(0) | _channel(pq, link)
                pq.Q(0) | _receiver(pq, link)
            state = one.execute(received).state
            mean, cov = reading.mean(state), reading.covariance(state)
            slope, noise_var = lab.run.linear_model(link)
            k = lab.run.quadratures_per_symbol(detection)
            # Heterodyne: each arm has the signal over sqrt 2 and half of the state's variance and of the vacuum's.
            measured_mean = float(mean[0]) / math.sqrt(k)
            measured_var = float(cov[0, 0]) if k == 1 else (float(cov[0, 0]) + 1.0) / 2.0
            check.close(f"{what}, the measured value's mean, t x_A", measured_mean, slope * x_a, MOMENT_TOLERANCE)
            check.close(f"{what}, the measured value's variance, sigma^2", measured_var, noise_var, MOMENT_TOLERANCE)
            check.close(f"{what}, the state's variance after the receiver", float(cov[0, 0]),
                        1.0 + k * link["v_el"] + eta * t * xi, MOMENT_TOLERANCE)
            if page:
                port = page["states"][index][detection]
                check.close(f"{what}, the page's slope", port["slope"], slope, MOMENT_TOLERANCE)
                check.close(f"{what}, the page's noise variance", port["noise_var"], noise_var, MOMENT_TOLERANCE)
                check.close(f"{what}, the page's slope against Piquasso", port["slope"] * x_a, measured_mean, MOMENT_TOLERANCE)
                check.close(f"{what}, the page's noise variance against Piquasso", port["noise_var"], measured_var,
                            MOMENT_TOLERANCE)
    check.lines.append(f"ok   moments: {check.count} values within {MOMENT_TOLERANCE:g}, the Wigner function's relative, "
                       f"worst {check.worst:.3g}")
    check.lines.append(f"pinned 2: DeterministicGaussianChannel refuses the loss given as X and Y at {refused} of "
                       f"{2 * len(lab.GRID['states'])} states, and applies it unvalidated as the Attenuator does")
    return check


def _entropy(gamma) -> float:
    import numpy as np

    omega = np.kron(np.eye(gamma.shape[0] // 2), np.array([[0.0, 1.0], [-1.0, 0.0]]))
    nus = np.sort(np.abs(np.linalg.eigvals(1j * omega @ gamma)))[::2]
    return sum(lab.wdm.g(float(nu)) for nu in nus)


def rate_from_the_state(reading: Reading) -> Check:
    import piquasso as pq

    check = Check()
    four = pq.GaussianSimulator(d=4, config=pq.Config(hbar=HBAR, seed_sequence=SEED))
    for index in range(len(lab.GRID["states"])):
        for detection in lab.DETECTIONS:
            link = lab.state(index, detection)
            v = link["v_a"] + 1.0
            k = lab.run.quadratures_per_symbol(detection)
            receiver_variance = 1.0 + k * link["v_el"] / (1.0 - link["eta"])
            measurement = pq.HomodyneMeasurement if detection == "homodyne" else pq.HeterodyneMeasurement

            def build(measure: str | None, link=link, v=v, receiver_variance=receiver_variance, measurement=measurement):
                with pq.Program() as program:
                    pq.Q() | pq.Vacuum()
                    pq.Q(0, 1) | pq.Squeezing2(r=math.acosh(v) / 2.0)
                    pq.Q(1) | _channel(pq, link)
                    if measure != "channel only":
                        pq.Q(2, 3) | pq.Squeezing2(r=math.acosh(receiver_variance) / 2.0)
                        pq.Q(1, 2) | pq.Beamsplitter(theta=math.acos(math.sqrt(link["eta"])))
                    if measure == "B":
                        pq.Q(1) | measurement()
                    if measure == "A":
                        pq.Q(0) | pq.HeterodyneMeasurement()
                return program

            ab = reading.covariance(four.execute(build("channel only")).state)[:4, :4]
            after = reading.covariance(four.execute(build("B"), shots=1).state)          # A, F, G given b
            whole = reading.covariance(four.execute(build(None)).state)
            given_a = reading.covariance(four.execute(build("A"), shots=1).state)        # B, F, G given Alice's data
            chi_be = _entropy(ab) - _entropy(after)
            var_b, var_b_given_a = float(whole[2, 2]), float(given_a[0, 0])
            i_ab = 0.5 * math.log2(var_b / var_b_given_a) if k == 1 else math.log2((var_b + 1.0) / (var_b_given_a + 1.0))
            ref = lab.wdm.gg02_terms(link["v_a"], link["transmittance"], link["xi"], link["eta"], link["v_el"], 1.0, detection)
            check.close(f"state {index}, {detection}, I(A:B) from Piquasso's state", i_ab, ref["i_ab"], RATE_TOLERANCE)
            check.close(f"state {index}, {detection}, chi(B:E) from Piquasso's state", chi_be, ref["chi_be"], RATE_TOLERANCE)
    check.lines.append(f"ok   rate: I(A:B) and chi(B:E) from Piquasso's covariance matrices, {check.count} values within "
                       f"{RATE_TOLERANCE:g} of the closed forms, worst {check.worst:.3g}")
    return check


def samples(reading: Reading) -> Check:
    import numpy as np
    import piquasso as pq

    check = Check()
    x_a, p_a = (float(v) for v in lab.GRID["symbol"])
    doubled = 0
    for index in range(len(lab.GRID["states"])):
        for d_index, detection in enumerate(lab.DETECTIONS):
            link = lab.state(index, detection)
            slope, noise_var = lab.run.linear_model(link)
            k = lab.run.quadratures_per_symbol(detection)
            one = pq.GaussianSimulator(d=1, config=pq.Config(hbar=HBAR, seed_sequence=SEED + 10 * index + d_index))
            with pq.Program() as program:
                pq.Q(0) | pq.Vacuum()
                pq.Q(0) | _displacement(pq, x_a, p_a)
                pq.Q(0) | _channel(pq, link)
                pq.Q(0) | _receiver(pq, link)
                pq.Q(0) | (pq.HomodyneMeasurement() if k == 1 else pq.HeterodyneMeasurement())
            drawn = np.array(one.execute(program, shots=SHOTS).samples, dtype=float) * reading.mean_scale / math.sqrt(k)
            what = f"state {index}, {detection}, {SHOTS} shots"
            for column, sent, name in ((0, x_a, "x"), (1, p_a, "p"))[:k]:
                values = drawn[:, column]
                check.within(f"{what}, mean of {name}", float(values.mean()), slope * sent, math.sqrt(noise_var / SHOTS))
                se_var = noise_var * math.sqrt(2.0 / (SHOTS - 1))
                variance = float(values.var(ddof=1))
                if k == 1:
                    check.within(f"{what}, variance of {name}", variance, noise_var, se_var)
                else:
                    # Pinned 1: 8.1.0 draws with twice the covariance. Twice the lab's, and not the lab's.
                    check.within(f"{what}, variance of {name} (pinned 1: twice the lab's)", variance, 2.0 * noise_var,
                                 2.0 * se_var)
                    if abs(variance - noise_var) <= SE_LIMIT * se_var:
                        check.failures.append(f"FAIL {what}: the variance of {name} is the lab's: Piquasso no longer "
                                              f"doubles it; pinned difference 1 is gone, take the pin out")
                    else:
                        doubled += 1
    check.lines.append(f"pinned 1: the heterodyne samples' variance is twice the lab's in {doubled} of "
                       f"{2 * len(lab.GRID['states'])} quadratures, and their mean the lab's")
    return check


def symbols_through_the_lab(reading: Reading) -> Check:
    import numpy as np
    import piquasso as pq

    check = Check()
    run = lab.run
    link = lab.link(SYMBOLS_LINK, "homodyne")
    slope, noise_var = run.linear_model(link)
    rng = np.random.default_rng([SEED, 200])
    one = pq.GaussianSimulator(d=1, config=pq.Config(hbar=HBAR, seed_sequence=SEED + 201))
    channel, receiver = _channel(pq, link), _receiver(pq, link)
    got = []
    for _ in range(BLOCKS):
        x_a = rng.normal(0.0, math.sqrt(link["v_a"]), SYMBOLS)
        p_a = rng.normal(0.0, math.sqrt(link["v_a"]), SYMBOLS)
        pick = rng.integers(0, 2, SYMBOLS)
        y = np.empty(SYMBOLS)
        for i in range(SYMBOLS):
            with pq.Program() as program:
                pq.Q(0) | pq.Vacuum()
                pq.Q(0) | _displacement(pq, float(x_a[i]), float(p_a[i]))
                pq.Q(0) | channel
                pq.Q(0) | receiver
                pq.Q(0) | pq.HomodyneMeasurement(phi=0.0 if pick[i] == 0 else math.pi / 2.0)
            y[i] = one.execute(program, shots=1).samples[0][0]
        y *= reading.mean_scale
        kept = np.where(pick == 0, x_a, p_a)
        stats = {"pairs": SYMBOLS, "sxx": float(kept @ kept), "sxy": float(kept @ y), "syy": float(y @ y)}
        got.append(run.estimate(stats, link, 1e-10))
    root = math.sqrt(BLOCKS)
    sd_slope = math.sqrt(noise_var / (link["v_a"] * (SYMBOLS - 2)))
    sd_noise = noise_var * math.sqrt(2.0 * (SYMBOLS - 1)) / SYMBOLS
    sd_t = (1.0 / link["eta"]) * 2.0 * slope * sd_slope
    sd_xi = math.hypot(sd_noise / slope ** 2, 2.0 * link["xi"] * sd_slope / slope)

    def mean(key: str) -> float:
        return float(np.mean([e[key] for e in got]))

    what = f"link {SYMBOLS_LINK}, homodyne, {BLOCKS} blocks of {SYMBOLS} symbols, each a Piquasso run"
    check.within(f"{what}, the slope t", mean("slope"), slope, sd_slope / root)
    check.within(f"{what}, the noise variance", mean("noise_var"), noise_var, sd_noise / root)
    check.within(f"{what}, the transmittance T", mean("transmittance"), link["transmittance"], sd_t / root)
    check.within(f"{what}, the excess noise xi", mean("xi"), link["xi"], sd_xi / root)
    return check


PARTS = ("moments", "rate", "samples", "symbols")


def compare(page: dict | None = None, misread: str | None = None, parts: tuple = PARTS) -> dict:
    import piquasso as pq

    if misread not in (None, *MISREADINGS):
        raise ValueError(f"misread must be one of {MISREADINGS}")
    reading = Reading(1.0 if misread == "hbar-1" else HBAR)
    done = {}
    if "moments" in parts:
        done["moments"] = moments(page, reading)
    if "rate" in parts:
        done["rate"] = rate_from_the_state(reading)
    if "samples" in parts:
        done["samples"] = samples(reading)
    if "symbols" in parts:
        done["symbols"] = symbols_through_the_lab(reading)
    states = len(lab.GRID["states"])
    sources = "the reference and the page's port" if page else "the reference"
    summary = (
        f"Piquasso {pq.__version__} and /cv-qkd's model at {states} states, homodyne and heterodyne: the moments at the "
        f"fibre's output and after the receiver, the Wigner function and the linear model within "
        f"{MOMENT_TOLERANCE:g}, {sources}; I(A:B) and the Holevo bound from its covariance matrices within "
        f"{RATE_TOLERANCE:g} bit; {SHOTS} shots a state within {SE_LIMIT:g} standard errors, the heterodyne variance "
        f"twice the lab's as pinned; {BLOCKS} blocks of {SYMBOLS} homodyne symbols through the lab's estimators within "
        f"{SE_LIMIT:g} standard errors"
    )
    return {"parts": done, "lines": [line for c in done.values() for line in c.lines],
            "failures": [line for c in done.values() for line in c.failures], "summary": summary}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page-export", help="the JSON file cvqkdOssExport.test.ts wrote")
    ap.add_argument("--misread", choices=MISREADINGS, help="a control: read Piquasso's numbers as if hbar were 1")
    ap.add_argument("--parts", default=",".join(PARTS), help=f"which of {', '.join(PARTS)} to run; all by default")
    args = ap.parse_args()
    parts = tuple(args.parts.split(","))
    if not set(parts) <= set(PARTS):
        ap.error(f"--parts takes {', '.join(PARTS)}")
    result = compare(lab.page_export(args.page_export), args.misread, parts)
    for line in result["lines"] + result["failures"][:40]:
        print(line)
    if result["failures"]:
        print(f"{len(result['failures'])} disagreements with Piquasso that are not pinned")
        return 1
    print(result["summary"] if parts == PARTS else f"parts {', '.join(parts)} of the comparison with Piquasso agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
