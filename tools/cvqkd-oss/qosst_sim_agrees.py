"""qosst-sim's Gaussian channel, detectors and asymptotic calculator against /cv-qkd's run (CI job cvqkd-oss, row 4.4l.14).

qosst-sim 0.10.0 is the simulation module of QOSST (GPL-3.0, github.com/qosst). Three comparisons, all for heterodyne
detection, the only detection it has (its two detectors are IdealHeterodyneDetector and NoisyHeterodyneDetector,
and its channel's slope is sqrt(T eta / 2)):

  (a) Its draws through the lab's estimators. GaussianChannel(T, xi).sample_output(alpha, detector) returns
      sqrt(T eta / 2) alpha + n, the real and imaginary parts of n normal with standard deviation
      0.5 sqrt(1 + v_el + eta T xi / 2). Its symbols are coherent amplitudes with E|alpha|^2 = V_A / 2, so twice a
      real or imaginary part is a quadrature in shot-noise units, and twice its output is the lab's
      y = t x + z with t = sqrt(eta T / 2) and z of variance 1 + v_el + t^2 xi (docs/keyrate.md section 10.6).
      Blocks of its draws go through tools/cvqkd_run.py's estimate; the estimators must be within SE_LIMIT
      standard errors of the link's values, the standard errors from their closed-form variances, and spread
      as those variances say (the thresholds of tests/test_cvqkd_run.py). Alice's amplitudes are drawn here
      with NumPy: qosst-sim's own modulations are discrete constellations.

  (b) The lab's symbols through its estimator. FiniteSizeSimulator.snr() reads the instance's alice_string and
      bob_string; the constructor draws its own, so the instance is made without it. On symbols drawn from
      the lab's linear model, snr() must be the lab's t_hat^2 (S_xx / m) / sigma_hat^2 to a relative
      IDENTITY_TOLERANCE on every block, and its mean over the blocks within SE_LIMIT standard errors of
      t^2 V_A / sigma^2.

  (c) Its asymptotic GG02 rate. GaussianModulationAsymptoticCalculator(GaussianModulation(V_A),
      GaussianChannel(T, xi), detector, beta) holds the covariance matrix V = V_A + 1, W = 1 + T V_A + T xi,
      Z = sqrt(T (V^2 - 1)); log2(1 + snr()) is I(A:B) and detector.holevo_bound(V, W, Z) the Holevo bound, in an
      algebraic form (its r1 and r2) that is not Fossier et al.'s C and D. At every point of grid.json, against
      tools/cvqkd_wdm.py's heterodyne terms, to TOLERANCE.

Everything above was written down before the first comparison (2026-12-13), with what reading qosst-sim's source
had already shown, which is pinned:

  1. NoisyHeterodyneDetector.sympl computes nu = 1 + 2 v_el / (1 - eta), the variance of the receiver's EPR
     pair, and on the next line sets nu = 1. So its Holevo bound for a receiver with electronic noise is the
     bound for the same eta and NO electronic noise: at v_el > 0 it is held to the lab's bound at v_el = 0, to
     TOLERANCE, and must differ from the lab's at that v_el (it is larger: trusted noise at the receiver lowers
     what Eve learns of Bob's data, Fossier et al. section II). I(A:B), which uses the detector's vel, agrees.
  2. With eta = 1 that first line divides by zero: NoisyHeterodyneDetector(1, v_el) raises ZeroDivisionError, and
     the perfect receiver is compared through IdealHeterodyneDetector, whose bound has no v_el.
  3. Like qosst-skr, it raises where a symplectic eigenvalue is exactly 1 (xi = 0 or, for the bound's eta alone,
     a perfect receiver) or C^2 = 4D at T = 1: only there, and the pure state's chi(B:E), 0, is held as in
     qosst_skr_agrees.py.

And one that the first run showed: it forms Delta = V^2 + W^2 - 2 Z^2 and the smaller eigenvalue by subtraction,
and at T = 1, V_A = 40 and xi = 0.001 (26 points with the grid's eta and v_el) its bound is 3.7e-9 bit from the
lab's, which is the 50-digit value there: lab.py's rule counts those as its rounding and holds them to 1e-8.

It draws from NumPy's global generator, which is seeded here, each link with a seed of its own: on the first run
one seed for all four links gave each the same standardised deviations, which made four comparisons one.

    python -I tools/cvqkd-oss/qosst_sim_agrees.py [--page-export FILE] [--misread homodyne-slope] [--parts draws,snr,asymptotic]

--misread reads its heterodyne draws with the homodyne slope sqrt(eta T), as a control: (a) must then fail.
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
BLOCKS = 400
SYMBOLS = 50_000
SE_LIMIT = 4.0
IDENTITY_TOLERANCE = 1e-9
LINKS = ("A", "B", "C", "D")
MISREADINGS = ("homodyne-slope",)


def _within(name: str, got: float, want: float, se: float, out: list[str], failures: list[str]) -> float:
    z = (got - want) / se
    line = f"{name}: {got:.6g} against {want:.6g}, {z:+.2f} standard errors"
    (out if abs(z) <= SE_LIMIT else failures).append(("ok   " if abs(z) <= SE_LIMIT else "FAIL ") + line)
    return z


def draws_through_the_lab(misread: str | None = None) -> dict:
    """(a): qosst-sim's channel and detector draw, the lab's estimators read."""
    import numpy as np
    from qosst_sim.channel import GaussianChannel
    from qosst_sim.detector import NoisyHeterodyneDetector

    run = lab.run
    lines: list[str] = []
    failures: list[str] = []
    worst = 0.0
    for index, name in enumerate(LINKS):
        link = lab.link(name, "heterodyne")
        read_as = dict(link, detection="homodyne") if misread == "homodyne-slope" else link
        slope, noise_var = run.linear_model(read_as)
        k = run.quadratures_per_symbol(read_as["detection"])
        channel = GaussianChannel(link["transmittance"], link["xi"])
        detector = NoisyHeterodyneDetector(link["eta"], link["v_el"])
        rng = np.random.default_rng([SEED, index])   # Alice's amplitudes
        np.random.seed(SEED + index)                 # qosst-sim's channel draws from the global generator
        got = []
        for _ in range(BLOCKS):
            alpha = (rng.normal(0.0, math.sqrt(link["v_a"]) / 2.0, SYMBOLS)
                     + 1j * rng.normal(0.0, math.sqrt(link["v_a"]) / 2.0, SYMBOLS))
            y = 2.0 * channel.sample_output(alpha, detector)
            x = 2.0 * alpha
            stats = {"pairs": 2 * SYMBOLS,
                     "sxx": float(x.real @ x.real + x.imag @ x.imag),
                     "sxy": float(x.real @ y.real + x.imag @ y.imag),
                     "syy": float(y.real @ y.real + y.imag @ y.imag)}
            got.append(run.estimate(stats, read_as, 1e-10))
        pairs = 2 * SYMBOLS
        root = math.sqrt(BLOCKS)
        sd_slope = math.sqrt(noise_var / (link["v_a"] * (pairs - 2)))
        sd_noise = noise_var * math.sqrt(2.0 * (pairs - 1)) / pairs
        sd_t = (k / link["eta"]) * 2.0 * slope * sd_slope
        sd_xi = math.hypot(sd_noise / slope ** 2, 2.0 * link["xi"] * sd_slope / slope)

        def mean(key: str, got=got) -> float:
            return float(np.mean([e[key] for e in got]))

        zs = [
            _within(f"link {name}, the slope t", mean("slope"), slope, sd_slope / root, lines, failures),
            _within(f"link {name}, the noise variance", mean("noise_var"), noise_var, sd_noise / root, lines, failures),
            _within(f"link {name}, the transmittance T", mean("transmittance"), link["transmittance"], sd_t / root,
                    lines, failures),
            _within(f"link {name}, the excess noise xi", mean("xi"), link["xi"], sd_xi / root, lines, failures),
        ]
        worst = max(worst, *(abs(z) for z in zs))
        for key, truth, sd in (("slope", slope, sd_slope), ("noise_var", noise_var, sd_noise)):
            spread = float(np.mean([(e[key] - truth) ** 2 for e in got])) / sd ** 2
            ok = abs(spread - 1.0) <= SE_LIMIT * math.sqrt(2.0 / BLOCKS) * 1.05
            (lines if ok else failures).append(
                f"{'ok   ' if ok else 'FAIL '}link {name}, the spread of {key} over its closed-form variance: {spread:.3f}")
    return {"lines": lines, "failures": failures, "worst_z": worst}


def lab_symbols_through_snr() -> dict:
    """(b): symbols of the lab's linear model, qosst-sim's snr() reads."""
    import numpy as np
    from qosst_sim.simulator.finite_size_simulator import FiniteSizeSimulator

    run = lab.run
    lines: list[str] = []
    failures: list[str] = []
    worst_identity = worst_z = 0.0
    for index, name in enumerate(LINKS):
        link = lab.link(name, "heterodyne")
        slope, noise_var = run.linear_model(link)
        rng = np.random.default_rng([SEED, 100 + index])
        simulator = FiniteSizeSimulator.__new__(FiniteSizeSimulator)   # its constructor draws its own symbols
        got = []
        for _ in range(BLOCKS):
            x = rng.normal(0.0, math.sqrt(link["v_a"]), SYMBOLS) + 1j * rng.normal(0.0, math.sqrt(link["v_a"]), SYMBOLS)
            z = rng.normal(0.0, math.sqrt(noise_var), SYMBOLS) + 1j * rng.normal(0.0, math.sqrt(noise_var), SYMBOLS)
            y = slope * x + z
            simulator.alice_string, simulator.bob_string = x, y
            theirs = float(simulator.snr())
            stats = {"pairs": 2 * SYMBOLS,
                     "sxx": float(x.real @ x.real + x.imag @ x.imag),
                     "sxy": float(x.real @ y.real + x.imag @ y.imag),
                     "syy": float(y.real @ y.real + y.imag @ y.imag)}
            e = run.estimate(stats, link, 1e-10)
            ours = e["slope"] ** 2 * e["v_a"] / e["noise_var"]
            worst_identity = max(worst_identity, abs(theirs / ours - 1.0))
            got.append(theirs)
        ok = worst_identity <= IDENTITY_TOLERANCE
        (lines if ok else failures).append(
            f"{'ok   ' if ok else 'FAIL '}link {name}, snr() against the lab's estimates on the same symbols, "
            f"{BLOCKS} blocks: worst relative difference {worst_identity:.3g}")
        truth = slope ** 2 * link["v_a"] / noise_var
        se = float(np.std(got, ddof=1)) / math.sqrt(BLOCKS)
        worst_z = max(worst_z, abs(_within(f"link {name}, the mean of snr()", float(np.mean(got)), truth, se,
                                           lines, failures)))
    return {"lines": lines, "failures": failures, "worst_identity": worst_identity, "worst_z": worst_z}


def _call(fn, *args):
    try:
        value = fn(*args)
    except (ValueError, TypeError, ZeroDivisionError) as exc:
        return type(exc).__name__
    return "complex" if isinstance(value, complex) else float(value)


def asymptotic_calculator(page: dict | None = None) -> dict:
    """(c): qosst-sim's asymptotic GG02 rate for heterodyne detection, at every point of the grid."""
    from qosst_sim.channel import GaussianChannel
    from qosst_sim.detector import IdealHeterodyneDetector, NoisyHeterodyneDetector
    from qosst_sim.modulation.modulation import GaussianModulation
    from qosst_sim.simulator.gaussian_modulation_asymptotic_calculator import (
        GaussianModulationAsymptoticCalculator,
    )

    wdm = lab.wdm
    failures: list[str] = []
    port = page["rates"]["heterodyne"] if page else None
    sources = ["the reference"] + (["the page's port"] if page else [])
    quiet = {s: lab.Agreement(f"its I(A:B) and its Holevo bound with no electronic noise, {s}") for s in sources}
    noisy = {s: lab.Agreement(f"pinned 1: with v_el > 0, its I(A:B), and its Holevo bound against the lab's at "
                              f"v_el = 0, {s}") for s in sources}
    index = {p[:5]: i for i, p in reversed(list(enumerate(lab.rate_points())))}   # beta scales neither term
    raised = divides = differs = away = 0
    smallest_gap = math.inf
    for (v_a, t, xi, eta, v_el), i in index.items():
        at = (v_a, t, xi, eta, v_el)
        ref = wdm.gg02_terms(v_a, t, xi, eta, v_el, 1.0, "heterodyne")
        # What its bound is held to: the lab's with the same eta and no electronic noise (pinned 1 where v_el > 0).
        at_quiet = (v_a, t, xi, eta, 0.0)
        ref_quiet = ref if v_el == 0.0 else wdm.gg02_terms(*at_quiet, 1.0, "heterodyne")
        ours = {"the reference": (ref["i_ab"], ref_quiet["chi_be"])}
        if port is not None:
            ours["the page's port"] = (port["i_ab"][i], port["chi_be"][index[at_quiet]])
        calc = GaussianModulationAsymptoticCalculator(GaussianModulation(v_a), GaussianChannel(t, xi),
                                                      NoisyHeterodyneDetector(eta, v_el), 1.0)
        snr = _call(calc.snr)
        if isinstance(snr, str):
            failures.append(f"FAIL I(A:B): qosst-sim raises {snr} at {at}")
            continue
        i_ab = math.log2(1.0 + snr)
        covariance = calc.covariance()
        if eta == 1.0 and v_el > 0.0:
            # Pinned 2: the noisy detector's bound cannot be computed with eta = 1; only I(A:B) is compared.
            if not isinstance(_call(calc.detector.holevo_bound, *covariance), str):
                failures.append(f"FAIL NoisyHeterodyneDetector(1, {v_el}) now returns a Holevo bound at {at}: "
                                f"pinned difference 2 is gone")
            divides += 1
            for s, values in ours.items():
                noisy[s].add(values[:1], (i_ab,), at_quiet, "heterodyne")
            continue
        detector = IdealHeterodyneDetector() if eta == 1.0 else calc.detector
        chi = _call(detector.holevo_bound, *covariance)
        if isinstance(chi, str):
            raised += 1
            unit = xi == 0.0 or eta == 1.0 or (t == 1.0 and math.isclose(
                v_a + 1.0, wdm.detection_noise("heterodyne", eta, 0.0), rel_tol=1e-12))
            if not unit:
                failures.append(f"FAIL the Holevo bound: qosst-sim raises {chi} at {at}, where no eigenvalue is 1")
            continue
        for s, values in ours.items():
            (quiet if v_el == 0.0 else noisy)[s].add(values, (i_ab, chi), at_quiet, "heterodyne")
        if v_el > 0.0 and not (t == 1.0 and xi == 0.0):
            gap = chi - ref["chi_be"]
            smallest_gap = min(smallest_gap, gap)
            away += 1
            differs += gap > lab.TOLERANCE
    if differs == 0:
        failures.append("FAIL qosst-sim's bound no longer differs from the lab's where v_el > 0: pinned difference 1 is "
                        "gone; read NoisyHeterodyneDetector.sympl again and take the pin out")
    agreements = [*quiet.values(), *noisy.values()]
    lines = [a.line() for a in agreements]
    for a in agreements:
        failures.extend(a.failures)
    lines.append(f"pinned 1: away from the pure state that bound is above the lab's at the same v_el at {differs} of "
                 f"{away} points (smallest gap {smallest_gap:.3g} bit)")
    lines.append(f"pinned 2: NoisyHeterodyneDetector with eta = 1 and v_el > 0 gives no bound: {divides} points, "
                 f"I(A:B) compared there")
    lines.append(f"pinned 3: its bound raises at {raised} more points, each with an eigenvalue exactly 1 or a double root")
    return {"lines": lines, "failures": failures, "agreements": agreements, "points": len(index), "raised": raised,
            "divides": divides, "differs": differs, "away": away, "smallest_gap": smallest_gap}


PARTS = ("draws", "snr", "asymptotic")


def compare(page: dict | None = None, misread: str | None = None, parts: tuple = PARTS) -> dict:
    import qosst_sim

    if misread not in (None, *MISREADINGS):
        raise ValueError(f"misread must be one of {MISREADINGS}")
    done = {}
    if "draws" in parts:
        done["draws"] = draws_through_the_lab(misread)
    if "snr" in parts:
        done["snr"] = lab_symbols_through_snr()
    if "asymptotic" in parts:
        done["asymptotic"] = asymptotic_calculator(page)
    sources = "the reference and the page's port" if page else "the reference"
    points = len({p[:5] for p in lab.rate_points()})
    summary = (
        f"qosst-sim {qosst_sim.__version__} and /cv-qkd's run, heterodyne detection: {len(LINKS)} links, {BLOCKS} blocks "
        f"of {SYMBOLS} symbols each drawn by its channel and detector, the lab's four estimators within "
        f"{SE_LIMIT:g} standard errors and spread as their closed forms; its snr() the lab's on the same symbols to "
        f"{IDENTITY_TOLERANCE:g}; its asymptotic rate's two terms at {points} points within {lab.TOLERANCE:g} bit or as "
        f"50-digit arithmetic settles, {sources}, the electronic noise in its Holevo bound as pinned"
    )
    return {"parts": done, "lines": [line for d in done.values() for line in d["lines"]],
            "failures": [line for d in done.values() for line in d["failures"]], "summary": summary}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page-export", help="the JSON file cvqkdOssExport.test.ts wrote")
    ap.add_argument("--misread", choices=MISREADINGS,
                    help="a control: read qosst-sim's heterodyne draws with the homodyne slope")
    ap.add_argument("--parts", default=",".join(PARTS), help=f"which of {', '.join(PARTS)} to run; all by default")
    args = ap.parse_args()
    parts = tuple(args.parts.split(","))
    if not set(parts) <= set(PARTS):
        ap.error(f"--parts takes {', '.join(PARTS)}")
    result = compare(lab.page_export(args.page_export), args.misread, parts)
    for line in result["lines"] + result["failures"][:40]:
        print(line)
    if result["failures"]:
        print(f"{len(result['failures'])} disagreements with qosst-sim that are not pinned")
        return 1
    print(result["summary"] if parts == PARTS else f"parts {', '.join(parts)} of the comparison with qosst-sim agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
