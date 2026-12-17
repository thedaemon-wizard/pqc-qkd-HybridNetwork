"""qosst-skr's asymptotic GG02 calculators against /cv-qkd's rate (CI job cvqkd-oss, checklist row 4.4l.13).

qosst-skr 0.10.0 is the secret-key-rate module of QOSST (Quantum Open Software for Secure Transmissions,
GPL-3.0-or-later, github.com/qosst). Its GaussianTrustedHomodyneAsymptotic and GaussianTrustedHeterodyneAsymptotic
are the closed forms of Fossier et al., J. Phys. B 42, 114014 (2009), Eqs. (1), (3), (7), (9) and (15) to (17),
which are those of tools/cvqkd_wdm.py's gg02_terms and of the page's gg02Terms (cvqkdWdm.ts): the same A, B, C, D,
chi_hom and chi_het. This compares them, and its untrusted homodyne calculator, at every point of grid.json.

What is compared, per point (v_a, T, xi, eta, v_el, beta) and detection, in bits per symbol:

  beta I(A:B)   qosst-skr's _iab, which multiplies by beta (the lab's i_ab does not);
  chi(B:E)      its _holevo_bound;
  K             its skr, which is 0 where the rate is negative (the lab returns the negative number).

The conventions are the lab's: variances in shot-noise units, V_A Alice's modulation variance, T the channel's
transmittance, xi its excess noise referred to its input, eta and v_el the receiver's (v_el per homodyne arm for
heterodyne detection). The rule for agreement is lab.py's: 1e-9 bit, and a point over it judged by 50-digit
arithmetic. Two more things were found on the first run and are pinned here:

  1. qosst-skr raises where a symplectic eigenvalue is exactly 1 or two are equal. Its g(x) has no branch for an
     argument a rounding error below 0, and it takes the smaller root as (X - sqrt(X^2 - 4Y)) / 2, so with xi = 0
     (lambda_2 = 1), with a perfect receiver (eta = 1 and v_el = 0), or at T = 1 with V = chi_het (C^2 = 4D) it
     ends in "math domain error" or in a complex number, at a share of those points that depends on the
     rounding. Every point at which it raises must be one of those (exact_unit).
  2. Its untrusted homodyne _holevo_bound gives g the SQUARES of the symplectic eigenvalues,
     0.5 (Delta +/- sqrt(Delta^2 - 4 det)) and V (V - T (V^2 - 1) / (1 + T (V - 1) + T xi)), where its two trusted
     calculators take the square roots. Which is the entropy is settled here without either closed form: NumPy's
     eigenvalues of i Omega gamma for the covariance matrix of A and B and for A's once B's x is measured give
     the lab's bound (holevo_untrusted_by_matrices). qosst-skr's value is reproduced to the tolerance by leaving
     the three square roots out (holevo_untrusted(..., roots=False)), and the lab's, with eta = 1 and v_el = 0,
     by taking them; I(A:B) agrees. The lab has no calculator of that name: with a perfect receiver every noise
     is the eavesdropper's (docs/keyrate.md section 10.1), which is what "untrusted" means there. Where the two
     rates differ qosst-skr's is the lower.

    python -I tools/cvqkd-oss/qosst_skr_agrees.py [--page-export FILE] [--misread xi-at-output|beta-left-out]

FILE is what cvqkdOssExport.test.ts wrote from the page's TypeScript; with it the port's values are held to
qosst-skr's, and to the reference's, at the same points. --misread reads qosst-skr with a convention it does not
have, as a control: the comparison must then fail. Exits 1 on any disagreement not pinned.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location("cvqkd_oss_lab", Path(__file__).resolve().parent / "lab.py")
lab = sys.modules.get("cvqkd_oss_lab") or importlib.util.module_from_spec(_spec)
if "cvqkd_oss_lab" not in sys.modules:
    sys.modules["cvqkd_oss_lab"] = lab
    _spec.loader.exec_module(lab)

MATRIX_TOLERANCE = 1e-8
MISREADINGS = ("xi-at-output", "beta-left-out")


def exact_unit(v_a: float, t: float, xi: float, eta: float, v_el: float, detection: str) -> str | None:
    """Why exact arithmetic has a symplectic eigenvalue of 1, or a double root, at this point; None if it has not."""
    if xi == 0.0:
        return "xi = 0"
    if eta == 1.0 and v_el == 0.0:
        return "a perfect receiver"
    if detection == "heterodyne" and t == 1.0 and math.isclose(
            v_a + 1.0, lab.wdm.detection_noise(detection, eta, v_el), rel_tol=1e-12):
        return "T = 1 and V = chi_het"
    return None


def holevo_untrusted(v_a: float, t: float, xi: float, roots: bool) -> float:
    """chi(B:E) with every noise the eavesdropper's, homodyne detection, from the covariance matrix of A and B.

    gamma_AB = [[V, c Z], [c Z, W]] with W = 1 + T (V - 1) + T xi and c^2 = T (V^2 - 1): the squares of its
    symplectic eigenvalues are the roots of x^2 - Delta x + det, Delta = V^2 + W^2 - 2 c^2, det = (V W - c^2)^2,
    and Alice's mode once Bob has measured x has the eigenvalue sqrt(V (V - c^2 / W)). With roots=False the
    squares themselves are given to g, which is what qosst-skr 0.10.0 computes.
    """
    v = v_a + 1.0
    w = 1.0 + t * (v - 1.0) + t * xi
    c2 = t * (v * v - 1.0)
    delta = v * v + w * w - 2.0 * c2
    det = (v * w - c2) ** 2
    big = (delta + math.sqrt(max(delta * delta - 4.0 * det, 0.0))) / 2.0
    squares = (big, det / big, v * (v - c2 / w))
    nus = [math.sqrt(s) for s in squares] if roots else list(squares)
    return lab.wdm.g(nus[0]) + lab.wdm.g(nus[1]) - lab.wdm.g(nus[2])


def holevo_untrusted_by_matrices(v_a: float, t: float, xi: float) -> float:
    """The same bound from the matrices themselves: S(AB) - S(A | x_B), the entropies from NumPy's eigenvalues."""
    import numpy as np

    v = v_a + 1.0
    w = 1.0 + t * (v - 1.0) + t * xi
    c = math.sqrt(t * (v * v - 1.0))
    z = np.diag([1.0, -1.0])
    gamma = np.block([[v * np.eye(2), c * z], [c * z, w * np.eye(2)]])
    omega = np.array([[0.0, 1.0], [-1.0, 0.0]])

    def entropy(m) -> float:
        nus = np.sort(np.abs(np.linalg.eigvals(1j * np.kron(np.eye(m.shape[0] // 2), omega) @ m)))[::2]
        return sum(lab.wdm.g(float(nu)) for nu in nus)

    sigma = gamma[:2, 2:]
    conditioned = gamma[:2, :2] - sigma @ np.diag([1.0 / w, 0.0]) @ sigma.T
    return entropy(gamma) - entropy(conditioned)


def _call(fn, *args, **kwargs):
    """A qosst-skr value, or the name of what it raised; a complex number counts as raised."""
    try:
        value = fn(*args, **kwargs)
    except (ValueError, TypeError, ZeroDivisionError) as exc:
        return type(exc).__name__
    return "complex" if isinstance(value, complex) else float(value)


def _worst(pairs) -> float:
    return max((abs(a - b) for a, b in pairs), default=0.0)


def compare(page: dict | None = None, misread: str | None = None) -> dict:
    """Every comparison of this file: the lines to print, and "failures", empty when all agrees or is as pinned."""
    import qosst_skr
    from qosst_skr import (
        GaussianTrustedHeterodyneAsymptotic,
        GaussianTrustedHomodyneAsymptotic,
        GaussianUntrustedHomodyneAsymptotic,
    )

    if misread not in (None, *MISREADINGS):
        raise ValueError(f"misread must be one of {MISREADINGS}")
    wdm = lab.wdm
    calculators = {"homodyne": GaussianTrustedHomodyneAsymptotic, "heterodyne": GaussianTrustedHeterodyneAsymptotic}
    points = lab.rate_points()
    sources = ["the reference"] + (["the page's port"] if page else [])
    agreements: list[lab.Agreement] = []
    failures: list[str] = []
    lines: list[str] = []
    raised = dict.fromkeys(calculators, 0)
    unit_points = dict.fromkeys(calculators, 0)

    for detection, calc in calculators.items():
        port = page["rates"][detection] if page else None
        if port is not None and not len(port["i_ab"]) == len(port["chi_be"]) == len(port["rate"]) == len(points):
            raise SystemExit("the page's export has another number of points than grid.json gives")
        against = {s: lab.Agreement(f"{detection}, receiver trusted, {s} against qosst-skr") for s in sources}
        parity = []
        for i, (v_a, t, xi, eta, v_el, beta) in enumerate(points):
            at = (v_a, t, xi, eta, v_el)
            ref = wdm.gg02_terms(v_a, t, xi, eta, v_el, beta, detection)
            ours = {"the reference": (beta * ref["i_ab"], ref["chi_be"], max(ref["rate"], 0.0))}
            if port is not None:
                ours["the page's port"] = (beta * port["i_ab"][i], port["chi_be"][i], max(port["rate"][i], 0.0))
                parity.append((port["i_ab"][i], ref["i_ab"]))
                parity.append((port["chi_be"][i], ref["chi_be"]))
                parity.append((port["rate"][i], ref["rate"]))
            xi_q = xi * t if misread == "xi-at-output" else xi
            theirs = (
                _call(calc._iab, v_a, t, xi_q, eta, v_el, 1.0 if misread == "beta-left-out" else beta),
                _call(calc._holevo_bound, v_a, t, xi_q, eta, v_el),
                _call(calc.skr, Va=v_a, T=t, xi=xi_q, eta=eta, Vel=v_el, beta=beta),
            )
            reason = exact_unit(*at, detection)
            unit_points[detection] += reason is not None
            if any(isinstance(x, str) for x in theirs):
                raised[detection] += 1
                if reason is None and misread is None:
                    failures.append(f"FAIL {detection}: qosst-skr raises {theirs} at {at}, where no eigenvalue is 1")
                continue
            for source, values in ours.items():
                against[source].add(values, theirs, at, detection)
        agreements.extend(against.values())
        if page:
            worst = _worst(parity)
            ok = worst <= lab.TOLERANCE
            line = (f"{'ok  ' if ok else 'FAIL'} {detection}, the page's port against the reference: "
                    f"{len(parity)} values, worst {worst:.3g}")
            lines.append(line)
            if not ok:
                failures.append(line)

    # The untrusted homodyne calculator: I(A:B) agrees; the Holevo bound is pinned difference 2.
    upoints = lab.untrusted_points()
    u = {"iab": [], "matrices": [], "closed": [], "theirs": []}
    u_raised = u_differs = u_above = u_below = 0
    u_worst = 0.0
    for v_a, t, xi, beta in upoints:
        ref = wdm.gg02_terms(v_a, t, xi, 1.0, 0.0, beta, "homodyne")
        at = (v_a, t, xi, beta)
        u["closed"].append((ref["chi_be"], holevo_untrusted(v_a, t, xi, roots=True)))
        u["matrices"].append((ref["chi_be"], holevo_untrusted_by_matrices(v_a, t, xi)))
        xi_q = xi * t if misread == "xi-at-output" else xi
        iab = _call(GaussianUntrustedHomodyneAsymptotic._iab, v_a, t, xi_q, 1.0 if misread == "beta-left-out" else beta)
        chi = _call(GaussianUntrustedHomodyneAsymptotic._holevo_bound, v_a, t, xi_q)
        skr = _call(GaussianUntrustedHomodyneAsymptotic.skr, Va=v_a, T=t, xi=xi_q, beta=beta)
        if isinstance(iab, str) or isinstance(chi, str) or isinstance(skr, str):
            u_raised += 1
            if xi != 0.0 and misread is None:
                failures.append(f"FAIL untrusted homodyne: qosst-skr raises {(iab, chi, skr)} at {at}, where xi > 0")
            continue
        u["iab"].append((beta * ref["i_ab"], iab))
        u["theirs"].append((chi, holevo_untrusted(v_a, t, xi_q, roots=False)))
        if abs(chi - ref["chi_be"]) > lab.TOLERANCE:
            u_differs += 1
            u_worst = max(u_worst, abs(chi - ref["chi_be"]))
        ours = max(ref["rate"], 0.0)
        u_above += skr > ours + lab.TOLERANCE
        u_below += skr < ours - lab.TOLERANCE
    for key, what, limit in (
        ("iab", "untrusted homodyne, beta I(A:B), the reference with a perfect receiver against qosst-skr", lab.TOLERANCE),
        ("closed", "untrusted homodyne, chi(B:E), the reference against the covariance matrix's closed form", lab.TOLERANCE),
        ("matrices", "untrusted homodyne, chi(B:E), the reference against NumPy's eigenvalues of the matrices", MATRIX_TOLERANCE),
        ("theirs", "untrusted homodyne, chi(B:E), qosst-skr against the closed form without its square roots", lab.TOLERANCE),
    ):
        worst = _worst(u[key])
        ok = worst <= limit
        line = f"{'ok  ' if ok else 'FAIL'} {what}: {len(u[key])} points within {limit:g}, worst {worst:.3g}"
        lines.append(line)
        if not ok:
            failures.append(line)
    if u_differs == 0 and misread is None:
        failures.append("FAIL untrusted homodyne: qosst-skr's Holevo bound no longer differs from the lab's: "
                        "pinned difference 2 is gone; read its _holevo_bound again and take the pin out")
    if u_above and misread is None:
        failures.append(f"FAIL untrusted homodyne: qosst-skr's rate is above the lab's at {u_above} points")

    # The golden file's rate cases, which the page's port is held to.
    golden = json.loads(wdm.GOLDEN.read_text(encoding="utf-8"))["rate_cases"]
    held = lab.Agreement("cvqkdWdmGolden.json's rate cases against qosst-skr")
    for case in golden:
        calc = calculators[case["detection"]]
        args = (case["v_a"], case["t"], case["xi"], case["eta"], case["v_el"])
        theirs = (_call(calc._iab, *args, case["beta"]), _call(calc._holevo_bound, *args),
                  _call(calc.skr, Va=args[0], T=args[1], xi=args[2], eta=args[3], Vel=args[4], beta=case["beta"]))
        if any(isinstance(x, str) for x in theirs):
            failures.append(f"FAIL the golden file: qosst-skr raises {theirs} at {case}")
            continue
        held.add((case["beta"] * case["i_ab"], case["chi_be"], max(case["rate"], 0.0)), theirs, args, case["detection"])
    agreements.append(held)

    lines = [a.line() for a in agreements] + lines
    for a in agreements:
        failures.extend(a.failures)
    for detection in calculators:
        lines.append(f"pinned 1: {detection}: qosst-skr raises at {raised[detection]} of the {unit_points[detection]} "
                     f"points where an eigenvalue is exactly 1 or a root is double, and at no other")
    lines.append(f"pinned 2: untrusted homodyne: qosst-skr's Holevo bound differs from the lab's at {u_differs} of "
                 f"{len(u['theirs'])} points (worst {u_worst:.3g} bit) and is the same formula without its square "
                 f"roots; its rate is below the lab's at {u_below} and above at {u_above}; it raises at {u_raised}, "
                 f"all with xi = 0")
    summary = (
        f"qosst-skr {qosst_skr.__version__} and /cv-qkd's rate at {len(points)} points for homodyne and for heterodyne "
        f"detection, receiver trusted: beta I(A:B), the Holevo bound and the rate within {lab.TOLERANCE:g} bit or as "
        f"50-digit arithmetic settles, wherever qosst-skr returns a number, {' and '.join(sources)}; untrusted "
        f"homodyne at {len(upoints)} points: I(A:B) within {lab.TOLERANCE:g} bit, the Holevo bound as pinned; "
        f"{len(golden)} golden rate cases within {lab.TOLERANCE:g} bit"
    )
    return {"lines": lines, "failures": failures, "summary": summary, "agreements": agreements, "raised": raised,
            "unit_points": unit_points, "points": len(points), "untrusted_points": len(upoints),
            "untrusted": {"raised": u_raised, "differs": u_differs, "worst": u_worst, "compared": len(u["theirs"]),
                          "above": u_above, "below": u_below},
            "golden_cases": len(golden)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page-export", help="the JSON file cvqkdOssExport.test.ts wrote")
    ap.add_argument("--misread", choices=MISREADINGS, help="a control: read qosst-skr with a convention it does not have")
    args = ap.parse_args()
    result = compare(lab.page_export(args.page_export), args.misread)
    for line in result["lines"]:
        print(line)
    shown = set(result["lines"])
    for line in result["failures"][:40]:
        if line not in shown:
            print(line)
    if result["failures"]:
        print(f"{len(result['failures'])} disagreements with qosst-skr that are not pinned")
        return 1
    print(result["summary"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
