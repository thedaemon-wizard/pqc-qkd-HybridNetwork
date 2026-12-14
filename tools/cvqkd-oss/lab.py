"""What the checkers of this directory share: the lab's two references, the points they compare at, and the rule
by which a difference in the last digits is judged.

tools/cvqkd_wdm.py (the GG02 rate of /cv-qkd) and tools/cvqkd_run.py (the run's linear model and estimators) are
loaded by path, so a checker started with `python -I` finds them. grid.json holds the points, written before any
comparison was run; services/webui-frontend/src/lib/sim/cvqkdOssExport.test.ts reads the same file and loops in the
same order, so a list here and a list in what it writes are index for index.

The rule (Agreement). An outside package's I(A:B), Holevo bound and rate are held to the lab's to TOLERANCE,
1e-9 bit, written down before the first comparison (2026-12-13). The first run found points over it, and the rule
below, with its three limits, was made then, from what was measured; the tolerance was not changed. The packages
and the lab evaluate the same closed form in double precision in different algebraic forms, and near a pure state,
where a symplectic eigenvalue nears 1 and the entropy's slope has no bound, the form decides the last digits. So
a point over the tolerance is not waved through: holevo_exact evaluates the lab's closed form there in 50-digit
decimal arithmetic, and the point is

  - "their rounding" if the lab is within EXACT_TOLERANCE of the 50-digit value, and then the package is still
    held to ROUNDING_LIMIT, far below what any difference of convention would give;
  - "our rounding at the pure state" if T = 1 and xi = 0, where chi(B:E) is 0 exactly (lambda_1 = lambda_2 = 1 and
    C^2 = 4D in Fossier et al.'s Eqs. (9) and (15) to (17)): the lab takes the square root of what rounding leaves
    of C^2 - 4D and is up to 1.6e-7 bit below 0 for heterodyne detection; it is held to PURE_STATE_LIMIT of the
    50-digit value, and the package to TOLERANCE of it;
  - a disagreement otherwise.

Standard library only: each checker imports the outside package it is about, and nothing here does.
"""

from __future__ import annotations

import decimal
import importlib.util
import itertools
import json
import sys
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


wdm = load("cvqkd_wdm", ROOT / "tools" / "cvqkd_wdm.py")
run = load("cvqkd_run", ROOT / "tools" / "cvqkd_run.py")

GRID = json.loads((HERE / "grid.json").read_text(encoding="utf-8"))
DETECTIONS = wdm.DETECTIONS
RATE_KEYS = ("v_a", "length_km", "xi", "eta", "v_el", "beta")
assert tuple(GRID["rates"]) == RATE_KEYS, "grid.json's rates are looped in the order of their keys"


def rate_points() -> list[tuple[float, float, float, float, float, float]]:
    """(v_a, t, xi, eta, v_el, beta) at every point of the grid, v_a outermost and beta innermost."""
    g = GRID["rates"]
    return [(float(v_a), wdm.fibre_transmittance(GRID["alpha_db_per_km"], float(km)), float(xi), float(eta),
             float(v_el), float(beta))
            for v_a, km, xi, eta, v_el, beta in itertools.product(*(g[k] for k in RATE_KEYS))]


def untrusted_points() -> list[tuple[float, float, float, float]]:
    """(v_a, t, xi, beta): the grid without the receiver's two values."""
    g = GRID["rates"]
    return [(float(v_a), wdm.fibre_transmittance(GRID["alpha_db_per_km"], float(km)), float(xi), float(beta))
            for v_a, km, xi, beta in itertools.product(g["v_a"], g["length_km"], g["xi"], g["beta"])]


def link(name: str, detection: str) -> dict:
    """One of grid.json's four links as tools/cvqkd_run.py takes a link."""
    return {"detection": detection, **{k: float(v) for k, v in GRID["links"][name].items()}}


def state(index: int, detection: str) -> dict:
    """One of grid.json's six parameter sets (those of tests/test_cvqkd_wdm.py's matrix test) as a link."""
    return {"detection": detection, "beta": 1.0, **{k: float(v) for k, v in GRID["states"][index].items()}}


_EXACT = decimal.Context(prec=50)
_LN2 = _EXACT.ln(Decimal(2))


def _g_exact(nu_squared: Decimal) -> Decimal:
    """The entropy, in bits, of a mode whose symplectic eigenvalue has this square; 0 at or below 1."""
    nu = _EXACT.sqrt(nu_squared)
    if nu <= 1:
        return Decimal(0)
    hi = _EXACT.divide(_EXACT.add(nu, Decimal(1)), Decimal(2))
    lo = _EXACT.divide(_EXACT.subtract(nu, Decimal(1)), Decimal(2))
    bits = _EXACT.subtract(_EXACT.multiply(hi, _EXACT.ln(hi)), _EXACT.multiply(lo, _EXACT.ln(lo)))
    return _EXACT.divide(bits, _LN2)


def holevo_exact(v_a: float, t: float, xi: float, eta: float, v_el: float, detection: str) -> float:
    """chi(B:E) of docs/keyrate.md section 10.1 (Fossier et al. 2009, Eqs. (7), (9), (15) to (17)) at these doubles,
    in 50-digit arithmetic, rounded to a double at the end."""
    with decimal.localcontext(_EXACT):
        v_a, t, xi, eta, v_el = (Decimal(x) for x in (v_a, t, xi, eta, v_el))
        v = v_a + 1
        chi_line = 1 / t - 1 + xi
        chi_det = ((1 - eta) + v_el) / eta if detection == "homodyne" else (1 + (1 - eta) + 2 * v_el) / eta
        chi_tot = chi_line + chi_det / t
        a = v * v * (1 - 2 * t) + 2 * t + t * t * (v + chi_line) ** 2
        b = t * t * (v * chi_line + 1) ** 2

        def pair(x: Decimal, y: Decimal) -> tuple[Decimal, Decimal]:
            big = (x + max(x * x - 4 * y, Decimal(0)).sqrt()) / 2
            return big, y / big

        l1, l2 = pair(a, b)
        sb = b.sqrt()
        den = t * (v + chi_tot)
        if detection == "homodyne":
            c = (v * sb + t * (v + chi_line) + a * chi_det) / den
            d = sb * (v + sb * chi_det) / den
        else:
            c = (a * chi_det * chi_det + b + 1 + 2 * chi_det * (v * sb + t * (v + chi_line)) + 2 * t * (v * v - 1)) / (den * den)
            d = ((v + sb * chi_det) / den) ** 2
        l3, l4 = pair(c, d)
        return float(_g_exact(l1) + _g_exact(l2) - _g_exact(l3) - _g_exact(l4))


TOLERANCE = 1e-9
EXACT_TOLERANCE = 1e-10
ROUNDING_LIMIT = 1e-8
PURE_STATE_LIMIT = 2e-7


class Agreement:
    """One source's (beta I(A:B), chi(B:E), K), or its first two, against a package's, point after point."""

    def __init__(self, what: str):
        self.what = what
        self.points = self.their_rounding = self.our_rounding = 0
        self.worst = self.worst_rounding = self.worst_pure = 0.0
        self.failures: list[str] = []

    def add(self, ours: tuple, theirs: tuple, exact_at: tuple, detection: str) -> None:
        """exact_at is (v_a, t, xi, eta, v_el), the point at which the lab's Holevo bound is the one compared."""
        self.points += 1
        diffs = [abs(a - b) for a, b in zip(ours, theirs)]
        worst = max(diffs)
        if worst <= TOLERANCE:
            self.worst = max(self.worst, worst)
            return
        if diffs[0] > TOLERANCE:
            self.failures.append(f"FAIL {self.what}: beta I(A:B) {ours[0]!r} against {theirs[0]!r} at {exact_at}")
            return
        exact = holevo_exact(*exact_at, detection)
        ours_off, theirs_off = abs(ours[1] - exact), abs(theirs[1] - exact)
        _v_a, t, xi, _eta, _v_el = exact_at
        if ours_off <= EXACT_TOLERANCE and worst <= ROUNDING_LIMIT:
            self.their_rounding += 1
            self.worst_rounding = max(self.worst_rounding, worst)
        elif t == 1.0 and xi == 0.0 and ours_off <= PURE_STATE_LIMIT and theirs_off <= TOLERANCE:
            self.our_rounding += 1
            self.worst_pure = max(self.worst_pure, ours_off)
        else:
            self.failures.append(f"FAIL {self.what}: chi(B:E) {ours[1]!r} against {theirs[1]!r} at {exact_at}; "
                                 f"in 50-digit arithmetic {exact!r}")

    def line(self) -> str:
        if self.failures:
            return f"FAIL {self.what}: {len(self.failures)} of {self.points} points disagree"
        pinned = ""
        if self.their_rounding:
            pinned += (f"; {self.their_rounding} more by its rounding, to {self.worst_rounding:.3g} "
                       f"(the lab is the 50-digit value there)")
        if self.our_rounding:
            pinned += f"; {self.our_rounding} more at the pure state, where the lab is {self.worst_pure:.3g} from 0"
        return (f"ok   {self.what}: {self.points - self.their_rounding - self.our_rounding} points within "
                f"{TOLERANCE:g}, worst {self.worst:.3g}{pinned}")


def page_export(path: str | None) -> dict | None:
    """What cvqkdOssExport.test.ts wrote from the page's TypeScript, or None when no file was given."""
    if path is None:
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data["grid"] != GRID:
        raise SystemExit("the page's export was written from another grid.json than this one")
    return data
