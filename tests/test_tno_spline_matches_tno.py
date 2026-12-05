"""/physics's copy of TNO's key rate still matches TNO, where TNO is installed.

The page fetches a cubic spline of TNO-Quantum's tno-qkd-key-rate v2.0.5 asymptotic decoy-state BB84 rate
(services/webui-frontend/src/lib/sim/tno-spline/, made by tools/tno-spline/build_tno_spline.py) and states its
accuracy against TNO from a test set computed on one day in one image. tnoSpline.test.ts holds the page's evaluator to
SciPy's values from the same files; this holds the files to TNO itself, in the image that carries it:

  * the spline's knots are the grid the script defines (the not-a-knot interpolant's interior knots are the grid's
    interior nodes), so the script and the files describe the same thing;
  * at grid nodes the spline interpolates, so there it must give TNO's rate in this image;
  * at test points TNO in this image must give the rates the accuracy was measured against.

A failure means TNO, NumPy or SciPy underneath it moved TNO's rate (tests/test_tno_asymptotic_rates_are_pinned.py
then fails too), or the files were changed without remaking them: remake them with the script and re-measure, do not
loosen this. It runs in CI's step "Backend physics inside the image that has SimQN and SeQUeNCe"; outside the image it
skips.
"""
from __future__ import annotations

import hashlib
import importlib.util
import math
import sys
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip("tno.quantum.communication.qkd_key_rate")
pytest.importorskip("scipy.interpolate")

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "services" / "webui-frontend" / "src" / "lib" / "sim" / "tno-spline"
PINNED = {
    "header.json": "1ef1f08e5d0f4d16e5308bcef8104e3a7b6b6579a1d623fc634e08ff560fcc9a",
    "coef.f64": "cb0735e9a1ee4b3f2e99cef825ce017d32027cae37e174ae7e5c90d5bc29dc86",
    "test-5000.f64": "7075f0c0afc3389a0093bae921a3b8190d84f51c82e3ccc7aa301ceed9130712",
}


def _script():
    spec = importlib.util.spec_from_file_location("build_tno_spline", ROOT / "tools" / "tno-spline" / "build_tno_spline.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["build_tno_spline"] = mod
    spec.loader.exec_module(mod)
    return mod


B = _script()


def test_the_files_are_the_ones_pinned():
    for name, want in PINNED.items():
        assert hashlib.sha256((FILES / name).read_bytes()).hexdigest() == want, name


def test_the_knots_are_the_scripts_grid():
    import json

    knots = json.loads((FILES / "header.json").read_text())["knots"]
    for t, axis in zip(knots, (B.LOG_T, B.LOG_P, B.E_D, B.MU)):
        t = np.array(t)
        assert len(t) == len(axis) + 4
        assert (t[:4] == axis[0]).all() and (t[-4:] == axis[-1]).all()
        assert np.array_equal(t[4:-4], axis[2:-2])


def test_at_grid_nodes_the_spline_gives_tnos_rate_in_this_image():
    spl, _, _ = B.read_model(FILES)
    rng = np.random.default_rng(20261205)
    worst = 0.0
    for _ in range(120):
        i, j, k, m = (int(rng.integers(len(a))) for a in (B.LOG_T, B.LOG_P, B.E_D, B.MU))
        x = np.array([[10.0 * (math.log10(B.ETA_GRID) - B.LOG_T[i]), B.ETA_GRID, B.LOG_P[j] + 7.0, B.E_D[k], B.MU[m]]])
        tno = B.rate(x[0])
        assert math.isfinite(tno)
        q = float(B.gain(x)[0])
        got = float(spl(B.features(x)[:, :4])[0]) * q
        # Interpolation at a node is exact up to the linear solve's rounding, which is relative to the spline's size
        # around the node (q times G), not to a rate that happens to be near zero there.
        worst = max(worst, abs(got - tno) / (abs(tno) + 1e-9 * q))
    assert worst <= 1e-6, worst


def test_at_test_points_tno_in_this_image_gives_the_measured_rates():
    rows = np.fromfile(FILES / "test-5000.f64", dtype="<f8").reshape(-1, 8)
    assert rows.shape == (5000, 8)
    for r in rows[::50]:
        tno = B.rate(r[:5])
        measured = float(r[5])
        if measured <= B.NO_KEY:
            assert not math.isfinite(tno) or tno <= B.NO_KEY, (r[:5], tno)
        else:
            assert tno == pytest.approx(measured, rel=1e-6), r[:5]
