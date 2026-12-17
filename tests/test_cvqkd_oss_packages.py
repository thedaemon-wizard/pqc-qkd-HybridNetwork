"""qosst-skr, qosst-sim and Piquasso against /cv-qkd, where the packages are.

The three checkers of tools/cvqkd-oss/ are run here as the CI job cvqkd-oss runs them: with the interpreter that
has the package, in isolated mode. Which interpreter:

    CVQKD_OSS_QOSST_PYTHON      a Python with qosst-skr and qosst-sim (tools/cvqkd-oss/qosst-requirements.txt)
    CVQKD_OSS_PIQUASSO_PYTHON   a Python with Piquasso (tools/cvqkd-oss/piquasso-requirements.txt)

or, without them, this interpreter if it can import the package. Neither is installed with the repository's own
requirements (QOSST is GPL and CI only, and Piquasso wants another NumPy than qosst-core takes), so on a
developer's machine these tests skip. In the job CVQKD_OSS_REQUIRED is set and a missing package fails: a check
that skips everywhere it runs is no check (tests/test_no_guard_is_inert_in_ci.py). CVQKD_OSS_EXPORT, where set,
names what cvqkdOssExport.test.ts wrote, and the page's port is then held to the packages too.

The long statistical parts (400 blocks through qosst-sim, 20,000 shots a state and 80,000 single-shot runs of
Piquasso) are run once by the job's own steps, which pin each checker's last line; here each checker's closed-form
parts are run, what it pins is held to stay pinned, and each control must fail: a convention misread, or one value
of the page's changed.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "cvqkd-oss"
REQUIRED = bool(os.environ.get("CVQKD_OSS_REQUIRED"))
EXPORT = os.environ.get("CVQKD_OSS_EXPORT")


def _python(variable: str, module: str) -> str:
    """The interpreter that has the package, or a skip; a failure where the job says it must be there."""
    named = os.environ.get(variable)
    candidates = [named] if named else [sys.executable]
    for python in candidates:
        probe = subprocess.run([python, "-I", "-c", f"import {module}"], capture_output=True, text=True)
        if probe.returncode == 0:
            return python
    reason = f"no interpreter with {module}: set {variable} (tools/cvqkd-oss/README.md)"
    if REQUIRED:
        pytest.fail(reason + "; CVQKD_OSS_REQUIRED is set")
    pytest.skip(reason)


@pytest.fixture(scope="module")
def qosst() -> str:
    python = _python("CVQKD_OSS_QOSST_PYTHON", "qosst_skr")
    return _python("CVQKD_OSS_QOSST_PYTHON", "qosst_sim") and python


@pytest.fixture(scope="module")
def piquasso() -> str:
    return _python("CVQKD_OSS_PIQUASSO_PYTHON", "piquasso")


def _run(python: str, script: str, *args: str) -> subprocess.CompletedProcess:
    export = ["--page-export", EXPORT] if EXPORT and "--page-export" not in args else []
    return subprocess.run([python, "-I", str(TOOLS / script), *export, *args], capture_output=True, text=True,
                          cwd=ROOT, timeout=900)


def _fails(done: subprocess.CompletedProcess) -> list[str]:
    return [line for line in done.stdout.splitlines() if line.startswith("FAIL ")]


# ---- qosst-skr -----------------------------------------------------------------------------------------------------

def test_qosst_skr_gives_the_labs_rate_at_every_point_or_differs_as_pinned(qosst):
    done = _run(qosst, "qosst_skr_agrees.py")
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
    out = done.stdout
    last = out.strip().splitlines()[-1]
    assert last.startswith("qosst-skr 0.10.0 and /cv-qkd's rate at 45360 points for homodyne and for heterodyne detection")
    assert "within 1e-09 bit or as 50-digit arithmetic settles" in last and "12 golden rate cases within 1e-09 bit" in last
    assert ("the reference and the page's port" in last) == bool(EXPORT)
    assert not _fails(done)
    # What is pinned stays pinned: it raises only where an eigenvalue is 1, and its untrusted bound has no square roots.
    assert out.count("points where an eigenvalue is exactly 1 or a root is double, and at no other") == 2
    assert "is the same formula without its square roots; its rate is below the lab's at" in out
    assert "and above at 0;" in out
    assert "the reference against NumPy's eigenvalues of the matrices: 1512 points within 1e-08" in out


@pytest.mark.parametrize("misreading", ["xi-at-output", "beta-left-out"])
def test_qosst_skr_read_with_another_convention_does_not_agree(qosst, misreading):
    """The excess noise taken at the channel's output, as some tables give it; and beta left out of I(A:B)."""
    done = _run(qosst, "qosst_skr_agrees.py", "--misread", misreading)
    assert done.returncode == 1
    assert len(_fails(done)) > 10
    assert "disagreements with qosst-skr that are not pinned" in done.stdout


def _export() -> str:
    if EXPORT:
        return EXPORT
    reason = "CVQKD_OSS_EXPORT is not set: the page's values were not written out"
    if REQUIRED:
        pytest.fail(reason + "; CVQKD_OSS_REQUIRED is set")
    pytest.skip(reason)


def test_one_changed_value_of_the_pages_is_found_by_qosst_skr(qosst, tmp_path):
    export = _export()
    changed = tmp_path / "changed.json"
    subprocess.run([sys.executable, "-I", str(TOOLS / "change_one_value.py"), export, str(changed), "rate"], check=True)
    done = _run(qosst, "qosst_skr_agrees.py", "--page-export", str(changed))
    assert done.returncode == 1
    fails = _fails(done)
    assert len(fails) == 3, fails
    assert any("heterodyne, receiver trusted, the page's port against qosst-skr: 1 of " in f for f in fails)
    assert any("heterodyne, the page's port against the reference" in f for f in fails)
    assert not any("homodyne" in f or "the reference against qosst-skr" in f for f in fails)


# ---- qosst-sim -----------------------------------------------------------------------------------------------------

def test_qosst_sims_asymptotic_rate_is_the_labs_but_for_its_electronic_noise(qosst):
    done = _run(qosst, "qosst_sim_agrees.py", "--parts", "asymptotic")
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
    out = done.stdout
    assert not _fails(done)
    assert re.search(r"pinned 1: away from the pure state that bound is above the lab's at the same v_el at (\d+) of \1 points", out)
    assert "pinned 2: NoisyHeterodyneDetector with eta = 1 and v_el > 0 gives no bound: 1512 points" in out
    assert "by its rounding" in out and "(the lab is the 50-digit value there)" in out


def test_qosst_sims_snr_is_the_labs_estimate_on_the_same_symbols(qosst):
    done = _run(qosst, "qosst_sim_agrees.py", "--parts", "snr")
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
    assert done.stdout.count("snr() against the lab's estimates on the same symbols, 400 blocks") == 4


def test_qosst_sims_heterodyne_draws_read_with_the_homodyne_slope_do_not_agree(qosst):
    done = _run(qosst, "qosst_sim_agrees.py", "--parts", "draws", "--misread", "homodyne-slope")
    assert done.returncode == 1
    fails = _fails(done)
    for link in "ABCD":
        assert any(f"link {link}, the transmittance T" in f for f in fails), (link, fails)
        assert any(f"link {link}, the slope t" in f for f in fails), (link, fails)


# ---- Piquasso ------------------------------------------------------------------------------------------------------

def test_piquassos_state_has_the_models_moments_wigner_function_and_rate(piquasso):
    done = _run(piquasso, "piquasso_agrees.py", "--parts", "moments,rate")
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
    out = done.stdout
    assert not _fails(done)
    assert "rate: I(A:B) and chi(B:E) from Piquasso's covariance matrices, 24 values within 1e-08" in out
    assert "pinned 2: DeterministicGaussianChannel refuses the loss given as X and Y at 12 of 12 states" in out


def test_piquasso_read_with_another_hbar_does_not_agree(piquasso):
    """Its covariance matrix is hbar times the shot-noise one and its mean sqrt(hbar / 2) times: read as hbar = 1
    while it runs with 2, every variance is double and every mean sqrt 2 too large."""
    done = _run(piquasso, "piquasso_agrees.py", "--parts", "moments,rate", "--misread", "hbar-1")
    assert done.returncode == 1
    assert "disagreements with Piquasso that are not pinned" in done.stdout
    assert any("variance" in f for f in _fails(done)) and any("mean" in f for f in _fails(done))


@pytest.mark.parametrize("what, found", [("slope", "the page's slope"), ("wigner", "the page's W of the symbol")])
def test_one_changed_value_of_the_pages_is_found_by_piquasso(piquasso, tmp_path, what, found):
    export = _export()
    changed = tmp_path / "changed.json"
    subprocess.run([sys.executable, "-I", str(TOOLS / "change_one_value.py"), export, str(changed), what], check=True)
    done = _run(piquasso, "piquasso_agrees.py", "--parts", "moments", "--page-export", str(changed))
    assert done.returncode == 1
    fails = _fails(done)
    assert fails and all(found in f and "state 0" in f for f in fails), fails
