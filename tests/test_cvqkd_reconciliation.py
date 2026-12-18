"""What /cv-qkd's reconciliation table rests on: HDirac's pin, its regression's sweep, and AFF3CT's way of counting.

tools/cvqkd-reconciliation/ runs HDirac's own regression in the CI job cv-reconciliation, where HDirac is built,
and writes and checks services/webui-frontend/src/lib/sim/cvqkdReconciliation.json, the numbers the page's table
shows. This file needs no build, so it runs with the rest of tests/:

  * the JSON names the commit the index pins, and the job checks out and tests that commit;
  * hdirac_parallel.py's sweep is HDirac's single-precision loop: it gives the reference file's sixteen beta and
    the regression's two, and each process it starts is given one beta and its share of the frames and errors;
  * every FER and BER in the JSON is AFF3CT's Monitor_BFER's, 1/FRA where nothing failed, and every SNR is
    2^(2R/beta) - 1 at the printed precision;
  * the wrapper adds what its processes count, and refuses two processes on one seed;
  * nothing of HDirac reaches an image, a service, a compose file or the page beyond the JSON and its table.

Where the submodule is checked out (the job cv-reconciliation, with CVQKD_RECONCILIATION_REQUIRED set, where a skip
fails), the JSON's reference rows, pins and code are also held to what hdirac_points.py reads from it.
"""
from __future__ import annotations

import importlib.util
import json
import math
import os
import re
import stat
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "cvqkd-reconciliation"
SUB = ROOT / "submodules" / "HDirac"
FRONTEND = ROOT / "services" / "webui-frontend"
JSON_PATH = FRONTEND / "src" / "lib" / "sim" / "cvqkdReconciliation.json"
DATA = json.loads(JSON_PATH.read_text(encoding="utf-8"))
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
REQUIRED = os.environ.get("CVQKD_RECONCILIATION_REQUIRED") == "1"


def _load(name: str, file: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, TOOLS / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


parallel = _load("cvqkd_reconciliation_parallel", "hdirac_parallel.py")
points = _load("cvqkd_reconciliation_points", "hdirac_points.py")


def _job(name: str) -> str:
    job = CI[CI.index(f"\n  {name}:\n") + 1:]
    following = re.search(r"^  [a-z0-9-]+:\n", job[4:], re.M)
    return job if following is None else job[:following.start() + 4]


def _gitlink(path: str) -> str:
    out = subprocess.run(["git", "ls-files", "-s", path], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    parts = out.split()
    assert parts and parts[0] == "160000", f"{path} is not a gitlink: {out!r}"
    return parts[1]


# ---- the pin -------------------------------------------------------------------------------------------------------

def test_the_json_names_the_pinned_commit_and_the_job_checks_it_out():
    pin = _gitlink("submodules/HDirac")
    assert DATA["hdirac"]["commit"] == pin
    job = _job("cv-reconciliation")
    assert "git submodule update --init --checkout --depth 1 submodules/HDirac" in job
    assert f'test "$(git -C submodules/HDirac rev-parse HEAD)" = {pin}' in job
    for path, about in points.PINS.items():
        commit = DATA["hdirac"][about["name"].lower()]["commit"]
        assert re.fullmatch(r"[0-9a-f]{40}", commit) and DATA["hdirac"][about["name"].lower()]["tag"] == about["tag"]
        assert f'test "$(git -C submodules/HDirac/{path} rev-parse HEAD)" = {commit}' in job
    gitmodules = (ROOT / ".gitmodules").read_text(encoding="utf-8")
    block = re.search(r'\[submodule "submodules/HDirac"\]\n((?:\t[^\n]*\n)+)', gitmodules)
    assert block, "no submodules/HDirac entry in .gitmodules"
    keys = [line.strip() for line in block.group(1).splitlines() if not line.strip().startswith("#")]
    # CI-only: shallow, and skipped by every `git submodule update` that does not ask for it with --checkout (four
    # jobs check out with `submodules: recursive`; the deploy scripts and `make init` update every submodule).
    assert keys == ["path = submodules/HDirac", "url = https://github.com/aff3ct/HDirac.git", "shallow = true",
                    "update = none"]
    for job_name in ("go", "images", "live-stack", "ipsec"):
        assert "submodules: recursive" in _job(job_name), job_name


def test_the_job_runs_the_regression_unmodified_from_hdiracs_root_with_the_wrapper_as_its_binary():
    job = _job("cv-reconciliation")
    run = re.sub(r"[ \t]+", " ", re.sub(r"\\\n\s*", " ", job))
    assert re.search(r'"\$RUNNER_TEMP/hdirac-venv/bin/python" -I ci/test-regression\.py --refs-path '
                     + re.escape(points.REFS_PATH), run)
    sensibility = DATA["regression_arguments"]["sensibility"]
    assert f"--sensibility {sensibility:g} --weak-rate {DATA['regression_arguments']['weak_rate']:g} --verbose 1" in run
    assert "hdirac_parallel.py" in run and "--binary-path HDirac" in run
    assert "hdirac_points.py --hdirac submodules/HDirac --results" in run and "--sensibility" in run
    # The controls: a changed point, a changed reference row and a changed run must each fail the check as they should.
    assert "for changed in point reference run; do" in run and '--check "$RUNNER_TEMP/changed-$changed.json"' in run
    # The script's own verdict does not decide (its docstring says why), but it must have read both points.
    assert 'grep -qE "^ => Test case (STRONG PASSED|WEAK PASSED|FAILED) \\(matched 2/2 points, "' in run
    assert "--require-hashes --only-binary=:all: -r tools/cvqkd-reconciliation/requirements.txt" in run


# ---- the sweep -----------------------------------------------------------------------------------------------------

def test_the_sweep_is_hdiracs_single_precision_loop():
    ref = DATA["reference"]
    # The reference file's header: beta from 100 % to 85 % in steps of 1 %, as HDirac's float loop runs it.
    full = parallel.betas(float(ref["beta_max"].rstrip("%")) / 100, float(ref["beta_min"].rstrip("%")) / 100,
                          float(ref["beta_step"].rstrip("%")) / 100)
    assert [f"{b * 100:.2f}" for b in full] == [r["beta_percent"] for r in ref["rows"]]
    assert len(full) == 16 and full[-1] > 0.85  # the sixteenth is 0.85 plus float rounding, so it runs
    reg = DATA["regression"]
    two = parallel.betas(float(reg["beta_max"]), float(reg["beta_min"]), float(reg["beta_step"]))
    assert [f"{b * 100:.2f}" for b in two] == [p["beta_percent"] for p in DATA["run"]["points"]] == ["100.00", "91.00"]
    assert [r["beta_percent"] for r in ref["rows"] if r["read_by_the_regression"]] == ["100.00", "91.00"]
    assert parallel.shares(1000, 4) == [250] * 4 and parallel.shares(100, 3) == [34, 33, 33]


def test_each_process_is_given_one_beta_and_its_share(tmp_path):
    seen = tmp_path / "calls"
    fake = _fake_hdirac(tmp_path, seen)
    out = _run_wrapper(fake, tmp_path, ["--max-error-frame", "100", "--max-frame", "1000", "--beta-max", "1.00",
                                        "--beta-min", "0.90", "--beta-step", "0.09"], jobs=2)
    assert out.returncode == 0, out.stderr
    calls = [json.loads(line) for line in seen.read_text().splitlines()]
    assert len(calls) == 8
    for call in calls:
        args = dict(zip(call[::2], call[1::2]))
        assert args["--file"] == "m.bsparse" and args["--d"] == "64" and args["--beta-step"] == "0.09"
        assert parallel.betas(float(args["--beta-max"]), float(args["--beta-min"]), 0.09) == [
            parallel.f32(float(args["--beta-max"]))]
        assert (args["--max-frame"], args["--max-error-frame"]) == ("250", "25")
    assert sorted({c[c.index("--beta-max") + 1] for c in calls}) == ["0.909999967", "1"]


# ---- AFF3CT's counts and HDirac's SNR ------------------------------------------------------------------------------

def _rows():
    return [*DATA["reference"]["rows"], *DATA["run"]["points"]]


def test_every_fer_and_ber_is_monitor_bfers():
    n = DATA["code"]["frame_size_n"]
    for r in _rows():
        assert 0 <= r["fe"] <= r["fra"] and r["fe"] <= r["be"] <= r["fra"] * n
        assert r["fer"] == f"{(r['fe'] or 1) / r['fra']:.2e}", r
        assert r["ber"] == f"{(r['be'] or 1) / r['fra'] / n:.2e}", r


def test_every_snr_is_two_to_the_two_r_over_beta_minus_one():
    rate = DATA["code"]["info_bits_k"] / DATA["code"]["frame_size_n"]
    assert DATA["code"]["rate"] == f"{rate:.6g}" == "0.0976562"
    for r in _rows():
        snr = 2 ** (2 * rate / (float(r["beta_percent"]) / 100)) - 1
        assert r["snr_linear"] == f"{snr:.4f}" and r["snr_db"] == f"{10 * math.log10(snr):.2f}", r


# ---- the thresholds the job decides by ------------------------------------------------------------------------------

def _chance(counted: str, rate: Fraction, k: int, r: int, n: int) -> Fraction:
    """Exactly, and not by the tool's sum: P(X >= k), X ~ Binomial(n, rate) failed frames; or P(D >= k), D ~
    NegativeBinomial(r, rate) frames decoded before the r-th failure, P(D = d) = C(d + r - 1, d) rate^d (1 - rate)^r."""
    if counted == "failed":
        return 1 - sum(math.comb(n, j) * rate ** j * (1 - rate) ** (n - j) for j in range(k))
    return 1 - sum(math.comb(d + r - 1, d) * rate ** d * (1 - rate) ** r for d in range(k))


def _upper_95(events: int, frames: int) -> float:
    """The Clopper-Pearson upper 95 % bound of a rate: the p at which P(Binomial(frames, p) <= events) = 0.025."""
    lo, hi = events / frames, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        below = sum(math.comb(frames, j) * mid ** j * (1 - mid) ** (frames - j) for j in range(events + 1))
        lo, hi = (mid, hi) if below > 0.025 else (lo, mid)
    return lo


def test_each_threshold_is_the_smallest_count_within_half_the_budget_and_the_run_is_within_it():
    th = DATA["thresholds"]
    r, n = DATA["reference"]["max_error_frames"], DATA["reference"]["max_frames"]
    assert (r, n) == (100, 1000)
    budget = Fraction(1, 10 ** 4)
    assert th["false_failure_per_run"] == "1e-04" and th["per_point"] == "5e-05"
    assert {t["beta_percent"]: (t["counted"], t["measured"]["events"], t["measured"]["frames"]) for t in th["points"]} \
        == {"100.00": ("decoded", 2, 1024), "91.00": ("failed", 5, 8000)}
    chance = {}
    for t in th["points"]:
        rate, k = Fraction(t["measured"]["events"], t["measured"]["frames"]), t["fail_at"]
        here, below = _chance(t["counted"], rate, k, r, n), _chance(t["counted"], rate, k - 1, r, n)
        assert here <= budget / 2 < below, t
        assert (t["false_failure"], t["one_below"]) == (f"{float(here):.2e}", f"{float(below):.2e}"), t
        chance[t["beta_percent"]] = here
    combined = 1 - (1 - chance["91.00"]) * (1 - chance["100.00"])
    assert combined <= budget and th["combined"] == f"{float(combined):.2e}"
    assert [t["fail_at"] for t in th["points"]] == [5, 6]
    # The tool, which the job's check runs, computes the same, by its own sum and the identity it states.
    assert points.thresholds(r, n) == th


def test_the_thresholds_are_said_where_the_job_the_document_and_the_checklist_state_them():
    keyrate = (ROOT / "docs" / "keyrate.md").read_text(encoding="utf-8")
    section = keyrate[keyrate.index("### 10.15 "):keyrate.index("## 11. References")]
    row = next(line for line in (ROOT / "VERIFICATION_CHECKLIST.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| 4.4l.47 "))
    said = [t[k] for t in DATA["thresholds"]["points"] for k in ("false_failure", "one_below")]
    for where, text in (("ci.yml", _job("cv-reconciliation")), ("keyrate.md 10.15", section), ("row 4.4l.47", row)):
        for value in [*said, DATA["thresholds"]["combined"]]:
            assert value in text, (where, value)
    # And how far they hold: at the upper 95 % bounds of the two measured rates, the chances keyrate.md gives.
    for t in DATA["thresholds"]["points"]:
        upper = _upper_95(t["measured"]["events"], t["measured"]["frames"])
        at = float(_chance(t["counted"], Fraction(upper), t["fail_at"], 100, 1000))
        assert f"{upper:.2e}" in section and f"{at:.2e}" in section, (t["beta_percent"], upper, at)


def test_the_tools_rule_holds_each_count_to_its_threshold():
    r, n = DATA["reference"]["max_error_frames"], DATA["reference"]["max_frames"]
    th = {t["beta_percent"]: t for t in DATA["thresholds"]["points"]}
    cases = [("91.00", 5, 1000, True), ("91.00", 6, 1000, False), ("91.00", 25, 990, False),
             ("100.00", 100, 104, True), ("100.00", 100, 105, False), ("100.00", 99, 1000, False)]
    for beta, fe, fra, ok in cases:
        assert points.under({"fe": fe, "fra": fra}, th[beta], r, n)[0] is ok, (beta, fe, fra)


# ---- the wrapper ---------------------------------------------------------------------------------------------------

def _fake_hdirac(tmp_path: Path, seen: Path, seed: str | None = None) -> Path:
    """A stand-in for HDirac: prints its header and one data line, one frame in 125 failed, and logs its arguments."""
    fake = tmp_path / "HDirac"
    fake.write_text(f"""#!{sys.executable}
import json, random, sys
a = sys.argv[1:]
open({str(seen)!r}, "a").write(json.dumps(a) + "\\n")
o = dict(zip(a[::2], a[1::2]))
beta, fra = float(o["--beta-max"]), int(o["--max-frame"])
seed = {seed!r} or str(random.SystemRandom().randrange(1, 2 ** 31))
fe = 2 if beta < 0.95 else min(fra, int(o["--max-error-frame"]))
fra = fra if beta < 0.95 else fe
snr = 2 ** (2 * 0.09765625 / beta) - 1
print("# * Simulation parameters: ")
print(f"#    ** Noise seed        = {{seed}}")
for name, v in (("Info. bits (k)", 20000), ("Frame size (n)", 204800), ("Synd. size (r)", 184800),
                ("Code rate  (R)", "0.0976562"), ("Reconcil. dim.", 64)):
    print(f"#    ** {{name:<17}} = {{v}}")
print(f"     {{snr:.4f}} |    {{10 * __import__('math').log10(snr):.2f}} |   {{beta * 100:.2f}} || {{fra:>10}} | {{fe * 70:>8}} | {{fe:>8}} | x | y || 0.1 | 00h00'01")
""")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return fake


def _run_wrapper(fake: Path, tmp_path: Path, sweep: list[str], jobs: int = 4,
                 shards: int = 4) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(TOOLS / "hdirac_parallel.py"), "--hdirac", str(fake), "--keep",
                           str(tmp_path / "keep"), "--jobs", str(jobs), "--shards", str(shards), "--gap", "0.01", "--",
                           "--file", "m.bsparse", "--channel", "householder_od2", "--decoder", "coset", "--mode",
                           "sequence", "--d", "64", *sweep], capture_output=True, text=True, timeout=120)


def test_the_wrapper_adds_the_counts_and_prints_them_as_aff3ct_does(tmp_path):
    fake = _fake_hdirac(tmp_path, tmp_path / "calls")
    out = _run_wrapper(fake, tmp_path, ["--max-error-frame", "100", "--max-frame", "1000", "--beta-max", "1.00",
                                        "--beta-min", "0.90", "--beta-step", "0.09"])
    assert out.returncode == 0, out.stderr
    rows = points.rows_of(out.stdout, commented=False)
    assert [(r["beta_percent"], r["fra"], r["fe"], r["be"]) for r in rows] == [
        ("100.00", 100, 100, 7000), ("91.00", 1000, 8, 560)]
    assert rows[0]["fer"] == "1.00e+00" and rows[1]["fer"] == "8.00e-03"
    assert rows[1]["ber"] == f"{560 / 1000 / 204800:.2e}"
    assert points.header_of(out.stdout)["frame_size_n"] == 204800
    assert len(list((tmp_path / "keep").glob("point*-process*.txt"))) == 8


def test_the_wrapper_refuses_two_processes_on_one_seed(tmp_path):
    fake = _fake_hdirac(tmp_path, tmp_path / "calls", seed="12345")
    out = _run_wrapper(fake, tmp_path, ["--max-error-frame", "100", "--max-frame", "1000", "--beta-max", "1.00",
                                        "--beta-min", "0.90", "--beta-step", "0.09"])
    assert out.returncode == 1 and "seeds are missing or not all different" in out.stderr


# ---- where HDirac goes, and where it does not ----------------------------------------------------------------------

def test_nothing_of_hdirac_reaches_an_image_a_service_or_the_page():
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    carriers = [p for p in tracked.split("\0") if p and not p.startswith("submodules/") and (
        Path(p).name.startswith("Dockerfile") or Path(p).name.startswith("docker-compose")
        or Path(p).name in {"requirements.txt", "constraints.txt", "package.json", "package-lock.json", "pyproject.toml"}
        or p.startswith("deploy/") or p.startswith("nodes/"))]
    assert len(carriers) > 20
    named = [p for p in carriers if p != "tools/cvqkd-reconciliation/requirements.txt"
             and re.search(r"hdirac|aff3ct|cvqkd-reconciliation", (ROOT / p).read_text(encoding="utf-8", errors="replace"),
                           re.I)]
    assert not named, f"named where an image or a service is built: {named}"
    src = FRONTEND / "src"
    naming = sorted(str(p.relative_to(src)) for p in src.rglob("*") if p.is_file()
                    and re.search(r"hdirac", p.read_text(encoding="utf-8", errors="replace"), re.I))
    assert naming == ["components/CvQkdReconciliationTable.tsx", "components/cvQkdReconciliationTable.test.ts",
                      "lib/sim/cvqkdReconciliation.json"]


# ---- the JSON against the submodule, where it is checked out -------------------------------------------------------

def test_the_json_is_what_the_tool_reads_from_the_submodule():
    if not (SUB / "ci" / "test-regression.py").is_file():
        if REQUIRED:
            pytest.fail("submodules/HDirac is not checked out, in the job that needs it")
        pytest.skip("submodules/HDirac is not checked out (the job cv-reconciliation checks it out, with "
                    "git submodule update --init --checkout --depth 1 submodules/HDirac)")
    pytest.importorskip("numpy", reason="HDirac's regression script imports NumPy")
    reg = points.load_regression(SUB)
    facts = points.submodule_facts(SUB, reg)
    for key in ("hdirac", "regression", "authors_ci_arguments", "reference"):
        assert DATA[key] == facts[key], key
    code = {k: v for k, v in DATA["code"].items() if k not in points.HEADER}
    assert code == facts["code"]
