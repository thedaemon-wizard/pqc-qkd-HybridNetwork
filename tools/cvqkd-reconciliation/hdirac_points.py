#!/usr/bin/env python3
"""The points /cv-qkd's reconciliation table shows: written from a run of HDirac's regression, and checked against one.

HDirac (github.com/aff3ct/HDirac, MIT) simulates CV-QKD's multidimensional reconciliation: a virtual channel built
from a simulated quantum channel and a reconciliation of dimension d, and an LDPC code decoded by belief propagation.
Its own regression, `ci/test-regression.py`, runs one code at one dimension and holds the frame error rate (FER) it
gets at each beta to its authors' reference file, within a band of `--sensibility` standard deviations of the
reference's binomial estimate, sqrt(FER (1 - FER) / FRA) (a fixed 0.01 where the reference's FER is 0.99 or more).

This program reads that reference file, every row of it, and the output of a run of the regression (the file it
writes for its test case in `--results`, `<matrix stem>_output.txt`), and either

  --write FILE   writes them to FILE, the JSON the page reads (services/webui-frontend/src/lib/sim/
                 cvqkdReconciliation.json), or
  --check FILE   holds the run and FILE to each other and to the submodule: FILE's reference rows must be the
                 file's, its code and pins the submodule's, and its thresholds the ones below; each point of the run
                 must have the 50 frames the regression needs to read it, and each point of the run, of FILE's run
                 and of the reference file must be under its threshold.

The thresholds are on the frame counts, one a point, and replace the regression's band, which fails a run with
nothing changed far too often here (docs/keyrate.md section 10.15). At beta 0.91, where few frames fail, X is the
number of the point's 1,000 frames that fail; at beta 1.00, where nearly all fail, D is the number of frames that
decode before the point's 100th failure. With p and q those rates, as measured here (MEASURED),

    X ~ Binomial(1000, p):  P(X >= k) = sum_{j >= k} C(1000, j) p^j (1 - p)^(1000 - j)
    D ~ NegativeBinomial(100, q):  P(D >= k) = P(at least k of the first k + 99 frames decode)
                                             = sum_{j >= k} C(k + 99, j) q^j (1 - q)^(k + 99 - j)

and each point fails at the smallest k for which that is at most FALSE_FAILURE_PER_RUN / 2, so that a run with nothing
changed fails with probability 1 - (1 - P_0.91)(1 - P_1.00), at most FALSE_FAILURE_PER_RUN. With p = 5/8000 and
q = 2/1024: the point at 0.91 fails at 6 failed frames (P = 4.80e-05; 5 would be 4.70e-04), the point at 1.00 at 5
decoded frames (P = 2.23e-06; 4 would be 5.51e-05, over its half), and a run with nothing changed fails with
probability 5.02e-05.

The script's own verdict is read from its log and printed, and does not decide: it compares the three significant
digits HDirac prints, so at beta 1.00, where the reference's FER is 1 and its band a fixed 0.01, one decoded frame in
101 (printed 9.90e-01) fails it, 1 - 0.99 being 0.010000000000000009 in double precision. HDirac decodes about one
frame in 440 there, so the script's verdict fails about one run in five that way.

The regression script is loaded from the submodule, as its parser: nothing of it is copied here.
It imports NumPy, so this runs in the job's environment (tools/cvqkd-reconciliation/requirements.txt).

    python -I tools/cvqkd-reconciliation/hdirac_points.py --hdirac submodules/HDirac \\
        --results <the regression's --results-path> --check services/webui-frontend/src/lib/sim/cvqkdReconciliation.json

Exit status: 0 written or every check passed, 1 a check failed, 2 the inputs could not be read.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import re
import subprocess
import sys
from pathlib import Path

REPOSITORY = "https://github.com/aff3ct/HDirac"
#: The regression's arguments in HDirac's own CI (.gitlab-ci.yml, job test-regression), which the job passes too.
REFS_PATH = "ci/error_rate_references/LDPC/coset/householder_od2/sequence"
PAPER = {
    "title": "Multidimensional Reconciliation in Continuous-Variable QKD: Review, Coding Schemes, and Open-Source "
             "Simulation",
    "arxiv": "2606.02323",
    "url": "https://arxiv.org/abs/2606.02323",
}
#: HDirac's own pins of its two submodules at the commit this file is for (git ls-tree HEAD lib/), with their tags.
PINS = {
    "lib/aff3ct": {"name": "AFF3CT", "tag": "v4.2.1", "licence": "MIT", "url": "https://github.com/aff3ct/aff3ct"},
    "lib/eigen": {"name": "Eigen", "tag": "5.0.1", "licence": "MPL-2.0", "url": "https://gitlab.com/libeigen/eigen"},
}
#: A data row of HDirac's report, read as printed: SNR (linear), SNR (dB), beta (%), FRA, BE, FE, BER, FER, and the
#: elapsed time where the row has one. The regression's own parser reads the same rows as numbers.
ROW = re.compile(r"^\s*(?P<snr_linear>[0-9.]+)\s*\|\s*(?P<snr_db>-?[0-9.]+)\s*\|\s*(?P<beta_percent>[0-9.]+)\s*\|\|"
                 r"\s*(?P<fra>\d+)\s*\|\s*(?P<be>\d+)\s*\|\s*(?P<fe>\d+)\s*\|\s*(?P<ber>[0-9.e+-]+)\s*\|"
                 r"\s*(?P<fer>[0-9.e+-]+)\s*\|\|(?:\s*[0-9.]+\s*\|\s*(?P<elapsed>\d+h\d+'\d+))?")
#: A run with nothing changed may fail the job with at most this probability, half of it at each of the two points.
FALSE_FAILURE_PER_RUN = 1e-4
#: What HDirac's frames did at the two points the regression reads, in runs made on 2026-12-18 to set the thresholds
#: (docs/keyrate.md section 10.15): at beta 1.00, 16 processes of 64 frames, 2 decoded of 1,024; at beta 0.91, 16
#: processes of 500 frames, 5 failed of 8,000. Each rate is the count over those frames.
MEASURED = {"100.00": ("decoded", 2, 1024), "91.00": ("failed", 5, 8000)}
HEADER = {"info_bits_k": "Info. bits (k)", "frame_size_n": "Frame size (n)", "syndrome_size_r": "Synd. size (r)",
          "rate": "Code rate  (R)", "dimension_d": "Reconcil. dim."}


class Unreadable(Exception):
    pass


def load_regression(hdirac: Path):
    """HDirac's ci/test-regression.py, as a module: its TEST_CASES, SimPoint and parse_lines."""
    path = hdirac / "ci" / "test-regression.py"
    if not path.is_file():
        raise Unreadable(f"{path} is not there: check the submodule out first")
    spec = importlib.util.spec_from_file_location("hdirac_test_regression", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclasses look their module up by name
    spec.loader.exec_module(module)
    return module


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(hdirac: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(hdirac), *args], capture_output=True, text=True, check=True).stdout.strip()


def rows_of(text: str, commented: bool) -> list[dict]:
    """Every data row of a report, as printed. With commented, a row behind '# ' counts, and is marked so."""
    rows = []
    for line in text.splitlines():
        body, hidden = line, False
        if line.startswith("#"):
            if not commented:
                continue
            body, hidden = line.lstrip("#"), True
        m = ROW.match(body)
        if not m:
            continue
        row = {k: m.group(k) for k in ("beta_percent", "snr_linear", "snr_db")}
        row.update({k: int(m.group(k)) for k in ("fra", "be", "fe")})
        row.update({k: m.group(k) for k in ("ber", "fer")})
        if m.group("elapsed"):
            row["elapsed"] = m.group("elapsed")
        if commented:
            row["read_by_the_regression"] = not hidden
        rows.append(row)
    return rows


def reference_header(text: str) -> dict:
    """The reference file's own header: its sweep and its stopping rule, as printed."""
    found = {}
    for key, name in (("max_error_frames", "Max. frame errors"), ("max_frames", "Max. frame total"),
                      ("beta_max", "Beta max"), ("beta_min", "Beta min"), ("beta_step", "Beta step")):
        m = re.search(rf"^#\s+\*\* {re.escape(name)}\s*= (\S+)\s*$", text, re.M)
        if not m:
            raise Unreadable(f"no '{name}' line in the reference file's header")
        found[key] = int(m.group(1)) if key.startswith("max_") else m.group(1)
    return found


def header_of(text: str) -> dict:
    found = {}
    for key, name in HEADER.items():
        m = re.search(rf"^#\s+\*\* {re.escape(name)}\s*= (\S+)\s*$", text, re.M)
        if not m:
            raise Unreadable(f"no '{name}' line in the run's output")
        found[key] = m.group(1) if key == "rate" else int(m.group(1))
    return found


def point(reg, row: dict):
    """A row as the regression's SimPoint, from the numbers as printed."""
    return reg.SimPoint(ebn0_lin=float(row["snr_linear"]), ebn0_db=float(row["snr_db"]),
                        beta=float(row["beta_percent"]), fra=row["fra"], be=row["be"], fe=row["fe"],
                        ber=float(row["ber"]), fer=float(row["fer"]))


def binomial_tail(n: int, p: float, k: int) -> float:
    """P(X >= k) for X ~ Binomial(n, p), summed from k up."""
    if k <= 0:
        return 1.0
    lp, lq = math.log(p), math.log1p(-p)
    return sum(math.exp(math.lgamma(n + 1) - math.lgamma(j + 1) - math.lgamma(n - j + 1) + j * lp + (n - j) * lq)
               for j in range(k, n + 1))


def tail(counted: str, rate: float, k: int, max_error_frames: int, max_frames: int) -> float:
    """The chance that a point with nothing changed reaches k: k or more of its max_frames frames fail ("failed"), or
    k or more frames decode before its max_error_frames-th failure ("decoded"), which happens exactly when at least
    k of the first k + max_error_frames - 1 frames decode."""
    if counted == "failed":
        return binomial_tail(max_frames, rate, k)
    return binomial_tail(k + max_error_frames - 1, rate, k)


def thresholds(max_error_frames: int, max_frames: int) -> dict:
    """Each point's threshold, the smallest count whose chance is at most its half of FALSE_FAILURE_PER_RUN, and the
    chance that a run with nothing changed crosses either, at the rates of MEASURED."""
    half = FALSE_FAILURE_PER_RUN / len(MEASURED)
    points, kept = [], 1.0
    for beta, (counted, events, frames) in MEASURED.items():
        rate = events / frames
        k = 1
        while tail(counted, rate, k, max_error_frames, max_frames) > half:
            k += 1
        chance = tail(counted, rate, k, max_error_frames, max_frames)
        kept *= 1 - chance
        what = (f"failed frames of the point's {max_frames}" if counted == "failed"
                else f"decoded frames before the point's {max_error_frames}th failure")
        points.append({"beta_percent": beta, "counted": counted, "what": what,
                       "measured": {"events": events, "frames": frames}, "fail_at": k,
                       "false_failure": f"{chance:.2e}",
                       "one_below": f"{tail(counted, rate, k - 1, max_error_frames, max_frames):.2e}"})
    return {"false_failure_per_run": f"{FALSE_FAILURE_PER_RUN:.0e}", "per_point": f"{half:.0e}",
            "points": points, "combined": f"{1 - kept:.2e}"}


def under(row: dict, th: dict, max_error_frames: int, max_frames: int) -> tuple[bool, str]:
    """Whether a point's counts are under its threshold, and what they are."""
    k = th["fail_at"]
    if th["counted"] == "failed":
        ok = row["fra"] == max_frames and row["fe"] < k
        return ok, (f"{row['fe']} of {row['fra']} frames failed: {k} or more failed of {max_frames} fail the point "
                    f"(a chance of {th['false_failure']} with nothing changed)")
    decoded = row["fra"] - row["fe"]
    ok = row["fe"] == max_error_frames and decoded < k
    return ok, (f"{row['fe']} of {row['fra']} frames failed, {decoded} decoded before the {row['fe']}th failure: {k} "
                f"or more decoded before the {max_error_frames}th failure fail the point (a chance of {th['false_failure']} "
                f"with nothing changed)")


def script_verdict(results: Path, reg) -> list[str]:
    """The regression script's own judgement of each point, from its log (`<matrix stem>_comparison.txt`)."""
    log = results / f"{Path(the_case(reg).matrix_path).stem}_comparison.txt"
    if not log.is_file():
        raise Unreadable(f"{log} is not there: the regression did not finish its comparison")
    return [line.strip() for line in log.read_text(encoding="utf-8").splitlines() if re.match(r"^\s+\[(PASS|FAIL)\]", line)]


def the_case(reg):
    cases = reg.TEST_CASES
    if len(cases) != 1:
        raise Unreadable(f"the regression has {len(cases)} test cases; this program reads the one it had at its pin")
    return cases[0]


def submodule_facts(hdirac: Path, reg) -> dict:
    """What the submodule says, in the JSON's shape: its pins, its code but the run's header, its regression and its
    reference file, every row of it."""
    tc = the_case(reg)
    ref_file = hdirac / REFS_PATH / tc.ref_filename
    matrix = hdirac / tc.matrix_path
    for p in (ref_file, matrix):
        if not p.is_file():
            raise Unreadable(f"{p} is not there")
    ref_text = ref_file.read_text(encoding="utf-8")
    reference = rows_of(ref_text, commented=True)
    # The regression's own parser must read the rows this one marks as read, and no others.
    theirs = reg.parse_lines(ref_text.splitlines())
    ours = [point(reg, r) for r in reference if r["read_by_the_regression"]]
    if [(p.beta, p.fra, p.fe, p.fer) for p in theirs] != [(p.beta, p.fra, p.fe, p.fer) for p in ours]:
        raise Unreadable("the regression's parser and this one read different rows of the reference file")
    seed = re.search(r"^#\s+\*\* Noise seed\s+= (\d+)\s*$", ref_text, re.M)
    command = re.search(r"^# Command: (.+?)\s*$", ref_text, re.M)
    # The decoder's iteration limit is set in HDirac's main, not on its command line (src/HDirac.cpp).
    main_cpp = (hdirac / "src" / "HDirac.cpp").read_text(encoding="utf-8")
    iterations = re.findall(r"^\s*s\.n_iter = (\d+);", main_cpp, re.M)
    if len(iterations) != 1:
        raise Unreadable(f"src/HDirac.cpp sets s.n_iter {len(iterations)} times; this program reads it set once")
    # The arguments HDirac's own GitLab CI gives the regression (job test-regression), which the table names.
    gitlab = (hdirac / ".gitlab-ci.yml").read_text(encoding="utf-8")
    authors = {k: re.findall(rf"--{k.replace('_', '-')}\s+([0-9.]+)", gitlab) for k in ("sensibility", "weak_rate")}
    if any(len(v) != 1 for v in authors.values()):
        raise Unreadable(f".gitlab-ci.yml gives the regression's arguments {authors}; this program reads each once")
    pins = {}
    for path, about in PINS.items():
        commit = git(hdirac, "ls-tree", "HEAD", path).split()[2]
        pins[about["name"].lower()] = {**about, "path": path, "commit": commit}
    return {
        "hdirac": {
            "repository": REPOSITORY, "commit": git(hdirac, "rev-parse", "HEAD"),
            "commit_date": git(hdirac, "log", "-1", "--format=%cd", "--date=short"), "licence": "MIT",
            "paper": PAPER, **pins,
        },
        "code": {
            "matrix": tc.matrix_path, "matrix_sha256": sha256(matrix), "channel": tc.channel, "decoder": tc.decoder,
            "mode": tc.mode, "decoder_iterations": int(iterations[0]),
        },
        "regression": {
            "script": "ci/test-regression.py", "refs_path": REFS_PATH, "beta_max": f"{tc.beta_max:.2f}",
            "beta_min": f"{tc.beta_min:.2f}", "beta_step": f"{tc.beta_step:.2f}",
            "max_error_frame": tc.max_error_frame, "max_frame": tc.max_frame, "d": tc.d,
        },
        "authors_ci_arguments": {k: float(v[0]) for k, v in authors.items()},
        "reference": {
            "file": f"{REFS_PATH}/{tc.ref_filename}", "file_sha256": sha256(ref_file),
            "command": command.group(1) if command else None, **reference_header(ref_text),
            "noise_seed": seed.group(1) if seed else None, "rows": reference,
        },
    }


def run_output(results: Path, reg) -> str:
    output = results / f"{Path(the_case(reg).matrix_path).stem}_output.txt"
    if not output.is_file():
        raise Unreadable(f"{output} is not there")
    return output.read_text(encoding="utf-8")


def gather(hdirac: Path, results: Path, reg) -> dict:
    """What the submodule and a run of the regression say, in the JSON's shape (less the run's own description)."""
    found = submodule_facts(hdirac, reg)
    run_text = run_output(results, reg)
    run = rows_of(run_text, commented=False)
    if [(p.beta, p.fra, p.fe, p.fer) for p in reg.parse_lines(run_text.splitlines())] != \
            [(p.beta, p.fra, p.fe, p.fer) for p in (point(reg, r) for r in run)]:
        raise Unreadable("the regression's parser and this one read different rows of the run's output")
    code = found["code"]
    found["code"] = {"matrix": code["matrix"], "matrix_sha256": code["matrix_sha256"], **header_of(run_text),
                     **{k: v for k, v in code.items() if k not in ("matrix", "matrix_sha256")}}
    return {**found, "run_points": run}


def write(args, reg) -> int:
    found = gather(args.hdirac, args.results, reg)
    seeds = re.search(r"^#\s+\*\* Noise seeds\s+= (.+?)\s*$", run_output(args.results, reg), re.M)
    data = {
        "comment": "Written by tools/cvqkd-reconciliation/hdirac_points.py from HDirac's reference file and a run of "
                   "its regression. A simulation of a reconciliation's error correction (HDirac's virtual channel and "
                   "LDPC decoder), not a measurement of a device; /cv-qkd decodes nothing. Numbers are strings, as "
                   "HDirac prints them; counts are integers.",
        **{k: found[k] for k in ("hdirac", "code", "regression")},
        "regression_arguments": {"sensibility": args.sensibility, "weak_rate": args.weak_rate},
        "authors_ci_arguments": found["authors_ci_arguments"],
        "snr_of_beta": "SNR = 2^(2R/beta) - 1, the SNR at which R is beta times (1/2) log2(1 + SNR) "
                       "(src/Tools/Helper.cpp, beta_to_snr)",
        "reference": found["reference"],
        "thresholds": thresholds(found["reference"]["max_error_frames"], found["reference"]["max_frames"]),
        "run": {
            "date": args.date, "by": args.by, "script_verdict": args.verdict,
            "script_points": script_verdict(args.results, reg),
            "processes_per_point": args.processes, "noise_seeds": seeds.group(1).split() if seeds else [],
            "points": found["run_points"],
        },
    }
    args.write.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.write}: {len(found['reference']['rows'])} reference rows, {len(found['run_points'])} run points")
    return 0


def check(args, reg) -> int:
    committed = json.loads(args.check.read_text(encoding="utf-8"))
    found = gather(args.hdirac, args.results, reg)
    fails: list[str] = []

    def expect(what: str, ok: bool) -> None:
        print(("PASS " if ok else "FAIL ") + what)
        if not ok:
            fails.append(what)

    for key in ("hdirac", "code", "regression", "authors_ci_arguments"):
        expect(f"the file's {key} is the submodule's and the run's", committed.get(key) == found[key])
    expect("the file's reference rows are HDirac's reference file's, every row as printed",
           committed.get("reference") == found["reference"])
    expect(f"the file's regression arguments are the run's (sensibility {args.sensibility}, weak rate {args.weak_rate})",
           committed.get("regression_arguments") == {"sensibility": args.sensibility, "weak_rate": args.weak_rate})
    fe_max, fra_max = found["reference"]["max_error_frames"], found["reference"]["max_frames"]
    th = thresholds(fe_max, fra_max)
    expect(f"the file's thresholds are the ones its measured rates give (a false failure of {th['combined']} a run, "
           f"at most {th['false_failure_per_run']})", committed.get("thresholds") == th)
    mine = committed.get("run", {}).get("points", [])
    fresh = found["run_points"]
    expect(f"the run measured the file's beta points ({', '.join(r['beta_percent'] for r in mine)} %)",
           [r["beta_percent"] for r in mine] == [r["beta_percent"] for r in fresh] == [t["beta_percent"] for t in th["points"]])
    for now in fresh:
        expect(f"beta {now['beta_percent']} %: the run's {now['fe']} of {now['fra']} frames failed, enough for the "
               f"regression to read the point ({args.min_fra} or more)", now["fra"] >= args.min_fra)
    rows = {r["beta_percent"]: r for r in found["reference"]["rows"] if r["read_by_the_regression"]}
    for whose, points in (("the run's", fresh), ("the file's run's", mine),
                          ("HDirac's reference file's", [rows.get(t["beta_percent"]) for t in th["points"]])):
        for t, row in zip(th["points"], points):
            if row is None:
                expect(f"beta {t['beta_percent']} %: {whose} has no row at this beta", False)
                continue
            ok, said = under(row, t, fe_max, fra_max)
            expect(f"beta {t['beta_percent']} %: {whose} {said}", ok)
    for line in script_verdict(args.results, reg):
        print(f"INFO the regression script's own comparison, from the printed FER: {line}")
    if fails:
        print(f"{len(fails)} of the checks failed")
        return 1
    summary = "; ".join(f"beta {r['beta_percent']} %: {r['fe']} of {r['fra']} frames failed" for r in fresh)
    print(f"HDirac {found['hdirac']['commit'][:8]}'s regression points are under the job's thresholds, which a run "
          f"with nothing changed crosses with a chance of {th['combined']}: {summary}")
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--hdirac", type=Path, required=True, help="HDirac's checkout (submodules/HDirac)")
    p.add_argument("--results", type=Path, required=True, help="the regression's --results-path")
    p.add_argument("--sensibility", type=float, default=1.0, help="the regression's --sensibility (its CI's: 1)")
    p.add_argument("--weak-rate", type=float, default=0.9, help="the regression's --weak-rate (its CI's: 0.9)")
    p.add_argument("--min-fra", type=int, default=50, help="the regression's --min-fra (its default: 50)")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", type=Path, help="write the page's JSON here")
    mode.add_argument("--check", type=Path, help="hold this JSON to the run")
    p.add_argument("--date", help="--write: the run's date, YYYY-MM-DD")
    p.add_argument("--by", help="--write: who ran it, and where")
    p.add_argument("--verdict", help="--write: the regression script's own verdict line, as it prints it")
    p.add_argument("--processes", type=int, help="--write: HDirac processes a point")
    args = p.parse_args(argv)
    if args.write and not (args.date and args.by and args.verdict and args.processes):
        p.error("--write needs --date, --by, --verdict and --processes")
    try:
        reg = load_regression(args.hdirac)
        return write(args, reg) if args.write else check(args, reg)
    except (Unreadable, OSError, subprocess.CalledProcessError, json.JSONDecodeError) as e:
        print(f"hdirac_points.py: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
