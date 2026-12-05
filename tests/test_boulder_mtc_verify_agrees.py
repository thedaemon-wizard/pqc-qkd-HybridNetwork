"""tools/boulder-mtc/verify_agrees.py compares Boulder's verdicts with /ca's, and can go red (row 4.4h.70).

The CI job enterprise-pki runs it on Boulder's own code. Here a stand-in verifier prints chosen verdicts in the format
tools/boulder-mtc/main.go prints, so the comparison is held without building Boulder: agreement, the one named
difference (a landmark-relative certificate /ca accepts by a trusted subtree, which VerifyStandalone refuses), and each
way of disagreeing, including the named difference going away.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tools" / "boulder-mtc" / "verify_agrees.py"
NO_SIG = "refused\tno signatures in MTCProof when verifying standalone MTC"
BAD_SIG = "refused\tmldsa: invalid signature"

CASES = [
    ("standalone-0", "standalone", "ok"),
    ("relative-0", "landmark-relative", "ok"),
    ("relative-7", "landmark-relative", "12."),
    ("broken-key", "standalone", "12."),
]
AGREEING = {"standalone-0": "ok", "relative-0": NO_SIG, "relative-7": NO_SIG, "broken-key": BAD_SIG}


def run(tmp_path: Path, verdicts: dict[str, str], cases=CASES, exit_code: int = 0) -> subprocess.CompletedProcess:
    mtc = tmp_path / "mtc"
    mtc.mkdir()
    (mtc / "cases.tsv").write_text("".join(f"{label}\t{kind}\t{expected}\t\t\t\n" for label, kind, expected in cases))
    out = tmp_path / "verdicts.txt"
    out.write_text("".join(f"{label}\t{v}\n" for label, v in verdicts.items()))
    fake = tmp_path / "verify"
    fake.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write(open({str(out)!r}).read())\nsys.exit({exit_code})\n")
    fake.chmod(0o755)
    return subprocess.run([sys.executable, "-I", str(SCRIPT), str(fake), str(mtc)], capture_output=True, text=True)


def test_agreement_and_the_named_difference(tmp_path):
    r = run(tmp_path, AGREEING)
    assert r.returncode == 0, r.stdout
    lines = r.stdout.splitlines()
    assert lines[-1] == ("Boulder's mtx509.VerifyStandalone agrees with /ca's Merkle Tree certificates: 1 verified, 2 refused "
                         "where /ca refuses them; 1 known differences (landmark-relative, standalone certificates only)")
    assert any(line.startswith("known difference relative-0: /ca accepts it by a trusted landmark subtree") for line in lines)
    assert "refused broken-key (/ca: step 12.): mldsa: invalid signature" in lines


def test_a_good_certificate_refused_and_a_broken_one_verified_are_the_only_failures(tmp_path):
    # As the CI's mislabelled run: standalone-0 labelled refused, broken-key labelled good.
    cases = [("standalone-0", "standalone", "12."), CASES[1], CASES[2], ("broken-key", "standalone", "ok")]
    r = run(tmp_path, AGREEING, cases)
    assert r.returncode == 1
    fails = [line for line in r.stdout.splitlines() if line.startswith("FAIL ")]
    assert fails == ["FAIL standalone-0 (standalone): /ca says 12., Boulder ok",
                     "FAIL broken-key (standalone): /ca says ok, Boulder mldsa: invalid signature"]


def test_the_named_difference_going_away_is_a_failure(tmp_path):
    r = run(tmp_path, {**AGREEING, "relative-0": "ok"})
    assert r.returncode == 1
    assert "FAIL relative-0 (landmark-relative): Boulder verified a landmark-relative certificate" in r.stdout


def test_a_landmark_relative_certificate_both_refuse_is_not_a_known_difference(tmp_path):
    r = run(tmp_path, {**AGREEING, "relative-7": "ok"})
    assert r.returncode == 1
    assert "FAIL relative-7 (landmark-relative): /ca says 12., Boulder ok" in r.stdout


def test_a_missing_verdict_is_a_failure(tmp_path):
    r = run(tmp_path, {k: v for k, v in AGREEING.items() if k != "broken-key"})
    assert r.returncode == 1 and "FAIL broken-key (standalone): no verdict from Boulder" in r.stdout


def test_a_verdict_for_no_case_is_a_failure(tmp_path):
    r = run(tmp_path, {**AGREEING, "standalone-99": "ok"})
    assert r.returncode == 1 and "FAIL standalone-99: a verdict for no case" in r.stdout


def test_a_verifier_that_fails_is_a_failure(tmp_path):
    r = run(tmp_path, AGREEING, exit_code=2)
    assert r.returncode == 1 and r.stdout.startswith("FAIL the verifier exited with 2")
