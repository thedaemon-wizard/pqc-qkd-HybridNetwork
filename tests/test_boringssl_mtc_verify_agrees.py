"""tools/boringssl-mtc/verify_agrees.py compares BoringSSL's verdicts with /ca's, and can go red (row 4.4h.69).

The CI job enterprise-pki runs it on BoringSSL itself. Here a stand-in verifier prints chosen verdicts in the format
verify_mtc.c prints, so the comparison is held without building BoringSSL: agreement, the one named difference
(a landmark-relative certificate /ca accepts by a trusted subtree, which BoringSSL refuses), and each way of
disagreeing, including the named difference going away.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tools" / "boringssl-mtc" / "verify_agrees.py"
SIG = "7\tcertificate signature failure\tINVALID_MTC_PROOF"

CASES = [
    ("standalone-0", "standalone", "ok"),
    ("relative-0", "landmark-relative", "ok"),
    ("relative-7", "landmark-relative", "12."),
    ("broken-key", "standalone", "12."),
]
AGREEING = {"standalone-0": "ok", "relative-0": f"refused\t{SIG}", "relative-7": f"refused\t{SIG}", "broken-key": f"refused\t{SIG}"}


def run(tmp_path: Path, verdicts: dict[str, str], cases=CASES, exit_code: int = 0) -> subprocess.CompletedProcess:
    mtc = tmp_path / "mtc"
    mtc.mkdir()
    (mtc / "cases.tsv").write_text("".join(f"{label}\t{kind}\t{expected}\t\t\t\n" for label, kind, expected in cases))
    out = tmp_path / "verdicts.txt"
    out.write_text("".join(f"{label}\t{v}\n" for label, v in verdicts.items()))
    fake = tmp_path / "verify_mtc"
    fake.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write(open({str(out)!r}).read())\nsys.exit({exit_code})\n")
    fake.chmod(0o755)
    return subprocess.run([sys.executable, "-I", str(SCRIPT), str(fake), str(mtc)], capture_output=True, text=True)


def test_agreement_and_the_named_difference(tmp_path):
    r = run(tmp_path, AGREEING)
    assert r.returncode == 0, r.stdout
    lines = r.stdout.splitlines()
    assert lines[-1] == ("BoringSSL's X509_verify_cert agrees with /ca's Merkle Tree certificates: 1 verified, 2 refused where "
                         "/ca refuses them; 1 known differences (landmark-relative, no trusted subtrees in its X509 API)")
    assert any(line.startswith("known difference relative-0: /ca accepts it by a trusted landmark subtree") for line in lines)
    assert "refused broken-key (/ca: step 12.): certificate signature failure (INVALID_MTC_PROOF)" in lines


def test_a_good_certificate_refused_and_a_broken_one_verified_are_the_only_failures(tmp_path):
    # As the CI's mislabelled run: standalone-0 labelled refused, broken-key labelled good.
    cases = [("standalone-0", "standalone", "12."), CASES[1], CASES[2], ("broken-key", "standalone", "ok")]
    r = run(tmp_path, AGREEING, cases)
    assert r.returncode == 1
    fails = [line for line in r.stdout.splitlines() if line.startswith("FAIL ")]
    assert fails == ["FAIL standalone-0 (standalone): /ca says 12., BoringSSL ok",
                     "FAIL broken-key (standalone): /ca says ok, BoringSSL certificate signature failure (INVALID_MTC_PROOF)"]


def test_the_named_difference_going_away_is_a_failure(tmp_path):
    r = run(tmp_path, {**AGREEING, "relative-0": "ok"})
    assert r.returncode == 1
    assert "FAIL relative-0 (landmark-relative): BoringSSL verified a landmark-relative certificate" in r.stdout


def test_a_landmark_relative_certificate_both_refuse_is_not_a_known_difference(tmp_path):
    r = run(tmp_path, {**AGREEING, "relative-7": "ok"})
    assert r.returncode == 1
    assert "FAIL relative-7 (landmark-relative): /ca says 12., BoringSSL ok" in r.stdout


def test_a_missing_verdict_is_a_failure(tmp_path):
    r = run(tmp_path, {k: v for k, v in AGREEING.items() if k != "broken-key"})
    assert r.returncode == 1 and "FAIL broken-key (standalone): no verdict from BoringSSL" in r.stdout


def test_a_verdict_for_no_case_is_a_failure(tmp_path):
    r = run(tmp_path, {**AGREEING, "standalone-99": "ok"})
    assert r.returncode == 1 and "FAIL standalone-99: a verdict for no case" in r.stdout


def test_a_verifier_that_fails_is_a_failure(tmp_path):
    r = run(tmp_path, AGREEING, exit_code=2)
    assert r.returncode == 1 and r.stdout.startswith("FAIL the verifier exited with 2")
