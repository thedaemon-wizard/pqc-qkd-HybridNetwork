#!/usr/bin/env python3
"""mtcs 0.4.0 verifies /ca's Merkle Tree certificates (checklist row 4.4h.109).

Usage: verify_agrees.py VERIFY MTC_DIR COSIGNERS

VERIFY is tools/mtcs built with --locked against mtcs 0.4.0 from crates.io; MTC_DIR is what
src/lib/pki/mtcExport.test.ts wrote (enterprise-pki/mtc, mtc-ml-dsa-65 or mtc-ml-dsa-87), and COSIGNERS names its
cosigners' ML-DSA set for the summary. The verifier is configured as /ca's relying party is (the CA certificate, the
witness policy, the trusted landmark subtrees and the time; tools/mtcs/src/main.rs) and prints one verdict per
certificate. Each is compared with the verdict of /ca's relying party in cases.tsv: a certificate it accepts must be
verified, as the kind cases.tsv gives it (standalone, or landmark-relative by a trusted subtree), and one it refuses
must be refused. No difference is expected, so none is named: any is a disagreement.

It prints one line per refusal and, if every verdict agrees, a summary.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def main() -> int:
    verifier, src, cosigners = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    run = subprocess.run([verifier, str(src)], capture_output=True, text=True, timeout=600)
    if run.returncode != 0:
        print(f"FAIL the verifier exited with {run.returncode}: {run.stderr.strip()}")
        return 1
    verdicts: dict[str, list[str]] = {}
    for line in run.stdout.splitlines():
        label, *rest = line.split("\t")
        verdicts[label] = rest

    failures = verified = by_subtree = refused = 0
    for row in (src / "cases.tsv").read_text().splitlines():
        label, kind, expected = row.split("\t")[:3]
        verdict = verdicts.pop(label, None)
        if verdict is None:
            failures += 1
            print(f"FAIL {label} ({kind}): no verdict from mtcs")
            continue
        accepted = verdict[0] == "ok"
        said = verdict[1] if len(verdict) > 1 else ""
        if accepted != (expected == "ok"):
            failures += 1
            print(f"FAIL {label} ({kind}): /ca says {expected}, mtcs {'ok' if accepted else said}")
        elif accepted and said != kind:
            failures += 1
            print(f"FAIL {label} ({kind}): mtcs verified it as {said}")
        elif accepted:
            verified += 1
            by_subtree += kind == "landmark-relative"
        else:
            refused += 1
            print(f"refused {label} (/ca: step {expected}): {said}")
    for label in verdicts:
        failures += 1
        print(f"FAIL {label}: a verdict for no case")
    if failures:
        print(f"{failures} disagreements")
        return 1
    print(f"mtcs 0.4.0 agrees with /ca's Merkle Tree certificates with {cosigners} cosigners: {verified} verified "
          f"({by_subtree} by a trusted landmark subtree), {refused} refused where /ca refuses them")
    return 0


if __name__ == "__main__":
    sys.exit(main())
