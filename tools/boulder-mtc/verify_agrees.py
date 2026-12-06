#!/usr/bin/env python3
"""Boulder's trees/mtx509.VerifyStandalone verifies /ca's Merkle Tree certificates (checklist row 4.4h.70).

Usage: verify_agrees.py VERIFY MTC_DIR

VERIFY is tools/boulder-mtc built against letsencrypt/boulder at the release its go.mod pins; MTC_DIR is what
src/lib/pki/mtcExport.test.ts wrote (enterprise-pki/mtc). The verifier checks each certificate against the CA
certificate and prints one verdict per certificate. Each is compared with the verdict of /ca's relying party in
cases.tsv: a certificate it accepts must be verified, and one it refuses must be refused.

One difference is known, and named for each certificate it touches: VerifyStandalone verifies standalone certificates
only, and a landmark-relative certificate carries no CA cosignature, so Boulder refuses the landmark-relative
certificates /ca's relying party accepts by a trusted landmark subtree. A landmark-relative certificate Boulder
verified would be a disagreement too: it would mean the difference is gone.

It prints one line per refusal and per known difference and, if every verdict agrees, a summary.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

KNOWN = "Boulder refuses it (VerifyStandalone verifies standalone certificates only, and this one has no CA cosignature)"


def main() -> int:
    verifier, src = sys.argv[1], Path(sys.argv[2])
    run = subprocess.run([verifier, str(src)], capture_output=True, text=True, timeout=600)
    if run.returncode != 0:
        print(f"FAIL the verifier exited with {run.returncode}: {run.stderr.strip()}")
        return 1
    verdicts: dict[str, list[str]] = {}
    for line in run.stdout.splitlines():
        label, *rest = line.split("\t")
        verdicts[label] = rest

    failures = verified = refused = 0
    known = []
    for row in (src / "cases.tsv").read_text().splitlines():
        label, kind, expected = row.split("\t")[:3]
        verdict = verdicts.pop(label, None)
        if verdict is None:
            failures += 1
            print(f"FAIL {label} ({kind}): no verdict from Boulder")
            continue
        accepted = verdict[0] == "ok"
        said = "ok" if accepted else (verdict[1] if len(verdict) > 1 else "refused")
        if kind == "landmark-relative" and expected == "ok":
            if accepted:
                failures += 1
                print(f"FAIL {label} ({kind}): Boulder verified a landmark-relative certificate, which the known difference says it cannot")
            else:
                known.append(label)
                print(f"known difference {label}: /ca accepts it by a trusted landmark subtree, {KNOWN}: {said}")
            continue
        if accepted != (expected == "ok"):
            failures += 1
            print(f"FAIL {label} ({kind}): /ca says {expected}, Boulder {said}")
        elif accepted:
            verified += 1
        else:
            refused += 1
            print(f"refused {label} (/ca: step {expected}): {said}")
    for label in verdicts:
        failures += 1
        print(f"FAIL {label}: a verdict for no case")
    if failures:
        print(f"{failures} disagreements")
        return 1
    print(f"Boulder's mtx509.VerifyStandalone agrees with /ca's Merkle Tree certificates: {verified} verified, {refused} refused "
          f"where /ca refuses them; {len(known)} known differences (landmark-relative, standalone certificates only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
