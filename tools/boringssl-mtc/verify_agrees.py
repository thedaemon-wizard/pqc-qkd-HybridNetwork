#!/usr/bin/env python3
"""BoringSSL's X509_verify_cert verifies /ca's Merkle Tree certificates (checklist row 4.4h.69).

Usage: verify_agrees.py VERIFY_MTC MTC_DIR

VERIFY_MTC is tools/boringssl-mtc/verify_mtc.c built against google/boringssl at the commit
src/lib/pki/mtcFromBoringssl.test.ts names (tools/boringssl-mtc/build.sh); MTC_DIR is what
src/lib/pki/mtcExport.test.ts wrote (enterprise-pki/mtc). The verifier trusts the CA certificate for server
authentication, as BoringSSL's X509VerifyMTCTest does, at the time the certificates were written, and prints one
verdict per certificate. Each is compared with the verdict of /ca's relying party in cases.tsv: a certificate it
accepts must be verified, and one it refuses must be refused.

One difference is known, and named for each certificate it touches: BoringSSL's X509 API at that commit has no way to
configure trusted subtrees, and a landmark-relative certificate carries no CA cosignature, so BoringSSL refuses the
landmark-relative certificates /ca's relying party accepts by a trusted landmark subtree. A landmark-relative
certificate BoringSSL verified would be a disagreement too: it would mean the difference is gone.

It prints one line per refusal and per known difference and, if every verdict agrees, a summary.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

KNOWN = "BoringSSL refuses it (its X509 API has no trusted subtrees, and the certificate no CA cosignature)"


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
            print(f"FAIL {label} ({kind}): no verdict from BoringSSL")
            continue
        accepted = verdict[0] == "ok"
        said = "ok" if accepted else f"{verdict[2]} ({verdict[3]})"
        if kind == "landmark-relative" and expected == "ok":
            if accepted:
                failures += 1
                print(f"FAIL {label} ({kind}): BoringSSL verified a landmark-relative certificate, which the known difference says it cannot")
            else:
                known.append(label)
                print(f"known difference {label}: /ca accepts it by a trusted landmark subtree, {KNOWN}: {said}")
            continue
        if accepted != (expected == "ok"):
            failures += 1
            print(f"FAIL {label} ({kind}): /ca says {expected}, BoringSSL {said}")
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
    print(f"BoringSSL's X509_verify_cert agrees with /ca's Merkle Tree certificates: {verified} verified, {refused} refused "
          f"where /ca refuses them; {len(known)} known differences (landmark-relative, no trusted subtrees in its X509 API)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
