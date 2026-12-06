#!/usr/bin/env python3
"""OpenSSL 4.1.1's ocsp and /ca's OCSP with ML-DSA, both ways (checklist row 4.4h.80).

Usage: openssl41_ocsp_agrees.py answer OPENSSL OCSP_DIR
       openssl41_ocsp_agrees.py verify-page-answer OPENSSL OCSP_DIR

OPENSSL is the openssl of 4.1.1, built by the CI job enterprise-pki from its release tarball (never copied here);
OCSP_DIR is the enterprise-pki/ocsp/ that src/lib/pki/ocspExport.test.ts writes.

answer: for each line of cases.tsv, `openssl ocsp -respin` verifies the page's answer to the page's request against
the issuing CA and the root (the intermediate and the issuing CA untrusted), and its status must be the one named
there, or the answer refused. Then OpenSSL answers the page's requests as the CA's delegated responder (the page
issued its certificate and wrote its ML-DSA-65 key in the seed form): in RFC 9919's form (-resp_key_id, -ndays 1)
to the request for each end entity, with its defaults to the first, and to the two requests whose nonce is 0 and 129
octets; and it makes a request of its own for the first end entity, with its defaults (-nonce). What the page makes
of those is src/lib/pki/ocspFromOpenssl.test.ts's to check.

verify-page-answer: OpenSSL verifies page-answer.der, the page's answer as the same delegate to OpenSSL's own
request, against that request (its nonce included), and reads the end entity good.

It prints one line per disagreement and a summary, and exits 1 on any disagreement or when there is nothing to check.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


def ocsp(openssl: str, d: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([openssl, "ocsp", *args], cwd=d, capture_output=True, text=True, timeout=60)


def verdict(openssl: str, d: Path, response: str, request: str) -> str:
    """What OpenSSL makes of an answer: 'refused', or the status it reads ('good', 'revoked <reason>', 'unknown')."""
    run = ocsp(openssl, d, "-respin", response, "-reqin", request, "-issuer", "issuing.pem", "-CAfile", "root.pem",
               "-verify_other", "untrusted.pem", "-resp_text")
    out = run.stdout + run.stderr
    if "Response verify OK" not in out or run.returncode != 0:
        return "refused"
    status = re.search(r"Cert Status: (\w+)", out)
    reason = re.search(r"Revocation Reason: (\w+)", out)
    if not status:
        return "no status"
    return f"{status.group(1)} {reason.group(1)}" if reason else status.group(1)


def answer(openssl: str, d: Path) -> int:
    cases = [line.split("\t") for line in (d / "cases.tsv").read_text().splitlines() if line]
    if not cases:
        print("FAIL nothing to check")
        return 1
    bad = 0
    for response, request, expected in cases:
        got = verdict(openssl, d, response, request)
        if got != expected:
            print(f"FAIL {response}: OpenSSL makes it {got!r}, the page says {expected!r}")
            bad += 1
        else:
            print(f"ok   {response}: {got}")
    delegate = ["-index", "index.txt", "-CA", "issuing.pem", "-rsigner", "delegate.pem", "-rkey", "delegate.key"]
    rfc9919 = ["-resp_key_id", "-ndays", "1"]
    made = [("req-good.der", "ossl-good.der", rfc9919), ("req-revoked.der", "ossl-revoked.der", rfc9919),
            ("req-good.der", "ossl-default.der", []), ("req-nonce0.der", "ossl-nonce0.der", rfc9919),
            ("req-nonce129.der", "ossl-nonce129.der", rfc9919)]
    for request, out, extra in made:
        run = ocsp(openssl, d, *delegate, "-reqin", request, "-respout", out, *extra)
        if run.returncode != 0 or not (d / out).is_file():
            print(f"FAIL OpenSSL does not answer {request}: {(run.stderr or run.stdout).strip()[:200]}")
            bad += 1
    run = ocsp(openssl, d, "-issuer", "issuing.pem", "-cert", "good.pem", "-nonce", "-reqout", "ossl-req.der")
    if run.returncode != 0 or not (d / "ossl-req.der").is_file():
        print(f"FAIL OpenSSL makes no request: {(run.stderr or run.stdout).strip()[:200]}")
        bad += 1
    if bad:
        print(f"{bad} disagreements")
        return 1
    refused = sum(1 for c in cases if c[2] == "refused")
    print(f"OpenSSL 4.1.1's ocsp verifies {len(cases) - refused} of /ca's ML-DSA answers, the CA's own and its delegate's, "
          f"with the status /ca gave, and refuses {refused} with a byte of its signature changed; as the CA's delegate it answers "
          f"/ca's {len(made)} requests and makes one of its own")
    return 0


def verify_page_answer(openssl: str, d: Path) -> int:
    run = ocsp(openssl, d, "-respin", "page-answer.der", "-reqin", "ossl-req.der", "-issuer", "issuing.pem", "-CAfile", "root.pem",
               "-verify_other", "untrusted.pem", "-resp_text")
    out = run.stdout + run.stderr
    ok = run.returncode == 0 and "Response verify OK" in out and "Nonce Verify error" not in out
    status = re.search(r"Cert Status: (\w+)", out)
    if not ok or not status or status.group(1) != "good":
        print(f"FAIL OpenSSL does not take /ca's answer to its request: {out.strip()[:300]}")
        return 1
    print("OpenSSL 4.1.1's ocsp verifies /ca's answer, as the CA's delegate, to its own request: "
          "its SHA-1 CertID and 16-octet nonce echoed, the end entity good")
    return 0


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[1] not in ("answer", "verify-page-answer"):
        print(__doc__)
        return 2
    openssl, d = sys.argv[2], Path(sys.argv[3])
    return answer(openssl, d) if sys.argv[1] == "answer" else verify_page_answer(openssl, d)


if __name__ == "__main__":
    sys.exit(main())
