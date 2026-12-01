"""pkilint agrees with /ca on the structure of what it makes (CI job enterprise-pki, checklist row 4.4h.15).

Reads what src/lib/pki/enterprisePkiExport.test.ts writes under enterprise-pki/ (PKI_EXPORT_DIR) and lints it
with the pkilint installed from submodules/pkilint, through pkilint's own command-line programs run in this
process:

- every certificate of every hierarchy, and every ML-KEM certificate /ca issued by CMP: lint_pkix_cert (RFC 5280);
- every issuing CA's CRL: lint_crl -t CRL -p PKIX;
- every issuer and subject pair of a hierarchy, and the issuing CA and ML-KEM certificate of each CMP exchange:
  lint_pkix_signer_signee_cert_chain.

What pkilint can say about them, and so what this expects at NOTICE and above:

- Nothing, except where pkilint does not support an algorithm and says so. It reads no composite of RFC 10073 as a
  public key (NOTICE pkix.public_key_algorithm_unsupported on each certificate with one), and verifies no
  post-quantum signature (NOTICE pkix.unsupported_algorithm on each pair, and on each self-signed root
  pkix.aki_absent_self_issued_and_unsupported_algorithm: a self-issued certificate may omit its authority key
  identifier only if its signature can be verified some other way).
- Two of the ways /ca breaks a hierarchy are visible in one certificate, and pkilint names the same fault as an
  error: intermediate-not-ca, ERROR pkix.ee_certificate_keycertsign_keyusage_set on the intermediate (keyCertSign
  without cA), and no-cert-sign, ERROR pkix.ca_certificate_keycertsign_keyusage_not_set on the issuing CA. The
  other broken cases are faults of a path, a time, a revocation or a signature, which a linter of one document or
  one pair does not see.

Anything else is a FAIL line. The last line is the summary the CI step compares. Usage:
  python3 pkilint_agrees.py <enterprise-pki/>
"""

from __future__ import annotations

import contextlib
import csv
import importlib.metadata
import io
import sys
from pathlib import Path

from pkilint.bin import lint_crl, lint_pkix_cert, lint_pkix_signer_signee_cert_chain

TIERS = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"]
COMPOSITE_KEY = "NOTICE pkix.public_key_algorithm_unsupported"
ROOT_AKI = "NOTICE pkix.aki_absent_self_issued_and_unsupported_algorithm"
PAIR_SIGNATURE = "NOTICE pkix.unsupported_algorithm"
# The broken cases pkilint sees, the tier it sees them in, and the finding that names the fault.
FAULTS = {
    "intermediate-not-ca": ("1-intermediate", "ERROR pkix.ee_certificate_keycertsign_keyusage_set"),
    "no-cert-sign": ("2-issuing", "ERROR pkix.ca_certificate_keycertsign_keyusage_not_set"),
}


def findings(program, args: list[str]) -> set[str]:
    """The findings at NOTICE and above that one of pkilint's programs prints, as "SEVERITY code"."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        program.main(["lint", "-s", "NOTICE", "-f", "CSV", *args])
    rows = list(csv.reader(out.getvalue().splitlines()))
    if not rows or rows[0][:4] != ["node_path", "validator", "severity", "code"]:
        raise SystemExit(f"pkilint printed no findings table for {args}: {out.getvalue()[:200]!r}")
    return {f"{r[2]} {r[3]}" for r in rows[1:] if r}


def main(directory: str) -> int:
    d = Path(directory)
    fails: list[str] = []
    counts = {"certificates": 0, "crls": 0, "pairs": 0, "composite": 0, "faults": 0}

    def expect(what: str, got: set[str], want: set[str]) -> None:
        if got != want:
            fails.append(f"FAIL {what}: expected {sorted(want) or 'nothing'}, got {sorted(got) or 'nothing'}")

    for line in (d / "cases.tsv").read_text().splitlines():
        label, broken, _tier, _made_at, algs = line.split("\t")
        alg_of = dict(zip(TIERS, algs.split(",")))
        fault = FAULTS.get(broken)
        stem = d / "hierarchies" / label
        present = [t for t in TIERS if (stem.parent / f"{label}-{t}.pem").exists()]
        for t in present:
            want = set()
            if not alg_of[t].startswith("ML-DSA-"):
                want.add(COMPOSITE_KEY)
                counts["composite"] += 1
            if t == "0-root":
                want.add(ROOT_AKI)
            if fault and fault[0] == t:
                want.add(fault[1])
                counts["faults"] += 1
            expect(f"{label} {t}", findings(lint_pkix_cert, [str(stem.parent / f"{label}-{t}.pem")]), want)
            counts["certificates"] += 1
        for issuer, subject in zip(present, present[1:]):
            got = findings(lint_pkix_signer_signee_cert_chain,
                           [str(stem.parent / f"{label}-{issuer}.pem"), str(stem.parent / f"{label}-{subject}.pem")])
            expect(f"{label} {issuer} -> {subject}", got, {PAIR_SIGNATURE})
            counts["pairs"] += 1
        crl = stem.parent / f"{label}-crl.pem"
        if crl.exists():
            expect(f"{label} CRL", findings(lint_crl, ["-t", "CRL", "-p", "PKIX", str(crl)]), set())
            counts["crls"] += 1

    for cert in sorted((d / "cmp").glob("*-certificate.pem")):
        case = cert.name.removesuffix("-certificate.pem")
        expect(f"cmp {case} ML-KEM certificate", findings(lint_pkix_cert, [str(cert)]), set())
        got = findings(lint_pkix_signer_signee_cert_chain, [str(cert.with_name(f"{case}-ca.pem")), str(cert)])
        expect(f"cmp {case} issuing CA -> ML-KEM certificate", got, {PAIR_SIGNATURE})
        counts["certificates"] += 1
        counts["pairs"] += 1

    for f in fails:
        print(f)
    if fails:
        return 1
    print(f"pkilint {importlib.metadata.version('pkilint')} agrees with /ca: {counts['certificates']} certificates, "
          f"{counts['crls']} CRLs and {counts['pairs']} issuer-subject pairs; {counts['faults']} broken certificates "
          f"named for the fault /ca names, and otherwise only what it does not support: "
          f"{counts['composite']} composite keys and every post-quantum signature")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__.rsplit("Usage:", 1)[1])
    sys.exit(main(sys.argv[1]))
