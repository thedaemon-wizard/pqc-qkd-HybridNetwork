"""zlint agrees with /ca on what it makes (CI job enterprise-pki, checklist row 4.4h.86).

Reads what src/lib/pki/enterprisePkiExport.test.ts writes under enterprise-pki/ (PKI_EXPORT_DIR) and lints each
document with the zlint built from submodules/zlint (the tag v3.7.4-rc1), its command-line program run once per
file with the lints of two sources, RFC 5280 and RFC 9881 (-includeSources RFC5280,RFC9881):

- every certificate of every hierarchy, every issuing CA's CRL, and the issuing CA and ML-KEM certificate of each
  CMP exchange (the CMP certificates' algorithms are read from their own DER, which cases.tsv does not list).

What zlint can say about them, and so what this expects at info and above:

- Nothing, except one thing it cannot know. zlint takes a certificate as self-signed only if it verifies the
  signature, and it verifies no composite of RFC 10073, so on each root with a composite key it applies the rule
  that a certificate other than a self-signed one must carry an authority key identifier with a keyIdentifier
  (error e_ext_authority_key_identifier_no_key_identifier). pkilint says the same of the same roots, as a notice; reported as zmap/zlint#1132.
- Two of the ways /ca breaks a hierarchy are visible in one certificate, and zlint names each as an error, with
  ML-DSA and with composites: intermediate-not-ca, e_ext_key_usage_cert_sign_without_ca on the intermediate
  (keyCertSign without cA), and no-cert-sign, e_path_len_constraint_improperly_included on the issuing CA (RFC 5280's
  basic constraints allow pathLenConstraint only with cA and keyCertSign, and /ca takes keyCertSign away). The other
  broken cases are faults of a path, a time, a revocation or a signature, which a linter of one document does not
  see.
- RFC 9881's three lints must not pass by not applying: e_mldsa_key_usages must pass on every certificate with an
  ML-DSA key, e_mldsa_sig_alg_params_not_absent on every certificate an ML-DSA key signed, and
  e_crl_mldsa_sig_alg_params_not_absent on every CRL an ML-DSA key signed.

zlint's OCSP lints are not run: v3.7.4-rc1 refuses -includeSources RFC6960, which zmap/zlint#1138 proposes to accept.

Anything else is a FAIL line. The last line is the summary the CI step compares. Usage:
  python3 zlint_agrees.py <zlint binary> <enterprise-pki/>
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

TIERS = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"]
SOURCES = "RFC5280,RFC9881"
REPORTED = {"info", "warn", "error", "fatal"}
COMPOSITE_ROOT = "error e_ext_authority_key_identifier_no_key_identifier"
# The broken cases zlint sees, the tier it sees them in, and the finding that names the fault.
FAULTS = {
    "intermediate-not-ca": ("1-intermediate", "error e_ext_key_usage_cert_sign_without_ca"),
    "no-cert-sign": ("2-issuing", "error e_path_len_constraint_improperly_included"),
}
KEY_USAGES = "e_mldsa_key_usages"
SIG_PARAMS = "e_mldsa_sig_alg_params_not_absent"
CRL_SIG_PARAMS = "e_crl_mldsa_sig_alg_params_not_absent"


def lint(zlint: str, path: Path) -> dict[str, str]:
    """Each lint's result for one PEM document, as zlint's JSON report gives it."""
    r = subprocess.run([zlint, "-includeSources", SOURCES, str(path)], capture_output=True, text=True)
    if r.returncode != 0 or not r.stdout.strip():
        raise SystemExit(f"zlint did not lint {path.name}: exit {r.returncode}, {r.stderr.strip()[:300]}")
    return {name: res.get("result", "") for name, res in json.loads(r.stdout).items()}


def findings(results: dict[str, str]) -> set[str]:
    return {f"{state} {name}" for name, state in results.items() if state in REPORTED}


def is_mldsa(alg: str) -> bool:
    return alg.startswith("ML-DSA-")


# id-ml-dsa-44, -65 and -87 (RFC 9881 section 2), for the CMP certificates, whose algorithms cases.tsv does not list.
MLDSA_OIDS = {"2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19"}


def _tlv(b: bytes, i: int) -> tuple[int, int, int]:
    """The tag at b[i], and where its contents start and end (DER, definite lengths)."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, i, i + n


def _children(b: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        tag, s, e = _tlv(b, i)
        out.append((tag, s, e))
        i = e
    return out


def _oid(b: bytes) -> str:
    arcs, v = [], 0
    for byte in b:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(v)
            v = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(map(str, [first, arcs[0] - 40 * first, *arcs[1:]]))


def key_and_signature_oids(pem: Path) -> tuple[str, str]:
    """The OIDs of a certificate's subject public key and of the algorithm that signed it."""
    der = base64.b64decode("".join(l for l in pem.read_text().splitlines() if l and not l.startswith("-----")))
    _, s, e = _tlv(der, 0)
    (_, ts, te), (_, as_, ae) = _children(der, s, e)[:2]
    fields = [c for c in _children(der, ts, te) if c[0] != 0xA0]
    _, ks, ke = fields[5]
    _, kas, kae = _children(der, ks, ke)[0]
    _, ko, koe = _children(der, kas, kae)[0]
    _, so, soe = _children(der, as_, ae)[0]
    return _oid(der[ko:koe]), _oid(der[so:soe])


def main(zlint: str, directory: str) -> int:
    d = Path(directory)
    fails: list[str] = []
    counts = {"certificates": 0, "crls": 0, "keys": 0, "signatures": 0, "crl_signatures": 0, "composite_roots": 0,
              "faults": 0}

    def expect(what: str, got: set[str], want: set[str]) -> None:
        if got != want:
            fails.append(f"FAIL {what}: expected {sorted(want) or 'nothing'}, got {sorted(got) or 'nothing'}")

    def applies(what: str, results: dict[str, str], name: str, counter: str) -> None:
        if results.get(name) != "pass":
            fails.append(f"FAIL {what}: {name} should apply and pass, got {results.get(name) or 'no result'}")
        else:
            counts[counter] += 1

    for line in (d / "cases.tsv").read_text().splitlines():
        label, broken, _tier, _made_at, algs = line.split("\t")
        alg_of = dict(zip(TIERS, algs.split(",")))
        fault = FAULTS.get(broken)
        stem = d / "hierarchies" / label
        present = [t for t in TIERS if (stem.parent / f"{label}-{t}.pem").exists()]
        for i, t in enumerate(present):
            results = lint(zlint, stem.parent / f"{label}-{t}.pem")
            want = set()
            if t == "0-root" and not is_mldsa(alg_of[t]):
                want.add(COMPOSITE_ROOT)
                counts["composite_roots"] += 1
            if fault and fault[0] == t:
                want.add(fault[1])
                counts["faults"] += 1
            expect(f"{label} {t}", findings(results), want)
            counts["certificates"] += 1
            if is_mldsa(alg_of[t]):
                applies(f"{label} {t}", results, KEY_USAGES, "keys")
            signer = alg_of[t] if i == 0 else alg_of[present[i - 1]]
            if is_mldsa(signer):
                applies(f"{label} {t}", results, SIG_PARAMS, "signatures")
        crl = stem.parent / f"{label}-crl.pem"
        if crl.exists():
            results = lint(zlint, crl)
            expect(f"{label} CRL", findings(results), set())
            counts["crls"] += 1
            if is_mldsa(alg_of["2-issuing"]):
                applies(f"{label} CRL", results, CRL_SIG_PARAMS, "crl_signatures")

    for cert in sorted((d / "cmp").glob("*-certificate.pem")):
        case = cert.name.removesuffix("-certificate.pem")
        ca = cert.with_name(f"{case}-ca.pem")
        for what, path in ((f"cmp {case} issuing CA", ca), (f"cmp {case} ML-KEM certificate", cert)):
            results = lint(zlint, path)
            key, signature = key_and_signature_oids(path)
            expect(what, findings(results), set())
            counts["certificates"] += 1
            if key in MLDSA_OIDS:
                applies(what, results, KEY_USAGES, "keys")
            if signature in MLDSA_OIDS:
                applies(what, results, SIG_PARAMS, "signatures")

    for f in fails:
        print(f)
    if fails:
        return 1
    print(f"zlint 3.7.4-rc1 ({SOURCES}) agrees with /ca: {counts['certificates']} certificates and {counts['crls']} CRLs; "
          f"RFC 9881's lints apply and pass on {counts['keys']} ML-DSA keys, {counts['signatures']} ML-DSA certificate "
          f"signatures and {counts['crl_signatures']} ML-DSA CRL signatures; {counts['faults']} broken certificates "
          f"named for the fault /ca names, and otherwise only what it cannot verify: "
          f"{counts['composite_roots']} composite roots it does not take as self-signed")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__.rsplit("Usage:", 1)[1])
    sys.exit(main(sys.argv[1], sys.argv[2]))
