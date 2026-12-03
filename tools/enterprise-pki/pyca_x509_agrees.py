"""pyca/cryptography checks the ML-DSA hierarchies /ca makes (CI job enterprise-pki, checklist row 4.4h.49).

The directory is the enterprise-pki/ that services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts writes
with PKI_EXPORT_DIR set. For each hierarchy in cases.tsv whose four tiers are ML-DSA alone (eleven: good, and broken
in each of the ten ways /ca breaks a hierarchy or its CRL):
  - every request (PKCS#10, RFC 2986) is checked with CertificateSigningRequest.is_signature_valid;
  - the path from the root, taken as the trust anchor, to the end entity is validated by pyca's X.509 verifier
    (cryptography.x509.verification) a minute after the hierarchy was made. Its CA policy is pyca's own Web PKI
    default, which requires basicConstraints and keyUsage with keyCertSign in a CA certificate; the end entity's
    extensions are taken as they are (ExtensionPolicy.permit_all), as /ca's end entity carries no subjectAltName,
    which the Web PKI default for an end entity requires;
  - pyca's verifier does not check revocation, so the end entity's is checked here from the issuing CA's CRL with
    pyca's CRL API, as RFC 5280 section 6.3 reads: the CRL's signature under the issuing CA's key
    (CertificateRevocationList.is_signature_valid), cRLSign in the issuing CA's keyUsage, the CRL's issuer, its
    nextUpdate, and the end entity's serial among its entries.
A good hierarchy, the one whose end entity outlives its issuer (RFC 5280 does not forbid it) and the one whose CRL
number does not increase (only a relying party that remembers the last number can tell) must be valid with every
request verifying, as Bouncy Castle finds them (tools/enterprise-pki/CaAgrees.java). intermediate-not-ca,
path-length and no-cert-sign must be refused by pyca's verifier for the reason /ca names; revoked, stale-crl,
crl-other-key and no-crl-sign by the CRL, for the reason /ca names. request-signature must have an end-entity
request that does not verify, and no end entity. The hierarchies with a composite at any tier are left to Bouncy
Castle and the LAMPS reference code: pyca/cryptography has no composite ML-DSA.

    python -I tools/enterprise-pki/pyca_x509_agrees.py <PKI_EXPORT_DIR>/enterprise-pki

Exits 1 on any disagreement, or when there is nothing to check.
"""

import datetime
import sys
from pathlib import Path

import cryptography
from cryptography import x509
from cryptography.x509 import verification

TIERS = ["root", "intermediate", "issuing", "end-entity"]
ML_DSA = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
# pyca's reason for each breakage its verifier refuses (RFC 5280 section 6.1.4, steps (k), (l) and (n)).
PATH_REFUSED = {
    "intermediate-not-ca": "basicConstraints.cA must be asserted in a CA certificate",
    "path-length": "path length constraint violated",
    "no-cert-sign": "keyUsage.keyCertSign must be asserted in a CA certificate",
}
# The reason this script gives for each breakage of the CRL or of revocation, read with pyca's CRL API.
CRL_REFUSED = {
    "revoked": "the end entity's serial is on the issuing CA's CRL",
    "stale-crl": "the CRL's nextUpdate has passed",
    "crl-other-key": "the CRL's signature does not verify under the issuing CA's key",
    "no-crl-sign": "the issuing CA's keyUsage does not assert cRLSign",
}
VALID = {"-", "beyond-issuer", "crl-number"}

problems = 0


def fail(label: str, what: str) -> None:
    global problems
    problems += 1
    print(f"FAIL {label}: {what}")


def load(path: Path):
    return x509.load_pem_x509_certificate(path.read_bytes()) if path.exists() else None


def crl_reasons(crl: x509.CertificateRevocationList, issuing: x509.Certificate, ee: x509.Certificate,
                at: datetime.datetime) -> list[str]:
    """What is wrong with the end entity's revocation status, in the order RFC 5280 section 6.3.3 checks it."""
    reasons = []
    if crl.issuer != issuing.subject:
        reasons.append("the CRL's issuer is not the issuing CA")
    if crl.next_update_utc is None or crl.next_update_utc < at:
        reasons.append(CRL_REFUSED["stale-crl"])
    if not issuing.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
        reasons.append(CRL_REFUSED["no-crl-sign"])
    if not crl.is_signature_valid(issuing.public_key()):
        reasons.append(CRL_REFUSED["crl-other-key"])
    if crl.get_revoked_certificate_by_serial_number(ee.serial_number) is not None:
        reasons.append(CRL_REFUSED["revoked"])
    return reasons


def main(directory: str) -> int:
    root = Path(directory)
    rows = [line.split("\t") for line in (root / "cases.tsv").read_text(encoding="utf-8").splitlines() if line]
    checked = skipped = requests = refused = crls = 0
    for label, broken, _tier, made, algs in rows:
        if not set(algs.split(",")) <= ML_DSA:
            skipped += 1
            continue
        checked += 1
        at = datetime.datetime.fromtimestamp(int(made) / 1000, datetime.UTC) + datetime.timedelta(minutes=1)
        stem = root / "hierarchies" / label
        certs = [load(Path(f"{stem}-{i}-{t}.pem")) for i, t in enumerate(TIERS)]
        bad_requests = []
        for i, t in enumerate(TIERS[1:], start=1):
            request = x509.load_pem_x509_csr(Path(f"{stem}-{i}-{t}-request.pem").read_bytes())
            if request.is_signature_valid:
                requests += 1
            else:
                bad_requests.append(t)
        if broken == "request-signature":
            if bad_requests != ["end-entity"] or certs[3] is not None:
                fail(label, f"expected only the end entity's request to fail and no end entity, got {bad_requests}, "
                            f"end entity {'present' if certs[3] else 'absent'}")
            else:
                refused += 1
            continue
        if bad_requests:
            fail(label, f"requests that do not verify: {bad_requests}")
        policy = verification.PolicyBuilder().store(verification.Store([certs[0]])).time(at).extension_policies(
            ca_policy=verification.ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=verification.ExtensionPolicy.permit_all())
        try:
            policy.build_client_verifier().verify(certs[3], certs[1:3])
            path_error = None
        except verification.VerificationError as e:
            path_error = str(e)
        if broken in PATH_REFUSED:
            if path_error is None or PATH_REFUSED[broken] not in path_error:
                fail(label, f"expected the path refused for \"{PATH_REFUSED[broken]}\", got {path_error!r}")
            else:
                refused += 1
            continue
        if path_error is not None:
            fail(label, f"the path is refused: {path_error}")
            continue
        crl = x509.load_pem_x509_crl(Path(f"{stem}-crl.pem").read_bytes())
        crls += 1
        reasons = crl_reasons(crl, certs[2], certs[3], at)
        if broken in CRL_REFUSED:
            if reasons != [CRL_REFUSED[broken]]:
                fail(label, f"expected the CRL to refuse for \"{CRL_REFUSED[broken]}\" alone, got {reasons}")
            else:
                refused += 1
        elif broken in VALID:
            if reasons:
                fail(label, f"expected valid, the CRL says {reasons}")
        else:
            fail(label, f"a breakage this script does not know: {broken}")
    if checked == 0:
        print("FAIL nothing to check")
        return 1
    if problems == 0:
        print(f"pyca/cryptography {cryptography.__version__} agrees with /ca on {checked} ML-DSA hierarchies: "
              f"{requests} requests verify, {refused} broken ones are refused for the reason /ca names, "
              f"{crls} CRLs read; {skipped} with composites are left to Bouncy Castle and the LAMPS reference code")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: pyca_x509_agrees.py <PKI_EXPORT_DIR>/enterprise-pki")
    sys.exit(main(sys.argv[1]))
