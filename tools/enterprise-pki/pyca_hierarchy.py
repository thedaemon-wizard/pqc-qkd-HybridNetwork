"""pyca/cryptography makes an ML-DSA hierarchy of /ca's shape, for the page's checks to read (CI job enterprise-pki,
checklist row 4.4h.49).

    python -I tools/enterprise-pki/pyca_hierarchy.py <out>

writes, as PEM:
  - 0-root.pem (ML-DSA-87, self-signed), 1-intermediate.pem (ML-DSA-65, pathLen 1), 2-issuing.pem (ML-DSA-65,
    pathLen 0) and 3-end-entity.pem (ML-DSA-44), with the extensions /ca gives its own tiers: basicConstraints and
    keyUsage, both critical, and the key identifiers;
  - 1-intermediate-request.pem, 2-issuing-request.pem and 3-end-entity-request.pem, each tier's PKCS#10 request
    signed with its own key, which its issuer then signs from;
  - crl-empty.pem, the issuing CA's CRL with no entry, and crl-revoked.pem, its next CRL listing the end entity, each
    a v2 CRL with the authority key identifier and a cRLNumber (1 and 2), as RFC 5280 section 5.2.3 requires.
The keys are made fresh each run and not written: nothing of it is published, and the fixtures keep only what a
relying party sees. The validity periods nest as /ca's do (a year, nine months, six months, a month), from a minute
before now.
"""

import datetime
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID

ORG = "PQC-QKD Hybrid PoC lab, made by pyca/cryptography"
TIERS = [
    # file, common name, key, days, pathLen (None for the end entity)
    ("0-root", "Lab root CA (simulated)", mldsa.MLDSA87PrivateKey, 365, None),
    ("1-intermediate", "Lab intermediate CA (simulated)", mldsa.MLDSA65PrivateKey, 270, 1),
    ("2-issuing", "Lab issuing CA (simulated)", mldsa.MLDSA65PrivateKey, 180, 0),
    ("3-end-entity", "Lab end entity (simulated)", mldsa.MLDSA44PrivateKey, 30, None),
]


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG)])


def ca_usage(ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=not ca, content_commitment=False, key_encipherment=False,
                         data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                         encipher_only=False, decipher_only=False)


def pem(path: Path, data: bytes) -> None:
    path.write_bytes(data)


def main(out: str) -> int:
    d = Path(out)
    d.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    start = now - datetime.timedelta(minutes=1)
    keys, certs = [], []
    for i, (file, cn, key_class, days, path_len) in enumerate(TIERS):
        key = key_class.generate()
        keys.append(key)
        root = i == 0
        is_ca = i < 3
        subject, subject_key = name(cn), key.public_key()
        if not root:
            request = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, None)
            pem(d / f"{file}-request.pem", request.public_bytes(serialization.Encoding.PEM))
            # The issuer signs from the request, as /ca's CA answers one: its subject and key, once its signature verifies.
            if not request.is_signature_valid:
                raise SystemExit(f"the {file} request does not verify")
            subject, subject_key = request.subject, request.public_key()
        issuer_cert = certs[i - 1] if not root else None
        builder = (x509.CertificateBuilder()
                   .subject_name(subject)
                   .issuer_name(subject if root else issuer_cert.subject)
                   .public_key(subject_key)
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(start)
                   .not_valid_after(start + datetime.timedelta(days=days))
                   .add_extension(x509.BasicConstraints(ca=is_ca, path_length=path_len), critical=True)
                   .add_extension(ca_usage(is_ca), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key), critical=False))
        if not root:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()), critical=False)
        cert = builder.sign(keys[i - 1] if not root else key, None)
        certs.append(cert)
        pem(d / f"{file}.pem", cert.public_bytes(serialization.Encoding.PEM))
    issuing, issuing_key, ee = certs[2], keys[2], certs[3]
    for number, file, entries in [(1, "crl-empty", []), (2, "crl-revoked", [ee.serial_number])]:
        builder = (x509.CertificateRevocationListBuilder()
                   .issuer_name(issuing.subject)
                   .last_update(now)
                   .next_update(now + datetime.timedelta(days=7))
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuing.public_key()),
                                  critical=False)
                   .add_extension(x509.CRLNumber(number), critical=False))
        for serial in entries:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now).build())
        crl = builder.sign(issuing_key, None)
        pem(d / f"{file}.pem", crl.public_bytes(serialization.Encoding.PEM))
    print(f"pyca/cryptography made an ML-DSA hierarchy of /ca's shape, three requests and two CRLs of its issuing CA in {d}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: pyca_hierarchy.py <out>")
    sys.exit(main(sys.argv[1]))
