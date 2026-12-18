"""pyHanko 0.38.2 and the lab sign PDFs with ML-DSA-65 and check each other's signatures (CI job pyhanko, checklist
rows 4.4f.31 and 4.4f.32).

A PDF signature is a CMS SignedData over the file's /ByteRange, embedded in the signature dictionary's /Contents
(ISO 32000-2:2020 section 12.8). The directory is the pyhanko/ that
services/webui-frontend/src/lib/pki/pdfSignatureExport.test.ts writes with PYHANKO_EXPORT_DIR set: an ML-DSA
hierarchy of /ca's (root.pem, intermediate.pem, issuing.pem, end-entity.pem, the end entity ML-DSA-65 and its key
end-entity.key), another end entity of the same issuing CA (other-end-entity.pem) and the root of another hierarchy of
the same name (other-root.pem). Three steps, each run as the job runs it:

  sign   writes test.pdf, a one-page PDF this script makes byte for byte (its SHA-256 pinned below), and pyHanko signs
         it as the end entity with SHA-512, its intermediate and issuing CA in the SignedData's certificates:
         pyhanko-ml-dsa-65.pdf (/adbe.pkcs7.detached, pyHanko's default), pyhanko-pades.pdf (/ETSI.CAdES.detached,
         PAdES), pyhanko-wrong-certificate.pdf (the end entity's key, other-end-entity.pem named as the signer) and
         pyhanko-default-digest.pdf (no digest asked for, pyHanko's choice); pyhanko-byte-changed.pdf is
         pyhanko-ml-dsa-65.pdf with one byte of the page's text changed. For the lab, pyHanko prepares test.pdf for an
         external signer (PdfSigner.async_digest_doc_for_signing with an ExternalSigner): lab-prepared.pdf, its /Contents
         zeros, and lab-prepared.json, what PdfTBSDocument.finish_signing needs to fill it later. cases.tsv lists the
         nine cases both sides are held to.
  embed  once the lab has signed the bytes lab-prepared.pdf's /ByteRange names (lab-ml-dsa-65.p7s, and
         lab-wrong-certificate.p7s naming other-end-entity.pem), checks that each SignedData's message-digest attribute
         is the SHA-512 pyHanko computed over that range, and has PdfTBSDocument.finish_signing embed each:
         lab-ml-dsa-65.pdf and lab-wrong-certificate.pdf; lab-byte-changed.pdf is lab-ml-dsa-65.pdf with the same byte
         changed.
  check  validates each case of cases.tsv with pyHanko's validator (validate_pdf_signature) against the trust anchor
         the case names, with no fetching and no network, and the signer's keyUsage asked to be digitalSignature, the
         one /ca's end entity asserts. A case verifies when pyHanko finds the signature intact, valid and trusted, over
         the entire file, with SHA-512 and ML-DSA-65; otherwise it is refused, and the reason is pyHanko's: the
         signed range's digest does not match (not intact), the signature does not verify (not valid) or no path to
         the trust anchor (not trusted). Then the two known differences, each pinned: pyHanko's default key usage
         (nonRepudiation) leaves the good signature intact and valid but untrusted; and pyhanko-default-digest.pdf,
         which pyHanko 0.38.2 signs with SHA-256 for ML-DSA-65 (select_suitable_signing_md falls back to its
         DEFAULT_MD for a key it does not size), is refused by pyHanko's own validator, SHA-256 not being among RFC 9882
         Table 1's digests for ML-DSA-65 (pyHanko's master changed the default on 2026-12-06, commit 5140382c3c, after
         this release).

No query is sent: the socket module's connect and name lookup are disabled before pyHanko is imported.

    python -I tools/pyhanko/pyhanko_agrees.py sign|embed|check <PYHANKO_EXPORT_DIR>/pyhanko

check exits 1 on any disagreement, or when there is nothing to check.
"""

import asyncio
import hashlib
import io
import json
import logging
import socket
import sys
import warnings
from importlib.metadata import version
from pathlib import Path


def _no_network(*_args, **_kwargs):
    raise RuntimeError("this checker reads and writes files only; it opens no connection and looks up no name")


# Before pyHanko is imported. asyncio, which pyHanko's validator runs on, still makes its own socket pair; nothing may
# connect or resolve a name.
socket.socket.connect = _no_network  # type: ignore[method-assign]
socket.socket.connect_ex = _no_network  # type: ignore[method-assign]
socket.create_connection = _no_network  # type: ignore[assignment]
socket.getaddrinfo = _no_network  # type: ignore[assignment]

# cryptography 51 deprecates DSA, which pyHanko imports; nothing here uses DSA.
warnings.filterwarnings("ignore", message="DSA is deprecated")


class _Reasons(logging.Handler):
    """pyHanko's validator logs why it refuses, with a traceback; this keeps the message of each, for the report."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record):
        exc = record.exc_info[1] if record.exc_info else None
        self.messages.append(str(exc) if exc else record.getMessage())


REASONS = _Reasons()
for _name in ("pyhanko", "pyhanko_certvalidator"):
    logging.getLogger(_name).addHandler(REASONS)
    logging.getLogger(_name).propagate = False

from asn1crypto import cms  # noqa: E402
from pyhanko.keys import load_cert_from_pemder, load_private_key_from_pemder  # noqa: E402
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter  # noqa: E402
from pyhanko.pdf_utils.reader import PdfFileReader  # noqa: E402
from pyhanko.sign import signers  # noqa: E402
from pyhanko.sign.fields import SigSeedSubFilter  # noqa: E402
from pyhanko.sign.signers.pdf_byterange import PreparedByteRangeDigest  # noqa: E402
from pyhanko.sign.signers.pdf_signer import PdfSignatureMetadata, PdfSigner, PdfTBSDocument  # noqa: E402
from pyhanko.sign.validation import validate_pdf_signature  # noqa: E402
from pyhanko.sign.validation.settings import KeyUsageConstraints  # noqa: E402
from pyhanko.sign.validation.status import SignatureCoverageLevel  # noqa: E402
from pyhanko_certvalidator import ValidationContext  # noqa: E402
from pyhanko_certvalidator.registry import SimpleCertificateStore  # noqa: E402

PAGE_TEXT = b"A contract the lab and pyHanko each sign with ML-DSA-65"
TEST_PDF_SHA256 = "b4654a95052e6187c9c6f2cb6dacae2074d69b1da99c13630f2264785a292bfd"
# Room for the lab's SignedData in lab-prepared.pdf: hexadecimal digits, twice the DER's octets.
RESERVED = 65536
FIELD = "Signature1"
# The ExternalSigner's placeholder signature, for sizing: an ML-DSA-65 signature's length (FIPS 204 Table 2).
ML_DSA_65_SIGNATURE_LENGTH = 3309
KEY_USAGE = KeyUsageConstraints(key_usage={"digital_signature"})
# pyHanko's verdict on each: digest, intact, valid, trusted, the AdES indication, and the reason it logs.
KNOWN_DIFFERENCES = [
    ("pyhanko-ml-dsa-65.pdf with pyHanko's default key usage (nonRepudiation)", "pyhanko-ml-dsa-65.pdf", None,
     ("sha512", True, True, False, "AdESIndeterminate.CHAIN_CONSTRAINTS_FAILURE",
      "The active key usage policy requires at least one of the key usage extensions non repudiation to be present.")),
    ("pyhanko-default-digest.pdf, signed with the digest pyHanko chooses for ML-DSA-65", "pyhanko-default-digest.pdf",
     KEY_USAGE, ("sha256", True, True, False, "AdESIndeterminate.CRYPTO_CONSTRAINTS_FAILURE",
      "Digest algorithm sha256 does not match value implied by signature algorithm mldsa65 "
      "[AdESIndeterminate.CRYPTO_CONSTRAINTS_FAILURE]")),
]
CASES = [
    ("pyhanko-ml-dsa-65.pdf", "root.pem", "verifies"),
    ("pyhanko-pades.pdf", "root.pem", "verifies"),
    ("pyhanko-byte-changed.pdf", "root.pem", "refused"),
    ("pyhanko-wrong-certificate.pdf", "root.pem", "refused"),
    ("pyhanko-ml-dsa-65.pdf", "other-root.pem", "refused"),
    ("lab-ml-dsa-65.pdf", "root.pem", "verifies"),
    ("lab-byte-changed.pdf", "root.pem", "refused"),
    ("lab-wrong-certificate.pdf", "root.pem", "refused"),
    ("lab-ml-dsa-65.pdf", "other-root.pem", "refused"),
]


def test_pdf() -> bytes:
    """One page, Helvetica, one line of text; the cross-reference table at the offsets this writes."""
    content = b"BT /F1 18 Tf 72 770 Td (" + PAGE_TEXT + b") Tj ET\n"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f\r\n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n\r\n" % offset
    file_id = hashlib.sha256(content).hexdigest()[:32].encode()
    out += b"trailer\n<< /Size %d /Root 1 0 R /ID [<%s> <%s>] >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, file_id, file_id, xref)
    return bytes(out)


def with_text_changed(pdf: bytes) -> bytes:
    """One byte of the page's text changed: inside the first range of the /ByteRange, the file's length the same."""
    at = pdf.index(b"(" + PAGE_TEXT) + 1
    out = bytearray(pdf)
    out[at] ^= 0x01
    return bytes(out)


def pem(d: Path, name: str):
    return load_cert_from_pemder(str(d / name))


def sign_with_pyhanko(pdf: bytes, cert, key, chain, md, subfilter=None) -> bytes:
    signer = signers.SimpleSigner(signing_cert=cert, signing_key=key,
                                  cert_registry=SimpleCertificateStore.from_certs(chain))
    meta = PdfSignatureMetadata(field_name=FIELD, md_algorithm=md, subfilter=subfilter)
    return signers.sign_pdf(IncrementalPdfFileWriter(io.BytesIO(pdf)), meta, signer=signer).getvalue()


def sign(d: Path) -> None:
    pdf = test_pdf()
    got = hashlib.sha256(pdf).hexdigest()
    if got != TEST_PDF_SHA256:
        raise SystemExit(f"test.pdf has SHA-256 {got}, not the pinned {TEST_PDF_SHA256}")
    (d / "test.pdf").write_bytes(pdf)
    ee, other = pem(d, "end-entity.pem"), pem(d, "other-end-entity.pem")
    chain = [pem(d, "intermediate.pem"), pem(d, "issuing.pem")]
    key = load_private_key_from_pemder(str(d / "end-entity.key"), None)
    good = sign_with_pyhanko(pdf, ee, key, chain, "sha512")
    (d / "pyhanko-ml-dsa-65.pdf").write_bytes(good)
    (d / "pyhanko-pades.pdf").write_bytes(sign_with_pyhanko(pdf, ee, key, chain, "sha512", SigSeedSubFilter.PADES))
    (d / "pyhanko-wrong-certificate.pdf").write_bytes(sign_with_pyhanko(pdf, other, key, chain, "sha512"))
    (d / "pyhanko-default-digest.pdf").write_bytes(sign_with_pyhanko(pdf, ee, key, chain, None))
    (d / "pyhanko-byte-changed.pdf").write_bytes(with_text_changed(good))

    external = signers.ExternalSigner(signing_cert=ee, cert_registry=SimpleCertificateStore.from_certs(chain),
                                      signature_value=ML_DSA_65_SIGNATURE_LENGTH)
    meta = PdfSignatureMetadata(field_name=FIELD, md_algorithm="sha512")
    prepared, _tbs, output = asyncio.run(PdfSigner(meta, signer=external).async_digest_doc_for_signing(
        IncrementalPdfFileWriter(io.BytesIO(pdf)), bytes_reserved=RESERVED))
    (d / "lab-prepared.pdf").write_bytes(output.getvalue())
    (d / "lab-prepared.json").write_text(json.dumps({
        "document_digest": prepared.document_digest.hex(),
        "reserved_region_start": prepared.reserved_region_start,
        "reserved_region_end": prepared.reserved_region_end,
    }, indent=1) + "\n")
    (d / "cases.tsv").write_text("".join("\t".join(c) + "\n" for c in CASES))
    print(f"pyHanko {version('pyHanko')} signed test.pdf (SHA-256 {got}) four ways and prepared it for the lab: "
          f"/Contents has room for {RESERVED // 2} octets")


def embed(d: Path) -> None:
    prepared = (d / "lab-prepared.pdf").read_bytes()
    meta = json.loads((d / "lab-prepared.json").read_text())
    digest = PreparedByteRangeDigest(document_digest=bytes.fromhex(meta["document_digest"]),
                                     reserved_region_start=meta["reserved_region_start"],
                                     reserved_region_end=meta["reserved_region_end"])
    for stem in ("lab-ml-dsa-65", "lab-wrong-certificate"):
        der = (d / f"{stem}.p7s").read_bytes()
        signer_info = cms.ContentInfo.load(der)["content"]["signer_infos"][0]
        message_digest = next(a["values"][0].native for a in signer_info["signed_attrs"]
                              if a["type"].native == "message_digest")
        if message_digest != digest.document_digest:
            raise SystemExit(f"{stem}.p7s: its message-digest is not the SHA-512 pyHanko computed over the /ByteRange")
        out = io.BytesIO(prepared)
        PdfTBSDocument.finish_signing(out, digest, der)
        (d / f"{stem}.pdf").write_bytes(out.getvalue())
    (d / "lab-byte-changed.pdf").write_bytes(with_text_changed((d / "lab-ml-dsa-65.pdf").read_bytes()))
    print("pyHanko embedded the lab's two SignedData in lab-prepared.pdf; each message-digest is pyHanko's SHA-512 "
          "of the /ByteRange")


def validate(d: Path, pdf: str, root: str, key_usage=KEY_USAGE):
    REASONS.messages.clear()
    reader = PdfFileReader(io.BytesIO((d / pdf).read_bytes()))
    if len(reader.embedded_signatures) != 1:
        raise SystemExit(f"{pdf}: {len(reader.embedded_signatures)} signatures, not one")
    context = ValidationContext(trust_roots=[pem(d, root)], allow_fetching=False)
    return validate_pdf_signature(reader.embedded_signatures[0], context, key_usage_settings=key_usage)


def verdict(status) -> tuple[str, str]:
    """pyHanko's verdict on a case, and its reason."""
    if not status.intact:
        return "refused", "not intact: the signed range's digest does not match the message-digest attribute"
    if not status.valid:
        return "refused", "not valid: the signature does not verify under the certificate it names"
    if not status.trusted:
        logged = REASONS.messages[-1] if REASONS.messages else "no reason logged"
        return "refused", f"not trusted: {status.trust_problem_indic}, {logged}"
    if status.coverage != SignatureCoverageLevel.ENTIRE_FILE:
        return "refused", f"covers {status.coverage}, not the entire file"
    if (status.md_algorithm, status.pkcs7_signature_mechanism) != ("sha512", "mldsa65"):
        return "refused", f"{status.md_algorithm} and {status.pkcs7_signature_mechanism}, not sha512 and mldsa65"
    return "verifies", "intact, valid and trusted, over the entire file, SHA-512 and ML-DSA-65"


def check(d: Path) -> int:
    rows = [line.split("\t") for line in (d / "cases.tsv").read_text().splitlines() if line]
    problems = 0
    reasons: dict[str, int] = {}
    for pdf, root, expected in rows:
        got, why = verdict(validate(d, pdf, root))
        label = f"{pdf} against {root}"
        if got != expected:
            problems += 1
            print(f"FAIL {label}: pyHanko {got} ({why}), the case says {expected}")
            continue
        print(f"ok {label}: {got} ({why})")
        if got == "refused":
            reasons[why.split(":")[0]] = reasons.get(why.split(":")[0], 0) + 1

    # The two known differences, each as pinned, with pyHanko's own reason.
    for label, pdf, key_usage, pinned in KNOWN_DIFFERENCES:
        status = validate(d, pdf, "root.pem", key_usage=key_usage)
        got = (status.md_algorithm, status.intact, status.valid, status.trusted, str(status.trust_problem_indic),
               REASONS.messages[-1] if REASONS.messages else "")
        if got != pinned:
            problems += 1
            print(f"FAIL known difference, {label}: pyHanko gives {got}, not {pinned}")
        else:
            print(f"ok known difference, {label}: {got[0]}, intact and valid, not trusted: {got[5]}")

    if not rows:
        print("FAIL nothing to check")
        return 1
    if problems:
        print(f"{len(rows)} cases, {problems} failed")
        return 1
    verified = sum(1 for r in rows if r[2] == "verifies")
    print(f"pyHanko {version('pyHanko')} agrees with the lab on {len(rows)} PDF signatures with ML-DSA-65: {verified} "
          f"verified (pyHanko's /adbe.pkcs7.detached and PAdES, the lab's), {len(rows) - verified} refused "
          f"({reasons.get('not intact', 0)} a byte changed in the signed range, {reasons.get('not valid', 0)} the wrong "
          f"certificate named, {reasons.get('not trusted', 0)} another trust anchor); with its default key usage, "
          f"nonRepudiation, the good signature is untrusted, and the SHA-256 it chooses by default for ML-DSA-65 its "
          f"own validator refuses")
    return 0


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("sign", "embed", "check"):
        print(__doc__.strip().splitlines()[-3].strip())
        return 2
    d = Path(sys.argv[2])
    if sys.argv[1] == "sign":
        sign(d)
        return 0
    if sys.argv[1] == "embed":
        embed(d)
        return 0
    return check(d)


if __name__ == "__main__":
    sys.exit(main())
