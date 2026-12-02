#!/usr/bin/env python3
"""The LAMPS working group's reference code for composite ML-DSA checks what /ca makes (checklist row 4.4h.31).

Usage: lamps_composite_agrees.py LAMPS_SRC PKI_DIR CORPUS_DIR

LAMPS_SRC is src/ of github.com/lamps-wg/draft-composite-sigs at the commit the CI job enterprise-pki checks out:
generate_test_vectors.py, the code that made RFC 10073's Appendix E, imported from there and never copied here. It runs
in a virtual environment whose packages tools/enterprise-pki/lamps-requirements.txt pins with their hashes. PKI_DIR is
the enterprise-pki/ that src/lib/pki/enterprisePkiExport.test.ts writes; CORPUS_DIR is the negative corpus,
src/lib/pki/fixtures/negative-corpus-20261201.

Its ML-DSA is dilithium-py's, its composite construction the working group's own, and its traditional halves
pyca/cryptography's: none of them is the lab's (@noble), Bouncy Castle's or the OpenSSL command line's. Each public key
goes through its loadPK, which refuses a key not encoded as RFC 10073 section 4 defines.

- The hierarchies of cases.tsv: each tier's certificate under its issuer's key (the root under its own), each request
  under the key it carries, and the issuing CA's CRL under the issuing CA's key. Every signature must verify but the
  two /ca breaks on purpose: the end entity's request in request-signature, and the CRL in crl-other-key.
- RFC 10073 Appendix E: each of the 21 samples' self-signed certificate, s over m, and sWithContext over m with the
  appendix's context; neither with the other's context.
- The negative corpus's composite certificates: whether loadPK takes each key, and whether each signature verifies
  under its issuer's key. What the code says of each is pinned in CORPUS, so a change on either side shows.

It prints one line per disagreement and a summary, and exits 1 on any disagreement or when there is nothing to check.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.type import univ
from pyasn1_alt_modules import rfc2986, rfc5280

TIERS = ["root", "intermediate", "issuing", "end-entity"]

# What the reference code says of each composite certificate of the negative corpus: whether loadPK takes its key
# ("key"), and whether its signature verifies under its issuer's key ("sig"). Every corpus certificate is re-signed
# with its issuer's key, so each signature verifies but the one cut to its ML-DSA part (c24). The identifiers stand one
# a line: several on a line read, to gitleaks' generic-api-key rule, as an assignment of the second to the first.
_REFUSED_KEYS = {
    # Not encoded as RFC 10073 section 4 defines, so loadPK, which requires the key to re-serialise to its input, refuses:
    "c01-comp-ec-trad-short",
    "c02-comp-ec-extra-byte",
    "c03-comp-ec-mldsa44-part",
    "c04-comp-ec-no-trad",
    "c05-comp-ec-compressed",
    "c06-comp-ec-off-curve",
    "c07-comp-ec-p384-point",
    "c08-comp-ed25519-31",
    "c12-comp-rsa-as-spki",
}
# The rest it takes, as they are not its to check, where /ca's checks refuse them: an RSA key of another size than the
# algorithm names (c09 to c11, RFC 10073 section 6), NULL parameters (c13, c23), and key usages (c14 to c22).
CORPUS: dict[str, dict[str, bool]] = {
    id_: {"key": id_ not in _REFUSED_KEYS, "sig": id_ != "c24-comp-sig-mldsa-part-only"}
    for id_ in [
        "c01-comp-ec-trad-short",
        "c02-comp-ec-extra-byte",
        "c03-comp-ec-mldsa44-part",
        "c04-comp-ec-no-trad",
        "c05-comp-ec-compressed",
        "c06-comp-ec-off-curve",
        "c07-comp-ec-p384-point",
        "c08-comp-ed25519-31",
        "c09-comp-rsa2048-oid-3072-key",
        "c10-comp-rsa3072-oid-2048-key",
        "c11-comp-rsa2048-oid-1024-key",
        "c12-comp-rsa-as-spki",
        "c13-comp-spki-params-null",
        "c14-comp-ku-keyEncipherment",
        "c15-comp-ku-dataEncipherment",
        "c16-comp-ku-keyAgreement",
        "c17-comp-ku-encipherOnly",
        "c18-comp-ku-decipherOnly",
        "c19-comp-ku-keyAgreement-only",
        "c20-comp-ed25519-ku-keyEncipherment",
        "c21-comp-rsa-ku-keyEncipherment",
        "c22-comp-root-ku-keyEncipherment",
        "c23-comp-sigalg-params-null",
        "c24-comp-sig-mldsa-part-only",
    ]
}


def name_of(g, oid: str) -> str | None:
    names = [k for k, v in g.OID_TABLE.items() if v == univ.ObjectIdentifier(oid)]
    return names[0] if names and g.getNewInstanceByName(names[0]) is not None else None


def spki_key(der: bytes, spec) -> bytes:
    node, rest = der_decode(der, asn1Spec=spec)
    assert not rest
    if isinstance(spec, rfc5280.Certificate):
        return node["tbsCertificate"]["subjectPublicKeyInfo"]["subjectPublicKey"].asOctets()
    return node["certificationRequestInfo"]["subjectPKInfo"]["subjectPublicKey"].asOctets()


def loads(g, oid: str, key: bytes) -> tuple[object | None, str]:
    """The reference code's instance for `oid` with `key` loaded, or None and why."""
    name = name_of(g, oid)
    if name is None:
        return None, f"{oid} is not one of its algorithms"
    inst = g.getNewInstanceByName(name)
    try:
        inst.loadPK(key)
    except Exception as e:  # noqa: BLE001 -- any refusal of the key is the answer
        return None, f"loadPK refuses the key: {e!r}"
    return inst, name


def verifies(inst, signature: bytes, message: bytes, ctx: bytes = b"") -> bool:
    try:
        inst.verify(signature, message, ctx) if ctx else inst.verify(signature, message)
        return True
    except Exception:  # noqa: BLE001 -- InvalidSignature, or a signature it cannot split
        return False


def main() -> int:
    lamps, pki, corpus = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    sys.path.insert(0, str(lamps))
    import generate_test_vectors as g  # noqa: E402 -- from the pinned checkout

    failures: list[str] = []
    counts = {"signatures": 0, "refused on purpose": 0, "samples": 0, "corpus": 0}

    def expect(ok: bool, what: str) -> None:
        if not ok:
            failures.append(what)

    # The hierarchies.
    for line in (pki / "cases.tsv").read_text().splitlines():
        case, broken, _tier, _at, _algs = line.split("\t")
        h = pki / "hierarchies"
        certs: dict[int, x509.Certificate] = {}
        for i, tier in enumerate(TIERS):
            p = h / f"{case}-{i}-{tier}.pem"
            if p.exists():
                certs[i] = x509.load_pem_x509_certificate(p.read_bytes())
        for i, cert in certs.items():
            issuer = certs.get(i - 1, cert) if i else cert
            der = issuer.public_bytes(serialization.Encoding.DER)
            inst, why = loads(g, cert.signature_algorithm_oid.dotted_string, spki_key(der, rfc5280.Certificate()))
            expect(inst is not None, f"{case} {TIERS[i]}: {why}")
            if inst is not None:
                ok = verifies(inst, cert.signature, cert.tbs_certificate_bytes)
                expect(ok, f"{case} {TIERS[i]}: the certificate's signature does not verify under its issuer's key")
                counts["signatures"] += 1
        for i, tier in enumerate(TIERS[1:], start=1):
            p = h / f"{case}-{i}-{tier}-request.pem"
            if not p.exists():
                continue
            req = x509.load_pem_x509_csr(p.read_bytes())
            der = req.public_bytes(serialization.Encoding.DER)
            inst, why = loads(g, req.signature_algorithm_oid.dotted_string, spki_key(der, rfc2986.CertificationRequest()))
            expect(inst is not None, f"{case} {tier} request: {why}")
            if inst is not None:
                ok = verifies(inst, req.signature, req.tbs_certrequest_bytes)
                broken_here = broken == "request-signature" and tier == "end-entity"
                expect(ok != broken_here, f"{case} {tier} request: verifies {ok}, and /ca broke it: {broken_here}")
                counts["refused on purpose" if broken_here else "signatures"] += 1
        p = h / f"{case}-crl.pem"
        if p.exists() and 2 in certs:
            crl = x509.load_pem_x509_crl(p.read_bytes())
            der = certs[2].public_bytes(serialization.Encoding.DER)
            inst, why = loads(g, crl.signature_algorithm_oid.dotted_string, spki_key(der, rfc5280.Certificate()))
            expect(inst is not None, f"{case} CRL: {why}")
            if inst is not None:
                ok = verifies(inst, crl.signature, crl.tbs_certlist_bytes)
                broken_here = broken == "crl-other-key"
                expect(ok != broken_here, f"{case} CRL: verifies {ok}, and /ca broke it: {broken_here}")
                counts["refused on purpose" if broken_here else "signatures"] += 1

    # RFC 10073 Appendix E.
    e = pki / "appendix-e"
    m, ctx = (e / "m.bin").read_bytes(), (e / "ctx.bin").read_bytes()
    for name in (e / "samples.tsv").read_text().split():
        der = x509.load_pem_x509_certificate((e / f"{name}.pem").read_bytes()).public_bytes(serialization.Encoding.DER)
        expect(g.verifyCert(der) is True, f"Appendix E {name}: its self-signed certificate does not verify")
        cert = x509.load_der_x509_certificate(der)
        inst, why = loads(g, cert.public_key_algorithm_oid.dotted_string, spki_key(der, rfc5280.Certificate()))
        expect(inst is not None, f"Appendix E {name}: {why}")
        if inst is not None:
            s, s_ctx = (e / f"{name}.s").read_bytes(), (e / f"{name}.s-ctx").read_bytes()
            expect(verifies(inst, s, m), f"Appendix E {name}: s does not verify over m")
            expect(verifies(inst, s_ctx, m, ctx), f"Appendix E {name}: sWithContext does not verify over m with the context")
            expect(not verifies(inst, s, m, ctx), f"Appendix E {name}: s verifies with the context")
            expect(not verifies(inst, s_ctx, m), f"Appendix E {name}: sWithContext verifies without the context")
            counts["samples"] += 1

    # The negative corpus's composite certificates.
    entries = {x["id"]: x for x in json.loads((corpus / "manifest.json").read_text())["entries"]}
    seen: dict[str, dict[str, bool]] = {}
    for id_, x in entries.items():
        if x["kind"] != "cert" or not id_.startswith("c"):
            continue
        der = x509.load_pem_x509_certificate((corpus / "cert" / f"{id_}.pem").read_bytes()).public_bytes(serialization.Encoding.DER)
        cert = x509.load_der_x509_certificate(der)
        own, _ = loads(g, cert.public_key_algorithm_oid.dotted_string, spki_key(der, rfc5280.Certificate()))
        issuer_der = der if x.get("selfSigned") else x509.load_pem_x509_certificate(
            (corpus / "cert" / f"{x['issuer']}.pem").read_bytes()).public_bytes(serialization.Encoding.DER)
        inst, _ = loads(g, cert.signature_algorithm_oid.dotted_string, spki_key(issuer_der, rfc5280.Certificate()))
        seen[id_] = {"key": own is not None, "sig": inst is not None and verifies(inst, cert.signature, cert.tbs_certificate_bytes)}
        counts["corpus"] += 1
    if CORPUS:
        for id_ in sorted(set(seen) | set(CORPUS)):
            expect(seen.get(id_) == CORPUS.get(id_), f"corpus {id_}: the reference code says {seen.get(id_)}, pinned {CORPUS.get(id_)}")
    else:
        print(json.dumps(seen, indent=1, sort_keys=True))
        failures.append("CORPUS is not pinned yet")

    for f in failures:
        print(f"FAIL {f}")
    if failures or not counts["signatures"] or not counts["samples"]:
        print(f"{len(failures)} disagreements")
        return 1
    refused = sum(1 for v in seen.values() if not v["key"])
    print(f"The LAMPS reference code ({g.VERSION_IMPLEMENTED}) agrees with /ca's composites and ML-DSA: {counts['signatures']} "
          f"signatures verified, {counts['refused on purpose']} refused where /ca broke them, {counts['samples']} Appendix E samples, "
          f"{counts['corpus']} corpus certificates as pinned ({refused} keys refused by loadPK)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
