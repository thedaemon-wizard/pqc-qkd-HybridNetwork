#!/usr/bin/env python3
"""OpenSSL 4.1.1's cms opens what /ca encrypts to an ML-KEM key, and RFC 9936's example (checklist row 4.4h.32).

Usage: openssl41_cms_agrees.py OPENSSL PKI_DIR WORK

OPENSSL is the openssl of 4.1.1, built by the CI job enterprise-pki from its release tarball (never copied here);
PKI_DIR is the enterprise-pki/ that src/lib/pki/enterprisePkiExport.test.ts writes; WORK is a directory this writes into.
OpenSSL reads CMS's KEMRecipientInfo (RFC 9629) from 3.6 on, so the 3.5 of the TLS demo cannot make this check.

For each CMP exchange of cmp/cases.tsv that got to a cp, `openssl cms -decrypt` opens the certificate's EnvelopedData
(-envelope.der: a KEMRecipientInfo with ML-KEM-512, -768 or -1024, HKDF with SHA-256 and AES key wrap, RFC 9936)
with the end entity's ML-KEM private key in its seed form (-ee-kem.der, RFC 9935). Where the end entity recovered a
certificate, what OpenSSL opens must be that certificate, byte for byte. Of /ca's seven ways of breaking an exchange, a
changed KEM ciphertext and a changed wrapped key must be refused (ML-KEM rejects implicitly, so the key unwrap fails);
a request in cmp2000 gets no cp, so no envelope; the others leave the envelope as it was (the protections, certConf's
hash, and the end entity opening it with another key, which the export does not write), so OpenSSL opens it. Then RFC 9936 Appendix C's AuthEnvelopedData must open
with Bob's key to "Hello, world!". Then the three envelopes of may/, which /ca makes with KDFs and key wraps RFC 9936 section 2.1
lets an implementation support beside the mandatory ones (HKDF with SHA-384 or SHA-512; AES key wrap with padding, RFC 5649),
must each open with its recipient's key to the content beside it.

It prints one line per disagreement and a summary, and exits 1 on any disagreement or when there is nothing to check.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REFUSED = {"kem-ciphertext", "wrapped-key"}


def decrypt(openssl: str, envelope: Path, key: Path, out: Path) -> tuple[bool, str]:
    run = subprocess.run([openssl, "cms", "-decrypt", "-inform", "DER", "-in", str(envelope), "-inkey", str(key), "-keyform", "DER",
                          "-out", str(out)], capture_output=True, text=True, timeout=60)
    # OpenSSL's error lines carry a thread id and a source line; the library, function and message are what stay.
    m = re.search(r"error:[0-9A-F]+:([^:]+):([^:]+):([^:]+)", run.stderr)
    return run.returncode == 0, ", ".join(m.groups()) if m else run.stderr.strip()[:200]


def pem_to_der(pem: str) -> bytes:
    import base64
    body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
    return base64.b64decode(body)


def main() -> int:
    openssl, pki, work = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    cmp = pki / "cmp"
    failures: list[str] = []
    same = opened = refused = 0
    for line in (cmp / "cases.tsv").read_text().splitlines():
        case, broken = line.split("\t")[:2]
        envelope = cmp / f"{case}-envelope.der"
        if not envelope.exists():
            continue
        out = work / f"{case}.der"
        ok, reason = decrypt(openssl, envelope, cmp / f"{case}-ee-kem.der", out)
        if broken in REFUSED:
            if ok:
                failures.append(f"{case}: OpenSSL opens an envelope /ca broke ({broken})")
            else:
                refused += 1
            continue
        if not ok:
            failures.append(f"{case}: OpenSSL does not open it: {reason}")
            continue
        certificate = cmp / f"{case}-certificate.pem"
        if certificate.exists():
            if out.read_bytes() != pem_to_der(certificate.read_text()):
                failures.append(f"{case}: OpenSSL opens something other than the certificate /ca's end entity recovered")
            else:
                same += 1
        else:
            opened += 1

    r = pki / "rfc9936"
    ok, reason = decrypt(openssl, r / "cms.der", r / "bob-key.der", work / "rfc9936.txt")
    plaintext = (r / "plaintext.txt").read_bytes()
    if not ok or (work / "rfc9936.txt").read_bytes() != plaintext:
        failures.append(f"RFC 9936 Appendix C: OpenSSL does not open it to {plaintext!r}: {reason if not ok else 'other content'}")

    may = pki / "may"
    optional = 0
    for line in (may / "cases.tsv").read_text().splitlines():
        name, kdf, wrap = line.split("\t")
        out = work / f"may-{name}.txt"
        ok, reason = decrypt(openssl, may / f"{name}.der", may / f"{name}-key.der", out)
        if not ok:
            failures.append(f"may/{name} (HKDF-{kdf}, {wrap}): OpenSSL does not open it: {reason}")
        elif out.read_bytes() != (may / f"{name}.txt").read_bytes():
            failures.append(f"may/{name} (HKDF-{kdf}, {wrap}): OpenSSL opens it to other content")
        else:
            optional += 1

    for f in failures:
        print(f"FAIL {f}")
    if failures or not same:
        print(f"{len(failures)} disagreements")
        return 1
    version = subprocess.run([openssl, "version"], capture_output=True, text=True).stdout.split()[1]
    print(f"OpenSSL {version}'s cms agrees with /ca's envelopes: {same} open to the certificate /ca's end entity recovered, {opened} more "
          f"open (broken outside the envelope), {refused} refused (a changed KEM ciphertext, a changed wrapped key); RFC 9936 Appendix C "
          f"opens to {plaintext.decode()!r}; {optional} /ca made with HKDF-SHA384 or HKDF-SHA512 and AES key wrap with or without padding "
          f"open to their content")
    return 0


if __name__ == "__main__":
    sys.exit(main())
