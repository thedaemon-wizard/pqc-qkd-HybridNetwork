"""Change one byte in each of four signatures of a copy of the enterprise-pki export.

The checker (CaAgrees.java) is only worth its green if it can go red. On a copy
of the enterprise-pki/ directory that src/lib/pki/enterprisePkiExport.test.ts writes, this changes:

- the last byte of the default hierarchy's issuing CA certificate, which is in
  the traditional (ECDSA) half of the intermediate's composite signature;
- the last byte of the intermediate's request in the rotation-4 hierarchy, in
  the traditional half of its composite signature;
- the first byte of the Appendix E signature s of id-MLDSA65-ECDSA-P256-SHA512,
  in its ML-DSA half;
- the last byte of the issuing CA's CRL in the rotation-6 hierarchy, in the
  traditional (RSA-PSS) half of its composite signature.

The checker must then report exactly those four disagreements (CI job
enterprise-pki). Usage: python3 -I change_signature_bytes.py <copy of enterprise-pki/>
"""

from __future__ import annotations

import base64
import sys
from pathlib import Path


def _flip_last_byte_of_pem(path: Path) -> None:
    lines = path.read_text().splitlines()
    der = bytearray(base64.b64decode("".join(lines[1:-1])))
    der[-1] ^= 1
    body = base64.b64encode(der).decode()
    wrapped = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    path.write_text(f"{lines[0]}\n{wrapped}\n{lines[-1]}\n")


def main(directory: str) -> None:
    d = Path(directory)
    _flip_last_byte_of_pem(d / "hierarchies" / "default-good-2-issuing.pem")
    _flip_last_byte_of_pem(d / "hierarchies" / "rotation-4-1-intermediate-request.pem")
    s = d / "appendix-e" / "id-MLDSA65-ECDSA-P256-SHA512.s"
    sig = bytearray(s.read_bytes())
    sig[0] ^= 1
    s.write_bytes(sig)
    _flip_last_byte_of_pem(d / "hierarchies" / "rotation-6-crl.pem")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: change_signature_bytes.py <copy of enterprise-pki/>")
    main(sys.argv[1])
