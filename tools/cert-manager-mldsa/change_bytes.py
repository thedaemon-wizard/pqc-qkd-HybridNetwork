#!/usr/bin/env python3
"""Changes one byte in each of two files of a copy of what tools/cert-manager-mldsa wrote, in place.

    python3 -I tools/cert-manager-mldsa/change_bytes.py DIR

The negative control of checklist row 4.4h.90: the last byte of mldsa65-ee's certificate (the last byte of its
signature value) and the last byte of mldsa44-ee's key (the last byte of its seed), each PEM block written back with
its own label. src/lib/pki/certManagerInterop.test.ts must then fail exactly two tests: mldsa65-ee's path, at its
signature, and mldsa44-ee's key, whose seed no longer makes the certificate's public key.
"""
import base64
import sys
from pathlib import Path


def change_last_byte(path: Path) -> None:
    lines = path.read_text(encoding="ascii").splitlines()
    end = next(i for i, line in enumerate(lines) if line.startswith("-----END"))
    der = bytearray(base64.b64decode("".join(lines[1:end])))
    der[-1] ^= 0x01
    b64 = base64.b64encode(bytes(der)).decode()
    body = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    path.write_text("\n".join([lines[0], *body, *lines[end:]]) + "\n", encoding="ascii")


out = Path(sys.argv[1])
change_last_byte(out / "mldsa65-ee" / "tls.crt")
change_last_byte(out / "mldsa44-ee" / "tls.key")
