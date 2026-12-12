#!/usr/bin/env python3
"""Changes one bit of the last byte of the DER in a PEM file, in place: the last byte of a certificate, request or CRL
is in its signature, so the signature no longer verifies (the CI job jdk, rows 4.4g.32 and 4.4h.97).

    python3 -I tools/jdk/change_last_byte.py FILE.pem

The file's BEGIN and END lines are kept as they are, whatever their label.
"""
import base64
import sys
from pathlib import Path


def main() -> None:
    path = Path(sys.argv[1])
    lines = path.read_text(encoding="ascii").splitlines()
    begin = next(i for i, line in enumerate(lines) if line.startswith("-----BEGIN "))
    end = next(i for i, line in enumerate(lines) if line.startswith("-----END "))
    der = bytearray(base64.b64decode("".join(lines[begin + 1:end])))
    der[-1] ^= 0x01
    b64 = base64.b64encode(bytes(der)).decode()
    body = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    path.write_text("\n".join([lines[begin], *body, lines[end]]) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
