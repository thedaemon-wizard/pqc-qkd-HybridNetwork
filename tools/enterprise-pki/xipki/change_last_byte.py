#!/usr/bin/env python3
"""Changes the last byte of a PEM certificate's DER, which is the last byte of its signature value, in place.

    python3 tools/enterprise-pki/xipki/change_last_byte.py FILE.pem

The negative control of checklist row 4.4h.88: Bouncy Castle must then refuse that certificate's signature, whether it
is ML-DSA alone or a composite (whose traditional half ends the value).
"""
import base64
import sys

path = sys.argv[1]
text = open(path, encoding="ascii").read()
body = "".join(line for line in text.splitlines() if line and not line.startswith("-----"))
der = bytearray(base64.b64decode(body))
der[-1] ^= 0x01
b64 = base64.b64encode(bytes(der)).decode()
lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
with open(path, "w", encoding="ascii") as f:
    f.write("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n")
