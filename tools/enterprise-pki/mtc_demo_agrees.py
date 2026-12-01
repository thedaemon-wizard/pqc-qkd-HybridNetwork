#!/usr/bin/env python3
"""The PLANTS working group's demo verifies /ca's Merkle Tree certificates (checklist row 4.4h.28).

Usage: mtc_demo_agrees.py DEMO MTC_DIR WORK

DEMO is the demo binary of github.com/ietf-plants-wg/merkle-tree-certs (installed by the CI job enterprise-pki at a
fixed version from the Go module proxy, never copied here); MTC_DIR is what src/lib/pki/mtcExport.test.ts wrote
(enterprise-pki/mtc); WORK is a directory this writes into.

From the export it writes the CA certificate and each certificate as PEM, and a policy in the demo's own format
(its demo/policy.txt): the two witnesses as ML-DSA-44 cosigners, a group needing either of them, required of the CA
(whose own cosigner the demo takes from the CA certificate and always requires), and the landmark subtrees /ca's
relying party trusts. It runs `demo verify -version plants-07` (wire-compatible with -08) on each certificate alone,
since one certificate it cannot parse stops a run, and compares its verdict with /ca's: "OK" where /ca's relying party
accepts, anything else where it refuses. It prints one line per certificate and, if every verdict agrees, a summary.
"""
from __future__ import annotations

import base64
import subprocess
import sys
from pathlib import Path

ML_DSA_44_ALGORITHM = bytes.fromhex("300b0609608648016503040311")  # SEQUENCE { OID 2.16.840.1.101.3.4.3.17 }


def pem(label: str, der: bytes) -> str:
    b = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + f"\n-----END {label}-----\n"


def length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def spki(public_key: bytes) -> bytes:
    bits = b"\x00" + public_key
    body = ML_DSA_44_ALGORITHM + b"\x03" + length(len(bits)) + bits
    return b"\x30" + length(len(body)) + body


def dotted(binary: bytes) -> str:
    out, v = [], 0
    for b in binary:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            out.append(str(v))
            v = 0
    return ".".join(out)


def main() -> int:
    demo, src, work = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    (work / "ca.pem").write_text(pem("CERTIFICATE", (src / "ca.der").read_bytes()))
    cosigners = [line.split("\t") for line in (src / "cosigners.tsv").read_text().splitlines()]
    ca = dotted(bytes.fromhex(cosigners[0][0]))
    witnesses = [dotted(bytes.fromhex(i)) for i, _ in cosigners[1:]]
    policy = [f"cosigner {dotted(bytes.fromhex(i))} mldsa44 {base64.b64encode(spki(bytes.fromhex(k))).decode()}" for i, k in cosigners[1:]]
    policy += [f"group witnesses any {' '.join(witnesses)}", f"require-cosigners {ca} witnesses"]
    for line in (src / "trusted.tsv").read_text().splitlines():
        log, start, end, h = line.split("\t")
        policy.append(f"trusted-subtree {ca} {log} {start} {end} {base64.b64encode(bytes.fromhex(h)).decode()}")
    (work / "policy.txt").write_text("\n".join(policy) + "\n")

    failures = verified = trusted = refused = 0
    for row in (src / "cases.tsv").read_text().splitlines():
        label, kind, expected = row.split("\t")[:3]
        cert = work / f"{label}.pem"
        cert.write_text(pem("CERTIFICATE", (src / f"{label}.der").read_bytes()))
        run = subprocess.run([str(demo), "verify", "-version", "plants-07", "-ca-cert", str(work / "ca.pem"),
                              "-policy", str(work / "policy.txt"), str(cert)], capture_output=True, text=True, timeout=120)
        output = (run.stdout + run.stderr).strip()
        first = output.splitlines()[0] if output else "(no output)"
        accepted = first == f"{cert}: OK"
        if accepted != (expected == "ok"):
            failures += 1
            print(f"FAIL {label} ({kind}): /ca says {expected}, the demo says: {first}")
        elif accepted:
            verified += 1
            trusted += "- Subtree was trusted" in output
        else:
            refused += 1
            print(f"refused {label} (/ca: step {expected}): {first.replace(str(work) + '/', '')}")
    if failures:
        print(f"{failures} disagreements")
        return 1
    print(f"The PLANTS demo (plants-07) agrees with /ca's Merkle Tree certificates: {verified} verified ({trusted} by a trusted subtree), {refused} refused")
    return 0


if __name__ == "__main__":
    sys.exit(main())
