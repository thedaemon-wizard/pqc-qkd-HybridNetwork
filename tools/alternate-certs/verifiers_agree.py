"""Verifiers that do not know alternate certificates, on one that carries one (checklist row 4.4h.123).

    python3 -I tools/alternate-certs/verifiers_agree.py ROOT OUTER CHANGED NAME=COMMAND ...

The three files are root.pem, outer.pem and changed.pem, which
services/webui-frontend/src/lib/pki/alternateCertsExport.test.ts writes. Each verifier named (openssl, go, pyca, jdk or
nss, with the command it runs by) must take OUTER as an ordinary TLS server certificate for www.lab.example under ROOT,
and refuse CHANGED, a copy with one byte changed inside the alternate certificate, for its signature: the words each
says that with are in SAYS, so that a verifier that fails for any other reason, or that crashes, does not pass for one
that refuses.

It prints a line for each verifier and exits 1 on any disagreement.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST = "www.lab.example"
SAYS = {
    "openssl": "certificate signature failure",
    "go": "x509: ECDSA verification failure",
    "pyca": "signature does not match",
    "jdk": "INVALID_SIGNATURE",
    "nss": "Peer's certificate has an invalid signature",
}


def verify(name: str, command: str, root: Path, leaf: Path) -> tuple[bool, str]:
    """Whether the verifier takes the certificate, and what it printed."""
    if name == "nss":
        with tempfile.TemporaryDirectory() as tmp:
            db = ["-d", f"sql:{tmp}"]
            for args in (["-N", *db, "--empty-password"], ["-A", *db, "-n", "root", "-t", "C,,", "-a", "-i", str(root)],
                         ["-A", *db, "-n", "leaf", "-t", ",,", "-a", "-i", str(leaf)]):
                subprocess.run([command, *args], check=True, timeout=60)
            # -u V is an SSL server's certificate. Without -e certutil does not check the signature.
            return run([command, "-V", *db, "-n", "leaf", "-u", "V", "-e"])
    return run({
        "openssl": [command, "verify", "-x509_strict", "-purpose", "sslserver", "-verify_hostname", HOST, "-CAfile", str(root), str(leaf)],
        "go": [command, "run", str(HERE / "verify.go"), str(root), str(leaf), HOST],
        "pyca": [command, "-I", str(HERE / "verify.py"), str(root), str(leaf), HOST],
        "jdk": [command, str(HERE / "Verify.java"), str(root), str(leaf)],
    }[name])


def run(argv: list[str]) -> tuple[bool, str]:
    done = subprocess.run(argv, capture_output=True, text=True, timeout=300)
    return done.returncode == 0, " ".join((done.stdout + done.stderr).split())


def main(root: Path, outer: Path, changed: Path, commands: list[str]) -> int:
    bad = not commands
    for name, command in (c.split("=", 1) for c in commands):
        taken, said = verify(name, command, root, outer)
        if not taken:
            bad = True
            print(f"FAIL {name} refuses the outer certificate: {said}")
        taken, why = verify(name, command, root, changed)
        if taken or SAYS[name] not in why:
            bad = True
            print(f"FAIL {name} {'takes' if taken else 'does not name the signature of'} the changed copy: {why}")
        else:
            print(f"{name} refuses the changed copy: {why}")
    if bad:
        return 1
    print(f"{', '.join(c.split('=', 1)[0] for c in commands)}: the outer certificate is an ordinary one, and a changed copy is refused")
    return 0


if __name__ == "__main__":
    sys.exit(main(*map(Path, sys.argv[1:4]), sys.argv[4:]))
