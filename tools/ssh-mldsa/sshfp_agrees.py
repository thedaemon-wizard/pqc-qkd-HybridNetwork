"""OpenSSH's ssh-keygen -r and /dnssec make the same SSHFP records (CI job ssh-mldsa, checklist row 4.4j.13).

The directory is the one services/webui-frontend/src/lib/dnssec/sshfpExport.test.ts writes: four public key files, two
host keys the DNSSEC lab made and the two example keys of draft-ietf-sshm-composite-sigs-04, and records.tsv with the
lab's SSHFP record (RFC 4255) of each, SHA-256 (fingerprint type 2). ssh-keygen -r of OpenSSH 10.7p2, which
tools/ssh-mldsa/build.sh builds, must print that record of each key. It prints a SHA-1 record (type 1) too, which the lab
does not publish.

    python3 -I tools/ssh-mldsa/sshfp_agrees.py <ssh-keygen> <directory>

Exits 1 on any disagreement, or when there is nothing to check.
"""

import subprocess
import sys
from pathlib import Path


def main(keygen: str, directory: str) -> int:
    rows = [line.split("\t") for line in (Path(directory) / "records.tsv").read_text(encoding="utf-8").splitlines()]
    failed = 0
    for name, _algorithm, ours in rows:
        run = subprocess.run([keygen, "-r", ours.split(" ")[0], "-f", str(Path(directory) / f"{name}.pub")],
                             capture_output=True, text=True, timeout=30, check=False)
        theirs = [line for line in run.stdout.splitlines() if " IN SSHFP " in line and line.split(" ")[4] == "2"]
        if theirs != [ours]:
            failed += 1
            print(f"FAIL {name}: /dnssec says {ours}, ssh-keygen -r {'; '.join(theirs) or run.stderr.strip() or 'nothing'}")
            continue
        print(f"ok   {name}: {ours}")
    if failed or not rows:
        print(f"{failed} of {len(rows)} failed")
        return 1
    print(f"ssh-keygen -r of OpenSSH 10.7p2 prints /dnssec's SSHFP record of each of {len(rows)} host keys")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
