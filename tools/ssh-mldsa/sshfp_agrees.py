"""OpenSSH's ssh-keygen -r and /dnssec make the same SSHFP records (CI job ssh-mldsa, checklist row 4.4j.13).

The directory is the one services/webui-frontend/src/lib/dnssec/sshfpExport.test.ts writes: four public key files, two
host keys the DNSSEC lab made and the two example keys of draft-ietf-sshm-composite-sigs-04, and records.tsv with the
lab's SSHFP record (RFC 4255) of each, SHA-256 (fingerprint type 2). For each key:

  - ssh-keygen -r of OpenSSH's development branch, at the commit tools/ssh-mldsa/build_keygen.sh builds, must print that
    record; it prints a SHA-1 record (type 1) too, which the lab does not publish;
  - ssh-keygen -r of the release 10.6p2 must print no record: it reads ssh-mldsa44-ed25519 but has no SSHFP number for it,
    and does not know ssh-mldsa87-p384. When a release does, this fails, and the page's text needs changing.

    python3 -I tools/ssh-mldsa/sshfp_agrees.py <ssh-keygen of the commit> <ssh-keygen 10.6p2> <directory>

Exits 1 on any disagreement, or when there is nothing to check.
"""

import subprocess
import sys
from pathlib import Path

RELEASE_SAYS = {
    "ssh-mldsa44-ed25519": "unsupported algorithm and/or digest_type",
    "ssh-mldsa87-p384": "Failed to read v2 public key from",
}


def printed(keygen: str, host: str, key: Path) -> tuple[list[str], str]:
    """The SSHFP records ssh-keygen -r prints of a public key file, and what it says on stderr."""
    run = subprocess.run([keygen, "-r", host, "-f", str(key)], capture_output=True, text=True, timeout=30, check=False)
    return [line for line in run.stdout.splitlines() if " IN SSHFP " in line], run.stderr


def main(development: str, release: str, directory: str) -> int:
    rows = [line.split("\t") for line in (Path(directory) / "records.tsv").read_text(encoding="utf-8").splitlines()]
    failed = 0
    for name, algorithm, ours in rows:
        key = Path(directory) / f"{name}.pub"
        host = ours.split(" ")[0]
        records, _ = printed(development, host, key)
        sha256 = [r for r in records if r.split(" ")[4] == "2"]
        if sha256 != [ours]:
            failed += 1
            print(f"FAIL {name}: /dnssec says {ours}, ssh-keygen -r {'; '.join(sha256) or 'nothing'}")
            continue
        records, err = printed(release, host, key)
        if records or RELEASE_SAYS[algorithm] not in err:
            failed += 1
            print(f"FAIL {name}: OpenSSH 10.6p2 was to print no record, saying {RELEASE_SAYS[algorithm]!r}; it printed {records}, {err!r}")
            continue
        print(f"ok   {name}: {ours}; OpenSSH 10.6p2 prints none")
    if failed or not rows:
        print(f"{failed} of {len(rows)} failed")
        return 1
    print(f"ssh-keygen -r of OpenSSH's development branch prints /dnssec's SSHFP record of each of {len(rows)} host keys; OpenSSH 10.6p2 prints none")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
