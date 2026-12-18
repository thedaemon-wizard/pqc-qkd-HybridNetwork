"""NSS 3.135 checks the ML-DSA hierarchies /ca makes, with each of its three verifiers (CI job nss, checklist row 4.4h.67).

    python3 -I tools/enterprise-pki/nss_x509_agrees.py NSS_DIR READS PKI_DIR

NSS_DIR holds NSS as the CI job nss builds it (bin/ with certutil, crlutil and vfychain, lib/ with its shared
libraries), READS is tools/enterprise-pki/nss_x509_reads.cpp built against it, and PKI_DIR is the enterprise-pki/ that
services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts writes. NSS reads ML-DSA keys and signatures (RFC 9881)
but no composite of RFC 10073, so this reads the eleven hierarchies of cases.tsv whose four tiers are ML-DSA alone, as
tools/enterprise-pki/go_x509_agrees.go does. Each goes into a fresh NSS database: the root trusted as an SSL CA
(certutil's "C,,"), the intermediate and issuing CAs with no trust of their own. At a minute after the hierarchy was
made, this asks of each:
  - the path from the end entity, for usage 1 (SSL server), of each of NSS's three verifiers: the classic one
    (vfychain, CERT_VerifyCertificate), libpkix (vfychain -pp, CERT_PKIXVerifyCert) and mozilla::pkix, the path builder
    Firefox uses, which reads ML-DSA from NSS 3.134 on and which no NSS tool runs (nss_x509_reads path);
  - each request's signature, as certutil checks a request it reads (nss_x509_reads request);
  - the issuing CA's CRL: the checks crlutil makes before it imports one (nss_x509_reads crl makes them at that minute,
    where crlutil makes them at the clock's time, at which the issuing CAs expire on 2027-05-28) and NSS's reading of
    its times; then, with the CRL stored in the database (crlutil -I -B, its own checks being those just made), the
    revocation check of the classic verifier, which consults the database's CRLs, and of libpkix (-g leaf -m crl).
What NSS says of each case is pinned in EXPECTED, with why it differs from /ca where it does. It prints one line per
case and, if every one is as pinned, a summary; it exits 1 otherwise.
"""

import base64
import datetime
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TIERS = ["root", "intermediate", "issuing", "end-entity"]

# What NSS says of each ML-DSA hierarchy, as the first run found it with 3.134 (2026-12-04); 3.135 says the same
# (2026-12-18). Its three verifiers refuse the three breakages of the path, each for the reason /ca names, and pass
# the end entity that outlives its issuer, which RFC 5280 does not make a rule (Go, Erlang, Bouncy Castle and OpenSSL
# pass it too, rows 4.4h.33, 4.4h.53, 4.4h.6 and 4.4h.4). mozilla::pkix leaves revocation to its caller, so its path
# is good wherever only the CRL is broken. Of the CRL's breakages, NSS's own reading finds three: the signature under
# another key and the issuing CA without cRLSign, which crlutil would refuse to import, and the passed nextUpdate.
# With the CRL in the database, the classic verifier and libpkix refuse the revoked end entity and pass it in those
# three cases, where the CRL does not list it: NSS's CRL cache holds a CRL whose signature does not verify as invalid
# and the statuses it covers as unknown (lib/certdb/crl.c), and neither verifier, as run here, refuses an unknown
# status or a stale CRL. The CRL number that does not increase only a relying party that remembers the last number
# can tell.
CA_INVALID = "refused: -8156 Issuer certificate is invalid."
PATH_LENGTH = "refused: -8155 Certificate path length constraint is invalid."
NO_CERT_SIGN = "refused: -8102 Certificate key usage inadequate for attempted operation."
REVOKED = "refused: -8180 Peer's Certificate has been revoked."
CRL_OK = "CRL issuer ok, cRLSign ok, signature ok, times valid"
GOOD = "path classic ok, libpkix ok, mozilla::pkix Success; requests ok"


def refused(classic_and_libpkix: str, mozpkix: str) -> str:
    return (f"path classic {classic_and_libpkix}, libpkix {classic_and_libpkix}, mozilla::pkix {mozpkix}; requests ok; "
            f"{CRL_OK}; with the CRL, classic {classic_and_libpkix}, libpkix {classic_and_libpkix}")


EXPECTED = {
    "ml-dsa-good": f"{GOOD}; {CRL_OK}; with the CRL, classic ok, libpkix ok",
    # The end entity's request does not verify, so /ca issued no end entity and there is no path to build.
    "ml-dsa-request-signature": f"no end entity; requests end-entity SEC_ERROR_BAD_SIGNATURE; {CRL_OK}",
    "ml-dsa-intermediate-not-ca": refused(CA_INVALID, "ERROR_CA_CERT_INVALID"),
    "ml-dsa-path-length": refused(PATH_LENGTH, "ERROR_PATH_LEN_CONSTRAINT_INVALID"),
    "ml-dsa-beyond-issuer": f"{GOOD}; {CRL_OK}; with the CRL, classic ok, libpkix ok",
    "ml-dsa-no-cert-sign": refused(NO_CERT_SIGN, "ERROR_INADEQUATE_KEY_USAGE"),
    "ml-dsa-revoked": f"{GOOD}; {CRL_OK}; with the CRL, classic {REVOKED}, libpkix {REVOKED}",
    "ml-dsa-stale-crl": f"{GOOD}; CRL issuer ok, cRLSign ok, signature ok, times expired; with the CRL, classic ok, libpkix ok",
    "ml-dsa-crl-other-key": f"{GOOD}; CRL issuer ok, cRLSign ok, signature SEC_ERROR_BAD_SIGNATURE, times valid; "
    "with the CRL, classic ok, libpkix ok",
    "ml-dsa-crl-number": f"{GOOD}; {CRL_OK}; with the CRL, classic ok, libpkix ok",
    "ml-dsa-no-crl-sign": f"{GOOD}; CRL issuer ok, cRLSign SEC_ERROR_CERT_USAGES_INVALID, signature ok, times valid; "
    "with the CRL, classic ok, libpkix ok",
}


def der(pem: Path) -> bytes:
    lines = pem.read_text().splitlines()
    return base64.b64decode("".join(line for line in lines if line and not line.startswith("-----")))


class Nss:
    def __init__(self, nss_dir: Path, reads: Path):
        self.bin = nss_dir / "bin"
        self.reads = reads
        self.env = {**os.environ, "LD_LIBRARY_PATH": str(nss_dir / "lib")}

    def run(self, tool: str, *args: str) -> subprocess.CompletedProcess:
        exe = str(self.reads) if tool == "reads" else str(self.bin / tool)
        return subprocess.run([exe, *args], env=self.env, capture_output=True, text=True, timeout=60)

    def must(self, tool: str, *args: str) -> str:
        done = self.run(tool, *args)
        if done.returncode != 0:
            sys.exit(f"{tool} {' '.join(args)} exited {done.returncode}: {done.stdout}{done.stderr}")
        return done.stdout.strip()


def vfychain(nss: Nss, db: str, when: str, leaf: Path, *mode: str) -> str:
    """'ok', or the errors of vfychain's log: each one's number and text, as vfychain prints them."""
    done = nss.run("vfychain", "-d", db, *mode, "-u", "1", "-b", when, "-a", str(leaf))
    out = done.stdout + done.stderr
    if done.returncode == 0 and "Chain is good!" in out:
        return "ok"
    errors = [f"{n} {text.strip()}" for n, text in re.findall(r"^\s+ERROR (-\d+): (.*)$", out, re.M)]
    return "refused: " + (" + ".join(errors) if errors else f"no error named in {out.strip()!r}")


def check(nss: Nss, dir_: Path, name: str, made_ms: int) -> str:
    h = dir_ / "hierarchies"
    at = datetime.datetime.fromtimestamp(made_ms / 1000, datetime.UTC) + datetime.timedelta(minutes=1)
    when, seconds = at.strftime("%y%m%d%H%MZ"), str(int(at.timestamp()))
    pem = {t: h / f"{name}-{i}-{t}.pem" for i, t in enumerate(TIERS)}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        db = f"sql:{work}"
        nss.must("certutil", "-N", "-d", db, "--empty-password")
        for tier, trust in (("root", "C,,"), ("intermediate", ",,"), ("issuing", ",,")):
            nss.must("certutil", "-A", "-d", db, "-n", tier, "-t", trust, "-a", "-i", str(pem[tier]))
        files = {}
        for t, p in pem.items():
            if p.exists():
                files[t] = work / f"{t}.der"
                files[t].write_bytes(der(p))
        parts = []
        leaf = pem["end-entity"]
        if leaf.exists():
            mozpkix = nss.must("reads", "path", seconds, *(str(files[t]) for t in TIERS))
            parts.append(f"path classic {vfychain(nss, db, when, leaf)}, libpkix {vfychain(nss, db, when, leaf, '-pp')}, "
                         f"mozilla::pkix {mozpkix}")
        else:
            parts.append("no end entity")
        requests = []
        for i, t in enumerate(TIERS[1:], start=1):
            req = h / f"{name}-{i}-{t}-request.pem"
            if req.exists():
                (work / "request.der").write_bytes(der(req))
                said = nss.must("reads", "request", str(work / "request.der"))
                if said != "ok":
                    requests.append(f"{t} {said}")
        parts.append("requests " + (", ".join(requests) or "ok"))
        crl = h / f"{name}-crl.pem"
        (work / "crl.der").write_bytes(der(crl))
        parts.append("CRL " + nss.must("reads", "crl", seconds, str(files["issuing"]), str(work / "crl.der")))
        nss.must("crlutil", "-I", "-B", "-d", db, "-t", "1", "-i", str(work / "crl.der"))
        if leaf.exists():
            parts.append(f"with the CRL, classic {vfychain(nss, db, when, leaf)}, "
                         f"libpkix {vfychain(nss, db, when, leaf, '-pp', '-g', 'leaf', '-m', 'crl')}")
        return "; ".join(parts)


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip().splitlines()[2].strip())
        return 2
    nss = Nss(Path(sys.argv[1]), Path(sys.argv[2]))
    dir_ = Path(sys.argv[3])
    seen = {}
    for line in (dir_ / "cases.tsv").read_text().strip().splitlines():
        f = line.split("\t")
        if "id-" in f[4]:  # a composite tier: NSS has none
            continue
        seen[f[0]] = check(nss, dir_, f[0], int(f[3]))
    bad = 0
    for name, said in seen.items():
        want = EXPECTED.get(name)
        mark = "ok  " if want == said else "FAIL"
        bad += want != said
        print(f"{mark} {name}: {said}")
        if want != said:
            print(f"     pinned: {want}")
    missing = sorted(set(EXPECTED) - set(seen))
    for name in missing:
        print(f"FAIL {name}: pinned but not in cases.tsv")
    if bad or missing or not seen:
        print(f"{bad + len(missing)} disagreements")
        return 1
    version = re.search(r"NSS_VERSION \"([0-9.]+)\"", (Path(sys.argv[1]) / "include/nss/nss.h").read_text())
    print(f"NSS {version.group(1) if version else '?'} says of /ca's {len(seen)} ML-DSA hierarchies what is pinned, "
          "with its classic verifier, libpkix and mozilla::pkix")
    return 0


if __name__ == "__main__":
    sys.exit(main())
