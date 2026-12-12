"""strongSwan 6.2.0's pki reads /ca's hierarchies and RFC 10073's samples (CI job images, checklist row 4.4h.98).

The directory is the enterprise-pki/ that services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts writes with
PKI_EXPORT_DIR set: 31 hierarchies (ML-DSA alone and the page's default composites, each good and broken in each of
/ca's ten ways, and nine that rotate the eighteen composites of RFC 10073 through the tiers) and Appendix E's 21
samples. strongSwan runs in the strongSwan node image (nodes/strongswan/Dockerfile, the image the IPsec lane ships),
with no network, its pki loading the plugins it is built with (openssl, ml and compsigs among them):

  - each hierarchy's path, with `pki --verify --in <end entity> --cacert <root> --cacert <intermediate> --cacert
    <issuing> --crl <the issuing CA's CRL>`, a minute after the hierarchy was made (pki has no option for the time a
    path is checked at, so fixed_time.c, loaded with LD_PRELOAD, fixes the wall clock). pki takes every --cacert as
    trusted but accepts only a self-signed one as the anchor, so the path runs from the end entity to the root;
  - each tier's key type as strongSwan names it, which must be the algorithm /ca says it made;
  - each request, with `pki --issue --type pkcs10` under a throwaway CA made in the container: strongSwan's pkcs10
    loader verifies the request's signature under the key it carries before anything is issued;
  - each Appendix E certificate, with `pki --print`: its x509 plugin marks a certificate self-signed only if its
    signature verifies under its own key (pki --verify takes a certificate given as its own anchor as trusted without
    checking its signature, so it cannot be used for these).

What strongSwan says of each breakage is pinned below, the six that differ from /ca with the reason:
  - beyond-issuer: it checks each certificate's validity on its own, and RFC 5280 does not require a certificate to
    end before its issuer (as Bouncy Castle, pyca, the JDK, Go and Erlang find);
  - no-cert-sign: its certificate issuer check (x509_cert.c, issued_by) asks for cA alone, by design (its keyUsage
    parser skips keyCertSign: "we use the caBasicConstraint, MUST be set"), where RFC 5280 section 6.1.4 (n) has a
    CA's keyUsage, if present, assert keyCertSign (rustls-webpki does the same, row 4.4h.96);
  - stale-crl, crl-other-key and no-crl-sign: it finds the CRL stale, or no CA that may sign it whose key verifies
    it (its CRL issuer check asks for cRLSign), so the end entity's status is undetermined (RFC 5280 section 6.3.3),
    and pki --verify, which has no strict revocation policy, still says "certificate trusted" with that status;
  - crl-number: with one CRL it has no earlier number to compare, as Bouncy Castle and pyca find.

    python3 -I tools/strongswan-pki/swan_pki_agrees.py <image> <PKI_EXPORT_DIR>/enterprise-pki <fixed_time.so>

Exits 1 on any disagreement with what is pinned, or when there is nothing to check.
"""

import re
import subprocess
import sys
from pathlib import Path

TIERS = ["root", "intermediate", "issuing", "end-entity"]
# The common name /ca gives each tier (hierarchy.ts, COMMON_NAME), by which strongSwan's log names it.
COMMON = {"root": "Lab root CA (simulated)", "intermediate": "Lab intermediate CA (simulated)",
          "issuing": "Lab issuing CA (simulated)", "end-entity": "Lab end entity (simulated)"}
# strongSwan's name (libstrongswan's key_type_t) of each of /ca's 21 algorithms.
SWAN_KEY = {
    "ML-DSA-44": "ML_DSA_44", "ML-DSA-65": "ML_DSA_65", "ML-DSA-87": "ML_DSA_87",
    "id-MLDSA44-RSA2048-PSS-SHA256": "MLDSA44_RSA2048_PSS", "id-MLDSA44-RSA2048-PKCS15-SHA256": "MLDSA44_RSA2048_PKCS15",
    "id-MLDSA44-Ed25519-SHA512": "MLDSA44_ED25519", "id-MLDSA44-ECDSA-P256-SHA256": "MLDSA44_ECDSA_P256",
    "id-MLDSA65-RSA3072-PSS-SHA512": "MLDSA65_RSA3072_PSS", "id-MLDSA65-RSA3072-PKCS15-SHA512": "MLDSA65_RSA3072_PKCS15",
    "id-MLDSA65-RSA4096-PSS-SHA512": "MLDSA65_RSA4096_PSS", "id-MLDSA65-RSA4096-PKCS15-SHA512": "MLDSA65_RSA4096_PKCS15",
    "id-MLDSA65-ECDSA-P256-SHA512": "MLDSA65_ECDSA_P256", "id-MLDSA65-ECDSA-P384-SHA512": "MLDSA65_ECDSA_P384",
    "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512": "MLDSA65_ECDSA_BPP256R1", "id-MLDSA65-Ed25519-SHA512": "MLDSA65_ED25519",
    "id-MLDSA87-ECDSA-P384-SHA512": "MLDSA87_ECDSA_P384", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512": "MLDSA87_ECDSA_BPP384R1",
    "id-MLDSA87-Ed448-SHAKE256": "MLDSA87_ED448", "id-MLDSA87-RSA3072-PSS-SHA512": "MLDSA87_RSA3072_PSS",
    "id-MLDSA87-RSA4096-PSS-SHA512": "MLDSA87_RSA4096_PSS", "id-MLDSA87-ECDSA-P521-SHA512": "MLDSA87_ECDSA_P521",
}
# What strongSwan says of each of /ca's breakages: whether pki --verify trusts the end entity, and why (the end
# entity's revocation status if it does, the first refusal in its log if it does not).
GOOD = ("trusted", "status good")
SAYS = {
    "-": GOOD,
    "intermediate-not-ca": ("untrusted", "no issuer certificate found for the issuing CA, whose issuer is the intermediate CA"),
    "path-length": ("untrusted", "path length of 1 violates constraint of 0"),
    "beyond-issuer": GOOD,
    "no-cert-sign": GOOD,
    "revoked": ("untrusted", "certificate was revoked, reason: key compromise"),
    "stale-crl": ("trusted", "status unknown, the CRL is stale"),
    "crl-other-key": ("trusted", "status not available, the CRL refused"),
    "crl-number": GOOD,
    "no-crl-sign": ("trusted", "status not available, the CRL refused"),
}
AS_CA = {"-", "request-signature", "intermediate-not-ca", "path-length", "revoked"}

problems = 0


def fail(label: str, what: str) -> None:
    global problems
    problems += 1
    print(f"FAIL {label}: {what}")


class Container:
    """One container of the image, with no network, the export and the clock library mounted read-only."""

    def __init__(self, image: str, export: Path, clock: Path):
        self.id = subprocess.run(
            ["docker", "run", "-d", "--rm", "--network", "none", "-v", f"{export.resolve()}:/x:ro",
             "-v", f"{clock.resolve()}:/fixed_time.so:ro", "--entrypoint", "sleep", image, "infinity"],
            capture_output=True, text=True, check=True).stdout.strip()
        # A throwaway CA, for pki --issue to read the requests with (made with the real clock, never kept).
        self.sh("pki --gen --type mldsa44 --outform pem > /tmp/ca.key && "
                "pki --self --in /tmp/ca.key --dn 'CN=throwaway' --ca --outform pem > /tmp/ca.pem")

    def sh(self, script: str, at: int | None = None) -> subprocess.CompletedProcess:
        env = ["-e", f"SWAN_FIXED_TIME={at}", "-e", "LD_PRELOAD=/fixed_time.so"] if at is not None else []
        return subprocess.run(["docker", "exec", *env, self.id, "sh", "-c", script], capture_output=True, text=True)

    def version(self) -> str:
        out = self.sh("pki -h 2>&1").stdout
        m = re.search(r"^strongSwan (\S+) PKI tool$", out, re.M)
        return m.group(1) if m else "unknown"

    def stop(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.id], capture_output=True)


def key_types(log: str) -> dict[str, str]:
    """The key type strongSwan reports for each tier, from `certificate "<subject>" key: <n> bit <type>`."""
    found = {}
    for subject, kind in re.findall(r'^\s*certificate "([^"]*)" key: \d+ bit (\S+)$', log, re.M):
        for tier, cn in COMMON.items():
            if subject.endswith(f"CN={cn}"):
                found[tier] = kind
    return found


def verdict(log: str) -> tuple[str, str]:
    """pki --verify's verdict on the end entity, and its reason, from its stdout and its log."""
    ee = f'checking certificate status of "O=PQC-QKD Hybrid PoC lab, CN={COMMON["end-entity"]}"'
    if "certificate untrusted" in log:
        if m := re.search(r"^path length of (\d+) violates constraint of (\d+)$", log, re.M):
            return "untrusted", f"path length of {m.group(1)} violates constraint of {m.group(2)}"
        if re.search(r"^certificate was revoked on .*, reason: key compromise$", log, re.M):
            return "untrusted", "certificate was revoked, reason: key compromise"
        if m := re.search(r'^no issuer certificate found for "[^"]*CN=([^"]*)"\n\s*issuer is "[^"]*CN=([^"]*)"$', log, re.M):
            names = {v: k for k, v in COMMON.items()}
            return "untrusted", (f"no issuer certificate found for the {names.get(m.group(1), m.group(1))} CA, "
                                 f"whose issuer is the {names.get(m.group(2), m.group(2))} CA")
        return "untrusted", "for a reason this script does not know"
    if not re.search(r"^certificate trusted, lifetimes valid", log, re.M):
        return "neither", log.strip().splitlines()[-1] if log.strip() else "no output"
    after = log.split(ee, 1)[1] if ee in log else ""
    status = re.search(r"^(certificate status is good|certificate status is unknown, crl is stale|"
                       r"certificate status is not available)$", after, re.M)
    if not status:
        return "trusted", "no status for the end entity"
    refused = "crl response verification failed" in after.split(status.group(1), 1)[0]
    return "trusted", {
        "certificate status is good": "status good",
        "certificate status is unknown, crl is stale": "status unknown, the CRL is stale",
        "certificate status is not available": "status not available" + (", the CRL refused" if refused else ""),
    }[status.group(1)]


def main(image: str, directory: str, clock: str) -> int:
    root = Path(directory)
    rows = [line.split("\t") for line in (root / "cases.tsv").read_text(encoding="utf-8").splitlines() if line]
    c = Container(image, root, Path(clock))
    try:
        version = c.version()
        as_ca = otherwise = requests = refused_requests = crls = refused_crls = 0
        other = []
        for label, broken, _tier, made, algs in rows:
            at = int(made) // 1000 + 60
            stem = f"/x/hierarchies/{label}"
            want = dict(zip(TIERS, (SWAN_KEY[a] for a in algs.split(","))))
            # The requests of the intermediate, the issuing CA and the end entity.
            bad = []
            for i, t in enumerate(TIERS[1:], start=1):
                r = c.sh(f"pki --issue --type pkcs10 --in {stem}-{i}-{t}-request.pem --cacert /tmp/ca.pem "
                         f"--cakey /tmp/ca.key > /dev/null")
                if r.returncode == 0:
                    requests += 1
                elif "certificate request is not self-signed" in r.stderr:
                    bad.append(t)
                else:
                    fail(label, f"the {t} request could not be read: {r.stderr.strip()}")
            if broken == "request-signature":
                if bad != ["end-entity"] or (root / "hierarchies" / f"{label}-3-end-entity.pem").exists():
                    fail(label, f"expected only the end entity's request refused and no end entity, got {bad}")
                else:
                    refused_requests += 1
                    as_ca += 1
                continue
            if bad:
                fail(label, f"requests refused: {bad}")
            log = c.sh(f"pki --verify --debug 2 --in {stem}-3-end-entity.pem --cacert {stem}-0-root.pem "
                       f"--cacert {stem}-1-intermediate.pem --cacert {stem}-2-issuing.pem --crl {stem}-crl.pem 2>&1",
                       at).stdout
            seen = key_types(log)
            if any(seen.get(t, want[t]) != want[t] for t in TIERS):
                fail(label, f"strongSwan reads the key types {seen}, /ca made {want}")
            got = verdict(log)
            if got != SAYS.get(broken):
                want_says = SAYS.get(broken, ("?", "a breakage this script does not know"))
                fail(label, f"expected {want_says[0]} ({want_says[1]}), got {got[0]} ({got[1]})")
                continue
            crls += "crl correctly signed by" in log
            refused_crls += "crl response verification failed" in log
            if broken in AS_CA:
                as_ca += 1
            else:
                otherwise += 1
                other.append(broken)
        # RFC 10073 Appendix E: each sample a self-signed certificate. pki --verify does not check the signature of a
        # certificate given as its own anchor (it takes it as trusted and stops: "reached end of incomplete trust chain
        # for trusted certificate"), so each is read with pki --print, whose x509 plugin marks a certificate
        # self-signed only when its signature verifies under its own key.
        samples = [s for s in (root / "appendix-e" / "samples.tsv").read_text(encoding="utf-8").split() if s]
        verified = 0
        for s in samples:
            out = c.sh(f"pki --print --in /x/appendix-e/{s}.pem 2>&1").stdout
            flags = re.search(r"^\s*flags:\s*(.*)$", out, re.M)
            kind = re.search(r"^\s*pubkey:\s*(\S+) \d+ bits$", out, re.M)
            if not flags or "self-signed" not in flags.group(1).split():
                fail(f"Appendix E {s}", "its self-signature does not verify")
            elif not kind or kind.group(1) != SWAN_KEY[s.replace("id-ML-DSA", "ML-DSA")]:
                fail(f"Appendix E {s}", f"strongSwan reads the key type {kind.group(1) if kind else None}")
            else:
                verified += 1
    finally:
        c.stop()
    if not rows:
        print("FAIL nothing to check")
        return 1
    if problems == 0:
        differ = ", ".join(sorted(set(other), key=other.index))
        print(f"strongSwan {version}'s pki says of /ca's {len(rows)} hierarchies what is pinned: {as_ca} as /ca says, "
              f"{otherwise} otherwise ({differ}); {requests} requests verify and {refused_requests} are refused where "
              f"/ca broke them, {crls} CRLs verify and {refused_crls} are refused; RFC 10073 Appendix E: "
              f"{verified} samples verify")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: swan_pki_agrees.py <image> <PKI_EXPORT_DIR>/enterprise-pki <fixed_time.so>")
    sys.exit(main(*sys.argv[1:]))
