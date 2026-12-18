#!/usr/bin/env python3
"""SymCrypt's ML-DSA and RFC 10073 composites against /pki's, through its OpenSSL provider (checklist row 4.4f.30).

Usage: symcrypt_pki.py OPENSSL EXPORT APPENDIX_E CHAINS OUT

OPENSSL is tools/symcrypt/build.sh's `openssl-symcrypt`: OpenSSL 3.5.10's command line with a configuration that loads
the SymCrypt provider (SymCrypt-OpenSSL 1.11.3 on SymCrypt v103.13.1) and OpenSSL's base provider and no other, so
every key, signature and verification below is SymCrypt's; the base provider has PEM and DER encoders and decoders and
no algorithm. EXPORT is what src/lib/pki/symcryptInterop.test.ts writes with SYMCRYPT_EXPORT_DIR; APPENDIX_E the
appendix-e/ that src/lib/pki/enterprisePkiExport.test.ts writes (RFC 10073 Appendix E's samples); CHAINS the directory
src/lib/pki/opensslInterop.test.ts writes with PKI_EXPORT_DIR (/pki's nine ML-DSA chains, <root>-<leaf>-root.pem and
-leaf.pem); OUT a directory this writes into, for symcryptInterop.test.ts and opensslInterop.test.ts to read.

1. The providers: base and symcryptprovider, and no other.
2. RFC 10073 Appendix E: each of the 21 samples' certificates whose key SymCrypt reads (its three ML-DSA sets and its
   four composites, and no other) must verify its own signature (verify -check_ss_sig) and fail to with a byte of the
   signature changed; its signature over Appendix E's message must verify, with the empty context and with Appendix
   E's context, and fail with a byte changed. Each other sample's key must be one SymCrypt does not read.
3. The page's keys and signatures (EXPORT/page/): each of the seven signatures must verify with the empty context, the
   one made with the context must verify with it and not without it, and a byte changed must fail.
4. /pki's nine chains must verify (verify -CAfile root leaf).
5. SymCrypt makes, into OUT: for each seed of EXPORT/seeds.tsv, an ML-DSA key from that seed (genpkey's hexseed), its
   public key and its signatures over EXPORT/m.bin without and with EXPORT/ctx.bin as the context (mldsa/); for each of
   its four composites a key it generates and the same two signatures (composite/); and an ML-DSA-65 root over an
   ML-DSA-44 end entity, as the TLS demo's image makes them with OpenSSL's own ML-DSA (chain/root.pem, server.pem).

It prints one line per disagreement and a summary, and exits 1 on any disagreement.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
COMPOSITES = ["MLDSA44-ECDSA-P256-SHA256", "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512"]
OURS = ML_DSA + COMPOSITES
failures: list[str] = []


def run(openssl: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([openssl, *args], capture_output=True, text=True, timeout=120)


def ok(openssl: str, *args: str) -> bool:
    return run(openssl, *args).returncode == 0


def must(what: str, result: bool) -> None:
    if not result:
        failures.append(what)
        print(f"FAIL {what}")


def changed(path: Path, at: int, work: Path) -> Path:
    data = bytearray(path.read_bytes())
    data[at] ^= 0x01
    out = work / f"{path.name}.changed"
    out.write_bytes(bytes(data))
    return out


def verifies(openssl: str, pub: Path, message: Path, sig: Path, context: bytes | None = None) -> bool:
    args = ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pub), "-in", str(message), "-sigfile", str(sig)]
    if context is not None:
        args += ["-pkeyopt", f"hexcontext-string:{context.hex()}"]
    r = run(openssl, *args)
    return r.returncode == 0 and "Signature Verified Successfully" in r.stdout


def main() -> int:
    openssl, export, appendix, chains, out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), Path(sys.argv[5])
    work = Path(tempfile.mkdtemp(prefix="symcrypt-pki-"))

    # `list -providers` gives each provider's id indented by two spaces, then its name, version and status by four.
    providers: dict[str, dict[str, str]] = {}
    for line in run(openssl, "list", "-providers").stdout.splitlines():
        if line.startswith("    ") and providers:
            field, _, value = line.strip().partition(": ")
            providers[next(reversed(providers))][field] = value
        elif line.startswith("  "):
            providers[line.strip()] = {}
    must(f"the providers are base and symcryptprovider alone, not {sorted(providers)}", sorted(providers) == ["base", "symcryptprovider"])
    version = run(openssl, "version").stdout.split()[1]
    provider_version = providers.get("symcryptprovider", {}).get("version", "?")

    # 2. RFC 10073 Appendix E.
    m_e, ctx_e = appendix / "m.bin", (appendix / "ctx.bin").read_bytes()
    known: list[str] = []
    unknown: list[str] = []
    for name in (appendix / "samples.tsv").read_text().split():
        cert = appendix / f"{name}.pem"
        pub = work / f"{name}.pub.pem"
        r = run(openssl, "x509", "-in", str(cert), "-noout", "-pubkey")
        if r.returncode != 0:
            unknown.append(name)
            continue
        pub.write_text(r.stdout)
        known.append(name)
        must(f"{name}: its certificate's own signature verifies",
             ok(openssl, "verify", "-check_ss_sig", "-CAfile", str(cert), str(cert)))
        der = work / f"{name}.der"
        run(openssl, "x509", "-in", str(cert), "-outform", "DER", "-out", str(der))
        broken = changed(der, der.stat().st_size - 2, work)
        broken_pem = work / f"{name}.changed.pem"
        run(openssl, "x509", "-inform", "DER", "-in", str(broken), "-out", str(broken_pem))
        must(f"{name}: a certificate with a byte of its signature changed does not verify",
             not ok(openssl, "verify", "-check_ss_sig", "-CAfile", str(broken_pem), str(broken_pem)))
        s, s_ctx = appendix / f"{name}.s", appendix / f"{name}.s-ctx"
        must(f"{name}: Appendix E's signature verifies", verifies(openssl, pub, m_e, s))
        must(f"{name}: Appendix E's signature with the context verifies", verifies(openssl, pub, m_e, s_ctx, ctx_e))
        must(f"{name}: a byte of the signature changed does not verify", not verifies(openssl, pub, m_e, changed(s, 5, work)))
    must(f"SymCrypt reads the keys of {sorted(known)}, not those of its seven", sorted(known) == sorted(f"id-{n}" for n in OURS))

    # 3. The page's keys and signatures.
    m, ctx = export / "m.bin", (export / "ctx.bin").read_bytes()
    for name in OURS:
        pub, sig, sig_ctx = export / "page" / f"{name}.pub.pem", export / "page" / f"{name}.sig", export / "page" / f"{name}.sig-ctx"
        must(f"the page's {name}: its signature verifies", verifies(openssl, pub, m, sig))
        must(f"the page's {name}: its signature with the context verifies with it", verifies(openssl, pub, m, sig_ctx, ctx))
        must(f"the page's {name}: its signature with the context does not verify without it", not verifies(openssl, pub, m, sig_ctx))
        must(f"the page's {name}: a byte of its signature changed does not verify", not verifies(openssl, pub, m, changed(sig, 9, work)))

    # 4. /pki's nine chains.
    roots = sorted(chains.glob("*-root.pem"))
    for root in roots:
        leaf = Path(str(root)[: -len("-root.pem")] + "-leaf.pem")
        must(f"/pki's chain {root.name[:-len('-root.pem')]} verifies", ok(openssl, "verify", "-CAfile", str(root), str(leaf)))
    must(f"/pki wrote nine chains, not {len(roots)}", len(roots) == 9)

    # 5. What SymCrypt makes.
    (out / "mldsa").mkdir(parents=True, exist_ok=True)
    (out / "composite").mkdir(parents=True, exist_ok=True)
    (out / "chain").mkdir(parents=True, exist_ok=True)

    def sign_both(base: Path) -> None:
        key = base.with_suffix(".key.pem")
        run(openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(base.with_suffix(".pub.der")))
        pub = work / f"{base.name}.pub.pem"
        run(openssl, "pkey", "-in", str(key), "-pubout", "-out", str(pub))
        must(f"{base.name}: SymCrypt signs", ok(openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(m),
                                                "-out", str(base.with_suffix(".sig"))))
        must(f"{base.name}: SymCrypt signs with the context", ok(openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(m),
             "-pkeyopt", f"hexcontext-string:{ctx.hex()}", "-out", str(base.with_suffix(".sig-ctx"))))
        must(f"{base.name}: SymCrypt verifies its own", verifies(openssl, pub, m, base.with_suffix(".sig"))
             and verifies(openssl, pub, m, base.with_suffix(".sig-ctx"), ctx))

    seeds = [line.split("\t") for line in (export / "seeds.tsv").read_text().split("\n") if line]
    for set_name, i, seed in seeds:
        base = out / "mldsa" / f"{set_name}-{i}"
        must(f"{base.name}: SymCrypt makes a key from the seed", ok(openssl, "genpkey", "-algorithm", set_name, "-pkeyopt", f"hexseed:{seed}",
                                                                  "-out", str(base.with_suffix(".key.pem"))))
        sign_both(base)
    for name in COMPOSITES:
        base = out / "composite" / name
        must(f"{name}: SymCrypt generates a key", ok(openssl, "genpkey", "-algorithm", name, "-out", str(base.with_suffix(".key.pem"))))
        sign_both(base)

    c = out / "chain"
    must("SymCrypt makes an ML-DSA-65 root", ok(openssl, "req", "-x509", "-newkey", "ML-DSA-65", "-keyout", str(c / "root.key"),
         "-out", str(c / "root.pem"), "-days", "365", "-nodes", "-subj", "/O=PQC-QKD Hybrid PoC lab/CN=SymCrypt root",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"))
    must("SymCrypt makes an ML-DSA-44 request", ok(openssl, "req", "-new", "-newkey", "ML-DSA-44", "-keyout", str(c / "server.key"),
         "-out", str(c / "server.csr"), "-nodes", "-subj", "/O=PQC-QKD Hybrid PoC lab/CN=symcrypt.pqcqkd.local"))
    (c / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                "subjectAltName=DNS:symcrypt.pqcqkd.local\n")
    must("SymCrypt signs the end entity", ok(openssl, "x509", "-req", "-in", str(c / "server.csr"), "-CA", str(c / "root.pem"),
         "-CAkey", str(c / "root.key"), "-out", str(c / "server.pem"), "-days", "90", "-extfile", str(c / "leaf.ext")))
    must("SymCrypt verifies its chain", ok(openssl, "verify", "-CAfile", str(c / "root.pem"), str(c / "server.pem")))

    print(f"SymCrypt-OpenSSL {provider_version} on OpenSSL {version}: RFC 10073 Appendix E: {len(known)} of {len(known) + len(unknown)} "
          f"verified (its {len(ML_DSA)} ML-DSA sets and {len(COMPOSITES)} composites), {len(unknown)} it does not read; the page's "
          f"{len(OURS)} keys' signatures verified, with and without the context; /pki's {len(roots)} chains verified; it made "
          f"{len(seeds)} ML-DSA keys from the page's seeds, {len(COMPOSITES)} composite keys, their signatures, and an ML-DSA-65 "
          f"root over an ML-DSA-44 end entity; {len(failures)} disagreements")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
