#!/usr/bin/env python3
"""sq 1.5.1, Sequoia PGP's command-line tool, reads what the OpenPGP lab makes, and makes its own for the lab to read.

Checklist row 4.4i.11. Usage: sq_agrees.py SQ PGP_DIR OUT

SQ runs sq 1.5.1 (submodules/sequoia-sq at the commit of its tag sequoia-sq/v1.5.1, built by the CI job sequoia with
its own Cargo.lock, --locked, and the OpenSSL backend over the OpenSSL 4.1.1 that job builds: sequoia-openpgp 2.5.0,
which that Cargo.lock pins, has RFC 9980's algorithms in its OpenSSL and RustCrypto backends only, not in the Nettle
one sq builds by default). PGP_DIR is the pgp/ that src/lib/pgp/pgpExport.test.ts writes; OUT is where sq's own
objects go, for src/lib/pgp/pgpFromSequoia.test.ts to read. sq runs stateless (--home=none) except where a check says
it imports into a store of its own, made for this run.

It checks, each with sq:
  each certificate   Alice's, Bob's and Carol's: a version 6 primary key of ML-DSA-65+Ed25519 (algorithm 30) and one
                     subkey of ML-KEM-768+X25519 (35) with the page's fingerprints, one direct key and one subkey
                     binding signature; sq lists both keys with the flags those signatures give and names no invalid
                     key and no bad signature (it does both when one of them does not verify);
  the secret keys    Alice's and Bob's: the keys of their certificates, unencrypted;
  the message        one version 6 PKESK of algorithm 35 naming Bob's subkey, a version 2 SEIPD with AES-256 and OCB;
                     Bob decrypts it to the text with Alice's signature authenticated, the session key sq used being the
                     page's; the page's session key given outright decrypts it; with Carol's certificate in Alice's
                     place it decrypts but no signature is authenticated; Alice's key has nothing to decrypt it with;
                     imported into a certificate store and a key store of sq's own, the keys decrypt and verify it there;
  the detached       Alice's signature over the text is authenticated, not with Carol's certificate, not over another text;
  each broken file   sq refuses each of the four broken messages at its PKESK: sq takes a session key a PKESK gives only
                     once the first chunk of the data authenticates with it, so a changed octet of the data is refused
                     there as well as a changed key share or wrapped key; given each broken message's own session key
                     outright, sq decrypts the three whose PKESK the page broke and refuses the one whose data it broke
                     (OCB's tag, RFC 9580 section 5.13.2); each broken detached signature is a bad signature.
Then it makes, with sq: a key of RFC 9980's mandatory pair as `sq key generate` lays one out (an ML-DSA-65+Ed25519
primary key for certification, a signing and an authentication subkey of the same, an ML-KEM-768+X25519 subkey), a
message encrypted to the page's Bob and signed, which it first reads back with the page's Bob (the session key it used
written beside it), and a detached signature; a key of RFC 9980's SHOULD pair (ML-DSA-87+Ed448 and ML-KEM-1024+X448),
with a message to itself (its secret key written out, made for this run only, for the page to decrypt with) and a
detached signature; and an SLH-DSA-SHAKE-128s key (algorithm 32, a MAY of RFC 9980 section 2.1) with a detached
signature, which the page does not verify. It prints one line per check, then "N checks, M failed", and exits 1 if any
check fails.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ALGO = {30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448", 32: "SLHDSA128s", 35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448"}
REFUSED_AT_THE_PKESK = "couldn't decrypt any of the PKESKs"


class Checks:
    def __init__(self) -> None:
        self.run = 0
        self.failed = 0

    def check(self, ok: bool, what: str) -> bool:
        self.run += 1
        print(f"{'ok  ' if ok else 'FAIL'} {what}")
        self.failed += 0 if ok else 1
        return ok


class Sq:
    def __init__(self, sq: str, gnupg_home: str) -> None:
        self.sq = sq
        # sq's key store has a gpg-agent backend; this points it at an empty directory of this run's, not the runner's.
        self.env = {**os.environ, "GNUPGHOME": gnupg_home}

    def __call__(self, *args: str, home: str = "none") -> subprocess.CompletedProcess[str]:
        run = subprocess.run([self.sq, f"--home={home}", "--batch", *args], capture_output=True, text=True,
                             timeout=300, env=self.env)
        # sq writes "1 authenticated signature." with a no-break space after the number; its reports are on stderr.
        run.stderr = run.stderr.replace("\u00a0", " ")
        return run


def said(run: subprocess.CompletedProcess[str]) -> str:
    """Everything sq wrote, for a report it may put on either stream (`sq cert import` and `sq key import` use stdout)."""
    return (run.stdout + run.stderr).replace("\u00a0", " ")


def why(run: subprocess.CompletedProcess[str]) -> str:
    """The last line of sq's error, which names the reason."""
    lines = [line.strip() for line in run.stderr.splitlines() if line.strip()]
    return lines[-1] if lines else f"exit status {run.returncode}"


def inspect(sq: Sq, path: Path) -> dict:
    """`sq inspect`'s reading of a certificate or key: what it is, each key, and the bad signatures it counts."""
    run = sq("inspect", str(path))
    out: dict = {"ok": run.returncode == 0, "kind": None, "keys": [], "bad": 0, "error": why(run)}
    for line in run.stdout.splitlines():
        s = line.strip()
        if s.endswith(("OpenPGP Certificate.", "Transferable Secret Key.")):
            out["kind"] = "certificate" if s.endswith("OpenPGP Certificate.") else "secret key"
        elif s.startswith(("Fingerprint: ", "Subkey: ")):
            out["keys"].append({"fingerprint": s.split(": ", 1)[1].lower(), "invalid": [], "flags": None, "secret": None,
                                "algo": None})
        elif s.startswith("Invalid: ") and out["keys"]:
            out["keys"][-1]["invalid"].append(s)
        elif s.startswith("Public-key algo: ") and out["keys"]:
            out["keys"][-1]["algo"] = s.split(": ", 1)[1]
        elif s.startswith("Key flags: ") and out["keys"]:
            out["keys"][-1]["flags"] = s.split(": ", 1)[1]
        elif s.startswith("Secret key: ") and out["keys"]:
            out["keys"][-1]["secret"] = s.split(": ", 1)[1]
        elif s.startswith("Bad Signatures: "):
            out["bad"] = int(s.split(": ", 1)[1].split(",")[0])
    return out


def dump(sq: Sq, path: Path) -> list[dict]:
    """`sq packet dump`'s top-level packets, each with its name and the first value of each field indented under it."""
    run = sq("packet", "dump", str(path))
    packets: list[dict] = []
    for line in run.stdout.splitlines():
        if line and not line[0].isspace():
            packets.append({"packet": line.split(",")[0]})
        elif packets and re.match(r"^ {4,}\S", line) and ": " in line:
            key, value = line.strip().split(": ", 1)
            packets[-1].setdefault(key, value)
    return packets


def key_packets(packets: list[dict]) -> list[dict]:
    return [p for p in packets if p["packet"].endswith(("Key Packet", "Subkey Packet"))]


def check_certificate(c: Checks, sq: Sq, path: Path, name: str, want: dict) -> bool:
    i = inspect(sq, path)
    ok = i["ok"] and i["kind"] == "certificate"
    if not c.check(ok, f"sq reads {name}'s certificate as a certificate" + ("" if ok else f": {i['error']}")):
        return False
    packets = dump(sq, path)
    keys = key_packets(packets)
    primary = keys[0] if keys else {}
    c.check(primary.get("Version") == "6" and primary.get("Pk algo") == ALGO[30],
            f"{name}'s primary key is version 6, algorithm 30 (ML-DSA-65+Ed25519)")
    c.check(primary.get("Fingerprint", "").lower() == want["primary"], f"{name}'s primary fingerprint is the page's")
    c.check(len(keys) == 2, f"{name}'s certificate holds one subkey")
    if len(keys) == 2:
        c.check(keys[1].get("Version") == "6" and keys[1].get("Pk algo") == ALGO[35],
                f"{name}'s subkey is version 6, algorithm 35 (ML-KEM-768+X25519)")
        if "subkey" in want:
            c.check(keys[1].get("Fingerprint", "").lower() == want["subkey"], f"{name}'s subkey fingerprint is the page's")
    types = [p.get("Type") for p in packets if p["packet"] == "Signature Packet"]
    c.check(types == ["DirectKey", "SubkeyBinding"], f"{name}'s certificate has one direct key and one subkey binding "
            f"signature ({', '.join(t or '?' for t in types)})")
    flags = [k["flags"] for k in i["keys"]]
    c.check(i["bad"] == 0 and not any(k["invalid"] for k in i["keys"])
            and flags == ["certification, signing", "transport encryption, data-at-rest encryption"],
            f"sq takes {name}'s direct key and subkey binding signatures as valid: both keys listed with their flags, "
            f"no invalid key and no bad signature")
    return True


def check_secret_key(c: Checks, sq: Sq, path: Path, name: str, want: dict) -> None:
    i = inspect(sq, path)
    c.check(i["ok"] and i["kind"] == "secret key"
            and [k["fingerprint"] for k in i["keys"]] == [want["primary"], want["subkey"]],
            f"sq reads {name}'s secret key, holding the keys of {name}'s certificate")
    c.check(len(i["keys"]) == 2 and all(k["secret"] == "Unencrypted" for k in i["keys"]),
            f"{name}'s secret keys are unencrypted (no passphrase)")
    c.check(i["bad"] == 0 and not any(k["invalid"] for k in i["keys"]), f"sq names no invalid key and no bad signature in "
            f"{name}'s secret key")


def authenticates(run: subprocess.CompletedProcess[str], signer: str) -> bool:
    """The run authenticated exactly one signature, of the certificate whose primary key is `signer` (sq names the
    certificate, not the subkey that signed)."""
    return (run.returncode == 0 and f"Authenticated signature made by {signer.upper()} " in run.stderr
            and "1 authenticated signature." in run.stderr)


def decrypts(run: subprocess.CompletedProcess[str], text: str, signer: str | None) -> bool:
    """The run decrypted to `text`, and, given a signer, authenticated exactly one signature, of that certificate."""
    if run.returncode != 0 or run.stdout != text:
        return False
    return signer is None or authenticates(run, signer)


def signing_subkey(cert: dict) -> str:
    return next((k["fingerprint"] for k in cert["keys"][1:] if k["flags"] == "signing"), "")


def session_key_used(run: subprocess.CompletedProcess[str]) -> str | None:
    m = re.search(r"^Session key: ([0-9A-F]+)$", run.stderr, re.M)
    return m.group(1).lower() if m else None


def make_own(c: Checks, sq: Sq, out: Path, page: Path, expect: dict) -> None:
    """sq's own keys, messages and signatures, for the page to read."""
    out.mkdir(parents=True, exist_ok=True)
    text = "Signed and encrypted by sq 1.5.1\n"
    (out / "sequoia.text.txt").write_text(text)
    other = out / "other.txt"
    other.write_text(text + "!")
    gen = ["key", "generate", "--own-key", "--without-password", "--no-userids", "--profile", "rfc9580"]

    def generate(stem: str, *algorithms: str) -> dict | None:
        run = sq(*gen, *algorithms, "--output", str(out / f"{stem}.key.asc"), "--rev-cert", str(out / f"{stem}.rev.asc"))
        if not c.check(run.returncode == 0, f"sq generates the key {stem} ({' '.join(algorithms)})"
                       + ("" if run.returncode == 0 else f": {why(run)}")):
            return None
        run = sq("key", "delete", f"--cert-file={out / f'{stem}.key.asc'}", f"--output={out / f'{stem}.cert.asc'}")
        i = inspect(sq, out / f"{stem}.cert.asc")
        k = inspect(sq, out / f"{stem}.key.asc")
        c.check(run.returncode == 0 and i["kind"] == "certificate" and i["bad"] == 0
                and not any(x["invalid"] for x in i["keys"])
                and [x["fingerprint"] for x in i["keys"]] == [x["fingerprint"] for x in k["keys"]],
                f"sq writes {stem}'s certificate (`sq key delete`), its keys those of the secret key, every one valid")
        return i

    def sign_detached(stem: str, cert: dict) -> None:
        sig = out / f"{stem}.detached.asc"
        text_file = str(out / "sequoia.text.txt")
        run = sq("sign", "--signer-file", str(out / f"{stem}.key.asc"), "--signature-file", str(sig), text_file)
        good = sq("verify", "--signer-file", str(out / f"{stem}.cert.asc"), "--signature-file", str(sig), text_file)
        bad = sq("verify", "--signer-file", str(out / f"{stem}.cert.asc"), "--signature-file", str(sig), str(other))
        issuer = dump(sq, sig)[0].get("Issuer Fingerprint", "").lower() if run.returncode == 0 else ""
        c.check(run.returncode == 0 and authenticates(good, cert["keys"][0]["fingerprint"])
                and issuer == signing_subkey(cert) and bad.returncode != 0,
                f"sq's own detached signature by {stem}'s signing subkey is authenticated by sq, and not over another text")

    # RFC 9980's mandatory pair, as `sq key generate` lays a key out.
    own = generate("sequoia", "--signing-algorithm", "mldsa65-ed25519", "--encryption-algorithm", "mlkem768-x25519")
    if own:
        layout = [(x["algo"], x["flags"]) for x in own["keys"]]
        c.check(sorted(layout[1:]) == sorted([(ALGO[30], "signing"), (ALGO[30], "authentication"),
                                              (ALGO[35], "transport encryption, data-at-rest encryption")])
                and layout[0] == (ALGO[30], "certification"),
                "sq's key: an ML-DSA-65+Ed25519 primary key for certification, ML-DSA-65+Ed25519 subkeys for signing and "
                "for authentication, and an ML-KEM-768+X25519 subkey for encryption")
        message = out / "sequoia.message.asc"
        run = sq("encrypt", "--for-file", str(page / "bob.cert.asc"), "--signer-file", str(out / "sequoia.key.asc"),
                 "--output", str(message), str(out / "sequoia.text.txt"))
        packets = dump(sq, message)
        c.check(run.returncode == 0 and [p["packet"] for p in packets] == [
            "Public-Key Encrypted Session Key Packet", "Sym. Encrypted and Integrity Protected Data Packet"]
            and packets[0].get("Version") == "6" and packets[0].get("Pk algo") == ALGO[35]
            and packets[0].get("Recipient", "").lower() == expect["bob"]["subkey"]
            and (packets[1].get("Version"), packets[1].get("Symmetric algo"), packets[1].get("AEAD algo")) == ("2", "AES-256", "OCB"),
            "sq encrypts to the page's Bob: one version 6 PKESK of algorithm 35 naming Bob's subkey, a version 2 SEIPD "
            "with AES-256 and OCB")
        back = sq("decrypt", "--recipient-file", str(page / "bob.key.asc"), "--signer-file", str(out / "sequoia.cert.asc"),
                  "--dump-session-key", str(message))
        used = session_key_used(back)
        c.check(decrypts(back, text, own["keys"][0]["fingerprint"]) and used is not None,
                "sq reads its own message back with the page's Bob, its signature authenticated")
        (out / "sequoia.session-key.txt").write_text(f"{used}\n")
        sign_detached("sequoia", own)

    # RFC 9980's SHOULD pair: a message to the key itself, whose secret key the page then decrypts with.
    own87 = generate("sequoia87", "--signing-algorithm", "mldsa87-ed448", "--encryption-algorithm", "mlkem1024-x448")
    if own87:
        c.check(sorted({x["algo"] for x in own87["keys"]}) == [ALGO[31], ALGO[36]],
                "sq's second key is of ML-DSA-87+Ed448 and ML-KEM-1024+X448")
        message = out / "sequoia87.message.asc"
        run = sq("encrypt", "--for-file", str(out / "sequoia87.cert.asc"), "--signer-file", str(out / "sequoia87.key.asc"),
                 "--output", str(message), str(out / "sequoia.text.txt"))
        packets = dump(sq, message)
        back = sq("decrypt", "--recipient-file", str(out / "sequoia87.key.asc"), "--signer-file",
                  str(out / "sequoia87.cert.asc"), "--dump-session-key", str(message))
        used = session_key_used(back)
        c.check(run.returncode == 0 and packets and packets[0].get("Pk algo") == ALGO[36]
                and decrypts(back, text, own87["keys"][0]["fingerprint"])
                and used is not None, "sq encrypts to its ML-KEM-1024+X448 subkey and signs with ML-DSA-87+Ed448, and reads "
                "it back")
        (out / "sequoia87.session-key.txt").write_text(f"{used}\n")
        sign_detached("sequoia87", own87)

    # SLH-DSA-SHAKE-128s, which RFC 9980 section 2.1 makes a MAY and the page does not verify.
    slh = generate("sequoia-slh", "--signing-algorithm", "slhdsa128s", "--cannot-encrypt", "--cannot-authenticate")
    if slh:
        c.check([x["algo"] for x in slh["keys"]] == [ALGO[32], ALGO[32]],
                "sq's third key is an SLH-DSA-SHAKE-128s primary key with an SLH-DSA-SHAKE-128s signing subkey")
        sign_detached("sequoia-slh", slh)
    other.unlink()


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: sq_agrees.py SQ PGP_DIR OUT", file=sys.stderr)
        return 2
    page, out = Path(sys.argv[2]), Path(sys.argv[3])
    expect = json.loads((page / "expect.json").read_text())
    text = (page / "text.txt").read_text()
    c = Checks()
    with tempfile.TemporaryDirectory() as tmp:
        sq = Sq(sys.argv[1], str(Path(tmp) / "gnupg"))
        (Path(tmp) / "gnupg").mkdir(mode=0o700)

        certs = {name: check_certificate(c, sq, page / f"{name}.cert.asc", name, expect[name])
                 for name in ("alice", "bob", "carol")}
        for name in ("alice", "bob"):
            check_secret_key(c, sq, page / f"{name}.key.asc", name, expect[name])
        if not all(certs.values()):
            print(f"{c.run} checks, {max(c.failed, 1)} failed")
            return 1
        alice = expect["alice"]["primary"]
        key = {name: str(page / f"{name}.key.asc") for name in ("alice", "bob")}
        cert = {name: str(page / f"{name}.cert.asc") for name in ("alice", "bob", "carol")}

        # The message.
        message = page / "message.asc"
        packets = dump(sq, message)
        c.check([p["packet"] for p in packets] == ["Public-Key Encrypted Session Key Packet",
                                                   "Sym. Encrypted and Integrity Protected Data Packet"]
                and packets[0].get("Version") == "6" and packets[0].get("Pk algo") == ALGO[35],
                "the message is one version 6 PKESK of algorithm 35 and an SEIPD")
        c.check(bool(packets) and packets[0].get("Recipient", "").lower() == expect["bob"]["subkey"],
                "the PKESK names Bob's subkey by its fingerprint")
        c.check(len(packets) == 2 and (packets[1].get("Version"), packets[1].get("Symmetric algo"),
                                       packets[1].get("AEAD algo")) == ("2", "AES-256", "OCB"),
                "the SEIPD is version 2, AES-256 with OCB")
        read = sq("decrypt", "--recipient-file", key["bob"], "--signer-file", cert["alice"], "--dump-session-key", str(message))
        c.check(decrypts(read, text, alice), "Bob decrypts the message to the text, Alice's signature authenticated"
                + ("" if read.returncode == 0 else f": {why(read)}"))
        used = session_key_used(read)
        c.check(used == expect["session_key"], "the session key sq used to decrypt it is the one the page used"
                + ("" if used is None or used == expect["session_key"] else " (it used another key)"))
        outright = sq("decrypt", "--session-key", expect["session_key"], str(message))
        c.check(decrypts(outright, text, None) and f"Encrypted with Session Key {expect['session_key'].upper()}" in outright.stderr,
                "the page's session key, given outright, decrypts the message (AES-256, OCB) to the text"
                + ("" if outright.returncode == 0 else f": {why(outright)}"))
        carol = sq("decrypt", "--recipient-file", key["bob"], "--signer-file", cert["carol"], str(message))
        c.check(carol.returncode != 0 and "Decrypted by " in carol.stderr
                and "could not authenticate any signatures" in carol.stderr,
                "with Carol's certificate in Alice's place the message decrypts, but no signature is authenticated")
        alice_reads = sq("decrypt", "--recipient-file", key["alice"], str(message))
        c.check(alice_reads.returncode != 0 and REFUSED_AT_THE_PKESK in alice_reads.stderr,
                "Alice's key cannot decrypt it: no PKESK is to a key of hers")

        # The same, from stores of sq's own: the three certificates in its certificate store, Bob's key in its key store.
        home = str(Path(tmp) / "home")
        imported = sq("cert", "import", cert["alice"], cert["bob"], cert["carol"], home=home)
        key_imported = sq("key", "import", key["bob"], home=home)
        c.check(imported.returncode == 0 and "Imported 3 new certificates" in said(imported)
                and key_imported.returncode == 0 and "Imported 1 new key" in said(key_imported),
                "sq imports the three certificates into a certificate store and Bob's key into a key store of its own")
        stored = sq("decrypt", f"--signer={alice}", str(message), home=home)
        c.check(decrypts(stored, text, alice), "from those stores, sq decrypts the message with Bob's key and "
                "authenticates Alice's signature with her certificate" + ("" if stored.returncode == 0 else f": {why(stored)}"))

        # The detached signature.
        detached = str(page / "detached.asc")
        good = sq("verify", "--signer-file", cert["alice"], "--signature-file", detached, str(page / "text.txt"))
        c.check(good.returncode == 0 and f"Authenticated signature made by {alice.upper()} " in good.stderr,
                "Alice's detached signature over the text is authenticated")
        carol = sq("verify", "--signer-file", cert["carol"], "--signature-file", detached, str(page / "text.txt"))
        c.check(carol.returncode != 0, "it is not authenticated with Carol's certificate")
        other = Path(tmp) / "other.txt"
        other.write_text(text + "!")
        changed = sq("verify", "--signer-file", cert["alice"], "--signature-file", detached, str(other))
        c.check(changed.returncode != 0 and "1 bad signature" in changed.stderr, "over another text it is a bad signature")

        # Each broken file.
        messages = signatures = 0
        for name in expect["broken"]:
            f = page / name
            if name.startswith("broken-message-"):
                at_the_data = name == "broken-message-seipd.asc"
                r = sq("decrypt", "--recipient-file", key["bob"], "--signer-file", cert["alice"], "--dump-session-key", str(f))
                c.check(r.returncode != 0 and REFUSED_AT_THE_PKESK in r.stderr and session_key_used(r) is None,
                        f"{name} is refused at its PKESK: {why(r)}")
                own = expect["broken_session_keys"][name]
                r = sq("decrypt", "--session-key", own, str(f))
                ok = (r.returncode != 0) if at_the_data else decrypts(r, text, None)
                c.check(ok, f"given {name}'s own session key outright, sq "
                        + ("refuses its data (the data is what the page broke)" if at_the_data
                           else "decrypts its data to the text (the PKESK is what the page broke)"))
                messages += 1
            else:
                r = sq("verify", "--signer-file", cert["alice"], "--signature-file", str(f), str(page / "text.txt"))
                c.check(r.returncode != 0 and "1 bad signature" in r.stderr, f"{name} is a bad signature")
                signatures += 1
        c.check(messages == 4 and signatures == 3, "four broken messages and three broken detached signatures were read")

        # sq's own, for the page to read.
        make_own(c, sq, out, page, expect)
        c.check(all((out / f).exists() for f in ("sequoia.cert.asc", "sequoia.message.asc", "sequoia.detached.asc",
                                                 "sequoia87.key.asc", "sequoia87.message.asc", "sequoia-slh.detached.asc")),
                f"sq wrote its certificates, a message to Bob, a message to its own ML-KEM-1024+X448 key and detached "
                f"signatures to {out}")

    print(f"{c.run} checks, {c.failed} failed")
    if c.failed:
        return 1
    print("sq 1.5.1 agrees with the OpenPGP lab: three certificates and two secret keys read, the message decrypted with "
          "the page's session key and Alice's signature authenticated, from files and from its own stores, the detached "
          "signature, and seven broken files refused; it made keys of RFC 9980's two composite pairs and of SLH-DSA, a "
          "message to Bob and detached signatures for the lab to read")
    return 0


if __name__ == "__main__":
    sys.exit(main())
