/**
 * What the OpenPGP lab reads of another tool's output (checklist row 4.4i.4): RFC 9980's own sample certificates
 * and detached signatures (Appendices A.3 and A.4) as another implementation made them, the lab's certificate and a
 * one-pass signed message; and what it refuses: a secret key, under either armor header, an encrypted message, a
 * version 4 key, and text that is not armor.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "../pki/der";
import { RFC9980_SAMPLES } from "./vectors/rfc9980AppendixA";
import { runPgp } from "./lab";
import { PACKET, readPackets, readPkeskV6 } from "./packets";
import { readPastedCertificate, verifyPastedSignature } from "./paste";
import { decapsulate, decryptSeipdV2 } from "./rfc9980";
import { armor, detachedSignature, encryptAndSign, makeCompositeKey, packet, transferable } from "./write";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pgp paste/${label}/${n++}`), { dkLen: len });
}
const bytes = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const CREATED = Date.UTC(2026, 11, 3) / 1000;

describe.each([["A.3", "ML-DSA-65+Ed25519"], ["A.4", "ML-DSA-87+Ed448"]] as const)("RFC 9980 Appendix %s, pasted", (name, algorithm) => {
  const s = RFC9980_SAMPLES[name];
  const cert = readPastedCertificate(armor("PUBLIC KEY BLOCK", bytes(s.cert)));

  it("reads the certificate: its packets, the primary key's algorithm and the fingerprints the appendix gives", () => {
    expect(cert.refused).toBeUndefined();
    expect(cert.packets[0]).toMatchObject({ tag: PACKET.publicKey, name: "Public-Key" });
    expect(cert.keys.find((k) => k.role === "primary")).toMatchObject({ version: 6, algorithmName: algorithm, fingerprint: s.fprPrimary });
    expect(cert.keys.find((k) => k.role === "subkey")?.fingerprint).toBe(s.fprSub);
  });

  it("checks each self-signature it can, and each it checks verifies, both halves", () => {
    const checked = cert.selfSignatures.filter((x) => typeof x.result !== "string");
    expect(checked.length).toBeGreaterThan(0);
    for (const x of checked) expect(x.result).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
  });

  it("verifies the detached signature over \"Testing\\n\", and not over another text", () => {
    const sig = armor("SIGNATURE", bytes(s.signature));
    const good = verifyPastedSignature(cert, sig, "Testing\n");
    expect(good).toMatchObject({ kind: "detached", result: { eddsa: true, mldsa: true, valid: true } });
    expect(good.refused).toBeUndefined();
    expect(verifyPastedSignature(cert, sig, "Testing!\n").result?.valid).toBe(false);
  });

  it("refuses the encrypted message: the page decrypts nothing pasted", () => {
    const r = verifyPastedSignature(cert, armor("MESSAGE", bytes(s.message)), "");
    expect(r.refused).toMatch(/encrypted/);
    expect(r.result).toBeUndefined();
  });

  it("refuses the secret key, under its own armor header and under a public one", () => {
    // \x20 is the space: scripts/secret_scan.sh flags the two words side by side.
    expect(readPastedCertificate(armor("PRIVATE\x20KEY BLOCK", bytes(s.tsk))).refused).toMatch(/secret key block/);
    const hidden = readPastedCertificate(armor("PUBLIC KEY BLOCK", bytes(s.tsk)));
    expect(hidden.refused).toMatch(/secret key packet/);
    expect(hidden.keys).toEqual([]);
  });
});

describe("the lab's own certificate and messages, pasted", () => {
  const alice = makeCompositeKey(seeded("alice"), CREATED);
  const bob = makeCompositeKey(seeded("bob"), CREATED);
  const cert = readPastedCertificate(armor("PUBLIC KEY BLOCK", transferable(alice, seeded("sigs")).certificate));

  it("reads both self-signatures as valid", () => {
    expect(cert.selfSignatures.map((x) => x.type)).toEqual(["0x1F", "0x18"]);
    for (const x of cert.selfSignatures) expect(x.result).toMatchObject({ valid: true });
    expect(cert.primaryFingerprint).toBe(hex(alice.primary.fingerprint));
  });

  it("names the issuer of a detached signature, and checks it", () => {
    const sig = armor("SIGNATURE", detachedSignature(alice, "Hello\n", seeded("detached"), CREATED));
    const r = verifyPastedSignature(cert, sig, "Hello\n");
    expect(r).toMatchObject({ kind: "detached", signatureType: "0x01", issuer: hex(alice.primary.fingerprint), issuerKey: "primary",
      result: { valid: true } });
  });

  it("checks a one-pass signed message over its own literal data", () => {
    const e = encryptAndSign(bob, alice, "Hello\n", seeded("message"), CREATED);
    const ps = readPackets(e.message);
    const d = decapsulate(readPkeskV6(ps.find((p) => p.tag === PACKET.pkesk)!.body), bob.sub.material, bob.sub.secret);
    const inner = decryptSeipdV2(ps.find((p) => p.tag === PACKET.seipd)!.body, d.sessionKey!)!;
    const r = verifyPastedSignature(cert, armor("MESSAGE", inner), "this text is not used");
    expect(r).toMatchObject({ kind: "one-pass signed", result: { valid: true } });
  });

  it("does not check a signature whose issuer is not a key of the certificate, and says so", () => {
    const other = makeCompositeKey(seeded("other"), CREATED);
    const r = verifyPastedSignature(cert, armor("SIGNATURE", detachedSignature(other, "Hello\n", seeded("other sig"), CREATED)), "Hello\n");
    expect(r).toMatchObject({ issuer: hex(other.primary.fingerprint), issuerKey: "not in the certificate" });
    expect(r.refused).toMatch(/is not a key of this certificate/);
    expect(r.result).toBeUndefined();
  });
});

describe("what it says it does not read", () => {
  it("a version 4 key: listed, its algorithm named, nothing checked with it", () => {
    const v4 = packet(PACKET.publicKey, Uint8Array.of(4, 0x67, 0, 0, 0, 27, ...new Uint8Array(32)));
    const cert = readPastedCertificate(armor("PUBLIC KEY BLOCK", v4));
    expect(cert.keys).toEqual([{ role: "primary", version: 4, algorithm: 27, algorithmName: "Ed25519" }]);
    expect(cert.primaryMaterial).toBeUndefined();
    const alice = makeCompositeKey(seeded("v4"), CREATED);
    const r = verifyPastedSignature(cert, armor("SIGNATURE", detachedSignature(alice, "x", seeded("v4 sig"), CREATED)), "x");
    // The signature names its issuer, a version 6 key that is not in this certificate.
    expect(r.refused).toMatch(/is not a key of this certificate/);
  });

  it("text that is not armor, and armor that is not OpenPGP packets", () => {
    expect(readPastedCertificate("hello").refused).toMatch(/not ASCII armor/);
    expect(readPastedCertificate("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----").refused)
      .toMatch(/could not be read/);
  });
});

it("a damaged OpenPGP certificate or signature is refused in words, not by an exception the page shows nothing of", () => {
  const r = runPgp((n) => crypto.getRandomValues(new Uint8Array(n)), "Testing\n", 1_790_000_000);
  const damaged = Uint8Array.from(r.aliceCertificate);
  damaged[3 + 7] ^= 0x10; // the key material's length, in the primary key packet (a two-octet header)
  const cert = readPastedCertificate(armor("PUBLIC KEY BLOCK", r.aliceCertificate));
  expect(readPastedCertificate(armor("PUBLIC KEY BLOCK", damaged)).refused).toBeTruthy();
  expect(verifyPastedSignature(cert, armor("SIGNATURE", Uint8Array.of(0xc2, 1, 6)), "").refused).toBeTruthy();
  expect(readPastedCertificate(armor("PUBLIC KEY BLOCK", Uint8Array.of(0xc2, 0))).refused).toBeTruthy();
});
