/**
 * The OpenPGP lab's producing side (checklist row 4.4i.3), read back by the reading side that RFC 9980's
 * samples hold (rfc9980.test.ts): a version 6 ML-DSA-65+Ed25519 key with an ML-KEM-768+X25519 subkey, its
 * certificate and secret key with both self-signatures verifying, a message encrypted to the subkey and
 * signed whose decryption gives the text and a verifying signature, a detached signature, and armor with no
 * CRC24 footer. And the same objects again from the same random bytes, and what a changed octet breaks.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  dearmor, fingerprintV6, PACKET, readLiteral, readPackets, readPkeskV6, readSignatureV6, readV6Key, v6SecretMaterial, type Packet,
} from "./packets";
import { decapsulate, decryptSeipdV2, kemKeysAgree, signatureKeysAgree, verifyComposite } from "./rfc9980";
import { armor, detachedSignature, encryptAndSign, keyHashData, makeCompositeKey, transferable } from "./write";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pgp write/${label}/${n++}`), { dkLen: len });
}
const hex = (b: Uint8Array | undefined | null) => (b ? Buffer.from(b).toString("hex") : "none");
const all = (ps: Packet[], tag: number) => ps.filter((p) => p.tag === tag).map((p) => p.body);
const CREATED = Date.UTC(2026, 11, 3) / 1000;

describe("a version 6 composite key the lab makes", () => {
  const key = makeCompositeKey(seeded("alice"), CREATED);
  const { certificate, secretKey } = transferable(key, seeded("alice sigs"));

  it("is a v6 ML-DSA-65+Ed25519 primary key and ML-KEM-768+X25519 subkey, each public key made from its secret", () => {
    const [p, s] = [readV6Key(key.primary.publicBody), readV6Key(key.sub.publicBody)];
    expect([p.algorithm, s.algorithm, p.material.length, s.material.length]).toEqual([30, 35, 32 + 1952, 32 + 1184]);
    expect(signatureKeysAgree(30, key.primary.material, key.primary.secret)).toEqual({ eddsa: true, mldsa: true });
    expect(kemKeysAgree(35, key.sub.material, key.sub.secret)).toEqual({ ecdh: true, mlkem: true });
  });

  it("has a certificate whose direct key and subkey binding signatures verify, both halves", () => {
    const ps = readPackets(certificate);
    expect(ps.map((p) => p.tag)).toEqual([PACKET.publicKey, PACKET.signature, PACKET.publicSubkey, PACKET.signature]);
    const [direct, binding] = all(ps, PACKET.signature).map(readSignatureV6);
    expect([direct.type, binding.type]).toEqual([0x1f, 0x18]);
    expect(verifyComposite(direct, key.primary.material, keyHashData(key.primary.publicBody)).valid).toBe(true);
    const both = new Uint8Array([...keyHashData(key.primary.publicBody), ...keyHashData(key.sub.publicBody)]);
    expect(verifyComposite(binding, key.primary.material, both).valid).toBe(true);
    // The binding signature over another subkey does not verify.
    const other = makeCompositeKey(seeded("other"), CREATED);
    expect(verifyComposite(binding, key.primary.material, new Uint8Array([...keyHashData(key.primary.publicBody),
      ...keyHashData(other.sub.publicBody)])).valid).toBe(false);
  });

  it("has a secret key whose packets hold the same public keys and the unencrypted secret material", () => {
    const ps = readPackets(secretKey);
    const p = readV6Key(ps.find((x) => x.tag === PACKET.secretKey)!.body);
    const s = readV6Key(ps.find((x) => x.tag === PACKET.secretSubkey)!.body);
    expect([hex(fingerprintV6(p.publicBody)), hex(fingerprintV6(s.publicBody))]).toEqual([hex(key.primary.fingerprint), hex(key.sub.fingerprint)]);
    expect([hex(v6SecretMaterial(p)), hex(v6SecretMaterial(s))]).toEqual([hex(key.primary.secret), hex(key.sub.secret)]);
  });

  it("is made again, octet for octet, from the same random bytes", () => {
    const again = transferable(makeCompositeKey(seeded("alice"), CREATED), seeded("alice sigs"));
    expect([hex(again.certificate), hex(again.secretKey)]).toEqual([hex(certificate), hex(secretKey)]);
  });
});

describe("a message encrypted to the subkey and signed, and a detached signature", () => {
  const alice = makeCompositeKey(seeded("alice"), CREATED);
  const bob = makeCompositeKey(seeded("bob"), CREATED);
  const e = encryptAndSign(bob, alice, "Testing\n", seeded("message"), CREATED);
  const message = readPackets(e.message);

  it("decapsulates with the recipient's subkey to the key shares, KEK and session key it was made with", () => {
    const pkesk = readPkeskV6(message.find((p) => p.tag === PACKET.pkesk)!.body);
    expect([pkesk.algorithm, hex(pkesk.fingerprint)]).toEqual([35, hex(bob.sub.fingerprint)]);
    const d = decapsulate(pkesk, bob.sub.material, bob.sub.secret);
    expect([hex(d.mlkemKeyShare), hex(d.ecdhKeyShare), hex(d.kek), hex(d.sessionKey)])
      .toEqual([hex(e.mlkemKeyShare), hex(e.ecdhKeyShare), hex(e.kek), hex(e.sessionKey)]);
    // Another key's subkey gets another KEK, and AES key wrap refuses the wrapped key.
    expect(decapsulate(pkesk, alice.sub.material, alice.sub.secret).sessionKey).toBeUndefined();
  });

  it("decrypts to a one-pass signed \"Testing\\n\" whose signature, salt shared with the one-pass signature, verifies", () => {
    const plain = decryptSeipdV2(message.find((p) => p.tag === PACKET.seipd)!.body, e.sessionKey);
    const inner = readPackets(plain!);
    expect(inner.map((p) => p.tag)).toEqual([PACKET.onePassSignature, PACKET.literal, PACKET.signature]);
    const literal = readLiteral(inner[1].body);
    expect([literal.format, new TextDecoder().decode(literal.data)]).toEqual(["u", "Testing\n"]);
    const sig = readSignatureV6(inner[2].body);
    expect(hex(inner[0].body.subarray(5, 5 + inner[0].body[4]))).toBe(hex(sig.salt));
    expect(verifyComposite(sig, alice.primary.material, literal.data)).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
    expect(verifyComposite(sig, bob.primary.material, literal.data).valid).toBe(false);
  });

  it("gives no plaintext for a changed SEIPD octet or a wrong session key", () => {
    const body = Uint8Array.from(message.find((p) => p.tag === PACKET.seipd)!.body);
    body[40] ^= 0x01;
    expect(decryptSeipdV2(body, e.sessionKey)).toBeNull();
    expect(decryptSeipdV2(message.find((p) => p.tag === PACKET.seipd)!.body, e.kek)).toBeNull();
  });

  it("signs a detached text signature that verifies over \"Testing\\n\" and its CR LF form, and not over another text", () => {
    const sig = readSignatureV6(readPackets(detachedSignature(alice, "Testing\n", seeded("detached"), CREATED))[0].body);
    expect(verifyComposite(sig, alice.primary.material, new TextEncoder().encode("Testing\n")).valid).toBe(true);
    expect(verifyComposite(sig, alice.primary.material, new TextEncoder().encode("Testing\r\n")).valid).toBe(true);
    expect(verifyComposite(sig, alice.primary.material, new TextEncoder().encode("Testing!\n")).valid).toBe(false);
  });
});

describe("the armor", () => {
  it("reads back to the same octets, in 64-character lines, with no CRC24 footer (RFC 9580 section 6.1)", () => {
    const { certificate } = transferable(makeCompositeKey(seeded("armor"), CREATED), seeded("armor sigs"));
    const text = armor("PUBLIC KEY BLOCK", certificate);
    expect(text.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n")).toBe(true);
    expect(text.trimEnd().endsWith("-----END PGP PUBLIC KEY BLOCK-----")).toBe(true);
    const lines = text.split("\n").slice(2, -2);
    expect(lines.every((l) => l.length <= 64)).toBe(true);
    expect(lines.some((l) => l.startsWith("="))).toBe(false);
    expect(hex(dearmor(text))).toBe(hex(certificate));
  });
});
