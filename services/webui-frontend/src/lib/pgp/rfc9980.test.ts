/**
 * RFC 9980's samples, Appendices A.3 (ML-DSA-65+Ed25519 with ML-KEM-768+X25519) and A.4 (ML-DSA-87+Ed448 with
 * ML-KEM-1024+X448), reproduced with the page's libraries and no OpenPGP library (checklist row 4.4i.2):
 * the two fingerprints, the public keys made from the secret keys' seeds, the ML-KEM and ECDH key shares,
 * the KEK of multiKeyCombine and the session key the appendix prints, the v2 SEIPD decrypted to a one-pass
 * signed "Testing\n" whose signature verifies, and the detached signature, both halves of each. And what must
 * fail does: a changed ciphertext of either KEM, a changed salt or signature, another key.
 */
import { describe, expect, it } from "vitest";
import { RFC9980_SAMPLES } from "./vectors/rfc9980AppendixA";
import {
  dearmor, fingerprintV6, PACKET, readLiteral, readPackets, readPkeskV6, readSignatureV6, readV6Key, v6SecretMaterial, type Packet,
} from "./packets";
import { decapsulate, decryptSeipdV2, kemKeysAgree, KEM_ALGORITHMS, signatureKeysAgree, verifyComposite } from "./rfc9980";

const hex = (b: Uint8Array | undefined | null) => (b ? Buffer.from(b).toString("hex") : "none");
const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i] ^= 0x01;
  return o;
};
const one = (ps: Packet[], tag: number) => ps.find((p) => p.tag === tag)!.body;
const TESTING = new TextEncoder().encode("Testing\n");

describe.each([["A.3", 30, 35], ["A.4", 31, 36]] as const)("RFC 9980 Appendix %s", (name, sigAlg, kemAlg) => {
  const s = RFC9980_SAMPLES[name];
  const tsk = readPackets(dearmor(s.tsk));
  const primary = readV6Key(one(tsk, PACKET.secretKey));
  const sub = readV6Key(one(tsk, PACKET.secretSubkey));
  const message = readPackets(dearmor(s.message));
  const pkesk = readPkeskV6(one(message, PACKET.pkesk));

  it("reads a v6 primary key and subkey of the composite algorithms, with the fingerprints the appendix gives", () => {
    expect([primary.algorithm, sub.algorithm]).toEqual([sigAlg, kemAlg]);
    expect([hex(fingerprintV6(primary.publicBody)), hex(fingerprintV6(sub.publicBody))]).toEqual([s.fprPrimary, s.fprSub]);
    // The certificate carries the same public keys as the secret key's packets.
    const cert = readPackets(dearmor(s.cert));
    expect(hex(fingerprintV6(readV6Key(one(cert, PACKET.publicKey)).publicBody))).toBe(s.fprPrimary);
    expect(hex(fingerprintV6(readV6Key(one(cert, PACKET.publicSubkey)).publicBody))).toBe(s.fprSub);
  });

  it("makes each public key from its secret key: EdDSA and the ML-DSA seed, ECDH and the ML-KEM seed", () => {
    expect(signatureKeysAgree(primary.algorithm, primary.material, v6SecretMaterial(primary))).toEqual({ eddsa: true, mldsa: true });
    expect(kemKeysAgree(sub.algorithm, sub.material, v6SecretMaterial(sub))).toEqual({ ecdh: true, mlkem: true });
  });

  it("decapsulates the PKESK to the key shares, the KEK and the session key the appendix prints", () => {
    expect(pkesk.algorithm).toBe(kemAlg);
    expect(hex(pkesk.fingerprint)).toBe(s.fprSub);
    const d = decapsulate(pkesk, sub.material, v6SecretMaterial(sub));
    expect([hex(d.mlkemKeyShare), hex(d.ecdhKeyShare), hex(d.kek), hex(d.sessionKey)]).toEqual([s.mlkemShare, s.ecdhShare, s.kek, s.session]);
  });

  it("decrypts the v2 SEIPD to a one-pass signed \"Testing\\n\" whose signature verifies, both halves", () => {
    const d = decapsulate(pkesk, sub.material, v6SecretMaterial(sub));
    const plain = decryptSeipdV2(one(message, PACKET.seipd), d.sessionKey!);
    expect(plain).not.toBeNull();
    const inner = readPackets(plain!);
    expect(inner.map((p) => p.tag)).toEqual([PACKET.onePassSignature, PACKET.literal, PACKET.signature]);
    const literal = readLiteral(one(inner, PACKET.literal));
    expect(new TextDecoder().decode(literal.data)).toBe("Testing\n");
    expect(verifyComposite(readSignatureV6(one(inner, PACKET.signature)), primary.material, literal.data))
      .toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
  });

  it("verifies the detached signature over \"Testing\\n\", both halves", () => {
    const sig = readSignatureV6(one(readPackets(dearmor(s.signature)), PACKET.signature));
    expect(sig.algorithm).toBe(sigAlg);
    expect(verifyComposite(sig, primary.material, TESTING)).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
  });

  it("refuses what is changed: either KEM's ciphertext, the signature's salt or either half, another message", () => {
    const a = KEM_ALGORITHMS[kemAlg];
    // A changed ECDH ciphertext or ML-KEM ciphertext gives another KEK, and AES key wrap refuses the wrapped key.
    for (const at of [0, a.ecdhLength + 10]) {
      const d = decapsulate({ ...pkesk, fields: flip(pkesk.fields, at) }, sub.material, v6SecretMaterial(sub));
      expect(hex(d.kek)).not.toBe(s.kek);
      expect(d.sessionKey).toBeUndefined();
    }
    // A wrong session key opens no chunk.
    expect(decryptSeipdV2(one(message, PACKET.seipd), flip(Uint8Array.from(Buffer.from(s.session, "hex")), 0))).toBeNull();
    const sig = readSignatureV6(one(readPackets(dearmor(s.signature)), PACKET.signature));
    expect(verifyComposite({ ...sig, salt: flip(sig.salt, 0) }, primary.material, TESTING).valid).toBe(false);
    // Each half alone: a changed EdDSA signature fails the EdDSA half only, a changed ML-DSA signature the ML-DSA half only.
    const eddsaLength = sigAlg === 30 ? 64 : 114;
    expect(verifyComposite({ ...sig, material: flip(sig.material, 0) }, primary.material, TESTING))
      .toMatchObject({ eddsa: false, mldsa: true, valid: false });
    expect(verifyComposite({ ...sig, material: flip(sig.material, eddsaLength + 5) }, primary.material, TESTING))
      .toMatchObject({ eddsa: true, mldsa: false, valid: false });
    expect(verifyComposite(sig, primary.material, new TextEncoder().encode("Testing!\n")).valid).toBe(false);
  });
});

describe("the samples' keys are their own", () => {
  it("A.3's signature does not verify under A.4's key, and the two use different algorithms", () => {
    const a3 = RFC9980_SAMPLES["A.3"];
    const a4 = readV6Key(one(readPackets(dearmor(RFC9980_SAMPLES["A.4"].tsk)), PACKET.secretKey));
    const sig = readSignatureV6(one(readPackets(dearmor(a3.signature)), PACKET.signature));
    expect(() => verifyComposite({ ...sig, algorithm: a4.algorithm }, a4.material, TESTING)).not.toThrow();
    expect(verifyComposite({ ...sig, algorithm: a4.algorithm }, a4.material, TESTING).valid).toBe(false);
  });
});
