/**
 * OCB with AES (RFC 7253), as the OpenPGP lab will use it (checklist row 4.4i.1), held to two things:
 *
 * - RFC 9580 Appendix A.10's AEAD-OCB sample: the v6 SKESK's session key, and the v2 SEIPD's one chunk and
 *   final tag, decrypted and authenticated with the keys, nonces and data the appendix prints, and encrypted
 *   back to the packets' own octets;
 * - OpenSSL's OCB, through Node's crypto, a second implementation: the same ciphertext and tag for every
 *   key size, nonce lengths 1 to 15, and data and plaintexts that end on a block, inside one and after many.
 *
 * And it refuses: a changed bit of the ciphertext, the tag, the data or the nonce gives no plaintext.
 * RFC 7253's own sample results are not used: it is an IRTF document whose copyright notice carries no Code
 * Components licence, so its values are not copied into the repository.
 */
import { describe, expect, it } from "vitest";
import { createCipheriv } from "node:crypto";
import { shake256 } from "@noble/hashes/sha3.js";
import { RFC9580_A10 as V } from "./vectors/rfc9580AppendixA10";
import { ocbDecrypt, ocbEncrypt } from "./ocb";

const h = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const hex = (b: Uint8Array | null) => (b ? Buffer.from(b).toString("hex") : "null");
const cat = (...a: Uint8Array[]) => Uint8Array.from(Buffer.concat(a));

/** The SKESK's octets 0x21 to 0x30 are the encrypted session key, 0x31 to 0x40 its tag (RFC 9580 A.10.1). */
const skesk = h(V.skesk);
const sealedSessionKey = skesk.subarray(0x21, 0x41);
/** The SEIPD's chunk #0 is octets 0x26 to 0x4a, its tag 0x4b to 0x5a, and the final tag 0x5b to 0x6a (A.10.3). */
const seipd = h(V.seipd);
const chunk0 = seipd.subarray(0x26, 0x4b);
const chunk0Tag = seipd.subarray(0x4b, 0x5b);
const finalTag = seipd.subarray(0x5b, 0x6b);

describe("RFC 9580 Appendix A.10: AES-128 with AEAD-OCB", () => {
  it("decrypts the v6 SKESK's session key with the HKDF output, the nonce and the data A.10.2 prints", () => {
    expect(hex(ocbDecrypt(h(V.sessionKeyHkdfOutput), h(V.sessionKeyNonce), h(V.sessionKeyAd), sealedSessionKey))).toBe(V.sessionKey);
  });

  it("encrypts the session key back to the SKESK's own octets, its tag included", () => {
    expect(hex(ocbEncrypt(h(V.sessionKeyHkdfOutput), h(V.sessionKeyNonce), h(V.sessionKeyAd), h(V.sessionKey)))).toBe(hex(sealedSessionKey));
  });

  it("decrypts the SEIPD's chunk #0 to the Literal Data and Padding packets A.10.4 prints", () => {
    const plain = ocbDecrypt(h(V.messageKey), h(V.chunk0Nonce), h(V.chunk0Ad), cat(chunk0, chunk0Tag));
    expect(hex(plain)).toBe(V.literal + V.padding);
    expect(Buffer.from(plain!.subarray(8, 21)).toString("utf8")).toBe("Hello, world!");
  });

  it("authenticates the final tag: an empty plaintext under the final nonce and the data with the total length", () => {
    // The nonce is the IV and the chunk index (RFC 9580 section 5.13.2); the final data ends with the 37 octets' count.
    expect(V.chunk0Nonce).toBe(V.iv + "0000000000000000");
    expect(V.finalNonce).toBe(V.iv + "0000000000000001");
    expect(V.finalAd).toBe(V.chunk0Ad + (V.literal.length / 2 + V.padding.length / 2).toString(16).padStart(16, "0"));
    expect(hex(ocbDecrypt(h(V.messageKey), h(V.finalNonce), h(V.finalAd), finalTag))).toBe("");
    expect(hex(ocbEncrypt(h(V.messageKey), h(V.finalNonce), h(V.finalAd), new Uint8Array(0)))).toBe(hex(finalTag));
  });
});

describe("the same as OpenSSL's OCB", () => {
  function seeded(label: string) {
    let n = 0;
    return (len: number) => shake256(new TextEncoder().encode(`ocb/${label}/${n++}`), { dkLen: len });
  }
  const random = seeded("openssl");
  const cases: { key: Uint8Array; nonce: Uint8Array; ad: Uint8Array; p: Uint8Array }[] = [];
  for (const kl of [16, 24, 32]) {
    for (const nl of [1, 7, 12, 15]) {
      for (const pl of [0, 1, 15, 16, 17, 33, 64, 100]) {
        for (const al of [0, 5, 16, 40]) cases.push({ key: random(kl), nonce: random(nl), ad: random(al), p: random(pl) });
      }
    }
  }

  it(`gives OpenSSL's ciphertext and tag in each of ${cases.length} cases, and decrypts its own`, () => {
    for (const c of cases) {
      const e = createCipheriv(`aes-${c.key.length * 8}-ocb` as "aes-128-ocb", c.key, c.nonce, { authTagLength: 16 });
      e.setAAD(c.ad);
      const openssl = Buffer.concat([e.update(c.p), e.final(), e.getAuthTag()]);
      const sealed = ocbEncrypt(c.key, c.nonce, c.ad, c.p);
      expect(hex(sealed)).toBe(openssl.toString("hex"));
      expect(hex(ocbDecrypt(c.key, c.nonce, c.ad, sealed))).toBe(hex(c.p));
    }
  });

  it("gives OpenSSL's shorter tags, of 8 and 12 octets", () => {
    for (const tagLength of [8, 12] as const) {
      const c = cases[cases.length - 1];
      const e = createCipheriv("aes-256-ocb", c.key, c.nonce, { authTagLength: tagLength });
      e.setAAD(c.ad);
      const openssl = Buffer.concat([e.update(c.p), e.final(), e.getAuthTag()]);
      expect(hex(ocbEncrypt(c.key, c.nonce, c.ad, c.p, tagLength))).toBe(openssl.toString("hex"));
    }
  });
});

describe("what it refuses", () => {
  const key = h(V.messageKey);
  const nonce = h(V.chunk0Nonce);
  const ad = h(V.chunk0Ad);
  const sealed = cat(chunk0, chunk0Tag);
  const flip = (b: Uint8Array, i: number) => {
    const o = Uint8Array.from(b);
    o[i] ^= 0x01;
    return o;
  };

  it("gives no plaintext when one bit of the ciphertext, the tag, the data or the nonce is changed", () => {
    expect(ocbDecrypt(key, nonce, ad, flip(sealed, 0))).toBeNull();
    expect(ocbDecrypt(key, nonce, ad, flip(sealed, sealed.length - 1))).toBeNull();
    expect(ocbDecrypt(key, nonce, flip(ad, 4), sealed)).toBeNull();
    expect(ocbDecrypt(key, flip(nonce, 14), ad, sealed)).toBeNull();
    expect(ocbDecrypt(key, nonce, ad, sealed.subarray(0, 15))).toBeNull();
  });

  it("refuses a key, a nonce or a tag length OCB with AES does not define here", () => {
    expect(() => ocbEncrypt(new Uint8Array(15), nonce, ad, new Uint8Array(0))).toThrow("16, 24 or 32");
    expect(() => ocbEncrypt(key, new Uint8Array(16), ad, new Uint8Array(0))).toThrow("1 to 15");
    expect(() => ocbEncrypt(key, new Uint8Array(0), ad, new Uint8Array(0))).toThrow("1 to 15");
    expect(() => ocbEncrypt(key, nonce, ad, new Uint8Array(0), 10)).toThrow("8, 12 or 16");
  });
});
