/**
 * The DNSSEC lab's code held to the examples of the documents that define its four algorithms (checklist row
 * 4.4j.1): RFC 5702 section 6.1 (RSASHA256), RFC 6605 section 6.1 (ECDSAP256SHA256), RFC 8080 section 6.1 as its
 * Verified Erratum 4935 corrects it (ED25519), and draft-westerbaan-dnssec-mldsa-04 section 6 (MLDSA44). For each: the
 * public key from the private one, the DNSKEY, the key tag, the DS where the example gives one, and the RRSIG, made
 * again byte for byte where the algorithm is deterministic (RSASSA-PKCS1-v1_5, Ed25519, ML-DSA with rnd all zeroes)
 * and verified where it is not (ECDSA), each through the same functions the page uses.
 */
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { verifySignature, readRsaDnskey, rsaDnskey, rsaKeyPair } from "./algorithms";
import { MLDSA_DRAFT04 } from "./vectors/mldsaDraft04Section6";
import { RFC5702_RSASHA256 } from "./vectors/rfc5702Section6";
import { RFC6605_P256 } from "./vectors/rfc6605Section6";
import { RFC8080_ED25519 } from "./vectors/rfc8080Section6";
import {
  dsOf, fromBase64, keyTag, presentRr, rdataWire, readRrsigTime, rrsigTime, signedData, toBase64, toHex, TYPE,
  type DnskeyRdata, type Rr, type RrsigRdata,
} from "./wire";

const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i] ^= 0x01;
  return o;
};
const dnskey = (flags: number, algorithm: number, publicKey: Uint8Array): DnskeyRdata =>
  ({ type: "DNSKEY", flags, protocol: 3, algorithm, publicKey });
const base64url = (s: string) => s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

describe("RFC 5702 section 6.1: RSASHA256 (algorithm 8)", () => {
  const v = RFC5702_RSASHA256;
  const key = dnskey(v.dnskey.flags, v.dnskey.algorithm, fromBase64(v.dnskey.pub));
  const a: Rr = { owner: v.owner, ttl: v.ttl, rdata: { type: "A", address: Uint8Array.from(v.address) } };
  const fields: Omit<RrsigRdata, "signature"> = { type: "RRSIG", typeCovered: TYPE.A, algorithm: v.rrsig.algorithm, labels: v.rrsig.labels,
    originalTtl: v.rrsig.originalTtl, expiration: readRrsigTime(v.rrsig.expiration), inception: readRrsigTime(v.rrsig.inception),
    keyTag: v.rrsig.keyTag, signer: v.rrsig.signer };
  const data = signedData(fields, [a]);

  it("writes the DNSKEY's key from the exponent and modulus as RFC 3110 does, and reads it back", () => {
    expect(toBase64(rsaDnskey(fromBase64(v.e), fromBase64(v.n)))).toBe(v.dnskey.pub);
    const rsa = readRsaDnskey(key.publicKey)!;
    expect(rsa.bits).toBe(v.modulusBits);
    expect(rsa.e).toBe(65537n);
  });

  it("gives the key tag the RFC prints, 9033", () => {
    expect(keyTag(rdataWire(key))).toBe(v.keyTag);
  });

  it("makes the RFC's signature again with WebCrypto, which the page's own RFC 8017 code verifies", async () => {
    const jwk: JsonWebKey = { kty: "RSA", ext: true, ...Object.fromEntries((["n", "e", "d", "p", "q", "dp", "dq", "qi"] as const)
      .map((k) => [k, base64url(v[k])])) };
    const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    const publicKey = await crypto.subtle.importKey("jwk", { kty: "RSA", ext: true, n: jwk.n, e: jwk.e },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
    const pair = await rsaKeyPair({ privateKey, publicKey });
    expect(toBase64(pair.publicKey)).toBe(v.dnskey.pub);
    expect(toBase64(await pair.sign(data))).toBe(v.rrsig.sig);
    expect(verifySignature(8, key.publicKey, data, fromBase64(v.rrsig.sig))).toBe(true);
    expect(verifySignature(8, key.publicKey, data, flip(fromBase64(v.rrsig.sig), 10))).toBe(false);
    expect(verifySignature(8, key.publicKey, flip(data, 0), fromBase64(v.rrsig.sig))).toBe(false);
  });

  it("writes the RRSIG's times as the RFC does", () => {
    expect(rrsigTime(fields.expiration)).toBe(v.rrsig.expiration);
    expect(rrsigTime(fields.inception)).toBe(v.rrsig.inception);
    expect(presentRr({ owner: v.owner, ttl: v.ttl, rdata: { ...fields, signature: fromBase64(v.rrsig.sig) } }))
      .toBe(`www.example.net. 3600 IN RRSIG A 8 3 3600 20300101000000 20000101000000 9033 example.net. ${v.rrsig.sig}`);
  });
});

describe("RFC 6605 section 6.1: ECDSAP256SHA256 (algorithm 13)", () => {
  const v = RFC6605_P256;
  const key = dnskey(v.dnskey.flags, v.dnskey.algorithm, fromBase64(v.dnskey.pub));
  const a: Rr = { owner: v.owner, ttl: v.ttl, rdata: { type: "A", address: Uint8Array.from(v.address) } };
  const fields = (labels: number): Omit<RrsigRdata, "signature"> => ({ type: "RRSIG", typeCovered: TYPE.A, algorithm: 13, labels,
    originalTtl: v.rrsig.originalTtl, expiration: readRrsigTime(v.rrsig.expiration), inception: readRrsigTime(v.rrsig.inception),
    keyTag: v.rrsig.keyTag, signer: v.rrsig.signer });

  it("makes the DNSKEY's key, x then y, from the private scalar", () => {
    expect(toBase64(p256.getPublicKey(fromBase64(v.d), false).subarray(1))).toBe(v.dnskey.pub);
  });

  it("gives the key tag and the DS the RFC prints", () => {
    const ds = dsOf(v.zone, key);
    expect([ds.keyTag, ds.algorithm, ds.digestType, toHex(ds.digest)]).toEqual([v.ds.keyTag, v.ds.algorithm, v.ds.digestType, v.ds.digest]);
  });

  it("verifies the RFC's signature, r then s, and not a changed one or another Labels field", () => {
    const sig = fromBase64(v.rrsig.sig);
    expect(sig.length).toBe(64);
    expect(verifySignature(13, key.publicKey, signedData(fields(v.rrsig.labels), [a]), sig)).toBe(true);
    expect(verifySignature(13, key.publicKey, signedData(fields(v.rrsig.labels), [a]), flip(sig, 40))).toBe(false);
    expect(verifySignature(13, key.publicKey, signedData(fields(2), [a]), sig)).toBe(false);
  });
});

describe("RFC 8080 section 6.1, as Verified Erratum 4935 corrects it: ED25519 (algorithm 15)", () => {
  it.each(RFC8080_ED25519.map((v, i) => [i + 1, v] as const))("example %i: the key, the key tag, the DS and the signature made again", (_, v) => {
    const seed = fromBase64(v.seed);
    expect(toBase64(ed25519.getPublicKey(seed))).toBe(v.pub);
    const key = dnskey(257, 15, fromBase64(v.pub));
    const ds = dsOf(v.mx.owner, key);
    expect([ds.keyTag, toHex(ds.digest)]).toEqual([v.ds.keyTag, v.ds.digest]);
    const mx: Rr = { owner: v.mx.owner, ttl: v.mx.ttl, rdata: { type: "MX", preference: v.mx.preference, exchange: v.mx.exchange } };
    const fields = (labels: number): Omit<RrsigRdata, "signature"> => ({ type: "RRSIG", typeCovered: TYPE.MX, algorithm: 15, labels,
      originalTtl: v.rrsig.originalTtl, expiration: v.rrsig.expiration, inception: v.rrsig.inception, keyTag: v.rrsig.keyTag,
      signer: v.rrsig.signer });
    const data = signedData(fields(v.rrsig.labels), [mx]);
    expect(toBase64(ed25519.sign(data, seed))).toBe(v.rrsig.sig);
    expect(verifySignature(15, key.publicKey, data, fromBase64(v.rrsig.sig))).toBe(true);
  });

  it.each(RFC8080_ED25519.map((v, i) => [i + 1, v] as const))(
    "example %i: the signature the RFC printed verifies only over a Labels field of 3, which counts the root", (_, v) => {
      const key = dnskey(257, 15, fromBase64(v.pub));
      const mx: Rr = { owner: v.mx.owner, ttl: v.mx.ttl, rdata: { type: "MX", preference: v.mx.preference, exchange: v.mx.exchange } };
      const over = (labels: number) => signedData({ type: "RRSIG", typeCovered: TYPE.MX, algorithm: 15, labels, originalTtl: 3600,
        expiration: v.rrsig.expiration, inception: v.rrsig.inception, keyTag: v.rrsig.keyTag, signer: v.rrsig.signer }, [mx]);
      expect(verifySignature(15, key.publicKey, over(2), fromBase64(v.sigAsPublished))).toBe(false);
      expect(verifySignature(15, key.publicKey, over(3), fromBase64(v.sigAsPublished))).toBe(true);
      expect(verifySignature(15, key.publicKey, over(3), fromBase64(v.rrsig.sig))).toBe(false);
    });
});

describe("draft-westerbaan-dnssec-mldsa-04 section 6: MLDSA44 (algorithm 18)", () => {
  const v = MLDSA_DRAFT04;
  const pub = fromBase64(v.pubLines.join(""));
  const sig = fromBase64(v.sigLines.join(""));
  const key = dnskey(v.dnskey.flags, v.dnskey.algorithm, pub);
  const mx: Rr = { owner: v.mx.owner, ttl: v.mx.ttl, rdata: { type: "MX", preference: v.mx.preference, exchange: v.mx.exchange } };
  const fields: Omit<RrsigRdata, "signature"> = { type: "RRSIG", typeCovered: TYPE.MX, algorithm: 18, labels: v.rrsig.labels,
    originalTtl: v.rrsig.originalTtl, expiration: v.rrsig.expiration, inception: v.rrsig.inception, keyTag: v.rrsig.keyTag,
    signer: v.rrsig.signer };
  const data = signedData(fields, [mx]);

  it("has a 1312-octet key and a 2420-octet signature, as sections 3 and 4 say", () => {
    expect([pub.length, sig.length]).toEqual([1312, 2420]);
  });

  it("makes the DNSKEY's key from the 32-octet seed, the octets 0 to 31", () => {
    const seed = fromBase64(v.seed);
    expect([...seed]).toEqual(Array.from({ length: 32 }, (_, i) => i));
    expect(toBase64(ml_dsa44.keygen(seed).publicKey)).toBe(toBase64(pub));
  });

  it("gives the key tag 59829 and the DS the draft prints", () => {
    const ds = dsOf(v.zone, key);
    expect([ds.keyTag, ds.algorithm, ds.digestType, toHex(ds.digest)]).toEqual([v.ds.keyTag, v.ds.algorithm, v.ds.digestType, v.ds.digest]);
  });

  it("makes the draft's RRSIG again with the deterministic variant (rnd all zeroes), pure, with an empty context", () => {
    const { secretKey } = ml_dsa44.keygen(fromBase64(v.seed));
    expect(toBase64(ml_dsa44.sign(data, secretKey, { extraEntropy: false }))).toBe(toBase64(sig));
  });

  it("verifies it as the page does, and not a changed signature, other data or a context", () => {
    expect(verifySignature(18, pub, data, sig)).toBe(true);
    expect(verifySignature(18, pub, data, flip(sig, 10))).toBe(false);
    expect(verifySignature(18, pub, flip(data, 30), sig)).toBe(false);
    expect(ml_dsa44.verify(sig, data, pub, { context: new TextEncoder().encode("DNSSEC") })).toBe(false);
  });
});
