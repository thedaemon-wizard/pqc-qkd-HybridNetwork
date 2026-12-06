/**
 * /ca's ACME account keys and JWS (RFC 9964) and panva/jose 6.3.0 (MIT, an npm dev dependency only; a JavaScript JOSE
 * library that does ML-DSA through the runtime's Web Cryptography API) hold each other to the same answers: checklist
 * row 4.4h.48. For ML-DSA-44, -65 and -87:
 *   - jose verifies the page's flattened JWS with ACME's protected header (alg, nonce, url, jwk), taking the key from the
 *     header's jwk as an ACME server does for newAccount (RFC 8555 section 6.2), and gets the payload back;
 *   - jose's JWK thumbprint (RFC 7638, RFC 9964 section 6) of the page's public JWK is the page's;
 *   - jose imports the page's private JWK, whose priv is the seed alone (RFC 9964 section 4), and what it signs verifies
 *     in the page under the public key the page made from the same seed;
 *   - the page reads the private JWK jose exports (its checks, priv making pub, all pass) and verifies jose's JWS;
 * and both refuse a signature with one byte changed and a header naming another algorithm, and jose verifies RFC 9964
 * Appendix A.1's three examples, whose kid is the thumbprint. Since 6.3.0, jose also imports a key from raw bytes: its
 * importRawSeed of each example's seed exports the example's pub and signs what verifies under it, and its
 * importRawPublic of the example's pub verifies the example's JWS (row 4.4h.48). ML-DSA here is the runtime's own (Node 24's WebCrypto,
 * on OpenSSL 3.5), not the page's @noble/post-quantum.
 *
 * Runs only with PANVA_JOSE set (CI job enterprise-pki, after setup-node 24). Set, it fails rather than skips when the
 * runtime's WebCrypto cannot sign with ML-DSA, as Node 22's cannot.
 */
import { beforeAll, describe, expect, it } from "vitest";
import * as jose from "jose";
import { b64u, fromB64u, JOSE_ALGS, joseSet, jwkThumbprint, parseCompact, privateJwk, readAkpJwk, signJws, verifyJws,
  type FlattenedJws, type JoseAlg } from "./jose";
import { RFC9964_JOSE } from "./vectors/rfc9964AppendixA";

const RUN = !!process.env.PANVA_JOSE;
const utf8 = (s: string) => new TextEncoder().encode(s);
const seedOf = (label: string) => {
  const s = new Uint8Array(32);
  crypto.getRandomValues(s);
  return { label, seed: s };
};
/** An ACME request's protected header for newAccount (RFC 8555 sections 6.2 and 7.3), with the account key as jwk. */
const acmeHeader = (jwk: object) => ({ nonce: b64u(crypto.getRandomValues(new Uint8Array(16))), url: "https://acme.test/new-account", jwk });
const PAYLOAD = utf8(JSON.stringify({ termsOfServiceAgreed: true, contact: ["mailto:ops@example.test"] }));
const pageVerifies = (jws: FlattenedJws, publicJwkOfKey: object) => {
  const key = readAkpJwk(publicJwkOfKey);
  return !!key.set && !!key.publicKey && verifyJws(jws, { set: key.set, publicKey: key.publicKey }).checks.every((c) => c.ok);
};
const flip = (b64: string, at = 10) => {
  const bytes = fromB64u(b64);
  bytes[at] ^= 0x01;
  return b64u(bytes);
};

describe.skipIf(!RUN)("/ca's ACME JOSE and panva/jose 6.3.0 agree on ML-DSA (RFC 9964)", () => {
  beforeAll(async () => {
    try {
      await crypto.subtle.generateKey({ name: "ML-DSA-65" } as unknown as AlgorithmIdentifier, false, ["sign", "verify"]);
    } catch (e) {
      throw new Error(`this runtime's WebCrypto does not sign with ML-DSA (${(e as Error).name}); run with Node 24 or later`);
    }
  });

  describe("jose reads what the page makes", () => {
    it.each(JOSE_ALGS)("%s: jose verifies the page's ACME JWS with the header's jwk, and gets the payload back", async (alg) => {
      const { seed } = seedOf(alg);
      const jwk = privateJwk(alg, seed);
      const pub = { kty: jwk.kty, alg: jwk.alg, pub: jwk.pub };
      const jws = signJws(acmeHeader(pub), PAYLOAD, alg, seed);
      const out = await jose.flattenedVerify(jws, jose.EmbeddedJWK);
      expect(out.protectedHeader?.alg).toBe(alg);
      expect(new TextDecoder().decode(out.payload)).toBe(new TextDecoder().decode(PAYLOAD));
    });

    it.each(JOSE_ALGS)("%s: jose's JWK thumbprint of the page's public key is the page's", async (alg) => {
      const jwk = privateJwk(alg, seedOf(alg).seed);
      const pub = { kty: jwk.kty, alg: jwk.alg, pub: jwk.pub };
      expect(await jose.calculateJwkThumbprint(pub as jose.JWK)).toBe(jwkThumbprint(pub));
    });

    it.each(JOSE_ALGS)("%s: jose imports the page's private JWK (the seed alone), and what it signs verifies in the page", async (alg) => {
      const jwk = privateJwk(alg, seedOf(alg).seed);
      const key = await jose.importJWK(jwk as jose.JWK, alg);
      const jws = await new jose.FlattenedSign(PAYLOAD).setProtectedHeader({ alg }).sign(key as CryptoKey);
      expect(pageVerifies(jws as FlattenedJws, { kty: jwk.kty, alg: jwk.alg, pub: jwk.pub })).toBe(true);
    });
  });

  describe("the page reads what jose makes", () => {
    it.each(JOSE_ALGS)("%s: the page's checks pass on jose's private JWK, and it verifies jose's ACME JWS", async (alg) => {
      const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
      const priv = await jose.exportJWK(privateKey);
      const pub = await jose.exportJWK(publicKey);
      const read = readAkpJwk(priv);
      expect(read.checks.filter((c) => !c.ok)).toEqual([]);
      expect(read.seed).toBeDefined();
      expect(b64u(read.publicKey!)).toBe(pub.pub);
      const jws = await new jose.FlattenedSign(PAYLOAD).setProtectedHeader({ alg, ...acmeHeader(pub) }).sign(privateKey);
      expect(pageVerifies(jws as FlattenedJws, pub)).toBe(true);
    });
  });

  describe("both refuse", () => {
    const alg: JoseAlg = "ML-DSA-65";

    it("a signature with one byte changed", async () => {
      const { seed } = seedOf(alg);
      const jwk = privateJwk(alg, seed);
      const pub = { kty: jwk.kty, alg: jwk.alg, pub: jwk.pub };
      const jws = signJws(acmeHeader(pub), PAYLOAD, alg, seed);
      const broken = { ...jws, signature: flip(jws.signature) };
      await expect(jose.flattenedVerify(broken, jose.EmbeddedJWK)).rejects.toThrow();
      expect(pageVerifies(broken, pub)).toBe(false);
      const { privateKey, publicKey } = await jose.generateKeyPair(alg, { extractable: true });
      const theirs = await new jose.FlattenedSign(PAYLOAD).setProtectedHeader({ alg }).sign(privateKey);
      expect(pageVerifies({ ...(theirs as FlattenedJws), signature: flip(theirs.signature) }, await jose.exportJWK(publicKey))).toBe(false);
    });

    it("a header naming another algorithm than the key's", async () => {
      const { seed } = seedOf(alg);
      const jwk = privateJwk(alg, seed);
      // Signed with the ML-DSA-65 key, but the header says ML-DSA-44.
      const set = joseSet(alg)!;
      const protectedB64 = b64u(utf8(JSON.stringify({ alg: "ML-DSA-44" })));
      const payloadB64 = b64u(PAYLOAD);
      const signature = set.impl.sign(utf8(`${protectedB64}.${payloadB64}`), set.impl.keygen(seed).secretKey);
      const jws = { protected: protectedB64, payload: payloadB64, signature: b64u(signature) };
      const key = await jose.importJWK({ kty: jwk.kty, alg: jwk.alg, pub: jwk.pub } as jose.JWK, alg);
      await expect(jose.flattenedVerify(jws, key)).rejects.toThrow();
      expect(pageVerifies(jws, { kty: jwk.kty, alg: jwk.alg, pub: jwk.pub })).toBe(false);
    });
  });

  describe("RFC 9964 Appendix A.1 in jose", () => {
    it.each(RFC9964_JOSE.map((e) => [e.jwk.alg, e] as const))("%s: jose verifies the RFC's example, and its kid is the thumbprint", async (_alg, ex) => {
      const pub = { kty: ex.jwk.kty, alg: ex.jwk.alg, pub: ex.jwk.pub };
      const key = await jose.importJWK(pub as jose.JWK, ex.jwk.alg);
      const out = await jose.compactVerify(ex.jws, key);
      expect(out.protectedHeader.alg).toBe(ex.jwk.alg);
      expect(await jose.calculateJwkThumbprint(pub as jose.JWK)).toBe(ex.jwk.kid);
      // The page reads the same example the same way (jose.test.ts holds it to the RFC's bytes).
      expect(pageVerifies(parseCompact(ex.jws), pub)).toBe(true);
    });

    it.each(RFC9964_JOSE.map((e) => [e.jwk.alg, e] as const))("%s: jose 6.3.0's importRawSeed makes the example's key from its seed, and importRawPublic verifies its JWS", async (_alg, ex) => {
      const pub = { kty: ex.jwk.kty, alg: ex.jwk.alg, pub: ex.jwk.pub };
      const fromSeed = await jose.importRawSeed(Uint8Array.from(Buffer.from(ex.priv, "hex")), ex.jwk.alg, { extractable: true });
      const exported = (await jose.exportJWK(fromSeed)) as jose.JWK & { pub?: string; priv?: string };
      expect(exported.pub, "the public key jose makes from the seed").toBe(ex.jwk.pub);
      expect(exported.priv, "the private JWK's priv is the seed").toBe(ex.jwk.priv);
      const signed = await new jose.CompactSign(PAYLOAD).setProtectedHeader({ alg: ex.jwk.alg }).sign(fromSeed);
      expect(pageVerifies(parseCompact(signed), pub)).toBe(true);
      const rawPublic = await jose.importRawPublic(fromB64u(ex.jwk.pub), ex.jwk.alg);
      expect((await jose.compactVerify(ex.jws, rawPublic)).protectedHeader.alg).toBe(ex.jwk.alg);
    });
  });
});
