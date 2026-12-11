/**
 * /ca's ACME account keys and JWS (RFC 9964) and go-jose v4.1.9 (Apache-2.0; a Go JOSE library, the one Let's Encrypt's
 * Boulder uses, which added ML-DSA in v4.1.8 through Go 1.27's crypto/mldsa), run as the CI-only checker tools/go-jose,
 * hold each other to the same answers: checklist row 4.4h.89. For ML-DSA-44, -65 and -87:
 *   - go-jose verifies the page's flattened JWS with ACME's protected header, taking the key from the header's jwk as an
 *     ACME server does for newAccount (RFC 8555 section 6.2), and gets the payload back;
 *   - go-jose's JWK thumbprint (RFC 7638, RFC 9964 section 6) of the page's public JWK is the page's;
 *   - go-jose reads the page's private JWK, whose priv is the seed alone (RFC 9964 section 4), and what it signs verifies
 *     in the page under the public key the page made from the same seed;
 *   - the page reads the private JWK go-jose makes (its checks, priv making pub, all pass) and verifies go-jose's ACME
 *     JWS, whose protected header carries the jwk go-jose embedded;
 * and both refuse a signature with one byte changed and a header naming another algorithm, and go-jose verifies RFC 9964
 * Appendix A.1's three examples, whose kid is the thumbprint, and makes each example's public key from its private JWK.
 * ML-DSA here is Go's own (crypto/mldsa), not the page's @noble/post-quantum.
 *
 * Runs only with GO_JOSE set to the checker's path (CI job enterprise-pki, after the checker is built with Go 1.27).
 */
import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { b64u, fromB64u, JOSE_ALGS, joseSet, jwkThumbprint, parseCompact, privateJwk, readAkpJwk, signJws, verifyJws,
  type FlattenedJws, type JoseAlg } from "./jose";
import { RFC9964_JOSE } from "./vectors/rfc9964AppendixA";

const GO_JOSE = process.env.GO_JOSE ?? "";
const utf8 = (s: string) => new TextEncoder().encode(s);
const seedOf = () => {
  const s = new Uint8Array(32);
  crypto.getRandomValues(s);
  return s;
};
type Answer = { ok: boolean; error?: string; payload?: string; alg?: string; thumbprint?: string; jws?: FlattenedJws;
  private_jwk?: Record<string, string>; public_jwk?: Record<string, string> };
/** One request to the checker: JSON on stdin, JSON on stdout. */
const goJose = (request: Record<string, unknown>): Answer =>
  JSON.parse(execFileSync(GO_JOSE, [], { input: JSON.stringify(request), encoding: "utf8" })) as Answer;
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
const publicOf = <T extends { kty: string; alg: string; pub: string }>(jwk: T): Pick<T, "kty" | "alg" | "pub"> =>
  ({ kty: jwk.kty, alg: jwk.alg, pub: jwk.pub });

describe.skipIf(!GO_JOSE)("/ca's ACME JOSE and go-jose v4.1.9 agree on ML-DSA (RFC 9964)", () => {
  describe("go-jose reads what the page makes", () => {
    it.each(JOSE_ALGS)("%s: go-jose verifies the page's ACME JWS with the header's jwk, and gets the payload back", (alg) => {
      const seed = seedOf();
      const jws = signJws(acmeHeader(publicOf(privateJwk(alg, seed))), PAYLOAD, alg, seed);
      const out = goJose({ op: "verify-embedded", jws: JSON.stringify(jws) });
      expect(out.error).toBeUndefined();
      expect(out.ok).toBe(true);
      expect(out.alg).toBe(alg);
      expect(out.payload).toBe(b64u(PAYLOAD));
    });

    it.each(JOSE_ALGS)("%s: go-jose's JWK thumbprint of the page's public key is the page's", (alg) => {
      const pub = publicOf(privateJwk(alg, seedOf()));
      const out = goJose({ op: "thumbprint", jwk: pub });
      expect(out.ok).toBe(true);
      expect(out.thumbprint).toBe(jwkThumbprint(pub));
    });

    it.each(JOSE_ALGS)("%s: go-jose reads the page's private JWK (the seed alone), and what it signs verifies in the page", (alg) => {
      const jwk = privateJwk(alg, seedOf());
      const out = goJose({ op: "sign", jwk, payload: b64u(PAYLOAD), header: {}, embed_jwk: false });
      expect(out.error).toBeUndefined();
      expect(pageVerifies(out.jws!, publicOf(jwk))).toBe(true);
    });
  });

  describe("the page reads what go-jose makes", () => {
    it.each(JOSE_ALGS)("%s: the page's checks pass on go-jose's private JWK, and it verifies go-jose's ACME JWS", (alg) => {
      const made = goJose({ op: "generate", alg });
      expect(made.ok).toBe(true);
      const read = readAkpJwk(made.private_jwk);
      expect(read.checks.filter((c) => !c.ok)).toEqual([]);
      expect(read.seed).toBeDefined();
      expect(b64u(read.publicKey!)).toBe(made.public_jwk!.pub);
      const { nonce, url } = acmeHeader({});
      const out = goJose({ op: "sign", jwk: made.private_jwk, payload: b64u(PAYLOAD), header: { nonce, url }, embed_jwk: true });
      expect(out.ok).toBe(true);
      const header = JSON.parse(new TextDecoder().decode(fromB64u(out.jws!.protected))) as Record<string, unknown>;
      expect(header).toMatchObject({ alg, nonce, url, jwk: publicOf(made.public_jwk as { kty: string; alg: string; pub: string }) });
      expect(pageVerifies(out.jws!, header.jwk as object)).toBe(true);
    });
  });

  describe("both refuse", () => {
    const alg: JoseAlg = "ML-DSA-65";

    it("a signature with one byte changed", () => {
      const seed = seedOf();
      const pub = publicOf(privateJwk(alg, seed));
      const jws = signJws(acmeHeader(pub), PAYLOAD, alg, seed);
      const broken = { ...jws, signature: flip(jws.signature) };
      expect(goJose({ op: "verify-embedded", jws: JSON.stringify(broken) }).ok).toBe(false);
      expect(pageVerifies(broken, pub)).toBe(false);
      const made = goJose({ op: "generate", alg });
      const theirs = goJose({ op: "sign", jwk: made.private_jwk, payload: b64u(PAYLOAD), header: {}, embed_jwk: false }).jws!;
      expect(pageVerifies(theirs, made.public_jwk!)).toBe(true);
      expect(pageVerifies({ ...theirs, signature: flip(theirs.signature) }, made.public_jwk!)).toBe(false);
    });

    it("a header naming another algorithm than the key's", () => {
      const seed = seedOf();
      const pub = publicOf(privateJwk(alg, seed));
      // Signed with the ML-DSA-65 key, but the header says ML-DSA-44.
      const set = joseSet(alg)!;
      const protectedB64 = b64u(utf8(JSON.stringify({ alg: "ML-DSA-44" })));
      const payloadB64 = b64u(PAYLOAD);
      const signature = set.impl.sign(utf8(`${protectedB64}.${payloadB64}`), set.impl.keygen(seed).secretKey);
      const jws = { protected: protectedB64, payload: payloadB64, signature: b64u(signature) };
      const out = goJose({ op: "verify", jws: JSON.stringify(jws), jwk: pub });
      expect(out.ok).toBe(false);
      expect(pageVerifies(jws, pub)).toBe(false);
    });
  });

  describe("RFC 9964 Appendix A.1 in go-jose", () => {
    it.each(RFC9964_JOSE.map((e) => [e.jwk.alg, e] as const))("%s: go-jose verifies the RFC's example, and its kid is the thumbprint", (_alg, ex) => {
      const pub = publicOf(ex.jwk);
      const out = goJose({ op: "verify", jws: ex.jws, jwk: pub });
      expect(out.error).toBeUndefined();
      expect(out.alg).toBe(ex.jwk.alg);
      expect(goJose({ op: "thumbprint", jwk: pub }).thumbprint).toBe(ex.jwk.kid);
      // The page reads the same example the same way (jose.test.ts holds it to the RFC's bytes).
      expect(pageVerifies(parseCompact(ex.jws), pub)).toBe(true);
    });

    it.each(RFC9964_JOSE.map((e) => [e.jwk.alg, e] as const))("%s: go-jose makes the example's public key from its private JWK, and what it signs with it verifies in the page", (_alg, ex) => {
      const read = goJose({ op: "read-private", jwk: { kty: ex.jwk.kty, alg: ex.jwk.alg, pub: ex.jwk.pub, priv: ex.jwk.priv } });
      expect(read.error).toBeUndefined();
      expect(read.public_jwk!.pub, "the public key go-jose makes from the seed").toBe(ex.jwk.pub);
      expect(b64u(Uint8Array.from(Buffer.from(ex.priv, "hex"))), "the private JWK's priv is the seed").toBe(ex.jwk.priv);
      const signed = goJose({ op: "sign", jwk: { kty: ex.jwk.kty, alg: ex.jwk.alg, pub: ex.jwk.pub, priv: ex.jwk.priv }, payload: b64u(PAYLOAD), header: {}, embed_jwk: false });
      expect(pageVerifies(signed.jws!, publicOf(ex.jwk))).toBe(true);
    });
  });
});
