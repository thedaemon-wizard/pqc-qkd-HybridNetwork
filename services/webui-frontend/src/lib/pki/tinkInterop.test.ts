/**
 * /pki's ML-DSA (FIPS 204, RFC 9881), SLH-DSA (FIPS 205) and Composite ML-DSA (RFC 10073) and Tink for Go v2.9.0
 * (Apache-2.0; Google's multi-language library, whose ML-DSA and SLH-DSA are its own pure-Go code and whose
 * compositemldsa package makes thirteen of RFC 10073's eighteen composites), run as the CI-only checker tools/tink,
 * check each other's raw signatures: checklist row 4.4f.28. With RFC 10073 Appendix E's message and the empty context:
 *   - Tink's compositemldsa takes exactly thirteen pairs of an ML-DSA set and a traditional algorithm, each one of RFC
 *     10073 section 6's algorithms, and none of the other five (RFC 10073 section 10.4 allows a subset);
 *   - for ML-DSA-44, -65 and -87, the twelve SLH-DSA sets and the thirteen composites, Tink makes a key and signs and
 *     the page's verifiers (verifyMlDsa, verifySlhDsa, verifyComposite) take the signature, and the page makes a key and
 *     signs and Tink's verifier takes it; ML-DSA keys are the same from the same seed in both, SLH-DSA's PK.root is the
 *     same from the same SK.seed, SK.prf and PK.seed, and a composite key Tink makes passes the page's checks of RFC
 *     10073 section 4's encodings;
 *   - both refuse a changed bit of the message, of the ML-DSA signature, of each half of a composite signature, and a
 *     composite signature whose label is another composite's (RFC 10073 sections 2.2 and 3.3);
 *   - Tink verifies Appendix E's signatures without a context for the three ML-DSA sets and its thirteen composites, and
 *     makes the three ML-DSA public keys from their seeds;
 *   - Tink's JWT ML-DSA tokens (RFC 9964's algorithm names) verify in the page's JOSE, in go-jose v4.1.9 (tools/go-jose)
 *     and in panva/jose 6.3.0, and Tink verifies JWTs each of the three signs; all refuse a changed signature byte and
 *     a header naming another algorithm.
 * Known differences, pinned below: Tink's Signer and Verifier take no context string, so it signs and verifies ML-DSA
 * and SLH-DSA with the empty context (FIPS 204 section 5.2 and FIPS 205 section 10.2 allow one of up to 255 bytes) and
 * fixes a composite's ctx to the empty string (RFC 10073 section 3.2 lets the application give one), and refuses
 * Appendix E's sWithContext; Tink's JWK set conversion has no AKP key type (RFC 9964 section 3), so it neither writes
 * nor reads an ML-DSA JWK. The composite and JWT keys cross as raw bytes: Tink keeps keys in its own keysets and has no
 * X.509 SubjectPublicKeyInfo (RFC 9881, RFC 10073 section 5), so the checker builds them with each package's NewPublicKey.
 *
 * Runs only with TINK set to the checker's path (CI job enterprise-pki, after the checker is built with Go 1.27). Set, it
 * also needs GO_JOSE (the go-jose checker) and a runtime whose WebCrypto signs with ML-DSA (Node 24), and fails without.
 */
import { execFileSync } from "node:child_process";
import * as jose from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { COMPOSITES, COMPOSITE_BY_NAME, checkTraditionalKey, generateComposite, signComposite, split, verifyComposite,
  type CompositeAlg } from "./composite";
import { fromBase64 } from "./der";
import { b64u, fromB64u, JOSE_ALGS, joseSet, parseCompact, privateJwk, publicJwk, signJws, verifyJws,
  type FlattenedJws, type JoseAlg } from "./jose";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { SLH_DSA_SETS, verifySlhDsa, type SlhDsaSet } from "./slhDsa";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";

const TINK = process.env.TINK ?? "";
const GO_JOSE = process.env.GO_JOSE ?? "";
const utf8 = (s: string) => new TextEncoder().encode(s);
const std = (b: Uint8Array) => Buffer.from(b).toString("base64");
const fromStd = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const M = fromBase64(APPENDIX_E.m);
const CTX = fromBase64(APPENDIX_E.ctx);
const MLDSA_SETS: MlDsaSet[] = Object.values(ML_DSA);
const ML_DSA_BY_NAME: Record<string, MlDsaSet> = Object.fromEntries(MLDSA_SETS.map((s) => [s.name, s]));
type Answer = { ok: boolean; error?: string; public?: string; private?: string; signature?: string; jwt?: string;
  payload?: string; algorithms?: { mldsa: string; classical: string; accepted: boolean; rfc10073?: string }[] };
/** One request to the checker: JSON on stdin, JSON on stdout. */
const tink = (request: Record<string, unknown>): Answer =>
  JSON.parse(execFileSync(TINK, [], { input: JSON.stringify(request), encoding: "utf8", maxBuffer: 1 << 24 })) as Answer;
const goJose = (request: Record<string, unknown>): { ok: boolean; error?: string; payload?: string; jws?: FlattenedJws } =>
  JSON.parse(execFileSync(GO_JOSE, [], { input: JSON.stringify(request), encoding: "utf8" }));
/** Tink signs `m` with a key of `alg` it makes, or with the ML-DSA seed or SLH-DSA private key given. */
const tinkSigns = (alg: string, m: Uint8Array, priv?: Uint8Array) => {
  const out = tink({ op: "sign", alg, message: std(m), ...(priv ? { private: std(priv) } : {}) });
  expect(out.error).toBeUndefined();
  return { publicKey: fromStd(out.public!), signature: fromStd(out.signature!), privateKey: out.private ? fromStd(out.private) : undefined };
};
/** Tink's verifier for `publicKey`, on `signature` over `m`: its error, or "" when it takes it. */
const tinkRefusal = (alg: string, publicKey: Uint8Array, m: Uint8Array, signature: Uint8Array): string => {
  const out = tink({ op: "verify", alg, public: std(publicKey), message: std(m), signature: std(signature) });
  return out.ok ? "" : (out.error ?? "refused without a reason");
};
const flipBit = (b: Uint8Array, at: number) => {
  const c = b.slice();
  c[at < 0 ? c.length + at : at] ^= 0x01;
  return c;
};

/** The thirteen composites Tink 2.9.0 has, in RFC 10073 section 6's order, and the five it does not. */
const TINK_COMPOSITES = [
  "id-MLDSA44-Ed25519-SHA512", "id-MLDSA44-ECDSA-P256-SHA256", "id-MLDSA65-RSA3072-PSS-SHA512",
  "id-MLDSA65-RSA3072-PKCS15-SHA512", "id-MLDSA65-RSA4096-PSS-SHA512", "id-MLDSA65-RSA4096-PKCS15-SHA512",
  "id-MLDSA65-ECDSA-P256-SHA512", "id-MLDSA65-ECDSA-P384-SHA512", "id-MLDSA65-Ed25519-SHA512",
  "id-MLDSA87-ECDSA-P384-SHA512", "id-MLDSA87-RSA3072-PSS-SHA512", "id-MLDSA87-RSA4096-PSS-SHA512",
  "id-MLDSA87-ECDSA-P521-SHA512",
];
const NOT_IN_TINK = [
  "id-MLDSA44-RSA2048-PSS-SHA256", "id-MLDSA44-RSA2048-PKCS15-SHA256", "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
  "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "id-MLDSA87-Ed448-SHAKE256",
];
/** The composite whose label stands in for `alg`'s: the next of Tink's thirteen. */
const otherLabel = (alg: CompositeAlg): CompositeAlg => {
  const i = TINK_COMPOSITES.indexOf(alg.name);
  return { ...alg, label: COMPOSITE_BY_NAME[TINK_COMPOSITES[(i + 1) % TINK_COMPOSITES.length]].label };
};

describe.skipIf(!TINK)("/pki and Tink for Go v2.9.0 check each other's ML-DSA, SLH-DSA and composite signatures", () => {
  describe("the composites Tink has", () => {
    it("Tink's compositemldsa takes thirteen pairs, each one of RFC 10073's algorithms, and none of the other five", () => {
      const out = tink({ op: "algorithms" });
      expect(out.ok).toBe(true);
      const accepted = out.algorithms!.filter((a) => a.accepted);
      expect(accepted.every((a) => !!a.rfc10073), "a pair Tink takes that RFC 10073 does not have").toBe(true);
      expect(out.algorithms!.filter((a) => !a.accepted && a.rfc10073), "an RFC 10073 pair Tink refuses").toEqual([]);
      expect(accepted.map((a) => a.rfc10073).sort()).toEqual([...TINK_COMPOSITES].sort());
      expect(COMPOSITES.map((c) => c.name).filter((n) => !TINK_COMPOSITES.includes(n))).toEqual(NOT_IN_TINK);
      for (const name of NOT_IN_TINK) {
        expect(tink({ op: "sign", alg: name, message: std(M) }).error).toMatch(/not an algorithm Tink 2\.9\.0 has/);
      }
    });
  });

  describe("ML-DSA (FIPS 204), the empty context", () => {
    it.each(MLDSA_SETS.map((s) => [s.name, s] as const))("%s: Tink signs and the page verifies, the page signs and Tink verifies, the same seed makes the same key", (_n, set) => {
      const t = tinkSigns(set.name, M);
      expect(t.privateKey).toHaveLength(32);
      expect(std(set.impl.keygen(t.privateKey!).publicKey), "the page's key from Tink's seed").toBe(std(t.publicKey));
      expect(verifyMlDsa(set, t.publicKey, M, t.signature)).toBe(true);
      const seed = random(32);
      const { publicKey, secretKey } = set.impl.keygen(seed);
      expect(tink({ op: "public", alg: set.name, private: std(seed) }).public, "Tink's key from the page's seed").toBe(std(publicKey));
      const ours = set.impl.sign(M, secretKey);
      expect(tinkRefusal(set.name, publicKey, M, ours)).toBe("");
      // Tink signs with the page's seed, and the page verifies under the key it made from it.
      expect(verifyMlDsa(set, publicKey, M, tinkSigns(set.name, M, seed).signature)).toBe(true);
    });

    it.each(MLDSA_SETS.map((s) => [s.name, s] as const))("%s: both refuse a changed bit of the message or of the signature", (_n, set) => {
      const t = tinkSigns(set.name, M);
      expect(verifyMlDsa(set, t.publicKey, flipBit(M, 0), t.signature)).toBe(false);
      expect(verifyMlDsa(set, t.publicKey, M, flipBit(t.signature, 10))).toBe(false);
      const { publicKey, secretKey } = set.impl.keygen(random(32));
      const ours = set.impl.sign(M, secretKey);
      expect(tinkRefusal(set.name, publicKey, flipBit(M, 0), ours)).not.toBe("");
      expect(tinkRefusal(set.name, publicKey, M, flipBit(ours, 10))).not.toBe("");
    });

    it.each(MLDSA_SETS.map((s) => [s.name, s] as const))("%s: known difference: Tink takes no context string, so it refuses a signature made with one", (_n, set) => {
      const { publicKey, secretKey } = set.impl.keygen(random(32));
      const withContext = set.impl.sign(M, secretKey, { context: CTX });
      expect(verifyMlDsa(set, publicKey, M, withContext, CTX)).toBe(true);
      expect(tinkRefusal(set.name, publicKey, M, withContext)).not.toBe("");
      const t = tinkSigns(set.name, M);
      expect(verifyMlDsa(set, t.publicKey, M, t.signature, CTX), "Tink signs with the empty context").toBe(false);
    });
  });

  describe("SLH-DSA (FIPS 205), the empty context", () => {
    it.each(SLH_DSA_SETS.map((s) => [s.name, s] as const))("%s: Tink signs and the page verifies, the page signs and Tink verifies, both refuse a changed bit", { timeout: 60_000 }, (_n, set: SlhDsaSet) => {
      const t = tinkSigns(set.name, M);
      expect(t.privateKey).toHaveLength(4 * set.n);
      // FIPS 205 Algorithm 18 (slh_keygen_internal): Tink's SK.seed, SK.prf and PK.seed make its PK.root in the page too.
      const { publicKey, secretKey } = set.impl.keygen(t.privateKey!.subarray(0, 3 * set.n));
      expect(std(publicKey), "PK.seed || PK.root from Tink's seeds").toBe(std(t.publicKey));
      expect(std(secretKey), "the private key from Tink's seeds").toBe(std(t.privateKey!));
      expect(verifySlhDsa(set, t.publicKey, M, t.signature)).toBe(true);
      expect(verifySlhDsa(set, t.publicKey, flipBit(M, 0), t.signature)).toBe(false);
      expect(verifySlhDsa(set, t.publicKey, M, flipBit(t.signature, -1))).toBe(false);
      const ours = set.impl.sign(M, secretKey);
      expect(tinkRefusal(set.name, t.publicKey, M, ours)).toBe("");
      expect(tinkRefusal(set.name, t.publicKey, flipBit(M, 0), ours)).not.toBe("");
      expect(tinkRefusal(set.name, t.publicKey, M, flipBit(ours, -1))).not.toBe("");
    });
  });

  describe("Composite ML-DSA (RFC 10073), the empty context", () => {
    const cases = TINK_COMPOSITES.map((n) => [n, COMPOSITE_BY_NAME[n]] as const);

    it.each(cases)("%s: Tink signs and the page verifies; Tink's key is RFC 10073 section 4's encoding", { timeout: 30_000 }, (_n, alg) => {
      const t = tinkSigns(alg.name, M);
      const [, tradPk] = split(t.publicKey, alg.mldsa.pkBytes)!;
      const checks = checkTraditionalKey(alg.trad, tradPk);
      expect(checks.encoding.ok, checks.encoding.detail).toBe(true);
      expect(checks.key.ok, checks.key.detail).toBe(true);
      expect(verifyComposite(alg, t.publicKey, M, t.signature)).toEqual({ splits: true, mldsa: true, traditional: true, ok: true });
      // Both halves fail on their own when changed; another composite's label fails both; so does a changed message.
      expect(verifyComposite(alg, t.publicKey, M, flipBit(t.signature, 10))).toMatchObject({ mldsa: false, traditional: true, ok: false });
      expect(verifyComposite(alg, t.publicKey, M, flipBit(t.signature, -3))).toMatchObject({ mldsa: true, traditional: false, ok: false });
      expect(verifyComposite(otherLabel(alg), t.publicKey, M, t.signature)).toMatchObject({ mldsa: false, traditional: false, ok: false });
      expect(verifyComposite(alg, t.publicKey, flipBit(M, 0), t.signature)).toMatchObject({ mldsa: false, traditional: false, ok: false });
    });

    it.each(cases)("%s: the page signs and Tink verifies, and refuses each half changed, another label and a changed message", { timeout: 30_000 }, async (_n, alg) => {
      const { publicKey, priv } = await generateComposite(alg, random);
      const ours = await signComposite(priv, M);
      expect(verifyComposite(alg, publicKey, M, ours).ok).toBe(true);
      expect(tinkRefusal(alg.name, publicKey, M, ours)).toBe("");
      expect(tinkRefusal(alg.name, publicKey, M, flipBit(ours, 10))).not.toBe("");
      expect(tinkRefusal(alg.name, publicKey, M, flipBit(ours, -3))).not.toBe("");
      expect(tinkRefusal(alg.name, publicKey, flipBit(M, 0), ours)).not.toBe("");
      const relabelled = await signComposite({ ...priv, alg: otherLabel(alg) }, M);
      expect(verifyComposite(otherLabel(alg), publicKey, M, relabelled).ok, "the page signed under the other label").toBe(true);
      expect(tinkRefusal(alg.name, publicKey, M, relabelled)).not.toBe("");
    });
  });

  describe("RFC 10073 Appendix E in Tink", () => {
    const vectors = APPENDIX_E.tests.filter((t) => TINK_COMPOSITES.includes(t.tcId) || /^id-ML-DSA-/.test(t.tcId));

    it("has the three ML-DSA sets and Tink's thirteen composites", () => {
      expect(vectors).toHaveLength(16);
    });

    it.each(vectors.map((v) => [v.tcId, v] as const))("%s: Tink verifies s; known difference: it refuses sWithContext", (name, v) => {
      const alg = name.replace(/^id-/, "");
      expect(tinkRefusal(alg in ML_DSA_BY_NAME ? alg : name, fromBase64(v.pk), M, fromBase64(v.s))).toBe("");
      expect(tinkRefusal(alg in ML_DSA_BY_NAME ? alg : name, fromBase64(v.pk), M, fromBase64(v.sWithContext))).not.toBe("");
      if (alg in ML_DSA_BY_NAME) {
        expect(tink({ op: "public", alg, private: v.sk }).public, "Tink's key from the appendix's seed").toBe(v.pk);
      }
    });
  });

  describe("JWT with ML-DSA (RFC 9964's algorithm names): Tink, the page's JOSE, go-jose and panva/jose", () => {
    const ISS = "https://issuer.example.test";
    const AUD = "pki-lab";
    const claims = () => {
      const now = Math.floor(Date.now() / 1000);
      return { iss: ISS, sub: "tink-interop", aud: AUD, iat: now, exp: now + 600, nonce: b64u(random(12)) };
    };
    const pageReads = (token: string, alg: JoseAlg, publicKey: Uint8Array) =>
      verifyJws(parseCompact(token), { set: joseSet(alg)!, publicKey });
    const tinkReads = (alg: JoseAlg, publicKey: Uint8Array, token: string) =>
      tink({ op: "jwt-verify", alg, public: std(publicKey), jwt: token, issuer: ISS, audience: AUD });

    beforeAll(async () => {
      if (!GO_JOSE) throw new Error("GO_JOSE is not set: build tools/go-jose and give its path");
      try {
        await crypto.subtle.generateKey({ name: "ML-DSA-65" } as unknown as AlgorithmIdentifier, false, ["sign", "verify"]);
      } catch (e) {
        throw new Error(`this runtime's WebCrypto does not sign with ML-DSA (${(e as Error).name}); run with Node 24 or later`);
      }
    });

    it.each(JOSE_ALGS)("%s: Tink signs a JWT, and the page, go-jose and panva/jose verify it", async (alg) => {
      const c = claims();
      const out = tink({ op: "jwt-sign", alg, claims: c, typ: "JWT" });
      expect(out.error).toBeUndefined();
      const publicKey = fromStd(out.public!);
      const token = out.jwt!;
      const read = pageReads(token, alg, publicKey);
      expect(read.checks.filter((x) => !x.ok)).toEqual([]);
      expect(read.header, "Tink writes alg and typ, and no kid with IgnoredKID").toEqual({ alg, typ: "JWT" });
      expect(JSON.parse(new TextDecoder().decode(read.payload))).toEqual(c);
      const g = goJose({ op: "verify", jwk: publicJwk(alg, publicKey), jws: token });
      expect(g.error).toBeUndefined();
      expect(JSON.parse(new TextDecoder().decode(fromB64u(g.payload!)))).toEqual(c);
      const key = await jose.importJWK(publicJwk(alg, publicKey) as jose.JWK, alg);
      const p = await jose.jwtVerify(token, key, { issuer: ISS, audience: AUD });
      expect(p.payload).toEqual(c);
      expect(p.protectedHeader).toEqual({ alg, typ: "JWT" });
    });

    it.each(JOSE_ALGS)("%s: Tink verifies the JWTs the page, go-jose and panva/jose sign", async (alg) => {
      const seed = random(32);
      const c = claims();
      const pub = fromB64u(privateJwk(alg, seed).pub);
      const ours = signJws({ typ: "JWT" }, utf8(JSON.stringify(c)), alg, seed);
      const page = tinkReads(alg, pub, `${ours.protected}.${ours.payload}.${ours.signature}`);
      expect(page.error).toBeUndefined();
      expect(JSON.parse(page.payload!)).toEqual(c);
      const goJwk = privateJwk(alg, random(32));
      const g = goJose({ op: "sign", jwk: goJwk, payload: b64u(utf8(JSON.stringify(c))), header: { typ: "JWT" }, embed_jwk: false });
      expect(g.error).toBeUndefined();
      // go-jose gives a flattened JWS; the compact form is the same three parts.
      const fromGo = tinkReads(alg, fromB64u(goJwk.pub), `${g.jws!.protected}.${g.jws!.payload}.${g.jws!.signature}`);
      expect(fromGo.error).toBeUndefined();
      expect(JSON.parse(fromGo.payload!)).toEqual(c);
      const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
      const panva = await new jose.SignJWT(c).setProtectedHeader({ alg, typ: "JWT" }).sign(privateKey);
      const theirPub = fromB64u((await jose.exportJWK(publicKey) as { pub: string }).pub);
      const fromPanva = tinkReads(alg, theirPub, panva);
      expect(fromPanva.error).toBeUndefined();
      expect(JSON.parse(fromPanva.payload!)).toEqual(c);
    });

    it("all refuse a changed signature byte and a header naming another algorithm than the key's", async () => {
      const alg: JoseAlg = "ML-DSA-65";
      const out = tink({ op: "jwt-sign", alg, claims: claims(), typ: "JWT" });
      const publicKey = fromStd(out.public!);
      const [h, p, s] = out.jwt!.split(".");
      const sig = fromB64u(s);
      sig[10] ^= 0x01;
      const broken = `${h}.${p}.${b64u(sig)}`;
      expect(pageReads(broken, alg, publicKey).checks.find((x) => !x.ok)?.name).toBe("the signature verifies over the signing input");
      expect(goJose({ op: "verify", jwk: publicJwk(alg, publicKey), jws: broken }).ok).toBe(false);
      await expect(jose.jwtVerify(broken, await jose.importJWK(publicJwk(alg, publicKey) as jose.JWK, alg))).rejects.toThrow();
      expect(tinkReads(alg, publicKey, broken).ok).toBe(false);
      // Signed with an ML-DSA-65 key, but the header says ML-DSA-44.
      const seed = random(32);
      const set = joseSet(alg)!;
      const protectedB64 = b64u(utf8(JSON.stringify({ alg: "ML-DSA-44", typ: "JWT" })));
      const payloadB64 = b64u(utf8(JSON.stringify(claims())));
      const mislabelled = `${protectedB64}.${payloadB64}.${b64u(set.impl.sign(utf8(`${protectedB64}.${payloadB64}`), set.impl.keygen(seed).secretKey))}`;
      const pub = set.impl.keygen(seed).publicKey;
      // Tink's JWT verifier gives one error for every refusal; the signature over this header is good, so the alg is why.
      expect(tinkReads(alg, pub, mislabelled)).toEqual({ ok: false, error: "verification failed" });
      expect(pageReads(mislabelled, alg, pub).checks.filter((x) => !x.ok).map((x) => x.name)).toEqual(["its alg is the key's"]);
      expect(goJose({ op: "verify", jwk: publicJwk(alg, pub), jws: mislabelled }).ok).toBe(false);
      await expect(jose.jwtVerify(mislabelled, await jose.importJWK(publicJwk(alg, pub) as jose.JWK, alg))).rejects.toThrow();
      // The same, with the header naming the key's own algorithm, verifies in Tink.
      const named = b64u(utf8(JSON.stringify({ alg, typ: "JWT" })));
      const good = `${named}.${payloadB64}.${b64u(set.impl.sign(utf8(`${named}.${payloadB64}`), set.impl.keygen(seed).secretKey))}`;
      expect(tinkReads(alg, pub, good).ok).toBe(true);
    });

    it("known difference: Tink's JWK set conversion has no AKP key type (RFC 9964 section 3), either way", () => {
      expect(tink({ op: "jwk-set", alg: "ML-DSA-65" })).toEqual({ ok: false, error: "unsupported key type *jwtmldsa.PublicKey" });
      const pub = fromB64u(privateJwk("ML-DSA-65", random(32)).pub);
      expect(tink({ op: "jwk-read", jwkSet: { keys: [publicJwk("ML-DSA-65", pub)] } })).toEqual({ ok: false, error: "unsupported algorithm prefix: ML" });
    });
  });
});
