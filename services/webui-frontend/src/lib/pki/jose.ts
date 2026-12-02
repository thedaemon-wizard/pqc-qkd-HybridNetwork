/**
 * JOSE for ML-DSA (RFC 9964): AKP keys as JWKs, their JWK Thumbprints (RFC 7638), and JWS
 * (RFC 7515) in the flattened JSON serialization ACME uses (RFC 8555 section 6.2) and the
 * compact one of RFC 9964's examples.
 *
 * RFC 9964 in short: an AKP key names its algorithm (alg, REQUIRED) and carries pub, and a
 * private one priv (section 3); for ML-DSA, priv is the 32-byte seed alone (section 4); the
 * JOSE algorithms are ML-DSA-44, -65 and -87, signing with FIPS 204's ML-DSA.Sign and the
 * empty context (section 5); a key's thumbprint is over kty, alg and pub (section 6). Every
 * parameter of a key is checked before it is used, the seed's length among them (section 7.3),
 * and a private part that does not make the public part is refused (section 7.4).
 *
 * Appendix A.1's three examples hold this to known answers (jose.test.ts, checklist row
 * 4.4h.35).
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { equalBytes } from "./der";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";

export const JOSE_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
export type JoseAlg = (typeof JOSE_ALGS)[number];

/** A check of a key or a JWS: its name, whether it holds, and what was found. */
export interface JoseCheck { name: string; ok: boolean; detail: string }

export const SEED_BYTES = 32;

// --- base64url (RFC 7515 section 2) ---------------------------------------------------------------

/** base64url, without padding. */
export function b64u(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * base64url decoded strictly: its alphabet alone, no padding or white space, a length base64 can have, and no bits
 * set past the last byte, so that each byte string has one text.
 */
export function fromB64u(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new Error("not base64url");
  const out = Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4)),
    (c) => c.charCodeAt(0));
  if (b64u(out) !== text) throw new Error("not base64url: bits set past the last byte");
  return out;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

// --- AKP keys (RFC 9964 sections 3 to 7) ------------------------------------------------------------

/** The ML-DSA parameter set a JOSE alg names, if it names one. */
export function joseSet(alg: unknown): MlDsaSet | undefined {
  return Object.values(ML_DSA).find((s) => s.name === alg);
}

/** An AKP JWK: kty, alg and pub, the seed as priv when private, and kid when named. */
export interface AkpJwk { kty: "AKP"; alg: JoseAlg; pub: string; priv?: string; kid?: string }

/** The public AKP JWK of an ML-DSA public key. */
export function publicJwk(alg: JoseAlg, publicKey: Uint8Array): AkpJwk {
  return { kty: "AKP", alg, pub: b64u(publicKey) };
}

/** The private AKP JWK of a seed: priv the seed, pub the public key FIPS 204's ML-DSA.KeyGen_internal makes from it. */
export function privateJwk(alg: JoseAlg, seed: Uint8Array): AkpJwk {
  const set = joseSet(alg)!;
  if (seed.length !== SEED_BYTES) throw new Error(`an ML-DSA seed is ${SEED_BYTES} bytes`);
  return { kty: "AKP", alg, pub: b64u(set.impl.keygen(seed).publicKey), priv: b64u(seed) };
}

export const JWK_CHECK = {
  kty: "kty is AKP",
  alg: "alg names ML-DSA-44, -65 or -87",
  pub: "pub is a public key of the set's size",
  priv: "priv, if there, is a 32-byte seed",
  pair: "priv makes pub",
} as const;

export interface ReadJwk { checks: JoseCheck[]; set?: MlDsaSet; publicKey?: Uint8Array; seed?: Uint8Array }

/** An AKP JWK read with the checks RFC 9964 asks before a key is used; `set` and `publicKey` only when all pass. */
export function readAkpJwk(jwk: unknown): ReadJwk {
  const checks: JoseCheck[] = [];
  const note = (name: string, ok: boolean, detail: string) => { checks.push({ name, ok, detail }); return ok; };
  const j = (typeof jwk === "object" && jwk !== null ? jwk : {}) as Record<string, unknown>;
  note(JWK_CHECK.kty, j.kty === "AKP", `kty ${JSON.stringify(j.kty)}`);
  const set = joseSet(j.alg);
  note(JWK_CHECK.alg, !!set, `alg ${JSON.stringify(j.alg)}`);
  const bytes = (v: unknown): Uint8Array | undefined => {
    try {
      return typeof v === "string" ? fromB64u(v) : undefined;
    } catch {
      return undefined;
    }
  };
  const publicKey = bytes(j.pub);
  const pubOk = note(JWK_CHECK.pub, !!publicKey && !!set && publicKey.length === set.pkBytes,
    publicKey ? `${publicKey.length} bytes${set ? `; ${set.name} public keys are ${set.pkBytes}` : ""}` : "pub is not base64url");
  let seed: Uint8Array | undefined;
  if (j.priv !== undefined) {
    seed = bytes(j.priv);
    note(JWK_CHECK.priv, !!seed && seed.length === SEED_BYTES, seed ? `${seed.length} bytes` : "priv is not base64url");
    if (seed?.length === SEED_BYTES && set && publicKey && pubOk) {
      note(JWK_CHECK.pair, equalBytes(set.impl.keygen(seed).publicKey, publicKey), "ML-DSA.KeyGen_internal of the seed, against pub");
    }
  }
  if (checks.some((c) => !c.ok)) return { checks };
  return { checks, set, publicKey, ...(seed ? { seed } : {}) };
}

/** The JWK Thumbprint (RFC 7638) of an AKP key: SHA-256 over {"alg","kty","pub"} in that order, without white space. */
export function jwkThumbprint(jwk: Pick<AkpJwk, "alg" | "kty" | "pub">): string {
  return b64u(sha256(utf8(JSON.stringify({ alg: jwk.alg, kty: jwk.kty, pub: jwk.pub }))));
}

// --- JWS (RFC 7515) ---------------------------------------------------------------------------------

/** A JWS in the flattened JSON serialization (RFC 7515 section 7.2.2), which ACME uses. */
export interface FlattenedJws { protected: string; payload: string; signature: string }

/** The JWS Signing Input: ASCII(BASE64URL(UTF8(protected header)) || "." || BASE64URL(payload)). */
export function signingInput(jws: Pick<FlattenedJws, "protected" | "payload">): Uint8Array {
  return utf8(`${jws.protected}.${jws.payload}`);
}

/**
 * Signs `payload` under the protected header `header`, whose alg is set to `alg`, with the ML-DSA key of `seed` and the
 * empty context. `random` gives ML-DSA's 32 bytes of randomness (its hedged variant); without it, the library's own.
 */
export function signJws(header: Record<string, unknown>, payload: Uint8Array, alg: JoseAlg, seed: Uint8Array,
  random?: (n: number) => Uint8Array): FlattenedJws {
  const set = joseSet(alg)!;
  const protectedB64 = b64u(utf8(JSON.stringify({ ...header, alg })));
  const payloadB64 = b64u(payload);
  const { secretKey } = set.impl.keygen(seed);
  const signature = set.impl.sign(signingInput({ protected: protectedB64, payload: payloadB64 }), secretKey,
    random ? { extraEntropy: random(32) } : {});
  return { protected: protectedB64, payload: payloadB64, signature: b64u(signature) };
}

/** A JWS in the compact serialization (RFC 7515 section 7.1), as three base64url parts. */
export function parseCompact(text: string): FlattenedJws {
  const parts = text.split(".");
  if (parts.length !== 3) throw new Error("a compact JWS has three parts");
  return { protected: parts[0], payload: parts[1], signature: parts[2] };
}

export const JWS_CHECK = {
  header: "the protected header is a base64url JSON object",
  alg: "its alg is the key's",
  signature: "the signature verifies over the signing input",
} as const;

export interface ReadJws { checks: JoseCheck[]; header?: Record<string, unknown>; payload?: Uint8Array }

/** A JWS checked against the AKP key `key` (read with readAkpJwk): its header, its alg, and its ML-DSA signature. */
export function verifyJws(jws: FlattenedJws, key: { set: MlDsaSet; publicKey: Uint8Array }): ReadJws {
  const checks: JoseCheck[] = [];
  let header: Record<string, unknown> | undefined;
  try {
    const h = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromB64u(jws.protected)));
    if (typeof h === "object" && h !== null && !Array.isArray(h)) header = h as Record<string, unknown>;
  } catch {
    header = undefined;
  }
  checks.push({ name: JWS_CHECK.header, ok: !!header, detail: header ? Object.keys(header).join(", ") : "it does not decode" });
  checks.push({ name: JWS_CHECK.alg, ok: header?.alg === key.set.name, detail: `alg ${JSON.stringify(header?.alg)}; the key is ${key.set.name}` });
  let payload: Uint8Array | undefined;
  let signature: Uint8Array | undefined;
  try {
    payload = fromB64u(jws.payload);
    signature = fromB64u(jws.signature);
  } catch {
    payload = undefined;
  }
  const verified = !!payload && !!signature && verifyMlDsa(key.set, key.publicKey, signingInput(jws), signature);
  checks.push({ name: JWS_CHECK.signature, ok: verified,
    detail: signature ? `${signature.length}-byte ${key.set.name} signature, the empty context` : "the payload or signature is not base64url" });
  return { checks, ...(header ? { header } : {}), ...(payload ? { payload } : {}) };
}
