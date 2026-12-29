/**
 * The four DNSSEC signing algorithms of the DNSSEC lab, each with its DNSKEY public key format and its RRSIG
 * signature format, from the library the other labs already use:
 *
 * - 8, RSASHA256 (RFC 5702): RSASSA-PKCS1-v1_5 with SHA-256 over the signed data; the key as RFC 3110 section 2
 *   writes it (the exponent's length in one octet, the exponent, the modulus). The browser's WebCrypto makes the
 *   key and signs; the page's own RFC 8017 code (src/lib/pki/composite.ts) verifies, so that checking is synchronous.
 * - 13, ECDSAP256SHA256 (RFC 6605): ECDSA on P-256 with SHA-256; the key as the two 32-octet coordinates, x then y,
 *   and the signature as r then s, 32 octets each (section 4). @noble/curves.
 * - 15, ED25519 (RFC 8080): the 32-octet public key and the 64-octet signature of RFC 8032, verified as RFC 8032
 *   section 5.1.7 reads (`zip215: false`, as src/lib/pki/composite.ts verifies). @noble/curves.
 * - 18, MLDSA44 (DNSSEC_MLDSA_DRAFT in lib/pki/drafts.ts, an Internet-Draft; IANA registered the number on 2026-08-10):
 *   "pure" ML-DSA-44 with an empty context (FIPS 204), the 1312-octet public key and the 2420-octet signature.
 *   @noble/post-quantum, verified through the labs' one `verifyMlDsa`.
 *
 * A key pair keeps its private half to itself: `sign` is all a caller gets. Nothing here sends anything anywhere.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { rsaVerify } from "../pki/composite";
import { DNSSEC_MLDSA_DRAFT } from "../pki/drafts";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { concat } from "./wire";

export type AlgorithmNumber = 8 | 13 | 15 | 18;
export const ALGORITHM_NUMBERS: readonly AlgorithmNumber[] = [8, 13, 15, 18];

export interface DnssecAlgorithm {
  number: AlgorithmNumber;
  /** The mnemonic in IANA's registry of DNS Security Algorithm Numbers. */
  mnemonic: "RSASHA256" | "ECDSAP256SHA256" | "ED25519" | "MLDSA44";
  /** What it is, in a few words. */
  description: string;
  /** Where it is specified. */
  specification: string;
  /** Octets of the DNSKEY's public key field, and of the RRSIG's signature, for the keys the lab makes. */
  publicKeyOctets: number;
  signatureOctets: number;
  /**
   * IANA's four recommendation columns, which RFC 9904 made the place for them (Use for DNSSEC signing, Use for
   * validation, Implement for signing, Implement for validation), as the registry read on 2026-12-04 (updated 2026-08-10).
   */
  iana: readonly [string, string, string, string];
}

/** The RSA modulus the lab's RSASHA256 keys have, and their public exponent, 65537. */
export const RSA_BITS = 2048;
const RSA_EXPONENT = Uint8Array.of(1, 0, 1);

export const ALGORITHMS: Record<AlgorithmNumber, DnssecAlgorithm> = {
  8: { number: 8, mnemonic: "RSASHA256", description: "RSA/SHA-256, a 2048-bit modulus", specification: "RFC 5702",
    publicKeyOctets: 1 + RSA_EXPONENT.length + RSA_BITS / 8, signatureOctets: RSA_BITS / 8,
    iana: ["RECOMMENDED", "RECOMMENDED", "MUST", "MUST"] },
  13: { number: 13, mnemonic: "ECDSAP256SHA256", description: "ECDSA on P-256 with SHA-256", specification: "RFC 6605",
    publicKeyOctets: 64, signatureOctets: 64, iana: ["RECOMMENDED", "RECOMMENDED", "MUST", "MUST"] },
  15: { number: 15, mnemonic: "ED25519", description: "Ed25519", specification: "RFC 8080",
    publicKeyOctets: 32, signatureOctets: 64, iana: ["RECOMMENDED", "RECOMMENDED", "RECOMMENDED", "RECOMMENDED"] },
  18: { number: 18, mnemonic: "MLDSA44", description: "ML-DSA-44 (FIPS 204), pure, with an empty context",
    specification: `${DNSSEC_MLDSA_DRAFT}, an Internet-Draft`, publicKeyOctets: 1312, signatureOctets: 2420,
    iana: ["MAY", "MAY", "MAY", "MAY"] },
};

export const isAlgorithmNumber = (n: number): n is AlgorithmNumber => (ALGORITHM_NUMBERS as readonly number[]).includes(n);

export type Random = (n: number) => Uint8Array;

/**
 * A value now, or later. @noble's algorithms sign at once and WebCrypto's RSA only later, and the page signs its
 * first zone before its first render, as /pki makes its first chain: so signing is synchronous wherever it can be.
 */
export type MaybePromise<T> = T | Promise<T>;
export const isPromise = <T>(v: MaybePromise<T>): v is Promise<T> => typeof (v as { then?: unknown })?.then === "function";
/**
 * `f` of `v`, at once if `v` is here. Not called `then`: a module that exports a function by that name is itself a
 * thenable, and `await import(...)` of it calls that function instead of resolving to the module.
 */
export const after = <T, U>(v: MaybePromise<T>, f: (t: T) => MaybePromise<U>): MaybePromise<U> => (isPromise(v) ? v.then(f) : f(v));
/** All of `vs`, at once if all are here. */
export const all = <T>(vs: readonly MaybePromise<T>[]): MaybePromise<T[]> =>
  (vs.some(isPromise) ? Promise.all(vs) : (vs as T[]));
/** `v`, which must be here: for the first render, which cannot wait. */
export function atOnce<T>(v: MaybePromise<T>): T {
  if (isPromise(v)) throw new Error("this needs WebCrypto, which only answers later");
  return v;
}

export interface KeyPair {
  algorithm: AlgorithmNumber;
  /** The DNSKEY's public key field. */
  publicKey: Uint8Array;
  /** A signature over `data` in the RRSIG's format, at once for @noble's algorithms; the private half stays inside. */
  sign: (data: Uint8Array) => MaybePromise<Uint8Array>;
}

const MLDSA44 = ML_DSA["2.16.840.1.101.3.4.3.17"];
/** A copy WebCrypto takes as a BufferSource (its buffer a plain ArrayBuffer). */
const own = (b: Uint8Array) => new Uint8Array(b);
const fromBase64Url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

/** An RSA public key as RFC 3110 section 2 writes it: a one-octet exponent length (or 0 and two octets), exponent, modulus. */
export function rsaDnskey(exponent: Uint8Array, modulus: Uint8Array): Uint8Array {
  const length = exponent.length < 256 ? Uint8Array.of(exponent.length) : Uint8Array.of(0, exponent.length >>> 8, exponent.length & 0xff);
  return concat(length, exponent, modulus);
}

/** The exponent and modulus of an RFC 3110 key, or undefined if its lengths do not add up. */
export function readRsaDnskey(key: Uint8Array): { e: bigint; n: bigint; bits: number } | undefined {
  if (key.length < 3) return undefined;
  const long = key[0] === 0;
  const eLength = long ? (key[1] << 8) | key[2] : key[0];
  const start = long ? 3 : 1;
  if (eLength === 0 || start + eLength >= key.length) return undefined;
  const big = (b: Uint8Array) => b.reduce((x, v) => (x << 8n) | BigInt(v), 0n);
  const n = big(key.subarray(start + eLength));
  if (n === 0n) return undefined;
  return { e: big(key.subarray(start, start + eLength)), n, bits: n.toString(2).length };
}

/** An RSA key pair WebCrypto holds, as a DNSKEY key pair: its public key read back as a JWK. */
export async function rsaKeyPair(pair: CryptoKeyPair): Promise<KeyPair> {
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { algorithm: 8, publicKey: rsaDnskey(fromBase64Url(jwk.e!), fromBase64Url(jwk.n!)),
    sign: async (data) => new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, own(data))) };
}

/** A fresh key pair of `algorithm`: RSA from WebCrypto, later; the others from `random`, at once. */
export function generateKey(algorithm: AlgorithmNumber, random: Random): MaybePromise<KeyPair> {
  switch (algorithm) {
    case 8: {
      const params = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: RSA_BITS, publicExponent: RSA_EXPONENT };
      return (crypto.subtle.generateKey(params, true, ["sign", "verify"]) as Promise<CryptoKeyPair>).then(rsaKeyPair);
    }
    case 13: {
      const secret = p256.utils.randomSecretKey(random(48));
      return { algorithm, publicKey: p256.getPublicKey(secret, false).subarray(1),
        sign: (data) => p256.sign(data, secret, { prehash: true, format: "compact" }) };
    }
    case 15: {
      const seed = random(32);
      return { algorithm, publicKey: ed25519.getPublicKey(seed), sign: (data) => ed25519.sign(data, seed) };
    }
    case 18: {
      const { publicKey, secretKey } = ml_dsa44.keygen(random(32));
      return { algorithm, publicKey, sign: (data) => ml_dsa44.sign(data, secretKey) };
    }
  }
}

/**
 * Whether `signature` is `algorithm`'s signature of `data` under the DNSKEY public key field `publicKey`. It never
 * throws: a key or a signature of the wrong length, or one the library cannot read, is a "no".
 */
export function verifySignature(algorithm: number, publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): boolean {
  try {
    switch (algorithm) {
      case 8: {
        const rsa = readRsaDnskey(publicKey);
        return !!rsa && rsaVerify({ kind: "rsa-pkcs1", hash: "SHA-256" }, rsa, data, signature);
      }
      case 13:
        if (publicKey.length !== 64 || signature.length !== 64) return false;
        return p256.verify(signature, data, concat(Uint8Array.of(4), publicKey), { prehash: true, lowS: false, format: "compact" });
      case 15:
        if (publicKey.length !== 32 || signature.length !== 64) return false;
        return ed25519.verify(signature, data, publicKey, { zip215: false });
      case 18:
        return verifyMlDsa(MLDSA44, publicKey, data, signature);
      default:
        return false;
    }
  } catch {
    return false;
  }
}
