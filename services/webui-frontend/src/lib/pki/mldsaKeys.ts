/**
 * ML-DSA keys as RFC 9881 encodes them, and the checks that refuse a bad one.
 *
 * RFC 9881 section 6 lets an ML-DSA private key travel in three forms: the 32-byte
 * seed, the expanded key of FIPS 204, or both. Appendix C.4 gives three ML-DSA-44
 * keys that are deliberately wrong, and says what finds each:
 *
 *   1. both forms, which disagree       -> regenerate the expanded key from the seed
 *                                          (the seed consistency check, section 8.2);
 *   2. expanded only, tr does not match -> regenerate the public key from s1 and s2
 *                                          and compare H(pk) with the tr in the key;
 *   3. expanded only, t0 does not match -> recompute the low bits of A*s1 + s2 and
 *                                          compare them with the t0 in the key.
 *
 * `@noble/post-quantum` regenerates keys from a seed and a public key from s1 and
 * s2, but it keeps the low bits it computes to itself. So the arithmetic for checks
 * 2 and 3 is written out here from FIPS 204 (ExpandA, RejNTTPoly, NTT, Power2Round,
 * skDecode) rather than taken from noble's internals. That makes it a second,
 * independent derivation: on every consistent key of RFC 9881 Appendix C it must
 * reproduce the t0 in the key and the public key noble derives and the RFC prints
 * (tests in mldsaKeys.test.ts), and only then is its "no" on C.4 worth anything.
 */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { shake128, shake256 } from "@noble/hashes/sha3.js";
import { DerError, decode, equalBytes, expect, readInteger, readOid, TAG, type DerNode } from "./der";

/** One ML-DSA parameter set: its RFC 9881 identifier, its sizes and its FIPS 204 shape. */
export interface MlDsaSet {
  name: "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
  oid: string;
  impl: typeof ml_dsa44;
  /** Bytes of a public key, an expanded private key and a signature (FIPS 204 Table 2). */
  pkBytes: number;
  skBytes: number;
  sigBytes: number;
  /** Rows and columns of A, and the bound on s1 and s2 (FIPS 204 Table 1). */
  k: number;
  l: number;
  eta: number;
}

export const ML_DSA: Record<string, MlDsaSet> = {
  "2.16.840.1.101.3.4.3.17": { name: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17", impl: ml_dsa44,
    pkBytes: 1312, skBytes: 2560, sigBytes: 2420, k: 4, l: 4, eta: 2 },
  "2.16.840.1.101.3.4.3.18": { name: "ML-DSA-65", oid: "2.16.840.1.101.3.4.3.18", impl: ml_dsa65,
    pkBytes: 1952, skBytes: 4032, sigBytes: 3309, k: 6, l: 5, eta: 4 },
  "2.16.840.1.101.3.4.3.19": { name: "ML-DSA-87", oid: "2.16.840.1.101.3.4.3.19", impl: ml_dsa87,
    pkBytes: 2592, skBytes: 4896, sigBytes: 4627, k: 8, l: 7, eta: 2 },
};

export function mlDsaSet(oid: string): MlDsaSet {
  const set = ML_DSA[oid];
  if (!set) throw new Error(`${oid} is not one of the ML-DSA identifiers of RFC 9881 section 2`);
  return set;
}

/** RFC 9881 section 2: the parameters of an ML-DSA AlgorithmIdentifier MUST be absent. */
export function readMlDsaAlgorithm(algId: DerNode): MlDsaSet {
  const seq = expect(algId, TAG.SEQUENCE, "AlgorithmIdentifier");
  const set = mlDsaSet(readOid(seq.children[0]));
  if (seq.children.length !== 1) throw new Error(`${set.name}: the AlgorithmIdentifier has parameters; RFC 9881 says they MUST be absent`);
  return set;
}

/** FIPS 204 Algorithms 2 and 3: a context string is at most 255 bytes. */
export const MAX_CONTEXT_BYTES = 255;

/**
 * ML-DSA.Verify (FIPS 204 Algorithm 3) as every check of the lab calls it: a certificate's, a request's and a CRL's
 * signature and a TLS CertificateVerify with the empty context (RFC 9881, draft-ietf-tls-mldsa), a composite's ML-DSA
 * part with its label as the context (RFC 10073 section 3.3), and a Merkle Tree certificate's cosignature (empty
 * context). The key's and the signature's lengths are checked first (FIPS 204 Table 2), a context longer than 255 bytes
 * is a "no" as Algorithm 3 says, and so is anything the library throws on: it never throws.
 */
export function verifyMlDsa(set: MlDsaSet, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array,
  context: Uint8Array = new Uint8Array(0)): boolean {
  if (publicKey.length !== set.pkBytes || signature.length !== set.sigBytes || context.length > MAX_CONTEXT_BYTES) return false;
  try {
    return set.impl.verify(signature, message, publicKey, { context });
  } catch {
    return false;
  }
}

// --- FIPS 204 arithmetic ---------------------------------------------------------------

const Q = 8380417;
const N = 256;
const D = 13;
const mod = (x: number) => ((x % Q) + Q) % Q;
const mulMod = (a: number, b: number) => mod(a * b); // a, b < 2^23, so a*b < 2^46: exact in a double

const brv8 = (k: number) => {
  let r = 0;
  for (let i = 0; i < 8; i++) r |= ((k >> i) & 1) << (7 - i);
  return r;
};
/** zetas[k] = 1753^brv8(k) mod q (FIPS 204 Appendix B). */
const ZETAS: number[] = (() => {
  const pow: number[] = [1];
  for (let i = 1; i < N; i++) pow.push(mulMod(pow[i - 1], 1753));
  return Array.from({ length: N }, (_, k) => pow[brv8(k)]);
})();

/** FIPS 204 Algorithm 41. */
function ntt(w: number[]): number[] {
  const a = w.map(mod);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[++m];
      for (let j = start; j < start + len; j++) {
        const t = mulMod(z, a[j + len]);
        a[j + len] = mod(a[j] - t);
        a[j] = mod(a[j] + t);
      }
    }
  }
  return a;
}

/** FIPS 204 Algorithm 42. */
function nttInverse(w: number[]): number[] {
  const a = w.slice();
  let m = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = mod(-ZETAS[--m]);
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        a[j] = mod(t + a[j + len]);
        a[j + len] = mulMod(z, mod(t - a[j + len]));
      }
    }
  }
  return a.map((x) => mulMod(x, 8347681)); // 256^-1 mod q
}

/** FIPS 204 Algorithm 30, fed by Algorithm 32: A[r][s] from rho || s || r. */
function rejNttPoly(rho: Uint8Array, s: number, r: number): number[] {
  const seed = new Uint8Array(34);
  seed.set(rho);
  seed[32] = s;
  seed[33] = r;
  const out: number[] = [];
  for (let blocks = 5; out.length < N; blocks += 5) {
    const stream = shake128(seed, { dkLen: 168 * blocks });
    out.length = 0;
    for (let i = 0; i + 3 <= stream.length && out.length < N; i += 3) {
      const z = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7f) << 16);
      if (z < Q) out.push(z);
    }
  }
  return out;
}

/** Little-endian bit unpacking of `count` values of `bits` bits each (FIPS 204 Algorithm 18). */
function unpack(bytes: Uint8Array, bits: number, count: number): number[] {
  const out: number[] = [];
  let acc = 0;
  let have = 0;
  let p = 0;
  while (out.length < count) {
    while (have < bits) {
      acc |= bytes[p++] << have;
      have += 8;
    }
    out.push(acc & ((1 << bits) - 1));
    acc >>>= bits;
    have -= bits;
  }
  return out;
}

function pack(values: number[], bits: number): Uint8Array {
  const out = new Uint8Array((values.length * bits) / 8);
  let acc = 0;
  let have = 0;
  let p = 0;
  for (const v of values) {
    acc |= v << have;
    have += bits;
    while (have >= 8) {
      out[p++] = acc & 0xff;
      acc >>>= 8;
      have -= 8;
    }
  }
  return out;
}

/** The parts of an expanded private key (FIPS 204 Algorithm 25, skDecode). */
export interface ExpandedParts {
  rho: Uint8Array;
  key: Uint8Array;
  tr: Uint8Array;
  s1: number[][];
  s2: number[][];
  t0: number[][];
}

export function skDecode(set: MlDsaSet, sk: Uint8Array): ExpandedParts {
  if (sk.length !== set.skBytes) throw new Error(`${set.name}: an expanded key is ${set.skBytes} bytes, this one ${sk.length}`);
  const etaBits = set.eta === 2 ? 3 : 4;
  const polyBytes = (32 * etaBits);
  let o = 128;
  const take = (n: number) => sk.subarray(o, (o += n));
  const small = (count: number) => Array.from({ length: count }, () => {
    const z = unpack(take(polyBytes), etaBits, N);
    if (z.some((x) => x > 2 * set.eta)) throw new Error(`${set.name}: a coefficient of s1 or s2 is outside [-${set.eta}, ${set.eta}]`);
    return z.map((x) => set.eta - x);
  });
  const s1 = small(set.l);
  const s2 = small(set.k);
  const t0 = Array.from({ length: set.k }, () => unpack(take(32 * D), D, N).map((x) => (1 << (D - 1)) - x));
  return { rho: sk.subarray(0, 32), key: sk.subarray(32, 64), tr: sk.subarray(64, 128), s1, s2, t0 };
}

/** t = A*s1 + s2 from the key's own rho, s1 and s2, split by Power2Round into (t1, t0). */
export function recomputeT(set: MlDsaSet, parts: ExpandedParts): { t1: number[][]; t0: number[][]; publicKey: Uint8Array } {
  const s1Hat = parts.s1.map(ntt);
  const t1: number[][] = [];
  const t0: number[][] = [];
  for (let r = 0; r < set.k; r++) {
    const acc = new Array<number>(N).fill(0);
    for (let s = 0; s < set.l; s++) {
      const a = rejNttPoly(parts.rho, s, r);
      for (let j = 0; j < N; j++) acc[j] = mod(acc[j] + mulMod(a[j], s1Hat[s][j]));
    }
    const t = nttInverse(acc).map((x, j) => mod(x + parts.s2[r][j]));
    const lo: number[] = [];
    const hi: number[] = [];
    for (const x of t) { // FIPS 204 Algorithm 35
      let r0 = x % (1 << D);
      if (r0 > 1 << (D - 1)) r0 -= 1 << D;
      lo.push(r0);
      hi.push((x - r0) >> D);
    }
    t0.push(lo);
    t1.push(hi);
  }
  const body = t1.map((p) => pack(p, 10));
  const publicKey = new Uint8Array(32 + body.length * 320);
  publicKey.set(parts.rho);
  body.forEach((b, i) => publicKey.set(b, 32 + i * 320));
  return { t1, t0, publicKey };
}

// --- RFC 9881 private keys ---------------------------------------------------------------

export type KeyForm = "seed" | "expanded" | "both";

export interface MlDsaPrivateKey {
  set: MlDsaSet;
  form: KeyForm;
  seed?: Uint8Array;
  expanded?: Uint8Array;
  /** OneAsymmetricKey version 1 may carry the public key too (RFC 5958). */
  publicKey?: Uint8Array;
}

/** A PKCS #8 / OneAsymmetricKey (RFC 5958) holding one of the ML-DSA-PrivateKey forms of RFC 9881 section 6. */
export function readPrivateKeyInfo(der: Uint8Array): MlDsaPrivateKey {
  const top = expect(decode(der), TAG.SEQUENCE, "OneAsymmetricKey");
  const [version, algId, privateKey, ...rest] = top.children;
  const v = readInteger(version);
  if (v !== 0n && v !== 1n) throw new Error(`OneAsymmetricKey version ${v}`);
  const set = readMlDsaAlgorithm(algId);
  const inner = decode(expect(privateKey, TAG.OCTET_STRING, "privateKey").value);
  const out: MlDsaPrivateKey = { set, form: "seed" };
  if (inner.tag === 0x80) { // seed [0] IMPLICIT OCTET STRING
    if (inner.value.length !== 32) throw new Error(`${set.name}: a seed is 32 bytes, this one ${inner.value.length}`);
    out.seed = inner.value;
  } else if (inner.tag === TAG.OCTET_STRING) {
    out.form = "expanded";
    out.expanded = inner.value;
  } else if (inner.tag === TAG.SEQUENCE && inner.children.length === 2) {
    out.form = "both";
    out.seed = expect(inner.children[0], TAG.OCTET_STRING, "both.seed").value;
    out.expanded = expect(inner.children[1], TAG.OCTET_STRING, "both.expandedKey").value;
    if (out.seed.length !== 32) throw new Error(`${set.name}: a seed is 32 bytes, this one ${out.seed.length}`);
  } else {
    throw new DerError("privateKey is none of the ML-DSA-PrivateKey forms", -1);
  }
  if (out.expanded && out.expanded.length !== set.skBytes) {
    throw new Error(`${set.name}: an expanded key is ${set.skBytes} bytes, this one ${out.expanded.length}`);
  }
  for (const r of rest) if (r.tag === 0x81) out.publicKey = r.value.subarray(1); // [1] IMPLICIT BIT STRING
  return out;
}

/** What one consistency check found. `ok: false` carries the reason. */
export interface KeyCheck {
  name: "seed regenerates the expanded key" | "tr is H(pk)" | "t0 is the low bits of A*s1 + s2" | "public key matches";
  ok: boolean;
  detail: string;
}

/**
 * Every check that applies to the key's form, and the public key it implies.
 * The key is usable only if every check is ok.
 */
export function checkPrivateKey(key: MlDsaPrivateKey, expectedPublicKey?: Uint8Array): { checks: KeyCheck[]; publicKey: Uint8Array } {
  const checks: KeyCheck[] = [];
  let expanded = key.expanded;
  let fromSeed: Uint8Array | undefined;
  if (key.seed) {
    const regenerated = key.set.impl.keygen(key.seed);
    fromSeed = regenerated.publicKey;
    if (expanded) {
      const ok = equalBytes(regenerated.secretKey, expanded);
      checks.push({ name: "seed regenerates the expanded key", ok,
        detail: ok ? "KeyGen_internal(seed) gives the expandedKey byte for byte"
          : "KeyGen_internal(seed) gives a different expanded key: RFC 9881 section 8.2 says to reject the key as malformed" });
    } else {
      expanded = regenerated.secretKey;
    }
  }
  if (!expanded) throw new Error(`${key.set.name}: the key has neither a seed nor an expanded key`);
  const parts = skDecode(key.set, expanded);
  const derived = recomputeT(key.set, parts);
  const publicKey = fromSeed ?? derived.publicKey;
  const trOk = equalBytes(shake256(derived.publicKey, { dkLen: 64 }), parts.tr);
  checks.push({ name: "tr is H(pk)", ok: trOk,
    detail: trOk ? "tr equals SHAKE256 of the public key that s1 and s2 imply"
      : "tr is not SHAKE256 of the public key that s1 and s2 imply" });
  const bad = parts.t0.reduce((n, p, i) => n + p.filter((x, j) => x !== derived.t0[i][j]).length, 0);
  checks.push({ name: "t0 is the low bits of A*s1 + s2", ok: bad === 0,
    detail: bad === 0 ? "every coefficient of t0 matches Power2Round(A*s1 + s2)"
      : `${bad} of ${key.set.k * N} coefficients of t0 differ from Power2Round(A*s1 + s2)` });
  const compareTo = expectedPublicKey ?? key.publicKey;
  if (compareTo) {
    const ok = equalBytes(compareTo, publicKey);
    checks.push({ name: "public key matches", ok,
      detail: ok ? "the public key given with the key is the one it implies" : "the public key given with the key is not the one it implies" });
  }
  return { checks, publicKey };
}
