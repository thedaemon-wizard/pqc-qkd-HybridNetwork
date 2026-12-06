/**
 * Composite ML-DSA (RFC 10073): ML-DSA and a traditional signature over one
 * message representative, both required.
 *
 *   M' = Prefix || Label || len(ctx) || ctx || PH(M)              (section 3.2)
 *   signature = ML-DSA.Sign(M', ctx = Label) || Trad.Sign(M')
 *
 * Keys and signatures are the two components concatenated, ML-DSA first at its
 * fixed length (section 4). The traditional encodings are RSAPublicKey and
 * RSAPrivateKey (RFC 8017), an uncompressed point and ECPrivateKey (RFC 5915) for
 * ECDSA with an Ecdsa-Sig-Value signature (RFC 3279), and raw RFC 8032 values for
 * EdDSA.
 *
 * Verification is synchronous. ECDSA and EdDSA come from @noble/curves; RSA is
 * verified here with BigInt arithmetic (RSAVP1 with EMSA-PSS or EMSA-PKCS1-v1_5,
 * RFC 8017), because the browser's WebCrypto only answers asynchronously and only
 * takes keys as SPKI or PKCS #8. Signing and key generation for RSA do go through
 * WebCrypto, so `signComposite` and `generateComposite` are asynchronous. The
 * RFC's Appendix E holds all of it to its vectors (composite.test.ts).
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { ed448 } from "@noble/curves/ed448.js";
import { brainpoolP256r1, brainpoolP384r1 } from "@noble/curves/misc.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  bitString, concat, decode, equalBytes, expect, integer, octetString, oid, readBitStringBytes, readInteger, readOid, seq,
  tlv, TAG,
} from "./der";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { TRAD_OID } from "./oids";

/** id-pkix alg: { iso(1) identified-organization(3) dod(6) internet(1) security(5) mechanisms(5) pkix(7) alg(6) }. */
export const ID_PKIX_ALG = "1.3.6.1.5.5.7.6";
/** The ASCII string "CompositeAlgorithmSignatures2025" (section 2.2). */
export const PREFIX = new TextEncoder().encode("CompositeAlgorithmSignatures2025");

export type EcCurve = "P-256" | "P-384" | "P-521" | "brainpoolP256r1" | "brainpoolP384r1";
export type Trad =
  | { kind: "rsa-pss"; bits: 2048 | 3072 | 4096; hash: "SHA-256" | "SHA-384"; saltLength: 32 | 48 }
  | { kind: "rsa-pkcs1"; bits: 2048 | 3072 | 4096; hash: "SHA-256" | "SHA-384" }
  | { kind: "ecdsa"; curve: EcCurve }
  | { kind: "ed25519" }
  | { kind: "ed448" };

/**
 * A traditional signature algorithm as a verifier needs it: what `Trad` says less the
 * RSA modulus size, which the key carries. Every `Trad` is one.
 */
export type RsaSignature =
  | { kind: "rsa-pss"; hash: "SHA-256" | "SHA-384"; saltLength: number }
  | { kind: "rsa-pkcs1"; hash: "SHA-256" | "SHA-384" };
export type TradSignature = RsaSignature | { kind: "ecdsa"; curve: EcCurve } | { kind: "ed25519" } | { kind: "ed448" };

export interface CompositeAlg {
  name: string;
  oid: string;
  mldsa: MlDsaSet;
  label: string;
  ph: "SHA256" | "SHA512" | "SHAKE256/64";
  trad: Trad;
}

const SET = (n: 44 | 65 | 87) => Object.values(ML_DSA).find((s) => s.name === `ML-DSA-${n}`)!;
const PSS2 = { hash: "SHA-256", saltLength: 32 } as const; // Table 2: 2048 and 3072 bits
const PSS4 = { hash: "SHA-384", saltLength: 48 } as const; // Table 3: 4096 bits
const row = (arc: number, name: string, ml: 44 | 65 | 87, label: string, ph: CompositeAlg["ph"], trad: Trad): CompositeAlg =>
  ({ name, oid: `${ID_PKIX_ALG}.${arc}`, mldsa: SET(ml), label: `COMPSIG-${label}`, ph, trad });

/** The 18 algorithms of RFC 10073 section 6, in its order. */
export const COMPOSITES: readonly CompositeAlg[] = [
  row(37, "id-MLDSA44-RSA2048-PSS-SHA256", 44, "MLDSA44-RSA2048-PSS-SHA256", "SHA256", { kind: "rsa-pss", bits: 2048, ...PSS2 }),
  row(38, "id-MLDSA44-RSA2048-PKCS15-SHA256", 44, "MLDSA44-RSA2048-PKCS15-SHA256", "SHA256", { kind: "rsa-pkcs1", bits: 2048, hash: "SHA-256" }),
  row(39, "id-MLDSA44-Ed25519-SHA512", 44, "MLDSA44-Ed25519-SHA512", "SHA512", { kind: "ed25519" }),
  row(40, "id-MLDSA44-ECDSA-P256-SHA256", 44, "MLDSA44-ECDSA-P256-SHA256", "SHA256", { kind: "ecdsa", curve: "P-256" }),
  row(41, "id-MLDSA65-RSA3072-PSS-SHA512", 65, "MLDSA65-RSA3072-PSS-SHA512", "SHA512", { kind: "rsa-pss", bits: 3072, ...PSS2 }),
  row(42, "id-MLDSA65-RSA3072-PKCS15-SHA512", 65, "MLDSA65-RSA3072-PKCS15-SHA512", "SHA512", { kind: "rsa-pkcs1", bits: 3072, hash: "SHA-256" }),
  row(43, "id-MLDSA65-RSA4096-PSS-SHA512", 65, "MLDSA65-RSA4096-PSS-SHA512", "SHA512", { kind: "rsa-pss", bits: 4096, ...PSS4 }),
  row(44, "id-MLDSA65-RSA4096-PKCS15-SHA512", 65, "MLDSA65-RSA4096-PKCS15-SHA512", "SHA512", { kind: "rsa-pkcs1", bits: 4096, hash: "SHA-384" }),
  row(45, "id-MLDSA65-ECDSA-P256-SHA512", 65, "MLDSA65-ECDSA-P256-SHA512", "SHA512", { kind: "ecdsa", curve: "P-256" }),
  row(46, "id-MLDSA65-ECDSA-P384-SHA512", 65, "MLDSA65-ECDSA-P384-SHA512", "SHA512", { kind: "ecdsa", curve: "P-384" }),
  row(47, "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", 65, "MLDSA65-ECDSA-BP256-SHA512", "SHA512", { kind: "ecdsa", curve: "brainpoolP256r1" }),
  row(48, "id-MLDSA65-Ed25519-SHA512", 65, "MLDSA65-Ed25519-SHA512", "SHA512", { kind: "ed25519" }),
  row(49, "id-MLDSA87-ECDSA-P384-SHA512", 87, "MLDSA87-ECDSA-P384-SHA512", "SHA512", { kind: "ecdsa", curve: "P-384" }),
  row(50, "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", 87, "MLDSA87-ECDSA-BP384-SHA512", "SHA512", { kind: "ecdsa", curve: "brainpoolP384r1" }),
  row(51, "id-MLDSA87-Ed448-SHAKE256", 87, "MLDSA87-Ed448-SHAKE256", "SHAKE256/64", { kind: "ed448" }),
  row(52, "id-MLDSA87-RSA3072-PSS-SHA512", 87, "MLDSA87-RSA3072-PSS-SHA512", "SHA512", { kind: "rsa-pss", bits: 3072, ...PSS2 }),
  row(53, "id-MLDSA87-RSA4096-PSS-SHA512", 87, "MLDSA87-RSA4096-PSS-SHA512", "SHA512", { kind: "rsa-pss", bits: 4096, ...PSS4 }),
  row(54, "id-MLDSA87-ECDSA-P521-SHA512", 87, "MLDSA87-ECDSA-P521-SHA512", "SHA512", { kind: "ecdsa", curve: "P-521" }),
];

export const COMPOSITE_BY_OID: Record<string, CompositeAlg> = Object.fromEntries(COMPOSITES.map((c) => [c.oid, c]));
export const COMPOSITE_BY_NAME: Record<string, CompositeAlg> = Object.fromEntries(COMPOSITES.map((c) => [c.name, c]));

const utf8 = (s: string) => new TextEncoder().encode(s);

function preHash(alg: CompositeAlg, m: Uint8Array): Uint8Array {
  return alg.ph === "SHA256" ? sha256(m) : alg.ph === "SHA512" ? sha512(m) : shake256(m, { dkLen: 64 });
}

/** M' = Prefix || Label || len(ctx) || ctx || PH(M), RFC 10073 section 3.2 step 2. */
export function messageRepresentative(alg: CompositeAlg, m: Uint8Array, ctx: Uint8Array = new Uint8Array()): Uint8Array {
  if (ctx.length > 255) throw new Error("a context string is at most 255 bytes");
  return concat(PREFIX, utf8(alg.label), Uint8Array.of(ctx.length), ctx, preHash(alg, m));
}

/** The ML-DSA part and the traditional part of a composite key or signature (section 4). */
export function split(bytes: Uint8Array, mldsaLength: number): [Uint8Array, Uint8Array] | null {
  return bytes.length > mldsaLength ? [bytes.subarray(0, mldsaLength), bytes.subarray(mldsaLength)] : null;
}

// --- RSA, verified here (RFC 8017) ---------------------------------------------------------

type Hash = ((m: Uint8Array) => Uint8Array) & { outputLen: number };
const HASHES: Record<"SHA-256" | "SHA-384", Hash> = { "SHA-256": sha256, "SHA-384": sha384 };
/** A copy WebCrypto takes as a BufferSource (its buffer is a plain ArrayBuffer). */
const own = (b: Uint8Array) => new Uint8Array(b);
/** The DigestInfo prefixes of RFC 8017 section 9.2, note 1. */
const DIGEST_INFO = {
  "SHA-256": Uint8Array.from([0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]),
  "SHA-384": Uint8Array.from([0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30]),
} as const;

function os2ip(b: Uint8Array): bigint {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}

function i2osp(x: bigint, length: number): Uint8Array | null {
  const out = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--, x >>= 8n) out[i] = Number(x & 0xffn);
  return x === 0n ? out : null;
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let r = 1n;
  let b = base % m;
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
  }
  return r;
}

export interface RsaPublic { n: bigint; e: bigint; bits: number }

/** RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } (RFC 8017 A.1.1). */
export function readRsaPublicKey(der: Uint8Array): RsaPublic {
  const [n, e] = expect(decode(der), TAG.SEQUENCE, "RSAPublicKey").children.map(readInteger);
  if (n <= 0n || e <= 1n) throw new Error("not an RSA public key");
  return { n, e, bits: n.toString(2).length };
}

function mgf1(seed: Uint8Array, length: number, hash: Hash): Uint8Array {
  const out = new Uint8Array(length);
  for (let c = 0, o = 0; o < length; c++) {
    const block = hash(concat(seed, Uint8Array.of(c >>> 24, (c >>> 16) & 0xff, (c >>> 8) & 0xff, c & 0xff)));
    out.set(block.subarray(0, Math.min(block.length, length - o)), o);
    o += block.length;
  }
  return out;
}

/** RSASSA-PSS-VERIFY or RSASSA-PKCS1-V1_5-VERIFY (RFC 8017 sections 8.1.2 and 8.2.2). */
export function rsaVerify(trad: RsaSignature, pub: RsaPublic, m: Uint8Array, s: Uint8Array): boolean {
  const k = Math.ceil(pub.bits / 8);
  if (s.length !== k) return false;
  const sig = os2ip(s);
  if (sig >= pub.n) return false;
  const value = modPow(sig, pub.e, pub.n);
  const hash = HASHES[trad.hash];
  if (trad.kind === "rsa-pkcs1") {
    const em = i2osp(value, k);
    const t = concat(DIGEST_INFO[trad.hash], hash(m));
    if (!em || k < t.length + 11) return false;
    const want = new Uint8Array(k).fill(0xff);
    want[0] = 0x00;
    want[1] = 0x01;
    want[k - t.length - 1] = 0x00;
    want.set(t, k - t.length);
    return equalBytes(em, want);
  }
  const emBits = pub.bits - 1;
  const emLen = Math.ceil(emBits / 8);
  const em = i2osp(value, emLen);
  const hLen = hash.outputLen;
  const sLen = trad.saltLength;
  if (!em || emLen < hLen + sLen + 2 || em[emLen - 1] !== 0xbc) return false;
  const maskedDb = em.subarray(0, emLen - hLen - 1);
  const h = em.subarray(emLen - hLen - 1, emLen - 1);
  const topBits = 8 * emLen - emBits;
  if (topBits > 0 && maskedDb[0] >> (8 - topBits) !== 0) return false;
  const db = mgf1(h, emLen - hLen - 1, hash).map((v, i) => v ^ maskedDb[i]);
  db[0] &= 0xff >> topBits;
  const pad = emLen - hLen - sLen - 2;
  for (let i = 0; i < pad; i++) if (db[i] !== 0) return false;
  if (db[pad] !== 0x01) return false;
  const salt = db.subarray(db.length - sLen);
  return equalBytes(h, hash(concat(new Uint8Array(8), hash(m), salt)));
}

// --- Traditional components ----------------------------------------------------------------

const CURVES = { "P-256": p256, "P-384": p384, "P-521": p521, brainpoolP256r1, brainpoolP384r1 } as const;

/**
 * Trad.Verify(tradPK, M', tradSig) with the encodings of RFC 10073 section 4. Ed25519 is verified as RFC 8032
 * section 5.1.7 reads, its decoding that of section 5.1.3 (`zip215: false`): noble's default follows ZIP 215, which
 * accepts encodings section 5.1.3 refuses, such as an R with y = 1 and the sign bit of x set (Wycheproof's
 * ed25519_test.json, tcId 151; src/lib/pki/wycheproof.test.ts).
 */
export function verifyTraditional(trad: TradSignature, publicKey: Uint8Array, m: Uint8Array, sig: Uint8Array): boolean {
  try {
    switch (trad.kind) {
      case "ed25519": return ed25519.verify(sig, m, publicKey, { zip215: false });
      case "ed448": return ed448.verify(sig, m, publicKey);
      case "ecdsa": return CURVES[trad.curve].verify(sig, m, publicKey, { prehash: true, lowS: false, format: "der" });
      default: return rsaVerify(trad, readRsaPublicKey(publicKey), m, sig);
    }
  } catch {
    return false;
  }
}

/** The bound of the small-scalar check: k·G for k from 1 to 255 (cabforum/servercert#683, a draft). */
export const SMALL_SCALAR_BOUND = 256;

const smallPoints = new Map<EcCurve, Map<string, number>>();
const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/**
 * The private scalar k of an ECDSA public key (an uncompressed point) when the key is k·G for some k below 256, or
 * null. The CA/B Forum's draft cabforum/servercert#683 (an open pull request, not adopted) would have a CA check every
 * ECDSA key for this from 2027-03-15, after eight subordinate CA keys whose private scalars each fit in a byte were
 * compromised. The 255 points of each curve are made once, by adding G.
 */
export function smallEcdsaScalar(curve: EcCurve, key: Uint8Array): number | null {
  let table = smallPoints.get(curve);
  if (!table) {
    table = new Map();
    const { Point } = CURVES[curve];
    let p = Point.BASE;
    for (let k = 1; k < SMALL_SCALAR_BOUND; k++) {
      table.set(hexOf(p.toBytes(false)), k);
      p = p.add(Point.BASE);
    }
    smallPoints.set(curve, table);
  }
  return table.get(hexOf(key)) ?? null;
}

/** The bytes of a coordinate on each curve: an uncompressed point is 0x04 and two of them (X9.62). */
const FIELD_BYTES: Record<EcCurve, number> = { "P-256": 32, "P-384": 48, "P-521": 66, brainpoolP256r1: 32, brainpoolP384r1: 48 };

export interface TraditionalKeyChecks {
  /** The encoding section 4 requires of the component. */
  encoding: { ok: boolean; detail: string };
  /** Whether the bytes are a key of the component's algorithm, as section 6 names it. */
  key: { ok: boolean; detail: string };
}

/**
 * A composite key's traditional part, checked against RFC 10073 section 4's encodings: RSAPublicKey (RFC 8017
 * A.1.1) in DER, an uncompressed X9.62 point with its leading 0x04, or a key of RFC 8032 section 3's length. Then
 * whether it is a key of the algorithm the composite names: for RSA a modulus of the size section 6 gives it and an
 * exponent RFC 8017 section 3.1 allows; for ECDSA a point on the named curve; for EdDSA a point that decodes.
 * Section 4 leaves well-formedness to the primitives, and section 6's RSA size is a parameter of each algorithm
 * rather than a sentence with MUST; the lab checks both, and says which rule it applies.
 */
export function checkTraditionalKey(trad: Trad, key: Uint8Array): TraditionalKeyChecks {
  const fail = (encoding: string): TraditionalKeyChecks =>
    ({ encoding: { ok: false, detail: encoding }, key: { ok: false, detail: "not checked: the encoding is not section 4's" } });
  if (trad.kind === "ecdsa") {
    const want = 1 + 2 * FIELD_BYTES[trad.curve];
    if (key.length !== want || key[0] !== 0x04) {
      const form = key[0] === 0x02 || key[0] === 0x03 ? "a compressed point" : key[0] === 0x04 ? "an uncompressed point" : `a first byte 0x${(key[0] ?? 0).toString(16)}`;
      return fail(`${key.length} bytes, ${form}; section 4 asks for an uncompressed ${trad.curve} point, 0x04 and ${want - 1} bytes (${want} in all)`);
    }
    const encoding = { ok: true, detail: `an uncompressed ${trad.curve} point, 0x04 and ${want - 1} bytes` };
    try {
      CURVES[trad.curve].Point.fromBytes(key);
      return { encoding, key: { ok: true, detail: `a point on ${trad.curve}` } };
    } catch {
      return { encoding, key: { ok: false, detail: `not a point on ${trad.curve} (section 4 leaves this to the primitive; the lab checks it)` } };
    }
  }
  if (trad.kind === "ed25519" || trad.kind === "ed448") {
    const want = trad.kind === "ed25519" ? 32 : 57;
    const name = trad.kind === "ed25519" ? "Ed25519" : "Ed448";
    if (key.length !== want) return fail(`${key.length} bytes; an ${name} public key is ${want} (RFC 8032 section 3)`);
    const encoding = { ok: true, detail: `a ${want}-byte ${name} public key (RFC 8032 section 3)` };
    try {
      (trad.kind === "ed25519" ? ed25519 : ed448).Point.fromBytes(key);
      return { encoding, key: { ok: true, detail: `decodes to a point of ${name}` } };
    } catch {
      return { encoding, key: { ok: false, detail: `does not decode to a point of ${name} (RFC 8032 section 5.${trad.kind === "ed25519" ? "1" : "2"}.3)` } };
    }
  }
  let rsa: RsaPublic;
  try {
    rsa = readRsaPublicKey(key);
    if (!equalBytes(seq(integer(rsa.n), integer(rsa.e)), key)) throw new Error("not in DER");
  } catch (e) {
    return fail(`not an RSAPublicKey in DER (RFC 8017 A.1.1; section 4): ${(e as Error).message}`);
  }
  const encoding = { ok: true, detail: `an RSAPublicKey in DER, a ${rsa.bits}-bit modulus` };
  const exponentOk = rsa.e >= 3n && rsa.e < rsa.n && (rsa.e & 1n) === 1n;
  const sizeOk = rsa.bits === trad.bits;
  return {
    encoding,
    key: {
      ok: sizeOk && exponentOk,
      detail: `${rsa.bits}-bit modulus${sizeOk ? "" : `; section 6 gives this algorithm an RSA size of ${trad.bits}`}, exponent ${rsa.e}`
        + (exponentOk ? "" : "; RFC 8017 section 3.1 wants an odd exponent from 3 to n - 1"),
    },
  };
}

export interface CompositeVerdict {
  /** Whether the key and the signature split into their two parts at all. */
  splits: boolean;
  mldsa: boolean;
  traditional: boolean;
  ok: boolean;
}

/** Composite-ML-DSA.Verify (section 3.3): true only if both components verify over M'. */
export function verifyComposite(alg: CompositeAlg, pk: Uint8Array, m: Uint8Array, sig: Uint8Array,
  ctx: Uint8Array = new Uint8Array()): CompositeVerdict {
  const keys = split(pk, alg.mldsa.pkBytes);
  const sigs = split(sig, alg.mldsa.sigBytes);
  if (!keys || !sigs) return { splits: false, mldsa: false, traditional: false, ok: false };
  const mPrime = messageRepresentative(alg, m, ctx);
  const mldsa = verifyMlDsa(alg.mldsa, keys[0], mPrime, sigs[0], utf8(alg.label));
  const traditional = verifyTraditional(alg.trad, keys[1], mPrime, sigs[1]);
  return { splits: true, mldsa, traditional, ok: mldsa && traditional };
}

// --- Private keys, signing and key generation ----------------------------------------------

export interface CompositePrivate {
  alg: CompositeAlg;
  mldsaSeed: Uint8Array;
  mldsaSecret: Uint8Array;
  /** The raw scalar for ECDSA and EdDSA; a WebCrypto key for RSA. */
  trad: { raw: Uint8Array } | { rsa: CryptoKey };
}

const RSA_ENCRYPTION = TRAD_OID.rsaEncryption;

function webcryptoAlgorithm(trad: Extract<Trad, { kind: "rsa-pss" | "rsa-pkcs1" }>) {
  return trad.kind === "rsa-pss" ? { name: "RSA-PSS", hash: trad.hash } : { name: "RSASSA-PKCS1-v1_5", hash: trad.hash };
}

/** The composite private key of section 4.2: the ML-DSA seed, then the traditional key. */
export async function readCompositePrivateKey(alg: CompositeAlg, sk: Uint8Array): Promise<CompositePrivate> {
  const mldsaSeed = sk.subarray(0, 32);
  const tradSk = sk.subarray(32);
  const { secretKey: mldsaSecret } = alg.mldsa.impl.keygen(mldsaSeed);
  if (alg.trad.kind === "ed25519" || alg.trad.kind === "ed448") return { alg, mldsaSeed, mldsaSecret, trad: { raw: tradSk } };
  if (alg.trad.kind === "ecdsa") {
    // ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING, [0] parameters, [1] publicKey } (RFC 5915).
    const parts = expect(decode(tradSk), TAG.SEQUENCE, "ECPrivateKey").children;
    return { alg, mldsaSeed, mldsaSecret, trad: { raw: expect(parts[1], TAG.OCTET_STRING, "ECPrivateKey.privateKey").value } };
  }
  // PrivateKeyInfo around the RSAPrivateKey, the only form WebCrypto imports.
  const pkcs8 = seq(integer(0), seq(oid(RSA_ENCRYPTION), tlv(TAG.NULL, new Uint8Array())), octetString(tradSk));
  const rsa = await crypto.subtle.importKey("pkcs8", own(pkcs8), webcryptoAlgorithm(alg.trad), false, ["sign"]);
  return { alg, mldsaSeed, mldsaSecret, trad: { rsa } };
}

async function signTraditional(priv: CompositePrivate, m: Uint8Array): Promise<Uint8Array> {
  const trad = priv.alg.trad;
  if ("rsa" in priv.trad) {
    if (trad.kind !== "rsa-pss" && trad.kind !== "rsa-pkcs1") throw new Error("an RSA key for a non-RSA algorithm");
    const params = trad.kind === "rsa-pss" ? { name: "RSA-PSS", saltLength: trad.saltLength } : { name: "RSASSA-PKCS1-v1_5" };
    return new Uint8Array(await crypto.subtle.sign(params, priv.trad.rsa, own(m)));
  }
  const raw = priv.trad.raw;
  switch (trad.kind) {
    case "ed25519": return ed25519.sign(m, raw);
    case "ed448": return ed448.sign(m, raw);
    case "ecdsa": return CURVES[trad.curve].sign(m, raw, { prehash: true, format: "der" });
    default: throw new Error("an RSA algorithm without an RSA key");
  }
}

/** Composite-ML-DSA.Sign (section 3.2). */
export async function signComposite(priv: CompositePrivate, m: Uint8Array, ctx: Uint8Array = new Uint8Array()): Promise<Uint8Array> {
  const mPrime = messageRepresentative(priv.alg, m, ctx);
  const mldsaSig = priv.alg.mldsa.impl.sign(mPrime, priv.mldsaSecret, { context: utf8(priv.alg.label) });
  return concat(mldsaSig, await signTraditional(priv, mPrime));
}

/** A fresh composite key pair: the ML-DSA half from a 32-byte seed, the traditional half from its own generator. */
export async function generateComposite(alg: CompositeAlg, random: (n: number) => Uint8Array):
  Promise<{ publicKey: Uint8Array; priv: CompositePrivate }> {
  const mldsaSeed = random(32);
  const { publicKey: mldsaPk, secretKey: mldsaSecret } = alg.mldsa.impl.keygen(mldsaSeed);
  const trad = alg.trad;
  let tradPk: Uint8Array;
  let tradPriv: CompositePrivate["trad"];
  if (trad.kind === "ed25519" || trad.kind === "ed448") {
    const curve = trad.kind === "ed25519" ? ed25519 : ed448;
    const sk = random(trad.kind === "ed25519" ? 32 : 57);
    tradPk = curve.getPublicKey(sk);
    tradPriv = { raw: sk };
  } else if (trad.kind === "ecdsa") {
    const curve = CURVES[trad.curve];
    const sk = curve.utils.randomSecretKey(random(curve.lengths.seed ?? 48));
    tradPk = curve.getPublicKey(sk, false);
    tradPriv = { raw: sk };
  } else {
    const pair = await crypto.subtle.generateKey({ ...webcryptoAlgorithm(trad), modulusLength: trad.bits,
      publicExponent: Uint8Array.of(1, 0, 1) }, true, ["sign", "verify"]) as CryptoKeyPair;
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
    tradPk = rsaPublicKeyOf(spki);
    tradPriv = { rsa: pair.privateKey };
  }
  return { publicKey: concat(mldsaPk, tradPk), priv: { alg, mldsaSeed, mldsaSecret, trad: tradPriv } };
}

/** The RSAPublicKey inside the SubjectPublicKeyInfo WebCrypto exports. */
function rsaPublicKeyOf(spki: Uint8Array): Uint8Array {
  const parts = expect(decode(spki), TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
  if (readOid(parts[0].children[0]) !== RSA_ENCRYPTION) throw new Error("WebCrypto returned a non-RSA key");
  return readBitStringBytes(parts[1]);
}

/** A SubjectPublicKeyInfo for a composite key: the OID without parameters, and the raw key bytes (section 5.1). */
export function compositeSpki(alg: CompositeAlg, publicKey: Uint8Array): Uint8Array {
  return seq(seq(oid(alg.oid)), bitString(publicKey));
}
