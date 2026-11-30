/**
 * ML-KEM keys as RFC 9935 encodes them, and the checks that refuse a bad one.
 *
 * The public key (RFC 9935 sections 3 and 4) is the encapsulation key ek of FIPS 203,
 * carried raw in the SubjectPublicKeyInfo's BIT STRING, with the AlgorithmIdentifier's
 * parameters absent. FIPS 203 section 7.2 checks it before use: its length (the type
 * check) and that every 12-bit coefficient of its first 384k bytes is below q (the
 * modulus check).
 *
 * The private key (RFC 9935 section 6) travels as the 64-byte seed d || z, the
 * expanded decapsulation key dk = dk_PKE || ek || H(ek) || z of FIPS 203, or both.
 * Section 8 asks for the seed consistency check when a key carries both, and for the
 * hash check of FIPS 203 section 7.3 whenever it carries the expanded key. Appendix
 * C.4.1 gives four ML-KEM-512 keys that are deliberately wrong and says what finds each:
 *
 *   1. both forms, which disagree       -> the seed consistency check;
 *   2. expanded only, s_0 changed       -> a pairwise consistency check (encapsulate
 *                                          to the ek inside the key, decapsulate with it);
 *   3. expanded only, H(ek) changed     -> the hash check, and the pairwise check;
 *   4. both forms, differing only in z  -> the seed consistency check alone.
 *
 * The arithmetic is `@noble/post-quantum`'s (keygen from a seed, encapsulate,
 * decapsulate); what is written here is the encoding, the splitting of dk and the
 * named checks, so a page can show which one a key fails.
 */
import { ml_kem1024, ml_kem512, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import {
  bitString, concat, decode, DerError, equalBytes, expect, integer, octetString, oid, readBitStringBytes, readInteger,
  readOid, seq, TAG, tlv, type DerNode,
} from "./der";
import { NIST_KEMS } from "./oids";

export type MlKemSetName = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";

/** One ML-KEM parameter set: its RFC 9935 identifier and its FIPS 203 sizes (Tables 2 and 3). */
export interface MlKemSet {
  name: MlKemSetName;
  oid: string;
  impl: typeof ml_kem512;
  k: number;
  /** Bytes of the encapsulation key, the decapsulation key and the ciphertext. */
  ekBytes: number;
  dkBytes: number;
  ctBytes: number;
}

const set = (name: MlKemSetName, arc: number, impl: typeof ml_kem512, k: number, ctBytes: number): MlKemSet =>
  ({ name, oid: `${NIST_KEMS}.${arc}`, impl, k, ekBytes: 384 * k + 32, dkBytes: 768 * k + 96, ctBytes });

export const ML_KEM_SETS: readonly MlKemSet[] = [
  set("ML-KEM-512", 1, ml_kem512, 2, 768),
  set("ML-KEM-768", 2, ml_kem768, 3, 1088),
  set("ML-KEM-1024", 3, ml_kem1024, 4, 1568),
];
export const ML_KEM: Record<string, MlKemSet> = Object.fromEntries(ML_KEM_SETS.map((s) => [s.oid, s]));
export const ML_KEM_BY_NAME = Object.fromEntries(ML_KEM_SETS.map((s) => [s.name, s])) as Record<MlKemSetName, MlKemSet>;

export const SEED_BYTES = 64;
const Q = 3329;

export function mlKemSet(oid: string): MlKemSet {
  const s = ML_KEM[oid];
  if (!s) throw new Error(`${oid} is not one of the ML-KEM identifiers of RFC 9935 section 3`);
  return s;
}

/** RFC 9935 section 3: the parameters of an ML-KEM AlgorithmIdentifier MUST be absent. */
export function readMlKemAlgorithm(algId: DerNode): MlKemSet {
  const node = expect(algId, TAG.SEQUENCE, "AlgorithmIdentifier");
  const s = mlKemSet(readOid(node.children[0]));
  if (node.children.length !== 1) throw new Error(`${s.name}: the AlgorithmIdentifier has parameters; RFC 9935 says they MUST be absent`);
  return s;
}

/** The SubjectPublicKeyInfo of RFC 9935 section 4: the raw ek in the BIT STRING. */
export function mlKemSpki(s: MlKemSet, ek: Uint8Array): Uint8Array {
  return seq(seq(oid(s.oid)), bitString(ek));
}

export function readMlKemSpki(der: Uint8Array): { set: MlKemSet; publicKey: Uint8Array } {
  const top = expect(decode(der), TAG.SEQUENCE, "SubjectPublicKeyInfo");
  return { set: readMlKemAlgorithm(top.children[0]), publicKey: readBitStringBytes(top.children[1]) };
}

/** The four parts of an expanded key (FIPS 203 Algorithm 16, line 3). */
export function splitExpanded(s: MlKemSet, dk: Uint8Array): { dkPke: Uint8Array; ek: Uint8Array; h: Uint8Array; z: Uint8Array } {
  if (dk.length !== s.dkBytes) throw new Error(`${s.name}: an expanded key is ${s.dkBytes} bytes, this one ${dk.length}`);
  const p = 384 * s.k;
  return { dkPke: dk.subarray(0, p), ek: dk.subarray(p, 2 * p + 32), h: dk.subarray(2 * p + 32, 2 * p + 64), z: dk.subarray(2 * p + 64) };
}

/** What one check found. `ok: false` carries the reason. */
export interface KemKeyCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export const KEM_KEY_CHECK = {
  size: "public key is the size its set names",
  modulus: "modulus check: every coefficient of ek is below q",
  seed: "seed regenerates the expanded key",
  hash: "hash check: the key's H(ek) is SHA3-256 of its ek",
  pairwise: "pairwise consistency: decapsulation recovers the encapsulated secret",
  publicKey: "public key matches",
} as const;

/** The coefficients of ek's first 384k bytes that are not below q (ByteDecode12 of FIPS 203 Algorithm 6). */
function coefficientsNotBelowQ(s: MlKemSet, ek: Uint8Array): number {
  let bad = 0;
  for (let i = 0; i + 3 <= 384 * s.k; i += 3) {
    const a = ek[i] | ((ek[i + 1] & 0x0f) << 8);
    const b = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
    if (a >= Q) bad++;
    if (b >= Q) bad++;
  }
  return bad;
}

/** FIPS 203 section 7.2: the type check (length) and the modulus check of an encapsulation key. */
export function checkEncapsulationKey(s: MlKemSet, ek: Uint8Array): KemKeyCheck[] {
  const sizeOk = ek.length === s.ekBytes;
  const checks: KemKeyCheck[] = [{ name: KEM_KEY_CHECK.size, ok: sizeOk,
    detail: sizeOk ? `${s.name}: ${ek.length} bytes` : `${ek.length} bytes; ${s.name} public keys are ${s.ekBytes}` }];
  if (sizeOk) {
    const bad = coefficientsNotBelowQ(s, ek);
    checks.push({ name: KEM_KEY_CHECK.modulus, ok: bad === 0,
      detail: bad === 0 ? `all ${256 * s.k} coefficients are below ${Q}` : `${bad} of ${256 * s.k} coefficients are ${Q} or more` });
  }
  return checks;
}

// --- RFC 9935 private keys ---------------------------------------------------------------

export type KemKeyForm = "seed" | "expanded" | "both";

export interface MlKemPrivateKey {
  set: MlKemSet;
  form: KemKeyForm;
  seed?: Uint8Array;
  expanded?: Uint8Array;
  /** OneAsymmetricKey version 1 may carry the public key too (RFC 5958). */
  publicKey?: Uint8Array;
}

/**
 * A PKCS #8 / OneAsymmetricKey (RFC 5958) holding one of the ML-KEM-PrivateKey forms of
 * RFC 9935 section 6, told apart by their tags as the section says: [0] IMPLICIT (0x80)
 * for the seed, OCTET STRING for the expanded key, SEQUENCE for both.
 */
export function readMlKemPrivateKeyInfo(der: Uint8Array): MlKemPrivateKey {
  const top = expect(decode(der), TAG.SEQUENCE, "OneAsymmetricKey");
  const [version, algId, privateKey, ...rest] = top.children;
  const v = readInteger(version);
  if (v !== 0n && v !== 1n) throw new Error(`OneAsymmetricKey version ${v}`);
  const s = readMlKemAlgorithm(algId);
  const inner = decode(expect(privateKey, TAG.OCTET_STRING, "privateKey").value);
  const out: MlKemPrivateKey = { set: s, form: "seed" };
  if (inner.tag === 0x80) {
    out.seed = inner.value;
  } else if (inner.tag === TAG.OCTET_STRING) {
    out.form = "expanded";
    out.expanded = inner.value;
  } else if (inner.tag === TAG.SEQUENCE && inner.children.length === 2) {
    out.form = "both";
    out.seed = expect(inner.children[0], TAG.OCTET_STRING, "both.seed").value;
    out.expanded = expect(inner.children[1], TAG.OCTET_STRING, "both.expandedKey").value;
  } else {
    throw new DerError("privateKey is none of the ML-KEM-PrivateKey forms", -1);
  }
  if (out.seed && out.seed.length !== SEED_BYTES) throw new Error(`${s.name}: a seed is ${SEED_BYTES} bytes, this one ${out.seed.length}`);
  if (out.expanded && out.expanded.length !== s.dkBytes) {
    throw new Error(`${s.name}: an expanded key is ${s.dkBytes} bytes, this one ${out.expanded.length}`);
  }
  for (const r of rest) if (r.tag === 0x81) out.publicKey = r.value.subarray(1); // [1] IMPLICIT BIT STRING
  return out;
}

/** The OneAsymmetricKey (version 0) of a key in one of the three forms. */
export function mlKemPrivateKeyInfo(s: MlKemSet, form: KemKeyForm, seed?: Uint8Array, expanded?: Uint8Array): Uint8Array {
  const need = (b: Uint8Array | undefined, what: string) => {
    if (!b) throw new Error(`the ${form} form needs the ${what}`);
    return b;
  };
  const inner = form === "seed" ? tlv(0x80, need(seed, "seed"))
    : form === "expanded" ? octetString(need(expanded, "expanded key"))
      : seq(octetString(need(seed, "seed")), octetString(need(expanded, "expanded key")));
  return seq(integer(0), seq(oid(s.oid)), octetString(inner));
}

/** The 32-byte message the pairwise check encapsulates when none is given: fixed by the key, so the check repeats. */
function pairwiseMessage(ek: Uint8Array): Uint8Array {
  return shake256(concat(new TextEncoder().encode("ML-KEM pairwise consistency check"), ek), { dkLen: 32 });
}

/**
 * Every check that applies to the key's form, and the key pair it implies. The key is
 * usable only if every check is ok. `message` is the m of FIPS 203 Algorithm 17 for the
 * pairwise check (fixed by the key if not given).
 */
export function checkMlKemPrivateKey(key: MlKemPrivateKey, opts: { expectedPublicKey?: Uint8Array; message?: Uint8Array } = {}):
  { checks: KemKeyCheck[]; publicKey: Uint8Array; secretKey: Uint8Array } {
  const s = key.set;
  const checks: KemKeyCheck[] = [];
  let dk = key.expanded;
  if (key.seed) {
    const regenerated = s.impl.keygen(Uint8Array.from(key.seed));
    if (dk) {
      const ok = equalBytes(regenerated.secretKey, dk);
      const parts = splitExpanded(s, dk);
      const mine = splitExpanded(s, regenerated.secretKey);
      const differ = (["dkPke", "ek", "h", "z"] as const).filter((p) => !equalBytes(parts[p], mine[p]))
        .map((p) => ({ dkPke: "dk_PKE", ek: "ek", h: "H(ek)", z: "z" })[p]);
      checks.push({ name: KEM_KEY_CHECK.seed, ok,
        detail: ok ? "KeyGen_internal(d, z) gives the expandedKey byte for byte"
          : `KeyGen_internal(d, z) gives a different expanded key (${differ.join(", ")} ${differ.length === 1 ? "differs" : "differ"}): RFC 9935 section 8 says to reject the key as malformed` });
    } else {
      dk = regenerated.secretKey;
    }
  }
  if (!dk) throw new Error(`${s.name}: the key has neither a seed nor an expanded key`);
  const { ek, h } = splitExpanded(s, dk);
  const hashOk = equalBytes(sha3_256(ek), h);
  checks.push({ name: KEM_KEY_CHECK.hash, ok: hashOk,
    detail: hashOk ? "H(ek) in the key equals SHA3-256 of the ek in it (FIPS 203 section 7.3)"
      : "H(ek) in the key is not SHA3-256 of the ek in it: FIPS 203 section 7.3 says the key fails its input check" });
  checks.push(...checkEncapsulationKey(s, ek).filter((c) => c.name === KEM_KEY_CHECK.modulus));
  const m = opts.message ?? pairwiseMessage(ek);
  let pairwise: KemKeyCheck;
  try {
    const { cipherText, sharedSecret } = s.impl.encapsulate(Uint8Array.from(ek), m);
    const back = s.impl.decapsulate(cipherText, Uint8Array.from(dk));
    const ok = equalBytes(back, sharedSecret);
    pairwise = { name: KEM_KEY_CHECK.pairwise, ok,
      detail: ok ? "Decaps(dk, Encaps(ek)) gives the shared secret Encaps made"
        : "Decaps(dk, Encaps(ek)) gives another secret: the private part does not belong to the ek in the key" };
  } catch (e) {
    pairwise = { name: KEM_KEY_CHECK.pairwise, ok: false, detail: `decapsulation refused the key: ${(e as Error).message}` };
  }
  checks.push(pairwise);
  const compareTo = opts.expectedPublicKey ?? key.publicKey;
  if (compareTo) {
    const ok = equalBytes(compareTo, ek);
    checks.push({ name: KEM_KEY_CHECK.publicKey, ok,
      detail: ok ? "the public key given with the key is the ek inside it" : "the public key given with the key is not the ek inside it" });
  }
  return { checks, publicKey: Uint8Array.from(ek), secretKey: dk };
}
