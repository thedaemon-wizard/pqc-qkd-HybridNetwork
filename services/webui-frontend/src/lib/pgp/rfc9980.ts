/**
 * RFC 9980's composite algorithms for OpenPGP, on the page's own libraries: ML-KEM with X25519 or X448
 * (algorithm IDs 35 and 36, section 4.2) and ML-DSA with Ed25519 or Ed448 (IDs 30 and 31, section 5.2).
 *
 * - Decryption (section 4.2.4): the ECDH and ML-KEM key shares, the KEK from multiKeyCombine (section
 *   4.2.1: SHA3-256 over the ML-KEM share, the ECDH share, the ECDH ciphertext, the ECDH public key, the
 *   algorithm ID and the domain separator "OpenPGPCompositeKDFv1" with its length), and the session key
 *   unwrapped with AES-256 key wrap (RFC 3394).
 * - Signatures (section 5.2.3): both the EdDSA and the ML-DSA signature over the data digest of RFC 9580
 *   section 5.2.4 (the salt, the data, the hashed part and the trailer), ML-DSA with an empty context; the
 *   signature is valid only if both are.
 * - The v2 SEIPD packet (RFC 9580 section 5.13.2): HKDF-SHA256 for the message key and IV, then AEAD-OCB
 *   chunks and the final tag (ocb.ts).
 *
 * Secret keys are the samples' own, read in this tab; nothing here makes or stores a key.
 */
import { aeskw } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { ed448, x448 } from "@noble/curves/ed448.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256, sha3_512 } from "@noble/hashes/sha3.js";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { ocbDecrypt } from "./ocb";
import { be32, canonical, concat, type PkeskV6, type SignatureV6 } from "./packets";

/** RFC 9980 Tables 1, 2, 3 and 6 to 7: the composite algorithms and the sizes of their parts. */
export const KEM_ALGORITHMS = {
  35: { name: "ML-KEM-768+X25519", ecdh: "X25519", ecdhLength: 32, kem: ml_kem768, ciphertextLength: 1088 },
  36: { name: "ML-KEM-1024+X448", ecdh: "X448", ecdhLength: 56, kem: ml_kem1024, ciphertextLength: 1568 },
} as const;
export const SIGNATURE_ALGORITHMS = {
  30: { name: "ML-DSA-65+Ed25519", eddsa: "Ed25519", eddsaKeyLength: 32, eddsaSignatureLength: 64, dsa: ML_DSA["2.16.840.1.101.3.4.3.18"], dsaSignatureLength: 3309 },
  31: { name: "ML-DSA-87+Ed448", eddsa: "Ed448", eddsaKeyLength: 57, eddsaSignatureLength: 114, dsa: ML_DSA["2.16.840.1.101.3.4.3.19"], dsaSignatureLength: 4627 },
} as const;
type KemId = keyof typeof KEM_ALGORITHMS;
type SigId = keyof typeof SIGNATURE_ALGORITHMS;

const DOMAIN_SEPARATOR = new TextEncoder().encode("OpenPGPCompositeKDFv1");

/** RFC 9980 section 4.2.1: KEK = SHA3-256(mlkemKeyShare || ecdhKeyShare || ecdhCipherText || ecdhPublicKey || algId || domSep || len(domSep)). */
export function multiKeyCombine(mlkemKeyShare: Uint8Array, ecdhKeyShare: Uint8Array, ecdhCipherText: Uint8Array, ecdhPublicKey: Uint8Array,
  algId: number): Uint8Array {
  return sha3_256(concat(mlkemKeyShare, ecdhKeyShare, ecdhCipherText, ecdhPublicKey, Uint8Array.of(algId), DOMAIN_SEPARATOR,
    Uint8Array.of(DOMAIN_SEPARATOR.length)));
}

export interface Decapsulation {
  mlkemKeyShare: Uint8Array;
  ecdhKeyShare: Uint8Array;
  kek: Uint8Array;
  /** The session key, or undefined when AES key wrap's integrity check refused the wrapped key. */
  sessionKey?: Uint8Array;
}

function kemOf(algorithm: number) {
  const a = KEM_ALGORITHMS[algorithm as KemId];
  if (!a) throw new Error(`public key algorithm ${algorithm} is not one of RFC 9980's composite KEMs (35, 36)`);
  return a;
}

/**
 * RFC 9980 section 4.2.4, for a version 6 PKESK: the subkey's public material (the ECDH public key, then the ML-KEM
 * one) and its secret material (the ECDH secret key, then the 64-octet ML-KEM seed d || z, section 4.3.2, secret key packets).
 */
export function decapsulate(pkesk: PkeskV6, publicMaterial: Uint8Array, secretMaterial: Uint8Array): Decapsulation {
  const a = kemOf(pkesk.algorithm);
  const f = pkesk.fields;
  const ecdhCipherText = f.subarray(0, a.ecdhLength);
  const kemCipherText = f.subarray(a.ecdhLength, a.ecdhLength + a.ciphertextLength);
  const wrappedLength = f[a.ecdhLength + a.ciphertextLength];
  const wrapped = f.subarray(a.ecdhLength + a.ciphertextLength + 1, a.ecdhLength + a.ciphertextLength + 1 + wrappedLength);
  const ecdhPublicKey = publicMaterial.subarray(0, a.ecdhLength);
  const ecdhSecret = secretMaterial.subarray(0, a.ecdhLength);
  const seed = secretMaterial.subarray(a.ecdhLength, a.ecdhLength + 64);
  const mlkemKeyShare = a.kem.decapsulate(kemCipherText, a.kem.keygen(seed).secretKey);
  const ecdhKeyShare = a.ecdh === "X25519" ? x25519.getSharedSecret(ecdhSecret, ecdhCipherText) : x448.getSharedSecret(ecdhSecret, ecdhCipherText);
  const kek = multiKeyCombine(mlkemKeyShare, ecdhKeyShare, ecdhCipherText, ecdhPublicKey, pkesk.algorithm);
  let sessionKey: Uint8Array | undefined;
  try {
    sessionKey = aeskw(kek).decrypt(wrapped);
  } catch {
    sessionKey = undefined;
  }
  return { mlkemKeyShare, ecdhKeyShare, kek, ...(sessionKey ? { sessionKey } : {}) };
}

/** The public keys a subkey's material holds, and whether its secret material makes them (the seeds give the keys). */
export function kemKeysAgree(algorithm: number, publicMaterial: Uint8Array, secretMaterial: Uint8Array): { ecdh: boolean; mlkem: boolean } {
  const a = kemOf(algorithm);
  const ecdhPublic = a.ecdh === "X25519" ? x25519.getPublicKey(secretMaterial.subarray(0, a.ecdhLength))
    : x448.getPublicKey(secretMaterial.subarray(0, a.ecdhLength));
  const kemPublic = a.kem.keygen(secretMaterial.subarray(a.ecdhLength, a.ecdhLength + 64)).publicKey;
  const eq = (x: Uint8Array, y: Uint8Array) => x.length === y.length && x.every((b, i) => b === y[i]);
  return { ecdh: eq(ecdhPublic, publicMaterial.subarray(0, a.ecdhLength)), mlkem: eq(kemPublic, publicMaterial.subarray(a.ecdhLength)) };
}

function sigOf(algorithm: number) {
  const a = SIGNATURE_ALGORITHMS[algorithm as SigId];
  if (!a) throw new Error(`public key algorithm ${algorithm} is not one of RFC 9980's composite signatures (30, 31)`);
  return a;
}

/** The public keys a primary key's material holds, and whether its secret material (EdDSA key, then the 32-octet ML-DSA seed) makes them. */
export function signatureKeysAgree(algorithm: number, publicMaterial: Uint8Array, secretMaterial: Uint8Array): { eddsa: boolean; mldsa: boolean } {
  const a = sigOf(algorithm);
  const eddsaSecret = secretMaterial.subarray(0, a.eddsaKeyLength);
  const eddsaPublic = a.eddsa === "Ed25519" ? ed25519.getPublicKey(eddsaSecret) : ed448.getPublicKey(eddsaSecret);
  const dsaPublic = a.dsa.impl.keygen(secretMaterial.subarray(a.eddsaKeyLength, a.eddsaKeyLength + 32)).publicKey;
  const eq = (x: Uint8Array, y: Uint8Array) => x.length === y.length && x.every((b, i) => b === y[i]);
  return { eddsa: eq(eddsaPublic, publicMaterial.subarray(0, a.eddsaKeyLength)), mldsa: eq(dsaPublic, publicMaterial.subarray(a.eddsaKeyLength)) };
}

/** RFC 9580 section 9.5: the hash algorithms a version 6 signature here may name. */
const HASHES: Record<number, (m: Uint8Array) => Uint8Array> = { 8: sha256, 9: sha384, 10: sha512, 12: sha3_256, 14: sha3_512 };

export interface CompositeVerification {
  /** The left 16 bits the packet carries are the digest's. */
  left16: boolean;
  eddsa: boolean;
  mldsa: boolean;
  /** Both halves verify (RFC 9980 section 5.2.3). */
  valid: boolean;
}

/** RFC 9580 section 5.2.4's data digest of a version 6 signature over `data`: salt, data, hashed part, trailer. */
export function dataDigest(sig: SignatureV6, data: Uint8Array): Uint8Array {
  const hash = HASHES[sig.hashAlgorithm];
  if (!hash) throw new Error(`hash algorithm ${sig.hashAlgorithm} is not one this lab reads`);
  const trailer = concat(Uint8Array.of(6, 0xff), be32(sig.hashedPart.length));
  return hash(concat(sig.salt, canonical(sig.type, data), sig.hashedPart, trailer));
}

/** RFC 9980 section 5.2.3: both the EdDSA and the ML-DSA signature over the data digest, with the primary key's public material. */
export function verifyComposite(sig: SignatureV6, publicMaterial: Uint8Array, data: Uint8Array): CompositeVerification {
  const a = sigOf(sig.algorithm);
  const digest = dataDigest(sig, data);
  const eddsaSig = sig.material.subarray(0, a.eddsaSignatureLength);
  const dsaSig = sig.material.subarray(a.eddsaSignatureLength, a.eddsaSignatureLength + a.dsaSignatureLength);
  const eddsaKey = publicMaterial.subarray(0, a.eddsaKeyLength);
  const dsaKey = publicMaterial.subarray(a.eddsaKeyLength);
  const eddsa = a.eddsa === "Ed25519" ? ed25519.verify(eddsaSig, digest, eddsaKey) : ed448.verify(eddsaSig, digest, eddsaKey);
  const mldsa = verifyMlDsa(a.dsa, dsaKey, digest, dsaSig);
  return { left16: sig.left16[0] === digest[0] && sig.left16[1] === digest[1], eddsa, mldsa, valid: eddsa && mldsa };
}

const KEY_LENGTH: Record<number, number> = { 7: 16, 8: 24, 9: 32 };

/**
 * RFC 9580 section 5.13.2: a v2 SEIPD packet's plaintext, or null when a chunk's or the final tag does not
 * authenticate. HKDF-SHA256(session key, salt, info = the packet's header octet, version, cipher, AEAD mode and
 * chunk size octet) gives the message key and the IV; chunk i's nonce is the IV and i as eight octets, its data the
 * same five octets, and the final tag authenticates the total plaintext length. AEAD-OCB alone is read here.
 */
export interface SeipdV2Keys {
  cipher: number;
  chunkSize: number;
  salt: Uint8Array;
  /** The packet's header octet, version, cipher, AEAD mode and chunk size octet: HKDF's info and each chunk's data. */
  ad: Uint8Array;
  messageKey: Uint8Array;
  iv: Uint8Array;
}

/** RFC 9580 section 5.13.2: a v2 SEIPD packet's parameters, and the message key and IV HKDF-SHA256 gives for `sessionKey`. */
export function seipdV2Keys(body: Uint8Array, sessionKey: Uint8Array): SeipdV2Keys | null {
  const [version, cipher, aead, chunkOctet] = body;
  if (version !== 2) throw new Error(`a version ${version} SEIPD; only version 2 is read here`);
  if (aead !== 2) throw new Error(`AEAD mode ${aead}; only OCB (2) is read here`);
  const keyLength = KEY_LENGTH[cipher];
  if (!keyLength) throw new Error(`symmetric algorithm ${cipher}; only AES-128, -192 and -256 are read here`);
  if (sessionKey.length !== keyLength) return null;
  const salt = body.subarray(4, 36);
  const ad = Uint8Array.of(0xc0 | 18, version, cipher, aead, chunkOctet);
  const okm = hkdf(sha256, sessionKey, salt, ad, keyLength + 15 - 8);
  return { cipher, chunkSize: 1 << (chunkOctet + 6), salt, ad, messageKey: okm.subarray(0, keyLength), iv: okm.subarray(keyLength) };
}

export function decryptSeipdV2(body: Uint8Array, sessionKey: Uint8Array): Uint8Array | null {
  const keys = seipdV2Keys(body, sessionKey);
  if (!keys) return null;
  const { ad, messageKey: key, iv, chunkSize: chunk } = keys;
  const nonce = (i: number) => concat(iv, Uint8Array.of(0, 0, 0, 0), be32(i));
  const data = body.subarray(36, body.length - 16);
  const plain: Uint8Array[] = [];
  let i = 0;
  for (let off = 0; off < data.length; i++) {
    const n = Math.min(chunk + 16, data.length - off);
    const p = ocbDecrypt(key, nonce(i), ad, data.subarray(off, off + n));
    if (!p) return null;
    plain.push(p);
    off += n;
  }
  const out = concat(...plain);
  const total = concat(be32(0), be32(out.length));
  return ocbDecrypt(key, nonce(i), concat(ad, total), body.subarray(body.length - 16)) ? out : null;
}
