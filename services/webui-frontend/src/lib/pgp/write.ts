/**
 * The producing side of the OpenPGP lab, for RFC 9980's mandatory pair: a version 6 primary key of
 * ML-DSA-65+Ed25519 (algorithm 30) with a subkey of ML-KEM-768+X25519 (35), their self-signatures, a
 * message encrypted to the subkey and signed by the primary key, a detached signature, and the ASCII
 * armor of each.
 *
 * - Keys (RFC 9580 section 5.5.2, RFC 9980 sections 4.3.2 and 5.3.2): the EdDSA or ECDH public key, then
 *   the ML-DSA or ML-KEM one; the secret material the EdDSA or ECDH secret key, then the 32-octet ML-DSA
 *   seed or the 64-octet ML-KEM seed (d || z).
 * - Self-signatures (RFC 9580 section 5.2.4): a direct key signature (0x1F) over the primary key and a
 *   subkey binding signature (0x18) over both, each version 6, salted, with a creation time, key flags,
 *   the issuer's fingerprint and, on the primary key, the features and AEAD preferences in the hashed area.
 * - The message (RFC 9580 sections 5.1, 5.4, 5.9 and 5.13.2): a v6 PKESK to the subkey (RFC 9980 section
 *   4.2.3: an ephemeral X25519 key, ML-KEM encapsulation, multiKeyCombine and AES key wrap of the session
 *   key), and a v2 SEIPD with AES-256 and OCB holding a one-pass signature, the Literal Data and the
 *   signature, both halves over the same digest (RFC 9980 section 5.2.2).
 * - The armor (RFC 9580 section 6) has no CRC24 footer, which section 6.1 says MUST NOT be generated for a
 *   v2 SEIPD message, version 6 signatures or a version 6 key.
 *
 * Every random value comes from `random`, so that a test can make the same objects again.
 */
import { aeskw } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ocbEncrypt } from "./ocb";
import { be32, concat, fingerprintV6, PACKET } from "./packets";
import { dataDigest, multiKeyCombine } from "./rfc9980";

export type Random = (n: number) => Uint8Array;

/** A packet in the new format (RFC 9580 section 4.2.1): one-, two- or five-octet body length. */
export function packet(tag: number, body: Uint8Array): Uint8Array {
  const n = body.length;
  const length = n < 192 ? Uint8Array.of(n)
    : n < 8384 ? Uint8Array.of(((n - 192) >> 8) + 192, (n - 192) & 0xff)
      : concat(Uint8Array.of(255), be32(n));
  return concat(Uint8Array.of(0xc0 | tag), length, body);
}

/** A signature subpacket (RFC 9580 section 5.2.3, signature subpacket specification): its length (type octet included), type, data. */
function subpacket(type: number, data: Uint8Array, critical = false): Uint8Array {
  const n = data.length + 1;
  const length = n < 192 ? Uint8Array.of(n) : n < 8384 ? Uint8Array.of(((n - 192) >> 8) + 192, (n - 192) & 0xff) : concat(Uint8Array.of(255), be32(n));
  return concat(length, Uint8Array.of(type | (critical ? 0x80 : 0)), data);
}

const SUB = { creationTime: 2, preferredSymmetric: 11, issuerFingerprint: 33, keyFlags: 27, features: 30, preferredAead: 39 } as const;
/** RFC 9580 section 9.5: SHA2-256's ID and the salt size of a version 6 signature with it. */
const SHA2_256 = 8;
const SALT_SIZE = 16;
const AES256 = 9;
const OCB = 2;

export interface KeyHalf {
  /** The public key packet's body: what the fingerprint hashes. */
  publicBody: Uint8Array;
  /** The algorithm-specific public material. */
  material: Uint8Array;
  /** The algorithm-specific secret material, as an unencrypted secret key packet holds it. */
  secret: Uint8Array;
  fingerprint: Uint8Array;
}

export interface CompositeKey {
  created: number;
  primary: KeyHalf;
  sub: KeyHalf;
}

function keyBody(created: number, algorithm: number, material: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(6), be32(created), Uint8Array.of(algorithm), be32(material.length), material);
}

/** A version 6 primary key of ML-DSA-65+Ed25519 and a subkey of ML-KEM-768+X25519, each part made independently. */
export function makeCompositeKey(random: Random, created: number): CompositeKey {
  const edSecret = random(32);
  const dsaSeed = random(32);
  const primaryMaterial = concat(ed25519.getPublicKey(edSecret), ml_dsa65.keygen(dsaSeed).publicKey);
  const primaryBody = keyBody(created, 30, primaryMaterial);
  const xSecret = random(32);
  const kemSeed = random(64);
  const subMaterial = concat(x25519.getPublicKey(xSecret), ml_kem768.keygen(kemSeed).publicKey);
  const subBody = keyBody(created, 35, subMaterial);
  return { created,
    primary: { publicBody: primaryBody, material: primaryMaterial, secret: concat(edSecret, dsaSeed), fingerprint: fingerprintV6(primaryBody) },
    sub: { publicBody: subBody, material: subMaterial, secret: concat(xSecret, kemSeed), fingerprint: fingerprintV6(subBody) } };
}

/** The octets a signature over a key hashes for it (RFC 9580 section 5.2.4): 0x9B, a four-octet length, the key's body. */
export const keyHashData = (publicBody: Uint8Array) => concat(Uint8Array.of(0x9b), be32(publicBody.length), publicBody);

/**
 * A version 6 signature packet's body by the primary key (RFC 9580 section 5.2.3; RFC 9980 section 5.2.2): the hashed
 * part, no unhashed subpackets, the digest's left 16 bits, the salt, then the Ed25519 and the ML-DSA-65 signature of
 * the same digest. `data` is what follows the salt in the hash: the canonical document, or a key's hash data.
 */
export function signV6(key: CompositeKey, type: number, hashed: Uint8Array, data: Uint8Array, random: Random, salt = random(SALT_SIZE)): Uint8Array {
  const hashedPart = concat(Uint8Array.of(6, type, 30, SHA2_256), be32(hashed.length), hashed);
  const digest = dataDigest({ version: 6, type, algorithm: 30, hashAlgorithm: SHA2_256, hashedPart, left16: new Uint8Array(2), salt, material: new Uint8Array(0) },
    data);
  const edSig = ed25519.sign(digest, key.primary.secret.subarray(0, 32));
  const dsaSig = ml_dsa65.sign(digest, ml_dsa65.keygen(key.primary.secret.subarray(32, 64)).secretKey, { extraEntropy: random(32) });
  return concat(hashedPart, be32(0), digest.subarray(0, 2), Uint8Array.of(salt.length), salt, edSig, dsaSig);
}

const issuerFingerprint = (key: CompositeKey) => subpacket(SUB.issuerFingerprint, concat(Uint8Array.of(6), key.primary.fingerprint));

/** The certificate (transferable public key) and the transferable secret key: key, direct key signature, subkey, binding signature. */
export function transferable(key: CompositeKey, random: Random): { certificate: Uint8Array; secretKey: Uint8Array } {
  const created = subpacket(SUB.creationTime, be32(key.created), true);
  const direct = signV6(key, 0x1f, concat(created, subpacket(SUB.keyFlags, Uint8Array.of(0x03)), issuerFingerprint(key),
    subpacket(SUB.features, Uint8Array.of(0x09)), subpacket(SUB.preferredSymmetric, Uint8Array.of(AES256)),
    subpacket(SUB.preferredAead, Uint8Array.of(AES256, OCB))), keyHashData(key.primary.publicBody), random);
  const binding = signV6(key, 0x18, concat(created, subpacket(SUB.keyFlags, Uint8Array.of(0x0c)), issuerFingerprint(key)),
    concat(keyHashData(key.primary.publicBody), keyHashData(key.sub.publicBody)), random);
  const certificate = concat(packet(PACKET.publicKey, key.primary.publicBody), packet(PACKET.signature, direct),
    packet(PACKET.publicSubkey, key.sub.publicBody), packet(PACKET.signature, binding));
  const secretKey = concat(packet(PACKET.secretKey, concat(key.primary.publicBody, Uint8Array.of(0), key.primary.secret)),
    packet(PACKET.signature, direct), packet(PACKET.secretSubkey, concat(key.sub.publicBody, Uint8Array.of(0), key.sub.secret)),
    packet(PACKET.signature, binding));
  return { certificate, secretKey };
}

/** What encrypting made, besides the message: the values the page shows, step by step. */
export interface Encryption {
  message: Uint8Array;
  ephemeralPublic: Uint8Array;
  kemCipherText: Uint8Array;
  mlkemKeyShare: Uint8Array;
  ecdhKeyShare: Uint8Array;
  kek: Uint8Array;
  sessionKey: Uint8Array;
}

/**
 * `text` encrypted to the recipient's subkey and signed by `signer` (RFC 9580 sections 5.1.2, 5.4, 5.9 and 5.13.2):
 * a v6 PKESK and a v2 SEIPD (AES-256, OCB, 2^12-octet chunks) holding a one-pass signature, the Literal Data (UTF-8)
 * and a text document signature (0x01) with the one-pass signature's salt.
 */
export function encryptAndSign(recipient: CompositeKey, signer: CompositeKey, text: string, random: Random, date: number): Encryption {
  const data = new TextEncoder().encode(text);
  const salt = random(SALT_SIZE);
  const ops = concat(Uint8Array.of(6, 0x01, SHA2_256, 30, salt.length), salt, signer.primary.fingerprint, Uint8Array.of(1));
  const literal = concat(Uint8Array.of(0x75, 0), be32(date), data);
  const sig = signV6(signer, 0x01, concat(subpacket(SUB.creationTime, be32(date), true), issuerFingerprint(signer)), data, random, salt);
  const plaintext = concat(packet(PACKET.onePassSignature, ops), packet(PACKET.literal, literal), packet(PACKET.signature, sig));

  // The session key, wrapped for the subkey (RFC 9980 section 4.2.3).
  const sessionKey = random(32);
  const ephSecret = random(32);
  const ephemeralPublic = x25519.getPublicKey(ephSecret);
  const recipientX = recipient.sub.material.subarray(0, 32);
  const ecdhKeyShare = x25519.getSharedSecret(ephSecret, recipientX);
  const { cipherText: kemCipherText, sharedSecret: mlkemKeyShare } = ml_kem768.encapsulate(recipient.sub.material.subarray(32), random(32));
  const kek = multiKeyCombine(mlkemKeyShare, ecdhKeyShare, ephemeralPublic, recipientX, 35);
  const wrapped = aeskw(kek).encrypt(sessionKey);
  const pkesk = concat(Uint8Array.of(6, 33, 6), recipient.sub.fingerprint, Uint8Array.of(35), ephemeralPublic, kemCipherText,
    Uint8Array.of(wrapped.length), wrapped);

  // The v2 SEIPD (RFC 9580 section 5.13.2): HKDF-SHA256 for the message key and IV, OCB chunks, the final tag.
  const chunkOctet = 6;
  const seipdSalt = random(32);
  const ad = Uint8Array.of(0xc0 | PACKET.seipd, 2, AES256, OCB, chunkOctet);
  const okm = hkdf(sha256, sessionKey, seipdSalt, ad, 32 + 15 - 8);
  const mkey = okm.subarray(0, 32);
  const iv = okm.subarray(32);
  const nonce = (i: number) => concat(iv, Uint8Array.of(0, 0, 0, 0), be32(i));
  const chunk = 1 << (chunkOctet + 6);
  const sealed: Uint8Array[] = [];
  let i = 0;
  for (let off = 0; off < plaintext.length; off += chunk, i++) sealed.push(ocbEncrypt(mkey, nonce(i), ad, plaintext.subarray(off, off + chunk)));
  const finalTag = ocbEncrypt(mkey, nonce(i), concat(ad, be32(0), be32(plaintext.length)), new Uint8Array(0));
  const seipd = concat(Uint8Array.of(2, AES256, OCB, chunkOctet), seipdSalt, ...sealed, finalTag);
  return { message: concat(packet(PACKET.pkesk, pkesk), packet(PACKET.seipd, seipd)), ephemeralPublic, kemCipherText, mlkemKeyShare,
    ecdhKeyShare, kek, sessionKey };
}

/** A detached text document signature (0x01) over `text` by the primary key, as a signature packet. */
export function detachedSignature(signer: CompositeKey, text: string, random: Random, date: number): Uint8Array {
  const hashed = concat(subpacket(SUB.creationTime, be32(date), true), issuerFingerprint(signer));
  return packet(PACKET.signature, signV6(signer, 0x01, hashed, new TextEncoder().encode(text), random));
}

/** ASCII armor (RFC 9580 section 6) of `kind` ("PUBLIC KEY BLOCK", "MESSAGE", ...), base64 in 64-character lines, no CRC24 footer. */
export function armor(kind: string, bytes: Uint8Array): string {
  let b64 = "";
  for (let i = 0; i < bytes.length; i += 0x8000) b64 += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  const lines = btoa(b64).match(/.{1,64}/g) ?? [];
  return `-----BEGIN PGP ${kind}-----\n\n${lines.join("\n")}\n-----END PGP ${kind}-----\n`;
}
