/**
 * The key exchange of the groups /tls runs: x25519 alone (RFC 9846 section 7.4.2), and the
 * three hybrids of RFC 10024 section 4, each an ML-KEM part and an ECDH part, one table here:
 *
 *   group               ML-KEM        ECDH     client  server  secret  order
 *   X25519MLKEM768      ML-KEM-768    X25519     1216    1120      64  ML-KEM first
 *   SecP256r1MLKEM768   ML-KEM-768    P-256      1249    1153      64  ECDH first
 *   SecP384r1MLKEM1024  ML-KEM-1024   P-384      1665    1665      80  ECDH first
 *   MLKEM1024X448       ML-KEM-1024   X448       1624    1624      88  ML-KEM first
 *
 * MLKEM1024X448 is not RFC 10024's: it is draft-preussmattsson-tls-mlkem1024-x448 (an Internet-Draft; IANA registered
 * it as 4591, 0x11EF, Recommended N, citing draft -01; draft -04 of 2026-12-05 gives the same encoding), whose
 * section 3 orders each share and the shared secret as the name does, ML-KEM first, and whose MUSTs are the ones below
 * (the share lengths, the encapsulation key check, internal_error for a failed decapsulation, X448's all-zero check).
 * The /tls page does not offer it; CI holds this code to OpenSSL's and wolfSSL's master branches, which have it and no
 * release of either does yet (checklist rows 4.4g.44 to 4.4g.46).
 *
 * The client share is the encapsulation key and the ECDH share, the server share the
 * ciphertext and the server's ECDH share, and the shared secret the ML-KEM shared secret and
 * the ECDH one, each in the group's order: X25519MLKEM768 puts ML-KEM first "for historical
 * reasons", the NIST-curve groups put ECDH first, the part a FIPS-validated module computes
 * (RFC 10024 sections 4 and 5). The shared secret takes the place of an ECDH secret in
 * HKDF-Extract.
 *
 * Each MUST of RFC 10024 section 4 is a check here that throws the alert it names: the
 * server's encapsulation key check of FIPS 203 section 7.2 and the client's ciphertext length
 * (illegal_parameter), a failed decapsulation (internal_error); and for the ECDH part, the
 * all-zero X25519 output of RFC 9846 section 7.4.2, and a P-256 or P-384 share that is not in
 * uncompressed form or not on the curve (RFC 9846 section 4.3.8, ECDHE parameters), each
 * illegal_parameter.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { x448 } from "@noble/curves/ed448.js";
import { p256, p384 } from "@noble/curves/nist.js";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { concat } from "../pki/der";

/**
 * NamedGroup values (IANA TLS Supported Groups): x25519 (RFC 9846), the three hybrids (RFC 10024 section 7), and
 * MLKEM1024X448 (4591, draft-preussmattsson-tls-mlkem1024-x448 section 5.1).
 */
export const GROUPS = {
  x25519: 0x001d, X25519MLKEM768: 0x11ec, SecP256r1MLKEM768: 0x11eb, SecP384r1MLKEM1024: 0x11ed, MLKEM1024X448: 0x11ef,
} as const;
export type GroupName = keyof typeof GROUPS;
export type HybridName = Exclude<GroupName, "x25519">;
export const GROUP_NAMES = Object.keys(GROUPS) as GroupName[];

type Kem = typeof ml_kem768;
type NistCurve = typeof p256;

export interface EcdhPart {
  name: "X25519" | "X448" | "P-256" | "P-384";
  /** The bytes of a share: a u-coordinate, or 4 and the point's two coordinates (uncompressed form). */
  share: number;
  /** The bytes of the shared secret: X25519's output, or the x-coordinate of the shared point. */
  secret: number;
}

export interface Hybrid {
  name: HybridName;
  kem: { name: "ML-KEM-768" | "ML-KEM-1024"; impl: Kem; ek: number; ct: number; k: number };
  ecdh: EcdhPart;
  kemFirst: boolean;
}

const X25519_PART: EcdhPart = { name: "X25519", share: 32, secret: 32 };
const ML_KEM_768 = { name: "ML-KEM-768", impl: ml_kem768, ek: 1184, ct: 1088, k: 3 } as const;
const ML_KEM_1024 = { name: "ML-KEM-1024", impl: ml_kem1024, ek: 1568, ct: 1568, k: 4 } as const;

export const HYBRIDS: Record<HybridName, Hybrid> = {
  X25519MLKEM768: { name: "X25519MLKEM768", kem: ML_KEM_768, ecdh: X25519_PART, kemFirst: true },
  SecP256r1MLKEM768: { name: "SecP256r1MLKEM768", kem: ML_KEM_768, ecdh: { name: "P-256", share: 65, secret: 32 }, kemFirst: false },
  SecP384r1MLKEM1024: { name: "SecP384r1MLKEM1024", kem: ML_KEM_1024, ecdh: { name: "P-384", share: 97, secret: 48 }, kemFirst: false },
  // draft-preussmattsson-tls-mlkem1024-x448 section 3.1: kem_key[1568] then ecdhe_key[56], kem_ciphertext[1568] then
  // ecdhe_key[56]; section 3.2: the ML-KEM-1024 shared secret key then the 56-byte X448 shared secret.
  MLKEM1024X448: { name: "MLKEM1024X448", kem: ML_KEM_1024, ecdh: { name: "X448", share: 56, secret: 56 }, kemFirst: true },
};

export const isHybrid = (group: GroupName): group is HybridName => group !== "x25519";

/** The ECDH part of a group: x25519's, or the hybrid's. */
export const ecdhOf = (group: GroupName): EcdhPart => (isHybrid(group) ? HYBRIDS[group].ecdh : X25519_PART);

/**
 * Each share's and the shared secret's length (RFC 10024 section 4; draft-preussmattsson-tls-mlkem1024-x448 Table 1).
 * ML-KEM's shared secret is 32 bytes in every set.
 */
export function sizesOf(group: GroupName) {
  if (!isHybrid(group)) return { clientShare: 32, serverShare: 32, sharedSecret: 32 };
  const h = HYBRIDS[group];
  return { clientShare: h.kem.ek + h.ecdh.share, serverShare: h.kem.ct + h.ecdh.share, sharedSecret: 32 + h.ecdh.secret };
}

/** The parts of a share or of the shared secret, in the group's order, with their lengths. */
export function partsOf(group: GroupName, what: "client" | "server" | "secret"): { name: string; length: number }[] {
  const e = ecdhOf(group);
  if (!isHybrid(group)) return [{ name: what === "secret" ? `${e.name} shared secret` : e.name, length: what === "secret" ? e.secret : e.share }];
  const h = HYBRIDS[group];
  const kem = what === "client" ? { name: `${h.kem.name} encapsulation key`, length: h.kem.ek }
    : what === "server" ? { name: `${h.kem.name} ciphertext`, length: h.kem.ct } : { name: `${h.kem.name} shared secret`, length: 32 };
  const ecdh = what === "secret" ? { name: `${e.name} shared secret`, length: e.secret } : { name: e.name, length: e.share };
  return h.kemFirst ? [kem, ecdh] : [ecdh, kem];
}

export type AlertName = "illegal_parameter" | "internal_error" | "decrypt_error" | "missing_extension" | "handshake_failure"
  | "unexpected_message" | "unsupported_certificate" | "unknown_ca" | "certificate_required";

/** A TLS alert that ends the handshake (RFC 9846 section 6.2), with the rule that sent it. */
export class TlsAlert extends Error {
  constructor(readonly alert: AlertName, readonly why: string) {
    super(`${alert}: ${why}`);
  }
}

const Q = 3329;

/**
 * FIPS 203 section 7.2: the type check (384k + 32 bytes: 1184 for ML-KEM-768, 1568 for ML-KEM-1024) and the modulus
 * check, ByteEncode12(ByteDecode12(ek[0:384k])) = ek[0:384k], that is every 12-bit value below q.
 */
export function encapsulationKeyCheck(ek: Uint8Array, kem: Hybrid["kem"] = ML_KEM_768): void {
  if (ek.length !== kem.ek) {
    throw new TlsAlert("illegal_parameter", `the encapsulation key is ${ek.length} bytes, not ${kem.ek} (FIPS 203 section 7.2, type check)`);
  }
  for (let i = 0; i < 384 * kem.k; i += 3) {
    const values = [ek[i] | ((ek[i + 1] & 0x0f) << 8), (ek[i + 1] >> 4) | (ek[i + 2] << 4)];
    values.forEach((v, j) => {
      if (v >= Q) {
        throw new TlsAlert("illegal_parameter",
          `coefficient ${(i / 3) * 2 + j} of the encapsulation key is ${v}, not below q = ${Q} (FIPS 203 section 7.2, modulus check)`);
      }
    });
  }
}

/** X25519 with the all-zero check of RFC 9846 section 7.4.2 (after RFC 7748 section 6). */
export function x25519Shared(privateKey: Uint8Array, peerShare: Uint8Array): Uint8Array {
  const zero = () => new TlsAlert("illegal_parameter",
    "the X25519 shared secret is all zero, as a low-order peer share gives (RFC 9846 section 7.4.2, RFC 7748 section 6)");
  if (peerShare.length !== 32) throw new TlsAlert("illegal_parameter", `an X25519 share is 32 bytes, not ${peerShare.length}`);
  let out: Uint8Array;
  try {
    out = x25519.getSharedSecret(privateKey, peerShare);
  } catch {
    throw zero(); // @noble/curves refuses an all-zero output itself
  }
  if (out.every((b) => b === 0)) throw zero();
  return out;
}

/**
 * X448 as TLS 1.3 uses it for MLKEM1024X448: 56-byte shares, and the all-zero check of RFC 9846 section 7.4.2, which
 * draft-preussmattsson-tls-mlkem1024-x448 section 3.2 makes a MUST with illegal_parameter (after RFC 7748 section 6).
 */
export function x448Shared(privateKey: Uint8Array, peerShare: Uint8Array): Uint8Array {
  const zero = () => new TlsAlert("illegal_parameter",
    "the X448 Diffie-Hellman shared secret is all zero, as a low-order peer share gives (RFC 9846 section 7.4.2, RFC 7748 section 6)");
  if (peerShare.length !== 56) throw new TlsAlert("illegal_parameter", `an X448 share is 56 bytes, not ${peerShare.length}`);
  let out: Uint8Array;
  try {
    out = x448.getSharedSecret(privateKey, peerShare);
  } catch {
    throw zero(); // @noble/curves refuses an all-zero output itself
  }
  if (out.every((b) => b === 0)) throw zero();
  return out;
}

const NIST: Record<"P-256" | "P-384", { curve: NistCurve; seed: number }> = {
  "P-256": { curve: p256, seed: 48 },
  "P-384": { curve: p384, seed: 72 },
};

/**
 * ECDH on P-256 or P-384 as TLS 1.3 does it (RFC 9846 section 4.3.8, ECDHE parameters, and section 7.4.2): the peer's
 * share must be in uncompressed form, 4 and then both coordinates, and a point on the curve; the shared secret is the
 * x-coordinate of the shared point.
 */
export function nistShared(part: EcdhPart, privateKey: Uint8Array, peerShare: Uint8Array): Uint8Array {
  const { curve } = NIST[part.name as "P-256" | "P-384"];
  if (peerShare.length !== part.share) {
    throw new TlsAlert("illegal_parameter", `a ${part.name} share is ${part.share} bytes, not ${peerShare.length}`);
  }
  if (peerShare[0] !== 0x04) {
    throw new TlsAlert("illegal_parameter", `the ${part.name} share starts with ${peerShare[0]}, not 4: it is not in uncompressed form `
      + "(RFC 9846 section 4.3.8, ECDHE parameters)");
  }
  try {
    curve.Point.fromBytes(peerShare).assertValidity();
  } catch {
    throw new TlsAlert("illegal_parameter", `the ${part.name} share is not a point on the curve (RFC 9846 section 4.3.8, ECDHE parameters)`);
  }
  return curve.getSharedSecret(privateKey, peerShare, true).subarray(1);
}

/** The shared secret of an ECDH part, with the checks its curve needs. */
export function ecdhShared(part: EcdhPart, privateKey: Uint8Array, peerShare: Uint8Array): Uint8Array {
  if (part.name === "X25519") return x25519Shared(privateKey, peerShare);
  if (part.name === "X448") return x448Shared(privateKey, peerShare);
  return nistShared(part, privateKey, peerShare);
}

/** A key pair of an ECDH part from `random`: its private key and its share (an uncompressed point on a NIST curve). */
export function ecdhKeyPair(part: EcdhPart, random: (n: number) => Uint8Array): { privateKey: Uint8Array; share: Uint8Array } {
  if (part.name === "X25519") {
    const privateKey = random(32);
    return { privateKey, share: x25519.getPublicKey(privateKey) };
  }
  if (part.name === "X448") {
    const privateKey = random(56);
    return { privateKey, share: x448.getPublicKey(privateKey) };
  }
  const { curve, seed } = NIST[part.name];
  const privateKey = curve.utils.randomSecretKey(random(seed));
  return { privateKey, share: curve.getPublicKey(privateKey, false) };
}

/** The two parts of a hybrid share, in the group's order: [ML-KEM part, ECDH part]. */
function split(h: Hybrid, bytes: Uint8Array, kemLength: number): [Uint8Array, Uint8Array] {
  return h.kemFirst ? [bytes.subarray(0, kemLength), bytes.subarray(kemLength)]
    : [bytes.subarray(h.ecdh.share), bytes.subarray(0, h.ecdh.share)];
}

const join = (h: Hybrid, kemPart: Uint8Array, ecdhPart: Uint8Array) => (h.kemFirst ? concat(kemPart, ecdhPart) : concat(ecdhPart, kemPart));

export interface ClientKeys {
  group: GroupName;
  /** The ML-KEM decapsulation key and encapsulation key (the hybrids only). */
  dk?: Uint8Array;
  ek?: Uint8Array;
  ecdhPrivate: Uint8Array;
  ecdhPublic: Uint8Array;
  /** The key_exchange of the client's KeyShareEntry. */
  share: Uint8Array;
}

/** The client's share: its X25519 public key, or for a hybrid the encapsulation key and its ECDH share in the group's order. */
export function clientShare(group: GroupName, random: (n: number) => Uint8Array): ClientKeys {
  const { privateKey: ecdhPrivate, share: ecdhPublic } = ecdhKeyPair(ecdhOf(group), random);
  if (!isHybrid(group)) return { group, ecdhPrivate, ecdhPublic, share: ecdhPublic };
  const h = HYBRIDS[group];
  const { publicKey: ek, secretKey: dk } = h.kem.impl.keygen(random(64));
  return { group, dk, ek, ecdhPrivate, ecdhPublic, share: join(h, ek, ecdhPublic) };
}

export interface ServerResult {
  /** The key_exchange of the server's KeyShareEntry. */
  share: Uint8Array;
  ciphertext?: Uint8Array;
  kemSharedSecret?: Uint8Array;
  ecdhSharedSecret: Uint8Array;
  sharedSecret: Uint8Array;
}

/** The server's side: check the client's share, encapsulate to it, and make its own share. */
export function serverRespond(group: GroupName, clientShareBytes: Uint8Array, random: (n: number) => Uint8Array): ServerResult {
  const { privateKey, share: ecdhPublic } = ecdhKeyPair(ecdhOf(group), random);
  if (!isHybrid(group)) {
    const s = x25519Shared(privateKey, clientShareBytes);
    return { share: ecdhPublic, ecdhSharedSecret: s, sharedSecret: s };
  }
  const h = HYBRIDS[group];
  const expected = sizesOf(group).clientShare;
  if (clientShareBytes.length !== expected) {
    throw new TlsAlert("illegal_parameter", `the client share is ${clientShareBytes.length} bytes, not ${expected} `
      + `(${h.name !== "MLKEM1024X448" ? "RFC 10024 section 4.1" : "draft-preussmattsson-tls-mlkem1024-x448 section 3.1"})`);
  }
  const [ek, peer] = split(h, clientShareBytes, h.kem.ek);
  encapsulationKeyCheck(ek, h.kem);
  const e = ecdhShared(h.ecdh, privateKey, peer);
  const { cipherText, sharedSecret: kem } = h.kem.impl.encapsulate(ek, random(32));
  return { share: join(h, cipherText, ecdhPublic), ciphertext: cipherText, kemSharedSecret: kem, ecdhSharedSecret: e, sharedSecret: join(h, kem, e) };
}

/** The client's side: check the server's share, decapsulate, and finish the shared secret. */
export function clientFinish(keys: ClientKeys, serverShareBytes: Uint8Array):
  { kemSharedSecret?: Uint8Array; ecdhSharedSecret: Uint8Array; sharedSecret: Uint8Array } {
  if (!isHybrid(keys.group)) {
    const s = x25519Shared(keys.ecdhPrivate, serverShareBytes);
    return { ecdhSharedSecret: s, sharedSecret: s };
  }
  const h = HYBRIDS[keys.group];
  const expected = sizesOf(keys.group).serverShare;
  if (serverShareBytes.length !== expected) {
    throw new TlsAlert("illegal_parameter", `the server share is ${serverShareBytes.length} bytes, not ${expected}: `
      + `its ciphertext's length does not match ${h.name} `
      + `(${h.name !== "MLKEM1024X448" ? "RFC 10024 section 4.2" : "draft-preussmattsson-tls-mlkem1024-x448 section 3.1"})`);
  }
  const [ct, peer] = split(h, serverShareBytes, h.kem.ct);
  let kem: Uint8Array;
  try {
    kem = h.kem.impl.decapsulate(ct, keys.dk!);
  } catch (e) {
    throw new TlsAlert("internal_error", `ML-KEM decapsulation failed (${(e as Error).message}; `
      + `${h.name !== "MLKEM1024X448" ? "RFC 10024 section 4.2" : "draft-preussmattsson-tls-mlkem1024-x448 section 3.1"})`);
  }
  const e = ecdhShared(h.ecdh, keys.ecdhPrivate, peer);
  return { kemSharedSecret: kem, ecdhSharedSecret: e, sharedSecret: join(h, kem, e) };
}
