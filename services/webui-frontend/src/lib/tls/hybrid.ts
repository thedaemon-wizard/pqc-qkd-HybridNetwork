/**
 * The key exchange of the two groups /tls runs: x25519 alone (RFC 9846 section
 * 7.4.2), and X25519MLKEM768 (RFC 10024 section 4), whose client share is the
 * ML-KEM-768 encapsulation key and then an X25519 share (1216 bytes), whose
 * server share is the ML-KEM-768 ciphertext and then the server's X25519 share
 * (1120 bytes), and whose shared secret is the ML-KEM shared secret and then the
 * X25519 one (64 bytes), which takes X25519's 32 bytes' place in HKDF-Extract.
 *
 * Each MUST of RFC 10024 section 4 is a check here that throws the alert it names:
 * the server's encapsulation key check of FIPS 203 section 7.2 and the client's
 * ciphertext length (illegal_parameter), a failed decapsulation (internal_error),
 * and the all-zero X25519 output of RFC 9846 section 7.4.2 (illegal_parameter).
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { concat } from "../pki/der";

/** NamedGroup values (IANA TLS Supported Groups): x25519 (RFC 9846) and X25519MLKEM768 (RFC 10024 section 7.1). */
export const GROUPS = { x25519: 0x001d, X25519MLKEM768: 0x11ec } as const;
export type GroupName = keyof typeof GROUPS;

export const SIZES = {
  encapsulationKey: 1184, ciphertext: 1088, x25519: 32, sharedSecretPart: 32,
  clientShare: 1216, serverShare: 1120, sharedSecret: 64,
} as const;

export type AlertName = "illegal_parameter" | "internal_error" | "decrypt_error";

/** A TLS alert that ends the handshake (RFC 9846 section 6.2), with the rule that sent it. */
export class TlsAlert extends Error {
  constructor(readonly alert: AlertName, readonly why: string) {
    super(`${alert}: ${why}`);
  }
}

const Q = 3329;

/**
 * FIPS 203 section 7.2: the type check (384k + 32 bytes, 1184 for ML-KEM-768) and the modulus
 * check, ByteEncode12(ByteDecode12(ek[0:384k])) = ek[0:384k], that is every 12-bit value below q.
 */
export function encapsulationKeyCheck(ek: Uint8Array): void {
  if (ek.length !== SIZES.encapsulationKey) {
    throw new TlsAlert("illegal_parameter", `the encapsulation key is ${ek.length} bytes, not ${SIZES.encapsulationKey} (FIPS 203 section 7.2, type check)`);
  }
  for (let i = 0; i < 1152; i += 3) {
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
  if (peerShare.length !== SIZES.x25519) throw new TlsAlert("illegal_parameter", `an X25519 share is 32 bytes, not ${peerShare.length}`);
  let out: Uint8Array;
  try {
    out = x25519.getSharedSecret(privateKey, peerShare);
  } catch {
    throw zero(); // @noble/curves refuses an all-zero output itself
  }
  if (out.every((b) => b === 0)) throw zero();
  return out;
}

export interface ClientKeys {
  group: GroupName;
  /** The ML-KEM-768 decapsulation key and encapsulation key (X25519MLKEM768 only). */
  dk?: Uint8Array;
  ek?: Uint8Array;
  xPrivate: Uint8Array;
  xPublic: Uint8Array;
  /** The key_exchange of the client's KeyShareEntry. */
  share: Uint8Array;
}

/** The client's share: its X25519 public key, or for X25519MLKEM768 the encapsulation key and then it. */
export function clientShare(group: GroupName, random: (n: number) => Uint8Array): ClientKeys {
  const xPrivate = random(32);
  const xPublic = x25519.getPublicKey(xPrivate);
  if (group === "x25519") return { group, xPrivate, xPublic, share: xPublic };
  const { publicKey: ek, secretKey: dk } = ml_kem768.keygen(random(64));
  return { group, dk, ek, xPrivate, xPublic, share: concat(ek, xPublic) };
}

export interface ServerResult {
  /** The key_exchange of the server's KeyShareEntry. */
  share: Uint8Array;
  ciphertext?: Uint8Array;
  kemSharedSecret?: Uint8Array;
  x25519SharedSecret: Uint8Array;
  sharedSecret: Uint8Array;
}

/** The server's side: check the client's share, encapsulate to it, and make its own share. */
export function serverRespond(group: GroupName, clientShareBytes: Uint8Array, random: (n: number) => Uint8Array): ServerResult {
  const xPrivate = random(32);
  const xPublic = x25519.getPublicKey(xPrivate);
  if (group === "x25519") {
    const s = x25519Shared(xPrivate, clientShareBytes);
    return { share: xPublic, x25519SharedSecret: s, sharedSecret: s };
  }
  if (clientShareBytes.length !== SIZES.clientShare) {
    throw new TlsAlert("illegal_parameter", `the client share is ${clientShareBytes.length} bytes, not ${SIZES.clientShare} (RFC 10024 section 4.1)`);
  }
  const ek = clientShareBytes.subarray(0, SIZES.encapsulationKey);
  encapsulationKeyCheck(ek);
  const { cipherText, sharedSecret: kem } = ml_kem768.encapsulate(ek, random(32));
  const x = x25519Shared(xPrivate, clientShareBytes.subarray(SIZES.encapsulationKey));
  return { share: concat(cipherText, xPublic), ciphertext: cipherText, kemSharedSecret: kem, x25519SharedSecret: x, sharedSecret: concat(kem, x) };
}

/** The client's side: check the server's share, decapsulate, and finish the shared secret. */
export function clientFinish(keys: ClientKeys, serverShareBytes: Uint8Array):
  { kemSharedSecret?: Uint8Array; x25519SharedSecret: Uint8Array; sharedSecret: Uint8Array } {
  if (keys.group === "x25519") {
    const s = x25519Shared(keys.xPrivate, serverShareBytes);
    return { x25519SharedSecret: s, sharedSecret: s };
  }
  if (serverShareBytes.length !== SIZES.serverShare) {
    throw new TlsAlert("illegal_parameter", `the server share is ${serverShareBytes.length} bytes, not ${SIZES.serverShare}: `
      + "its ciphertext's length does not match X25519MLKEM768 (RFC 10024 section 4.2)");
  }
  let kem: Uint8Array;
  try {
    kem = ml_kem768.decapsulate(serverShareBytes.subarray(0, SIZES.ciphertext), keys.dk!);
  } catch (e) {
    throw new TlsAlert("internal_error", `ML-KEM decapsulation failed (${(e as Error).message}; RFC 10024 section 4.2)`);
  }
  const x = x25519Shared(keys.xPrivate, serverShareBytes.subarray(SIZES.ciphertext));
  return { kemSharedSecret: kem, x25519SharedSecret: x, sharedSecret: concat(kem, x) };
}
