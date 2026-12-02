/**
 * OpenPGP packets as RFC 9580 frames them, for the OpenPGP lab: the ASCII armor's base64, packet headers
 * (section 4.2, the old and the new format, partial body lengths included), version 6 key packets
 * (section 5.5.2) and their fingerprints (section 5.5.4), and the version 6 PKESK (section 5.1) and
 * signature (section 5.2.3) packets. Only what RFC 9980's samples use is read; anything else is refused
 * with a reason rather than guessed at.
 */
import { sha256 } from "@noble/hashes/sha2.js";

export interface Packet {
  /** The packet type ID (RFC 9580 section 5). */
  tag: number;
  body: Uint8Array;
}

export const PACKET = { pkesk: 1, signature: 2, onePassSignature: 4, secretKey: 5, publicKey: 6, secretSubkey: 7, literal: 11,
  userId: 13, publicSubkey: 14, seipd: 18 } as const;

const u32 = (b: Uint8Array, i: number) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
export const be32 = (n: number) => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

/** The octets of an ASCII armor (RFC 9580 section 6): its BEGIN and END lines, headers and checksum line left out. */
export function dearmor(text: string): Uint8Array {
  const lines = text.split(/\r?\n/).map((l) => l.trim());
  const body = lines.filter((l) => l && !l.startsWith("-----") && !/^[A-Za-z-]+: /.test(l) && !/^=[A-Za-z0-9+/]{4}$/.test(l));
  const b64 = body.join("");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new Error("the armor's body is not base64");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** Each packet in `bytes`, its header read as RFC 9580 section 4.2 defines it. */
export function readPackets(bytes: Uint8Array): Packet[] {
  const out: Packet[] = [];
  let i = 0;
  const need = (n: number) => {
    if (i + n > bytes.length) throw new Error(`a packet runs past the end of the data at octet ${i}`);
  };
  while (i < bytes.length) {
    const h = bytes[i++];
    if (!(h & 0x80)) throw new Error(`octet ${i - 1} is not a packet header (its first bit is 0)`);
    if (h & 0x40) {
      // The new format: a one-, two- or five-octet length, or partial body lengths (section 4.2.1, partial body lengths).
      const tag = h & 0x3f;
      const parts: Uint8Array[] = [];
      for (;;) {
        need(1);
        const o = bytes[i++];
        let n: number;
        let partial = false;
        if (o < 192) n = o;
        else if (o < 224) {
          need(1);
          n = ((o - 192) << 8) + bytes[i++] + 192;
        } else if (o === 255) {
          need(4);
          n = u32(bytes, i);
          i += 4;
        } else {
          n = 1 << (o & 0x1f);
          partial = true;
        }
        need(n);
        parts.push(bytes.subarray(i, i + n));
        i += n;
        if (!partial) break;
      }
      out.push({ tag, body: concat(...parts) });
    } else {
      // The legacy format: the tag in bits 5-2, the length type in bits 1-0 (an indeterminate length is refused).
      const tag = (h >> 2) & 0x0f;
      const type = h & 3;
      if (type === 3) throw new Error("a legacy packet of indeterminate length is not read here");
      const size = [1, 2, 4][type];
      need(size);
      let n = 0;
      for (let k = 0; k < size; k++) n = n * 256 + bytes[i++];
      need(n);
      out.push({ tag, body: bytes.subarray(i, i + n) });
      i += n;
    }
  }
  return out;
}

export interface V6Key {
  version: 6;
  created: number;
  algorithm: number;
  /** The algorithm-specific public key material. */
  material: Uint8Array;
  /** The public key packet's body: what the fingerprint hashes. */
  publicBody: Uint8Array;
  /** What follows the public part in a secret key packet; empty in a public one. */
  secretPart: Uint8Array;
}

/** A version 6 key packet (RFC 9580 section 5.5.2): version, creation time, algorithm, material length, material. */
export function readV6Key(body: Uint8Array): V6Key {
  if (body[0] !== 6) throw new Error(`a version ${body[0]} key; only version 6 keys are read here`);
  if (body.length < 10) throw new Error("a version 6 key packet shorter than its fixed fields");
  const length = u32(body, 6);
  const end = 10 + length;
  if (end > body.length) throw new Error("the key material runs past the packet");
  return { version: 6, created: u32(body, 1), algorithm: body[5], material: body.subarray(10, end), publicBody: body.subarray(0, end),
    secretPart: body.subarray(end) };
}

/** RFC 9580 section 5.5.4 (version 6 fingerprints): SHA-256 over 0x9B, a four-octet length and the public key packet's body. */
export function fingerprintV6(publicBody: Uint8Array): Uint8Array {
  return sha256(concat(Uint8Array.of(0x9b), be32(publicBody.length), publicBody));
}

/**
 * The secret key material of an unencrypted version 6 secret key packet (S2K usage 0; RFC 9580 section 5.5.3:
 * no checksum follows it in version 6). An encrypted one is refused: the lab's samples are not encrypted.
 */
export function v6SecretMaterial(key: V6Key): Uint8Array {
  if (key.secretPart.length === 0) throw new Error("a public key has no secret material");
  if (key.secretPart[0] !== 0) throw new Error(`S2K usage ${key.secretPart[0]}: an encrypted secret key is not read here`);
  return key.secretPart.subarray(1);
}

export interface PkeskV6 {
  /** The recipient's key version and fingerprint, if given. */
  keyVersion?: number;
  fingerprint?: Uint8Array;
  algorithm: number;
  /** The algorithm-specific fields that follow. */
  fields: Uint8Array;
}

/** A version 6 PKESK (RFC 9580 section 5.1.2). */
export function readPkeskV6(body: Uint8Array): PkeskV6 {
  if (body[0] !== 6) throw new Error(`a version ${body[0]} PKESK; only version 6 is read here`);
  const n = body[1];
  const fp = body.subarray(2, 2 + n);
  return { ...(n ? { keyVersion: fp[0], fingerprint: fp.subarray(1) } : {}), algorithm: body[2 + n], fields: body.subarray(3 + n) };
}

export interface SignatureV6 {
  version: 6;
  type: number;
  algorithm: number;
  hashAlgorithm: number;
  /** The hashed part: version through the hashed subpackets, as section 5.2.4 hashes it. */
  hashedPart: Uint8Array;
  /** The left 16 bits of the signed hash. */
  left16: Uint8Array;
  salt: Uint8Array;
  /** The algorithm-specific signature fields. */
  material: Uint8Array;
}

/** A version 6 signature packet (RFC 9580 section 5.2.3). */
export function readSignatureV6(body: Uint8Array): SignatureV6 {
  if (body[0] !== 6) throw new Error(`a version ${body[0]} signature; only version 6 is read here`);
  const hashedLength = u32(body, 4);
  let k = 8 + hashedLength;
  const hashedPart = body.subarray(0, k);
  const unhashedLength = u32(body, k);
  k += 4 + unhashedLength;
  const left16 = body.subarray(k, k + 2);
  k += 2;
  const saltLength = body[k++];
  const salt = body.subarray(k, k + saltLength);
  k += saltLength;
  return { version: 6, type: body[1], algorithm: body[2], hashAlgorithm: body[3], hashedPart, left16, salt, material: body.subarray(k) };
}

/** The data a signature of `type` hashes (RFC 9580 section 5.2.1): a text document's line endings as CR LF. */
export function canonical(type: number, data: Uint8Array): Uint8Array {
  if (type !== 0x01) return data;
  const text = new TextDecoder().decode(data).replace(/\r?\n/g, "\r\n");
  return new TextEncoder().encode(text);
}

/** A Literal Data packet's contents (RFC 9580 section 5.9): format, file name, date, then the data. */
export function readLiteral(body: Uint8Array): { format: string; fileName: string; date: number; data: Uint8Array } {
  const nameLength = body[1];
  return { format: String.fromCharCode(body[0]), fileName: new TextDecoder().decode(body.subarray(2, 2 + nameLength)),
    date: u32(body, 2 + nameLength), data: body.subarray(6 + nameLength) };
}
