/**
 * DER (ITU-T X.690) encoding and decoding, for the part of X.509 the PKI lab needs.
 *
 * Distinguished Encoding Rules only: a reader that accepted BER would let two
 * different byte strings stand for one certificate, and a signature is over the
 * bytes. So the reader refuses what DER forbids -- the indefinite length, a long
 * length form where the short one fits, a length with leading zero octets, an
 * INTEGER or OID with redundant leading octets, a BOOLEAN other than 00 or FF,
 * unused bits that are not zero -- and refuses data left over after the outer
 * element. Tags are the single-octet form only (numbers 0..30), which is all of
 * X.509, PKCS #8 and the RFC 9881 / RFC 10073 structures use.
 *
 * Every node keeps the exact bytes it was read from (`raw`): a certificate's
 * signature is verified over the TBSCertificate's bytes as received, never over
 * a re-encoding.
 */

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  ENUMERATED: 0x0a,
  UTF8String: 0x0c,
  PrintableString: 0x13,
  IA5String: 0x16,
  UTCTime: 0x17,
  GeneralizedTime: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
} as const;

/** One decoded element. */
export interface DerNode {
  /** The identifier octet, class and constructed bit included (0x30 for SEQUENCE). */
  tag: number;
  /** Tag class: 0 universal, 1 application, 2 context-specific, 3 private. */
  cls: number;
  constructed: boolean;
  /** The tag number, 0..30. */
  number: number;
  /** The contents octets. */
  value: Uint8Array;
  /** Identifier, length and contents octets, exactly as read. */
  raw: Uint8Array;
  /** The children of a constructed element; empty for a primitive one. */
  children: DerNode[];
}

export class DerError extends Error {
  constructor(message: string, readonly offset: number) {
    super(offset >= 0 ? `DER at byte ${offset}: ${message}` : `DER: ${message}`);
    this.name = "DerError";
  }
}

function readNode(buf: Uint8Array, start: number, end: number): DerNode {
  if (start >= end) throw new DerError("expected an element, found the end", start);
  const tag = buf[start];
  const number = tag & 0x1f;
  if (number === 0x1f) throw new DerError("high-tag-number form is not supported", start);
  let pos = start + 1;
  if (pos >= end) throw new DerError("no length octet", pos);
  const first = buf[pos++];
  let length: number;
  if (first < 0x80) {
    length = first;
  } else if (first === 0x80) {
    throw new DerError("indefinite length is not DER", pos - 1);
  } else {
    const n = first & 0x7f;
    if (n > 4) throw new DerError(`a ${n}-octet length is too long`, pos - 1);
    if (pos + n > end) throw new DerError("length octets run past the end", pos);
    if (buf[pos] === 0) throw new DerError("length has a leading zero octet", pos);
    length = 0;
    for (let i = 0; i < n; i++) length = length * 256 + buf[pos++];
    if (length < 0x80) throw new DerError("long length form used for a short length", start + 1);
  }
  if (pos + length > end) throw new DerError(`length ${length} runs past the end`, start + 1);
  const value = buf.subarray(pos, pos + length);
  const constructed = (tag & 0x20) !== 0;
  const children: DerNode[] = [];
  if (constructed) {
    let p = pos;
    while (p < pos + length) {
      const child = readNode(buf, p, pos + length);
      children.push(child);
      p += child.raw.length;
    }
  }
  return {
    tag, cls: tag >> 6, constructed, number, value, children,
    raw: buf.subarray(start, pos + length),
  };
}

/** Decode one DER element that must fill `bytes` exactly. */
export function decode(bytes: Uint8Array): DerNode {
  const node = readNode(bytes, 0, bytes.length);
  if (node.raw.length !== bytes.length) {
    throw new DerError(`${bytes.length - node.raw.length} bytes left after the element`, node.raw.length);
  }
  return node;
}

/** The node itself if it carries `tag`, else an error naming what was expected. */
export function expect(node: DerNode | undefined, tag: number, what: string): DerNode {
  if (!node) throw new DerError(`${what} is missing`, -1);
  if (node.tag !== tag) {
    throw new DerError(`${what}: expected tag 0x${tag.toString(16)}, found 0x${node.tag.toString(16)}`, -1);
  }
  return node;
}

export function readInteger(node: DerNode): bigint {
  const v = expect(node, TAG.INTEGER, "INTEGER").value;
  if (v.length === 0) throw new DerError("empty INTEGER", -1);
  if (v.length > 1 && ((v[0] === 0x00 && v[1] < 0x80) || (v[0] === 0xff && v[1] >= 0x80))) {
    throw new DerError("INTEGER has a redundant leading octet", -1);
  }
  let x = 0n;
  for (const b of v) x = (x << 8n) | BigInt(b);
  if (v[0] & 0x80) x -= 1n << BigInt(8 * v.length);
  return x;
}

/** An ENUMERATED, read with INTEGER's rules (X.690 section 8.4). */
export function readEnumerated(node: DerNode): number {
  const e = expect(node, TAG.ENUMERATED, "ENUMERATED");
  return Number(readInteger({ ...e, tag: TAG.INTEGER }));
}

export function readOid(node: DerNode): string {
  const v = expect(node, TAG.OID, "OBJECT IDENTIFIER").value;
  if (v.length === 0) throw new DerError("empty OBJECT IDENTIFIER", -1);
  const arcs: bigint[] = [];
  let x = 0n;
  let fresh = true;
  for (let i = 0; i < v.length; i++) {
    if (fresh && v[i] === 0x80) throw new DerError("OID arc has a redundant leading octet", -1);
    fresh = false;
    x = (x << 7n) | BigInt(v[i] & 0x7f);
    if ((v[i] & 0x80) === 0) {
      arcs.push(x);
      x = 0n;
      fresh = true;
    } else if (i === v.length - 1) {
      throw new DerError("OID ends inside an arc", -1);
    }
  }
  const first = arcs[0] < 40n ? 0n : arcs[0] < 80n ? 1n : 2n;
  return [first, arcs[0] - first * 40n, ...arcs.slice(1)].join(".");
}

/** The bits of a BIT STRING whose unused-bits count must be zero (keys and signatures). */
export function readBitStringBytes(node: DerNode): Uint8Array {
  const v = expect(node, TAG.BIT_STRING, "BIT STRING").value;
  if (v.length === 0) throw new DerError("BIT STRING without its unused-bits octet", -1);
  if (v[0] !== 0) throw new DerError(`BIT STRING has ${v[0]} unused bits, expected 0`, -1);
  return v.subarray(1);
}

export function readBoolean(node: DerNode): boolean {
  const v = expect(node, TAG.BOOLEAN, "BOOLEAN").value;
  if (v.length !== 1 || (v[0] !== 0x00 && v[0] !== 0xff)) throw new DerError("BOOLEAN is not 00 or FF", -1);
  return v[0] === 0xff;
}

/**
 * A UTC date from its fields. Date.UTC reads a year from 0 to 99 as 1900 to 1999, so the year is set apart: a
 * GeneralizedTime of year 0000, the "widest validity" a certificate can name, stays year 0.
 */
function utcDate(year: number, month: number, day: number, hours: number, minutes: number, seconds: number): Date {
  const d = new Date(Date.UTC(2000, month - 1, day, hours, minutes, seconds));
  d.setUTCFullYear(year, month - 1, day);
  return d;
}

/** UTCTime or GeneralizedTime in the forms RFC 5280 allows for a certificate's validity (section 4.1.2): seconds, and Z. */
export function readTime(node: DerNode): Date {
  const s = new TextDecoder().decode(node.value);
  let m: RegExpMatchArray | null;
  if (node.tag === TAG.UTCTime && (m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/))) {
    const yy = Number(m[1]);
    return utcDate(yy < 50 ? 2000 + yy : 1900 + yy, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  if (node.tag === TAG.GeneralizedTime && (m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/))) {
    return utcDate(Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  throw new DerError(`not a time RFC 5280 allows: ${JSON.stringify(s)}`, -1);
}

// --- Encoding --------------------------------------------------------------------------

function lengthOctets(n: number): number[] {
  if (n < 0x80) return [n];
  const out: number[] = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) out.unshift(x & 0xff);
  return [0x80 | out.length, ...out];
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function tlv(tag: number, value: Uint8Array): Uint8Array {
  return concat(Uint8Array.from([tag, ...lengthOctets(value.length)]), value);
}

export const seq = (...children: Uint8Array[]) => tlv(TAG.SEQUENCE, concat(...children));
export const set = (...children: Uint8Array[]) => tlv(TAG.SET, concat(...children));
export const octetString = (b: Uint8Array) => tlv(TAG.OCTET_STRING, b);
export const bitString = (b: Uint8Array) => tlv(TAG.BIT_STRING, concat(Uint8Array.of(0), b));
export const utf8String = (s: string) => tlv(TAG.UTF8String, new TextEncoder().encode(s));
export const boolean = (b: boolean) => tlv(TAG.BOOLEAN, Uint8Array.of(b ? 0xff : 0x00));
/** An ENUMERATED with a small non-negative value (a CRLReason, RFC 5280 section 5.3.1). */
export const enumerated = (n: number) => tlv(TAG.ENUMERATED, integer(n).subarray(2));
/** A context-specific tag [n], constructed (EXPLICIT) or primitive (IMPLICIT on a primitive type). */
export const context = (n: number, value: Uint8Array, constructed = true) =>
  tlv(0x80 | (constructed ? 0x20 : 0) | n, value);

export function integer(x: bigint | number): Uint8Array {
  let v = BigInt(x);
  const bytes: number[] = [];
  if (v === 0n) bytes.push(0);
  const negative = v < 0n;
  while (v !== 0n && v !== -1n) {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
  }
  if (negative && (bytes.length === 0 || (bytes[0] & 0x80) === 0)) bytes.unshift(0xff);
  if (!negative && bytes[0] & 0x80) bytes.unshift(0);
  return tlv(TAG.INTEGER, Uint8Array.from(bytes));
}

export function oid(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map((a) => BigInt(a));
  if (arcs.length < 2 || arcs[0] > 2n || (arcs[0] < 2n && arcs[1] > 39n)) {
    throw new Error(`not an OID: ${dotted}`);
  }
  const out: number[] = [];
  for (const arc of [arcs[0] * 40n + arcs[1], ...arcs.slice(2)]) {
    const chunk: number[] = [Number(arc & 0x7fn)];
    for (let a = arc >> 7n; a > 0n; a >>= 7n) chunk.unshift(Number(a & 0x7fn) | 0x80);
    out.push(...chunk);
  }
  return tlv(TAG.OID, Uint8Array.from(out));
}

/** RFC 5280's rule for validity times (section 4.1.2): UTCTime through 2049, GeneralizedTime from 2050. */
export function time(d: Date): Uint8Array {
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  const body = `${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}` +
    `${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  const y = d.getUTCFullYear();
  if (y >= 1950 && y < 2050) return tlv(TAG.UTCTime, new TextEncoder().encode(`${p(y % 100)}${body}`));
  return tlv(TAG.GeneralizedTime, new TextEncoder().encode(`${p(y, 4)}${body}`));
}

// --- PEM (RFC 7468) ------------------------------------------------------------------

/** Standard base64 (RFC 4648 section 4), whitespace ignored, decoded strictly. */
export function fromBase64(text: string): Uint8Array {
  const b64 = text.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) throw new Error("not base64");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** Every PEM block in `text` with the given label, its base64 decoded strictly. */
export function pemBlocks(text: string, label: string): Uint8Array[] {
  const re = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`, "g");
  if (text.includes(`-----BEGIN ${label}-----`) && text.search(re) < 0) throw new Error(`the ${label} block has no END line`);
  return [...text.matchAll(re)].map((m) => {
    try {
      return fromBase64(m[1]);
    } catch {
      throw new Error(`the ${label} block is not base64`);
    }
  });
}

export function toPem(label: string, der: Uint8Array): string {
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/(.{64})/g, "$1\n").replace(/\n$/, "");
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

export function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
