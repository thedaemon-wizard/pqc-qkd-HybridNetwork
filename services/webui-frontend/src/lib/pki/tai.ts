/**
 * Trust anchor IDs, draft-ietf-tls-trust-anchor-ids-08 (an Internet-Draft of 2 December 2026, work in progress),
 * which Merkle Tree Certificates use to name a CA, its logs, its landmarks and its cosigners.
 *
 * A trust anchor ID is a relative OID under 1.3.6.1.4.1 (section 4). It has three forms: the binary one TLS
 * carries (the contents octets of the RELATIVE-OID's DER, at most 32 bytes), the DER one, and dotted decimal. As
 * section 8 recommends, this file keeps IDs in their binary form and compares bytes; it converts to decimal only
 * to show them, with bigint, so that no component overflows.
 *
 * It also holds:
 * - the distinguished name a CA ID makes (section 4.1), with its RFC 4514 string;
 * - trust anchor ID patterns, in bytes and in text, and the byte procedure of section 5.3.1 that decides whether a
 *   pattern contains an ID, which fails on an invalid ID or pattern rather than guessing;
 * - whether a candidate path matches the IDs a relying party sent (section 5.3), and the RequestedTrustAnchorList
 *   that carries them (section 5.1);
 * - the CertificatePropertyList (section 7) and its PEM form (section 7.3). -08 defines two properties and reserves
 *   type 2, which -07 used for trust_anchor_negotiation: like any type it does not recognise, a reader keeps it aside
 *   and acts on nothing in it (section 7: authenticating parties MUST ignore unrecognized types), once the list has
 *   passed the checks every list must (sorted by type, no type twice).
 *
 * Known answers: the draft's own examples and Appendix B, in tai.test.ts (checklist row 4.4h.21).
 */
import { concat, DerError, oid, set, seq, tlv, type DerNode } from "./der";

/** The tag of a RELATIVE-OID (X.680 section 33). */
export const RELATIVE_OID_TAG = 0x0d;
/** Section 4: a trust anchor ID's binary representation is at most 32 bytes. */
export const MAX_TAI_BYTES = 32;
/** id-rdna-trustAnchorID, { id-pkix rdna(25) 3 } (section 4.1). */
export const ID_RDNA_TRUST_ANCHOR_ID = "1.3.6.1.5.5.7.25.3";
/** The prefix a trust anchor ID is relative to (section 4). */
export const PEN_PREFIX = "1.3.6.1.4.1";

/** One component in base-128, most significant group first, the high bit set on all but the last byte. */
export function encodeComponent(v: bigint): Uint8Array {
  if (v < 0n) throw new RangeError(`a component is not negative: ${v}`);
  const out: number[] = [Number(v & 0x7fn)];
  for (let x = v >> 7n; x > 0n; x >>= 7n) out.unshift(Number(x & 0x7fn) | 0x80);
  return Uint8Array.from(out);
}

/**
 * Section 5.3.1's "remove an encoded base-128 integer": the number of bytes the next component takes at `at`, or
 * an error: nothing left, a leading 0x80 (not minimal), or no final byte (truncated).
 */
function nextComponentLength(bytes: Uint8Array, at: number): number | string {
  if (at >= bytes.length) return "no more values";
  if (bytes[at] === 0x80) return "a value is not minimally encoded";
  for (let i = at; i < bytes.length; i++) if ((bytes[i] & 0x80) === 0) return i - at + 1;
  return "a value is truncated";
}

function decodeComponent(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 7n) | BigInt(b & 0x7f);
  return v;
}

/** The components of a binary trust anchor ID, or why it is not one. */
export function taiComponents(bin: Uint8Array): bigint[] | string {
  if (bin.length === 0) return "a trust anchor ID is not empty";
  if (bin.length > MAX_TAI_BYTES) return `a trust anchor ID is at most ${MAX_TAI_BYTES} bytes, this is ${bin.length}`;
  const out: bigint[] = [];
  for (let at = 0; at < bin.length; ) {
    const n = nextComponentLength(bin, at);
    if (typeof n === "string") return n;
    out.push(decodeComponent(bin.subarray(at, at + n)));
    at += n;
  }
  return out;
}

export function isTrustAnchorId(bin: Uint8Array): boolean {
  return Array.isArray(taiComponents(bin));
}

/** The binary representation of a dotted-decimal trust anchor ID, such as "32473.1". Leading zeros are refused. */
export function taiFromDotted(dotted: string): Uint8Array {
  if (!/^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$/.test(dotted)) throw new RangeError(`not a trust anchor ID in dotted decimal: "${dotted}"`);
  const bin = concat(...dotted.split(".").map((c) => encodeComponent(BigInt(c))));
  if (bin.length > MAX_TAI_BYTES) throw new RangeError(`${dotted} is ${bin.length} bytes; a trust anchor ID is at most ${MAX_TAI_BYTES}`);
  return bin;
}

/** The dotted-decimal (ASCII) representation of a binary trust anchor ID. */
export function taiToDotted(bin: Uint8Array): string {
  const c = taiComponents(bin);
  if (typeof c === "string") throw new RangeError(c);
  return c.join(".");
}

/** The ID with more components appended, such as a log ID {caID 0 N} (MTC section 5.2). */
export function taiChild(parent: Uint8Array, ...components: (bigint | number)[]): Uint8Array {
  const bin = concat(parent, ...components.map((c) => encodeComponent(BigInt(c))));
  if (bin.length > MAX_TAI_BYTES) throw new RangeError(`the ID would be ${bin.length} bytes; a trust anchor ID is at most ${MAX_TAI_BYTES}`);
  return bin;
}

/** The DER encoding: a RELATIVE-OID around the binary representation. */
export function taiDer(bin: Uint8Array): Uint8Array {
  return tlv(RELATIVE_OID_TAG, bin);
}

/** The binary representation from a RELATIVE-OID node, or an error naming what is wrong. */
export function readRelativeOid(node: DerNode): Uint8Array {
  if (node.tag !== RELATIVE_OID_TAG) throw new DerError(`expected a RELATIVE-OID, found tag 0x${node.tag.toString(16)}`, -1);
  const c = taiComponents(node.value);
  if (typeof c === "string") throw new DerError(c, -1);
  return node.value;
}

/** Section 4.1: the distinguished name of a trust anchor ID, one RDN of one attribute. */
export function taiName(bin: Uint8Array): Uint8Array {
  return seq(set(seq(oid(ID_RDNA_TRUST_ANCHOR_ID), taiDer(bin))));
}

/** The RFC 4514 string of that name: the attribute type in dotted form and its DER value in hex. */
export function taiNameString(bin: Uint8Array): string {
  const hex = Array.from(taiDer(bin), (b) => b.toString(16).padStart(2, "0")).join("");
  return `${ID_RDNA_TRUST_ANCHOR_ID}=#${hex}`;
}

// --- Patterns (section 5.3.1) ----------------------------------------------------------------------------------------

/** One pair of a pattern; max null is infinity. */
export interface PatternPair {
  min: bigint;
  max: bigint | null;
}

/** The byte representation of a pattern: each min and max in base-128, infinity as 0x80. */
export function encodePattern(pairs: readonly PatternPair[]): Uint8Array {
  return concat(...pairs.flatMap((p) => [encodeComponent(p.min), p.max === null ? Uint8Array.of(0x80) : encodeComponent(p.max)]));
}

/** A pattern from its text form, such as "32473.{123-456}.{789-}". */
export function patternFromText(text: string): PatternPair[] {
  const num = "(0|[1-9][0-9]*)";
  const pair = new RegExp(`^(?:${num}|\\{${num}-${num}?\\})$`);
  return text.split(".").map((part) => {
    const m = pair.exec(part);
    if (!m) throw new RangeError(`not a pattern: "${text}" (at "${part}")`);
    if (m[1] !== undefined) return { min: BigInt(m[1]), max: BigInt(m[1]) };
    return { min: BigInt(m[2]), max: m[3] === undefined ? null : BigInt(m[3]) };
  });
}

/** The text form of a pattern. */
export function patternToText(pairs: readonly PatternPair[]): string {
  return pairs.map((p) => (p.max === p.min ? `${p.min}` : p.max === null ? `{${p.min}-}` : `{${p.min}-${p.max}}`)).join(".");
}

/** The pairs of a pattern's byte representation, or why it is not one. */
export function decodePattern(bytes: Uint8Array): PatternPair[] | string {
  const out: PatternPair[] = [];
  for (let at = 0; at < bytes.length; ) {
    const n = nextComponentLength(bytes, at);
    if (typeof n === "string") return `min: ${n}`;
    const min = decodeComponent(bytes.subarray(at, at + n));
    at += n;
    if (at < bytes.length && bytes[at] === 0x80) {
      out.push({ min, max: null });
      at += 1;
      continue;
    }
    const m = nextComponentLength(bytes, at);
    if (typeof m === "string") return `max: ${m}`;
    out.push({ min, max: decodeComponent(bytes.subarray(at, at + m)) });
    at += m;
  }
  return out;
}

/** Section 5.3.1: compare two encoded base-128 integers, by length and then bytes. */
function compareEncoded(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

/**
 * Section 5.3.1: whether `pattern` contains `id`, both in their byte representations, by the draft's procedure on
 * bytes. It fails, so returns false, when either is not a valid byte representation (Appendix B.1).
 */
export function patternContains(pattern: Uint8Array, id: Uint8Array): boolean {
  let p = 0;
  let i = 0;
  const take = (bytes: Uint8Array, at: number): Uint8Array | null => {
    const n = nextComponentLength(bytes, at);
    return typeof n === "string" ? null : bytes.subarray(at, at + n);
  };
  while (i < id.length) {
    const v = take(id, i);
    if (!v) return false;
    i += v.length;
    const min = take(pattern, p);
    if (!min) return false;
    p += min.length;
    if (compareEncoded(v, min) < 0) return false;
    if (p < pattern.length && pattern[p] === 0x80) {
      p += 1;
      continue;
    }
    const max = take(pattern, p);
    if (!max) return false;
    p += max.length;
    if (compareEncoded(max, v) < 0) return false;
  }
  return p === pattern.length;
}

// --- Matching and the TLS extension (sections 5.1 and 5.3) ----------------------------------------------------------

/** What section 5.3 configures for a candidate certification path. */
export interface CandidatePath {
  /** The trust anchor ID of the CA that issued it. */
  id: Uint8Array;
  /** The patterns of the trust anchor groups known to contain that CA. */
  groups: readonly Uint8Array[];
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, k) => x === b[k]);

/** Why a candidate matches the requested IDs (section 5.3), or null when it does not. */
export function matchCandidate(path: CandidatePath, requested: readonly Uint8Array[]): { id: Uint8Array; by: "id" | "group"; pattern?: Uint8Array } | null {
  for (const id of requested) if (sameBytes(id, path.id)) return { id, by: "id" };
  for (const id of requested) for (const pattern of path.groups) if (patternContains(pattern, id)) return { id, by: "group", pattern };
  return null;
}

const u16 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
const u8vector = (b: Uint8Array) => {
  if (b.length > 0xff) throw new RangeError(`${b.length} bytes do not fit a one-byte length`);
  return concat(Uint8Array.of(b.length), b);
};
export const u16vector = (b: Uint8Array) => {
  if (b.length > 0xffff) throw new RangeError(`${b.length} bytes do not fit a two-byte length`);
  return concat(u16(b.length), b);
};

/** Section 5.1: the extension_data a relying party sends, TrustAnchorID RequestedTrustAnchorList<0..2^16-1>. */
export function encodeRequestedTrustAnchors(ids: readonly Uint8Array[]): Uint8Array {
  for (const id of ids) if (!isTrustAnchorId(id)) throw new RangeError(`not a trust anchor ID: ${taiComponents(id)}`);
  return u16vector(concat(...ids.map(u8vector)));
}

/** Reads a RequestedTrustAnchorList, refusing a malformed one. */
export function decodeRequestedTrustAnchors(data: Uint8Array): Uint8Array[] {
  const r = new Reader(data);
  const list = r.vector(2);
  r.end("RequestedTrustAnchorList");
  const ids: Uint8Array[] = [];
  const lr = new Reader(list);
  while (!lr.done()) {
    const id = lr.vector(1);
    if (id.length < 1 || id.length > MAX_TAI_BYTES) throw new RangeError(`a TrustAnchorID is 1 to ${MAX_TAI_BYTES} bytes, this is ${id.length}`);
    ids.push(id);
  }
  return ids;
}

// --- Certificate properties (section 7) ----------------------------------------------------------------------------

export const PROPERTY = { trustAnchorId: 0, trustAnchorGroups: 1 } as const;
/** Section 7: "2 is reserved by older versions of this protocol" (-07's trust_anchor_negotiation). */
export const RESERVED_PROPERTY_TYPE = 2;

export interface CertificateProperty {
  type: number;
  data: Uint8Array;
}

/**
 * What the two properties -08 defines say. Any other type, the reserved type 2 among them, is kept as it is in
 * `others`: nothing here acts on it, as section 7 says of unrecognized types, and it is written back unchanged.
 */
export interface PathProperties {
  id?: Uint8Array;
  groups?: Uint8Array[];
  others?: CertificateProperty[];
}

/** Section 7: a CertificatePropertyList, sorted by type with no type twice. */
export function encodeCertificateProperties(props: PathProperties): Uint8Array {
  const list: CertificateProperty[] = [];
  if (props.id) list.push({ type: PROPERTY.trustAnchorId, data: props.id });
  if (props.groups) {
    if (props.groups.length === 0) throw new RangeError("TrustAnchorIDPatternList holds at least one pattern");
    list.push({ type: PROPERTY.trustAnchorGroups, data: u16vector(concat(...props.groups.map(u8vector))) });
  }
  list.push(...(props.others ?? []));
  list.sort((a, b) => a.type - b.type);
  list.forEach((p, k) => {
    if (k > 0 && list[k - 1].type === p.type) throw new RangeError(`property type ${p.type} twice`);
  });
  return u16vector(concat(...list.map((p) => concat(u16(p.type), u16vector(p.data)))));
}

/** Reads a CertificatePropertyList, refusing what section 7 says parsers MUST reject. */
export function decodeCertificateProperties(data: Uint8Array): PathProperties {
  const r = new Reader(data);
  const list = new Reader(r.vector(2));
  r.end("CertificatePropertyList");
  const out: PathProperties = {};
  let last = -1;
  while (!list.done()) {
    const type = list.u16();
    if (type <= last) throw new RangeError(type === last ? `property type ${type} twice` : `property type ${type} after ${last}: not sorted`);
    last = type;
    const value = list.vector(2);
    if (type === PROPERTY.trustAnchorId) {
      if (!isTrustAnchorId(value)) throw new RangeError(`trust_anchor_id: ${taiComponents(value)}`);
      out.id = value;
    } else if (type === PROPERTY.trustAnchorGroups) {
      const vr = new Reader(value);
      const patterns = new Reader(vr.vector(2));
      vr.end("trust_anchor_groups");
      const groups: Uint8Array[] = [];
      while (!patterns.done()) groups.push(patterns.vector(1));
      if (groups.length === 0) throw new RangeError("trust_anchor_groups holds no pattern");
      out.groups = groups;
    } else {
      (out.others ??= []).push({ type, data: value });
    }
  }
  return out;
}

/** A big-endian reader for TLS presentation-language structures that refuses to read past the end. */
export class Reader {
  private at = 0;

  constructor(private readonly bytes: Uint8Array) {}

  done(): boolean {
    return this.at === this.bytes.length;
  }

  take(n: number): Uint8Array {
    if (this.at + n > this.bytes.length) throw new RangeError(`needs ${n} more bytes at ${this.at}, has ${this.bytes.length - this.at}`);
    const out = this.bytes.subarray(this.at, this.at + n);
    this.at += n;
    return out;
  }

  uint(n: number): bigint {
    let v = 0n;
    for (const b of this.take(n)) v = (v << 8n) | BigInt(b);
    return v;
  }

  u16(): number {
    return Number(this.uint(2));
  }

  /** A vector with an n-byte length prefix. */
  vector(n: number): Uint8Array {
    return this.take(Number(this.uint(n)));
  }

  end(what: string): void {
    if (!this.done()) throw new RangeError(`${this.bytes.length - this.at} bytes left after the ${what}`);
  }
}
