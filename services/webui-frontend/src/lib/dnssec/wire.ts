/**
 * DNS names and resource records in the forms DNSSEC signs, hashes and orders, for the DNSSEC lab: the wire
 * format of RFC 1035 section 3, the canonical forms of RFC 4034 section 6 (names in lower case, the canonical
 * order of names and of the records of an RRset), the key tag of RFC 4034 Appendix B, the DS digest of RFC 4509
 * (SHA-256, digest type 2), the data an RRSIG signs (RFC 4034 section 3.1.8), and the presentation format of
 * RFC 1035 section 5 for a zone file another tool reads.
 *
 * Only what the lab makes and RFC 5702's, RFC 6605's, RFC 8080's and draft-westerbaan-dnssec-mldsa's examples
 * use is written: names of letters, digits, hyphens and underscores (and a leading "*"), and the types A, NS,
 * SOA, MX, TXT, AAAA, DS, RRSIG, NSEC and DNSKEY. Anything else is refused with a reason rather than guessed at.
 */
import { sha256 } from "@noble/hashes/sha2.js";

export const TYPE = { A: 1, NS: 2, SOA: 6, MX: 15, TXT: 16, AAAA: 28, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48 } as const;
export type TypeName = keyof typeof TYPE;
/** The class IN (RFC 1035 section 3.2.4), the only one the lab uses. */
export const CLASS_IN = 1;
/** DNSKEY flags (RFC 4034 section 2.1.1): bit 7 is the Zone Key flag, bit 15 the Secure Entry Point flag. */
export const ZONE_KEY_FLAG = 0x0100;
export const SEP_FLAG = 0x0001;
/** The DNSKEY protocol field, which MUST be 3 (RFC 4034 section 2.1.2). */
export const DNSKEY_PROTOCOL = 3;
/** The DS digest type of SHA-256 (RFC 4509). */
export const DIGEST_SHA256 = 2;

const NAME_OF_TYPE: Record<number, TypeName> = Object.fromEntries(Object.entries(TYPE).map(([k, v]) => [v, k as TypeName]));
/** A type's mnemonic, or TYPEnnn for one the lab does not name (RFC 3597 section 5). */
export const typeName = (t: number) => NAME_OF_TYPE[t] ?? `TYPE${t}`;

// -- Names --------------------------------------------------------------------------------------------------------

const LABEL = /^(\*|[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)$/;

/** The labels of an absolute name, leftmost first, in lower case: "www.lab.example." is www, lab, example; "." none. */
export function labels(name: string): string[] {
  if (!name.endsWith(".")) throw new Error(`${name} is not an absolute name (it does not end with a dot)`);
  if (name === ".") return [];
  const out = name.slice(0, -1).toLowerCase().split(".");
  out.forEach((l, i) => {
    if (!LABEL.test(l) || (l === "*" && i > 0)) throw new Error(`${name}: the label "${l}" is not one the lab writes`);
  });
  if (nameLength(out) > 255) throw new Error(`${name} is longer than 255 octets in wire format`);
  return out;
}

const nameLength = (ls: string[]) => ls.reduce((n, l) => n + 1 + l.length, 1);

/** A name in canonical wire format (RFC 4034 section 6.2): its labels in lower case, uncompressed, then the root. */
export function nameWire(name: string): Uint8Array {
  const ls = labels(name);
  const out = new Uint8Array(nameLength(ls));
  let i = 0;
  for (const l of ls) {
    out[i++] = l.length;
    for (const c of l) out[i++] = c.charCodeAt(0);
  }
  return out;
}

/** The labels the RRSIG Labels field counts (RFC 4034 section 3.1.3): not the root, and not a leading "*". */
export function labelCount(name: string): number {
  const ls = labels(name);
  return ls[0] === "*" ? ls.length - 1 : ls.length;
}

/**
 * The canonical order of names (RFC 4034 section 6.1): label by label from the rightmost, each label compared as
 * an octet string in lower case, a name that runs out of labels first sorting first. -1, 0 or 1.
 */
export function compareNames(a: string, b: string): number {
  const la = labels(a).reverse();
  const lb = labels(b).reverse();
  for (let i = 0; i < Math.min(la.length, lb.length); i++) {
    if (la[i] !== lb[i]) return la[i] < lb[i] ? -1 : 1;
  }
  return Math.sign(la.length - lb.length);
}

/** Whether `name` is `zone` or below it. */
export function isAtOrBelow(name: string, zone: string): boolean {
  const ln = labels(name);
  const lz = labels(zone);
  return lz.every((l, i) => ln[ln.length - lz.length + i] === l) && ln.length >= lz.length;
}

/** The name with its leftmost labels removed until `count` labels remain (count from the right, the root aside). */
export function ancestor(name: string, count: number): string {
  const ls = labels(name);
  return count === 0 ? "." : `${ls.slice(ls.length - count).join(".")}.`;
}

// -- Records ------------------------------------------------------------------------------------------------------

export interface DnskeyRdata { type: "DNSKEY"; flags: number; protocol: number; algorithm: number; publicKey: Uint8Array }
export interface DsRdata { type: "DS"; keyTag: number; algorithm: number; digestType: number; digest: Uint8Array }
export interface RrsigRdata {
  type: "RRSIG";
  typeCovered: number;
  algorithm: number;
  labels: number;
  originalTtl: number;
  /** Seconds since 1970-01-01T00:00:00Z, as RFC 4034 section 3.1.5 counts them (modulo 2^32). */
  expiration: number;
  inception: number;
  keyTag: number;
  signer: string;
  signature: Uint8Array;
}
export interface NsecRdata { type: "NSEC"; next: string; types: number[] }

export type Rdata =
  | { type: "A"; address: Uint8Array }
  | { type: "AAAA"; address: Uint8Array }
  | { type: "NS"; host: string }
  | { type: "SOA"; mname: string; rname: string; serial: number; refresh: number; retry: number; expire: number; minimum: number }
  | { type: "MX"; preference: number; exchange: string }
  | { type: "TXT"; strings: string[] }
  | DnskeyRdata
  | DsRdata
  | RrsigRdata
  | NsecRdata;

export interface Rr { owner: string; ttl: number; rdata: Rdata }

export const u16 = (n: number) => Uint8Array.of((n >>> 8) & 0xff, n & 0xff);
export const u32 = (n: number) => Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

/** A character-string (RFC 1035 section 3.3): a length octet, then at most 255 octets. */
function characterString(s: string): Uint8Array {
  const b = new TextEncoder().encode(s);
  if (b.length > 255) throw new Error("a TXT string is longer than 255 octets");
  return concat(Uint8Array.of(b.length), b);
}

/**
 * The type bit maps of an NSEC record (RFC 4034 section 4.1.2): one window per 256 types present, each its
 * number, the length of its bitmap in octets and the bitmap, the bit of type t being bit t mod 256 of the window.
 */
export function typeBitmaps(types: readonly number[]): Uint8Array {
  const windows = new Map<number, Uint8Array>();
  for (const t of types) {
    const w = t >>> 8;
    const map = windows.get(w) ?? new Uint8Array(32);
    map[(t & 0xff) >>> 3] |= 0x80 >>> (t & 7);
    windows.set(w, map);
  }
  return concat(...[...windows.keys()].sort((x, y) => x - y).map((w) => {
    const map = windows.get(w)!;
    let len = 32;
    while (len > 0 && map[len - 1] === 0) len--;
    return concat(Uint8Array.of(w, len), map.subarray(0, len));
  }));
}

/** The types an NSEC record's bit maps list, read back. */
export function readTypeBitmaps(b: Uint8Array): number[] {
  const out: number[] = [];
  for (let i = 0; i < b.length;) {
    const w = b[i];
    const len = b[i + 1];
    for (let j = 0; j < len; j++) for (let bit = 0; bit < 8; bit++) if (b[i + 2 + j] & (0x80 >>> bit)) out.push(w * 256 + j * 8 + bit);
    i += 2 + len;
  }
  return out;
}

/** The RRSIG RDATA without its Signature field, the signer's name in canonical form (RFC 4034 section 3.1.8). */
export function rrsigFields(r: Omit<RrsigRdata, "signature">): Uint8Array {
  return concat(u16(r.typeCovered), Uint8Array.of(r.algorithm, r.labels), u32(r.originalTtl), u32(r.expiration), u32(r.inception),
    u16(r.keyTag), nameWire(r.signer));
}

/**
 * RDATA in canonical form (RFC 4034 section 6.2): the names in NS, SOA, MX and RRSIG in lower case. The names the lab
 * writes are lower case already, so an NSEC's next name, which RFC 6840 section 5.1 says is not lower-cased, is the same.
 */
export function rdataWire(r: Rdata): Uint8Array {
  switch (r.type) {
    case "A":
      if (r.address.length !== 4) throw new Error("an A record's address is 4 octets");
      return r.address;
    case "AAAA":
      if (r.address.length !== 16) throw new Error("an AAAA record's address is 16 octets");
      return r.address;
    case "NS": return nameWire(r.host);
    case "SOA":
      return concat(nameWire(r.mname), nameWire(r.rname), u32(r.serial), u32(r.refresh), u32(r.retry), u32(r.expire), u32(r.minimum));
    case "MX": return concat(u16(r.preference), nameWire(r.exchange));
    case "TXT": return concat(...r.strings.map(characterString));
    case "DNSKEY": return concat(u16(r.flags), Uint8Array.of(r.protocol, r.algorithm), r.publicKey);
    case "DS": return concat(u16(r.keyTag), Uint8Array.of(r.algorithm, r.digestType), r.digest);
    case "RRSIG": return concat(rrsigFields(r), r.signature);
    case "NSEC": return concat(nameWire(r.next), typeBitmaps(r.types));
  }
}

/** One record in canonical form, owner | type | class | TTL | RDATA length | RDATA, with the TTL given. */
export function rrWire(rr: Rr, ttl = rr.ttl): Uint8Array {
  const rdata = rdataWire(rr.rdata);
  return concat(nameWire(rr.owner), u16(TYPE[rr.rdata.type]), u16(CLASS_IN), u32(ttl), u16(rdata.length), rdata);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/** An RRset's records in canonical order (RFC 4034 section 6.3): by their RDATA in canonical form, duplicates removed. */
export function canonicalRrset(rrs: readonly Rr[]): Rr[] {
  const sorted = [...rrs].map((rr) => ({ rr, w: rdataWire(rr.rdata) })).sort((x, y) => compareBytes(x.w, y.w));
  return sorted.filter((x, i) => i === 0 || compareBytes(x.w, sorted[i - 1].w) !== 0).map((x) => x.rr);
}

/**
 * The data an RRSIG's signature is over (RFC 4034 section 3.1.8): the RRSIG RDATA without the signature, then each
 * record of the RRset in canonical form and order, with the RRSIG's Original TTL, its owner the name the Labels field
 * gives (the owner itself, or "*." and the rightmost Labels labels for a record a wildcard made).
 */
export function signedData(rrsig: Omit<RrsigRdata, "signature">, rrset: readonly Rr[]): Uint8Array {
  const parts = [rrsigFields(rrsig)];
  for (const rr of canonicalRrset(rrset)) {
    const count = labelCount(rr.owner);
    const owner = rrsig.labels < count ? `*.${ancestor(rr.owner, rrsig.labels)}`.replace("*..", "*.") : rr.owner;
    parts.push(rrWire({ ...rr, owner }, rrsig.originalTtl));
  }
  return concat(...parts);
}

/**
 * The key tag of a DNSKEY RDATA (RFC 4034 Appendix B, with its verified erratum 4552): the RDATA as 16-bit words
 * added in at least 32 bits, the carry folded back once, the low 16 bits kept. Algorithm 1, which Appendix B.1 gives
 * another tag, is not one the lab writes.
 */
export function keyTag(dnskeyRdata: Uint8Array): number {
  if (dnskeyRdata[3] === 1) throw new Error("algorithm 1 has another key tag (RFC 4034 Appendix B.1)");
  let ac = 0;
  for (let i = 0; i < dnskeyRdata.length; i++) ac += i & 1 ? dnskeyRdata[i] : dnskeyRdata[i] << 8;
  ac += (ac >>> 16) & 0xffff;
  return ac & 0xffff;
}

/** A DS digest of type 2 (RFC 4034 section 5.1.4, RFC 4509): SHA-256 of the owner's canonical name and the DNSKEY RDATA. */
export const dsDigest = (owner: string, dnskeyRdata: Uint8Array) => sha256(concat(nameWire(owner), dnskeyRdata));

/** The DS record of a DNSKEY, SHA-256. */
export function dsOf(owner: string, key: DnskeyRdata): DsRdata {
  const w = rdataWire(key);
  return { type: "DS", keyTag: keyTag(w), algorithm: key.algorithm, digestType: DIGEST_SHA256, digest: dsDigest(owner, w) };
}

// -- Presentation format -------------------------------------------------------------------------------------------

export const toBase64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
export function fromBase64(s: string): Uint8Array {
  const t = s.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t)) throw new Error("not base64");
  return Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
}
export const toHex = (b: Uint8Array) => [...b].map((v) => v.toString(16).padStart(2, "0")).join("");

/** An IPv4 address in dotted-decimal form. */
export const ipv4Text = (a: Uint8Array) => [...a].join(".");

/** An IPv6 address in the form RFC 5952 section 4 recommends: lower case, the longest run of two or more zero groups as "::". */
export function ipv6Text(a: Uint8Array): string {
  const groups = Array.from({ length: 8 }, (_, i) => (a[2 * i] << 8) | a[2 * i + 1]);
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) { best = i; bestLen = j - i; }
    i = j;
  }
  const hexes = groups.map((g) => g.toString(16));
  if (best < 0) return hexes.join(":");
  return `${hexes.slice(0, best).join(":")}::${hexes.slice(best + bestLen).join(":")}`;
}

/** A time in the RRSIG's presentation form, YYYYMMDDHHmmSS in UTC (RFC 4034 section 3.2). */
export function rrsigTime(seconds: number): string {
  return new Date(seconds * 1000).toISOString().replace(/[-:T]/g, "").slice(0, 14);
}

/** The inverse of `rrsigTime`. */
export function readRrsigTime(s: string): number {
  if (!/^\d{14}$/.test(s)) throw new Error(`${s} is not YYYYMMDDHHmmSS`);
  return Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(8, 10), +s.slice(10, 12), +s.slice(12, 14)) / 1000;
}

const quoted = (s: string) => `"${s.replace(/["\\]/g, (c) => `\\${c}`)}"`;

/** RDATA in presentation format (RFC 1035 section 5.1; RFC 4034 sections 2.2, 3.2, 4.2 and 5.3; RFC 3596 for AAAA). */
export function presentRdata(r: Rdata): string {
  switch (r.type) {
    case "A": return ipv4Text(r.address);
    case "AAAA": return ipv6Text(r.address);
    case "NS": return r.host;
    case "SOA": return `${r.mname} ${r.rname} ${r.serial} ${r.refresh} ${r.retry} ${r.expire} ${r.minimum}`;
    case "MX": return `${r.preference} ${r.exchange}`;
    case "TXT": return r.strings.map(quoted).join(" ");
    case "DNSKEY": return `${r.flags} ${r.protocol} ${r.algorithm} ${toBase64(r.publicKey)}`;
    case "DS": return `${r.keyTag} ${r.algorithm} ${r.digestType} ${toHex(r.digest).toUpperCase()}`;
    case "RRSIG":
      return `${typeName(r.typeCovered)} ${r.algorithm} ${r.labels} ${r.originalTtl} ${rrsigTime(r.expiration)} `
        + `${rrsigTime(r.inception)} ${r.keyTag} ${r.signer} ${toBase64(r.signature)}`;
    case "NSEC": return [r.next, ...[...r.types].sort((x, y) => x - y).map(typeName)].join(" ");
  }
}

/** One record as a line of a zone file: owner, TTL, class and type, then the RDATA. */
export const presentRr = (rr: Rr) => `${rr.owner} ${rr.ttl} IN ${rr.rdata.type} ${presentRdata(rr.rdata)}`;
