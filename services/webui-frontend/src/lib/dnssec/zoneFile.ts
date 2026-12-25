/**
 * A reader of zone files another tool wrote, the inverse of the lab's own writer (`presentRr` in wire.ts, `zoneFile` in
 * zone.ts), for the records the lab's validator reads (checklist row 4.4j.10): the zones Knot DNS signs in CI are read
 * with it and validated from their DS by the page's code.
 *
 * It reads RFC 1035 section 5.1's master file format as signers write a whole zone out: one record a line, each line
 * `<owner> [<TTL>] [<class>] <type> <RDATA>` (the TTL and the class in either order, as RFC 1035 allows), comments from a
 * ";" outside a quoted string to the end of the line, and the RDATA of RFC 1035 section 3.3, RFC 3596 (AAAA), RFC 4034
 * sections 2.2, 3.2, 4.2 and 5.3, RFC 4255 section 3.2 (SSHFP) and RFC 5155 sections 3.3 and 4.3 (base64 and hexadecimal in one token or several,
 * an RRSIG's times as YYYYMMDDHHmmSS or as seconds). Knot's zone dump writes every line so, without the class; the lab
 * writes the class.
 *
 * Only what the lab's model can hold is read, and anything else is refused with its line and a reason rather than
 * guessed at: the types of wire.ts (no CDS, CDNSKEY or ZONEMD, among others), the class IN, and names as the lab writes
 * them, absolute, of letters, digits, hyphens and underscores, in lower case. The lab's model holds names in lower case
 * only, and RFC 6840 section 5.1 has an NSEC's next name signed as it is written, not in lower case: so a name in upper
 * case is refused rather than lowered, which could make a signature verify that does not. Directives ($ORIGIN, $TTL,
 * $INCLUDE), records over several lines in parentheses, a line that leaves its owner out and a TTL nothing gives are
 * refused too.
 */
import { fromBase32Hex, fromBase64, labels, readRrsigTime, readSalt, TYPE, type DsRdata, type Rdata, type Rr, type TypeName } from "./wire";

/** One token of a line: its text, and whether it was a quoted string (its escapes kept, for TXT to read). */
interface Token { text: string; quoted: boolean }

/** A line's tokens, its comment taken off; a parenthesis or an unclosed quote is refused. */
function tokens(line: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < line.length) {
    const c = line[i];
    if (c === " " || c === "\t") {
      i++;
      continue;
    }
    if (c === ";") break;
    if (c === "(" || c === ")") throw new Error("a record over several lines, in parentheses, is not read");
    if (c === '"') {
      let j = i + 1;
      while (j < line.length && line[j] !== '"') j += line[j] === "\\" ? 2 : 1;
      if (j >= line.length) throw new Error("a quoted string is not closed");
      out.push({ text: line.slice(i + 1, j), quoted: true });
      i = j + 1;
      continue;
    }
    let j = i;
    while (j < line.length && !" \t;\"()".includes(line[j])) j += line[j] === "\\" ? 2 : 1;
    out.push({ text: line.slice(i, j), quoted: false });
    i = j;
  }
  return out;
}

/** A name of the lab's: absolute, in lower case, of labels wire.ts writes; the root too. */
function readName(s: string, what: string): string {
  if (!s.endsWith(".")) throw new Error(`${what} ${s} is not an absolute name (the reader takes no $ORIGIN)`);
  if (s !== s.toLowerCase()) {
    throw new Error(`${what} ${s} is not in lower case, the only case the lab's names have (RFC 4034 section 6.2)`);
  }
  labels(s);
  return s;
}

/** An unsigned decimal of at most `bits` bits. */
function readUint(s: string, bits: 8 | 16 | 32, what: string): number {
  if (!/^\d{1,10}$/.test(s) || Number(s) > 2 ** bits - 1) throw new Error(`${what} ${s} is not an unsigned ${bits}-bit number`);
  return Number(s);
}

/** A TTL: RFC 2181 section 8's 0 to 2^31 - 1 seconds, in decimal (the units some writers add are not read). */
function readTtl(s: string): number {
  if (!/^\d{1,10}$/.test(s) || Number(s) > 0x7fffffff) throw new Error(`the TTL ${s} is not 0 to 2147483647 seconds`);
  return Number(s);
}

/** A type's mnemonic, or TYPEnnn (RFC 3597 section 5), as a number; one the lab has no RDATA for is refused by `readRdata`. */
function readType(s: string): number {
  if (Object.hasOwn(TYPE, s)) return TYPE[s as TypeName];
  const m = /^TYPE(\d{1,5})$/.exec(s);
  if (m && Number(m[1]) <= 0xffff) return Number(m[1]);
  throw new Error(`${s} is not a type the lab names`);
}

/** An IPv4 address in dotted-decimal form, four octets. */
function readIpv4(s: string): Uint8Array {
  const parts = s.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) throw new Error(`${s} is not an IPv4 address`);
  return Uint8Array.from(parts.map(Number));
}

/** An IPv6 address in the text forms of RFC 4291 section 2.2 but the one with an IPv4 address at its end. */
function readIpv6(s: string): Uint8Array {
  const halves = s.split("::");
  const groupsOf = (h: string) => (h === "" ? [] : h.split(":"));
  const head = groupsOf(halves[0]);
  const tail = halves.length === 2 ? groupsOf(halves[1]) : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length > 2 || (halves.length === 2 ? fill < 1 : fill !== 0)) throw new Error(`${s} is not an IPv6 address`);
  const groups = [...head, ...Array<string>(halves.length === 2 ? fill : 0).fill("0"), ...tail];
  if (groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) throw new Error(`${s} is not an IPv6 address`);
  return Uint8Array.from(groups.flatMap((g) => [parseInt(g, 16) >>> 8, parseInt(g, 16) & 0xff]));
}

/**
 * A character-string (RFC 1035 section 5.1): quoted or not, "\X" for the character X and "\DDD" for the octet DDD. The
 * lab's TXT holds text, so its octets must be printable ASCII.
 */
function readCharacterString(t: Token): string {
  let out = "";
  for (let i = 0; i < t.text.length; i++) {
    const c = t.text[i];
    if (c !== "\\") {
      out += c;
      continue;
    }
    const ddd = /^\d{3}/.exec(t.text.slice(i + 1));
    if (ddd) {
      if (Number(ddd[0]) > 255) throw new Error(`\\${ddd[0]} is not an octet`);
      out += String.fromCharCode(Number(ddd[0]));
      i += 3;
    } else if (i + 1 < t.text.length) {
      out += t.text[++i];
    } else {
      throw new Error("a character-string ends with a backslash");
    }
  }
  if (!/^[\x20-\x7e]*$/.test(out)) throw new Error("a TXT string holds octets that are not printable ASCII, which the lab's TXT does not");
  if (out.length > 255) throw new Error("a TXT string is longer than 255 octets");
  return out;
}

/** Octets in hexadecimal, in one token or several (RFC 4034 section 5.3), in either case. */
function readHex(ts: readonly string[], what: string): Uint8Array {
  const s = ts.join("");
  if (!/^(?:[0-9a-fA-F]{2})+$/.test(s)) throw new Error(`${what} is not pairs of hexadecimal digits`);
  return Uint8Array.from(s.match(/../g)!, (h) => parseInt(h, 16));
}

/** An RRSIG's time (RFC 4034 section 3.2): YYYYMMDDHHmmSS in UTC, or seconds since 1970, modulo 2^32. */
function readTime(s: string, what: string): number {
  if (/^\d{14}$/.test(s)) return readRrsigTime(s) >>> 0;
  return readUint(s, 32, what);
}

/** The RDATA of `type` from its tokens. */
function readRdata(type: number, ts: readonly Token[]): Rdata {
  if (type !== TYPE.TXT && ts.some((t) => t.quoted)) throw new Error("only a TXT record's RDATA is quoted here");
  const v = ts.map((t) => t.text);
  const fields = `${v.length} field${v.length === 1 ? "" : "s"}`;
  const count = (n: number) => {
    if (v.length !== n) throw new Error(`the RDATA has ${fields}, not ${n}`);
  };
  const atLeast = (n: number) => {
    if (v.length < n) throw new Error(`the RDATA has ${fields}, fewer than ${n}`);
  };
  switch (type) {
    case TYPE.A:
      count(1);
      return { type: "A", address: readIpv4(v[0]) };
    case TYPE.AAAA:
      count(1);
      return { type: "AAAA", address: readIpv6(v[0]) };
    case TYPE.NS:
      count(1);
      return { type: "NS", host: readName(v[0], "the NS host") };
    case TYPE.SOA:
      count(7);
      return { type: "SOA", mname: readName(v[0], "the SOA MNAME"), rname: readName(v[1], "the SOA RNAME"),
        serial: readUint(v[2], 32, "the serial"), refresh: readUint(v[3], 32, "the refresh"), retry: readUint(v[4], 32, "the retry"),
        expire: readUint(v[5], 32, "the expire"), minimum: readUint(v[6], 32, "the minimum") };
    case TYPE.MX:
      count(2);
      return { type: "MX", preference: readUint(v[0], 16, "the preference"), exchange: readName(v[1], "the MX exchange") };
    case TYPE.TXT:
      atLeast(1);
      return { type: "TXT", strings: ts.map(readCharacterString) };
    case TYPE.DNSKEY:
      atLeast(4);
      return { type: "DNSKEY", flags: readUint(v[0], 16, "the flags"), protocol: readUint(v[1], 8, "the protocol"),
        algorithm: readUint(v[2], 8, "the algorithm"), publicKey: base64Of(v.slice(3), "the public key") };
    case TYPE.DS:
      atLeast(4);
      return { type: "DS", keyTag: readUint(v[0], 16, "the key tag"), algorithm: readUint(v[1], 8, "the algorithm"),
        digestType: readUint(v[2], 8, "the digest type"), digest: readHex(v.slice(3), "the digest") };
    case TYPE.SSHFP:
      atLeast(3);
      return { type: "SSHFP", algorithm: readUint(v[0], 8, "the algorithm"), fingerprintType: readUint(v[1], 8, "the fingerprint type"),
        fingerprint: readHex(v.slice(2), "the fingerprint") };
    case TYPE.RRSIG:
      atLeast(9);
      return { type: "RRSIG", typeCovered: readType(v[0]), algorithm: readUint(v[1], 8, "the algorithm"),
        labels: readUint(v[2], 8, "the Labels field"), originalTtl: readUint(v[3], 32, "the original TTL"),
        expiration: readTime(v[4], "the expiration"), inception: readTime(v[5], "the inception"), keyTag: readUint(v[6], 16, "the key tag"),
        signer: readName(v[7], "the signer's name"), signature: base64Of(v.slice(8), "the signature") };
    case TYPE.NSEC:
      atLeast(1);
      return { type: "NSEC", next: readName(v[0], "the next name"), types: v.slice(1).map(readType) };
    case TYPE.NSEC3: {
      atLeast(5);
      const next = fromBase32HexOf(v[4]);
      if (next.length < 1 || next.length > 255) throw new Error("the next hashed owner name is not 1 to 255 octets");
      return { type: "NSEC3", hashAlgorithm: readUint(v[0], 8, "the hash algorithm"), flags: readUint(v[1], 8, "the flags"),
        iterations: readUint(v[2], 16, "the iterations"), salt: readSalt(v[3]), next, types: v.slice(5).map(readType) };
    }
    case TYPE.NSEC3PARAM:
      count(4);
      return { type: "NSEC3PARAM", hashAlgorithm: readUint(v[0], 8, "the hash algorithm"), flags: readUint(v[1], 8, "the flags"),
        iterations: readUint(v[2], 16, "the iterations"), salt: readSalt(v[3]) };
    default:
      throw new Error(`the lab has no RDATA for type ${type}`);
  }
}

function base64Of(ts: readonly string[], what: string): Uint8Array {
  try {
    const b = fromBase64(ts.join(""));
    if (!b.length) throw new Error("empty");
    return b;
  } catch {
    throw new Error(`${what} is not base64`);
  }
}

const fromBase32HexOf = (s: string) => {
  try {
    return fromBase32Hex(s);
  } catch {
    throw new Error(`the next hashed owner name ${s} is not base32hex`);
  }
};

export interface ReadOptions {
  /** The TTL of a record whose line gives none: unset, such a line is refused. */
  defaultTtl?: number;
}

/** One record from its line's tokens, or the reason it is not read. */
function readRecord(ts: Token[], o: ReadOptions): Rr {
  const [owner, ...rest] = ts;
  if (owner.quoted) throw new Error("an owner name is not quoted");
  let ttl: number | undefined;
  let classSeen = false;
  let i = 0;
  for (; i < rest.length && i < 2; i++) {
    const t = rest[i].text;
    if (/^\d+$/.test(t) && ttl === undefined) ttl = readTtl(t);
    else if (/^(IN|CH|HS|CS|CLASS\d+)$/.test(t) && !classSeen) {
      if (t !== "IN") throw new Error(`the class ${t} is not IN, the only class the lab uses`);
      classSeen = true;
    } else break;
  }
  if (i >= rest.length) throw new Error("the line has no type");
  const type = readType(rest[i].text);
  if (ttl === undefined) {
    if (o.defaultTtl === undefined) throw new Error("the line gives no TTL, and nothing gives one");
    ttl = o.defaultTtl;
  }
  return { owner: readName(owner.text, "the owner"), ttl, rdata: readRdata(type, rest.slice(i + 1)) };
}

/** Every record of a zone file, in its order; a line it does not read throws, naming the line and why. */
export function readZoneFile(text: string, o: ReadOptions = {}): Rr[] {
  const out: Rr[] = [];
  text.split(/\r?\n/).forEach((line, n) => {
    try {
      if (line.startsWith("$")) throw new Error(`the directive ${line.split(/\s/)[0]} is not read`);
      const ts = tokens(line);
      if (!ts.length) return;
      if (line[0] === " " || line[0] === "\t") throw new Error("a line that leaves its owner out (the previous line's) is not read");
      out.push(readRecord(ts, o));
    } catch (e) {
      throw new Error(`line ${n + 1}: ${(e as Error).message}: ${line.length > 120 ? `${line.slice(0, 120)}…` : line}`);
    }
  });
  return out;
}

/** The one DS record of a trust anchor file, such as keymgr's "ds" writes it (no TTL) or the lab's `dsLine` (with one). */
export function readDs(text: string, origin: string): DsRdata {
  const records = readZoneFile(text, { defaultTtl: 0 });
  if (records.length !== 1) throw new Error(`a trust anchor file holds ${records.length} records, not one DS`);
  const [r] = records;
  if (r.rdata.type !== "DS") throw new Error(`the trust anchor is a ${r.rdata.type} record, not a DS`);
  if (r.owner !== origin) throw new Error(`the DS is at ${r.owner}, not at ${origin}`);
  return r.rdata;
}
