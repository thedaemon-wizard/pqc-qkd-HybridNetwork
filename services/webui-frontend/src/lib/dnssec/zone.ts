/**
 * The DNSSEC lab's zone: a few records under lab.example. (a name RFC 2606 reserves, so it is no one's), a key-signing
 * key and a zone-signing key of one algorithm, the DNSKEY RRset signed by the KSK and every other RRset by the ZSK
 * (RFC 4035 section 2.2), an NSEC chain through the names in canonical order (RFC 4034 section 4, RFC 4035 section
 * 2.3), and the DS of the KSK (SHA-256, RFC 4509) that a parent would publish and a validator is configured with.
 *
 * The addresses are documentation ones that route nowhere: TEST-NET-1 (RFC 5737) and 2001:db8::/32 (RFC 3849).
 * No server serves the zone. Its file is written in presentation format, with fully qualified names, for another
 * tool to read.
 */
import { after, all, generateKey, type AlgorithmNumber, type KeyPair, type MaybePromise, type Random } from "./algorithms";
import {
  canonicalRrset, compareNames, DNSKEY_PROTOCOL, dsOf, keyTag, labelCount, presentRr, rdataWire, SEP_FLAG, signedData, TYPE,
  typeName, ZONE_KEY_FLAG, type DnskeyRdata, type DsRdata, type Rdata, type Rr, type RrsigRdata, type TypeName,
} from "./wire";

export const ORIGIN = "lab.example.";
export const TTL = 3600;
/**
 * The SOA's timers: refresh, retry, expire and the negative-caching TTL (RFC 2308). The NSEC records' TTL is the lesser of
 * the last and the SOA's own TTL (RFC 9077), both 3600 here.
 */
const SOA_TIMERS = { refresh: 7200, retry: 3600, expire: 1209600, minimum: 3600 } as const;
const NS1_V4 = Uint8Array.of(192, 0, 2, 53);
const WWW_V4 = Uint8Array.of(192, 0, 2, 80);
const WWW_V6 = Uint8Array.of(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80);
export const ZONE_TXT = "a model zone, signed in a browser tab; no server serves it";

export interface ZoneKeys { ksk: KeyPair; zsk: KeyPair }

/** A KSK and a ZSK of `algorithm`, at once except for RSA. */
export function makeKeys(algorithm: AlgorithmNumber, random: Random): MaybePromise<ZoneKeys> {
  return after(all([generateKey(algorithm, random), generateKey(algorithm, random)]), ([ksk, zsk]) => ({ ksk, zsk }));
}

export function dnskeyOf(pair: KeyPair, ksk: boolean): DnskeyRdata {
  const { algorithm, publicKey } = pair;
  return { type: "DNSKEY", flags: ZONE_KEY_FLAG | (ksk ? SEP_FLAG : 0), protocol: DNSKEY_PROTOCOL, algorithm, publicKey };
}

/** The zone's data before it is signed: SOA, NS, TXT, and the A and AAAA records of ns1 and www. */
export function zoneData(origin: string, serial: number): Rr[] {
  const rr = (owner: string, rdata: Rdata): Rr => ({ owner, ttl: TTL, rdata });
  return [
    rr(origin, { type: "SOA", mname: `ns1.${origin}`, rname: `hostmaster.${origin}`, serial, ...SOA_TIMERS }),
    rr(origin, { type: "NS", host: `ns1.${origin}` }),
    rr(origin, { type: "TXT", strings: [ZONE_TXT] }),
    rr(`ns1.${origin}`, { type: "A", address: NS1_V4 }),
    rr(`www.${origin}`, { type: "A", address: WWW_V4 }),
    rr(`www.${origin}`, { type: "AAAA", address: WWW_V6 }),
  ];
}

/** The records of `records` at `owner` of `type`: one RRset. */
export const rrset = (records: readonly Rr[], owner: string, type: TypeName) =>
  records.filter((r) => r.owner === owner && r.rdata.type === type);

/** The RRSIGs at `owner` covering `type`. */
export const rrsigsOf = (records: readonly Rr[], owner: string, type: TypeName) =>
  records.filter((r): r is Rr & { rdata: RrsigRdata } => r.owner === owner && r.rdata.type === "RRSIG" && r.rdata.typeCovered === TYPE[type])
    .map((r) => r.rdata);

/** Each RRset of `records` but RRSIGs, as [owner, type], owners in canonical order. */
export function rrsetsOf(records: readonly Rr[]): [string, TypeName][] {
  const seen = new Map<string, [string, TypeName]>();
  for (const r of records) if (r.rdata.type !== "RRSIG") seen.set(`${r.owner} ${r.rdata.type}`, [r.owner, r.rdata.type]);
  return [...seen.values()].sort((a, b) => compareNames(a[0], b[0]) || TYPE[a[1]] - TYPE[b[1]]);
}

/**
 * The NSEC chain of `records` (RFC 4034 section 4.1): one NSEC at each name, in canonical order, naming the next and the
 * last naming the apex, each listing the types at its name with RRSIG and NSEC (section 4.1.2), with the lesser of the
 * SOA's minimum field and its TTL as their TTL (RFC 9077).
 */
export function nsecChain(records: readonly Rr[], origin: string): Rr[] {
  const names = [...new Set(records.map((r) => r.owner))].sort(compareNames);
  return names.map((owner, i) => {
    const types = [...new Set(records.filter((r) => r.owner === owner).map((r) => TYPE[r.rdata.type]))];
    // The apex sorts first, so the last name's next is the apex (section 4.1.1).
    return { owner, ttl: Math.min(SOA_TIMERS.minimum, TTL),
      rdata: { type: "NSEC", next: i + 1 < names.length ? names[i + 1] : origin, types: [...types, TYPE.RRSIG, TYPE.NSEC].sort((a, b) => a - b) } };
  });
}

export interface RrsigOptions {
  origin: string;
  inception: number;
  expiration: number;
  /** A key tag to write in place of the DNSKEY's own: a way of breaking the zone (lab.ts). */
  keyTag?: number;
}

/**
 * The RRSIG over one RRset with `key`, whose DNSKEY is `dnskey` (RFC 4034 section 3, RFC 4035 section 2.2): at once for
 * @noble's algorithms, later for RSA.
 */
export function rrsigOver(set: readonly Rr[], key: KeyPair, dnskey: DnskeyRdata, o: RrsigOptions): MaybePromise<Rr> {
  const [first] = canonicalRrset(set);
  const fields: Omit<RrsigRdata, "signature"> = {
    type: "RRSIG", typeCovered: TYPE[first.rdata.type], algorithm: key.algorithm, labels: labelCount(first.owner),
    originalTtl: first.ttl, expiration: o.expiration >>> 0, inception: o.inception >>> 0,
    keyTag: o.keyTag ?? keyTag(rdataWire(dnskey)), signer: o.origin,
  };
  return after(key.sign(signedData(fields, set)), (signature) => ({ owner: first.owner, ttl: first.ttl, rdata: { ...fields, signature } }));
}

export interface SignedZone {
  origin: string;
  algorithm: AlgorithmNumber;
  keys: ZoneKeys;
  ksk: DnskeyRdata;
  zsk: DnskeyRdata;
  kskTag: number;
  zskTag: number;
  /** The KSK's DS, SHA-256: what the parent publishes and the validator is configured with. */
  ds: DsRdata;
  /** Every record the zone publishes: its data, the DNSKEY RRset, the NSEC chain and the RRSIGs. */
  records: Rr[];
  inception: number;
  expiration: number;
}

export interface SignOptions { origin: string; inception: number; expiration: number; serial: number }

/** The zone, signed: the DNSKEY RRset by the KSK, each other RRset (the NSECs too) by the ZSK. */
export function signZone(keys: ZoneKeys, o: SignOptions): MaybePromise<SignedZone> {
  const ksk = dnskeyOf(keys.ksk, true);
  const zsk = dnskeyOf(keys.zsk, false);
  const kskTag = keyTag(rdataWire(ksk));
  const zskTag = keyTag(rdataWire(zsk));
  const unsigned = [...zoneData(o.origin, o.serial), { owner: o.origin, ttl: TTL, rdata: ksk }, { owner: o.origin, ttl: TTL, rdata: zsk }];
  const data = [...unsigned, ...nsecChain(unsigned, o.origin)];
  const signatures = rrsetsOf(data).map(([owner, type]) => (type === "DNSKEY"
    ? rrsigOver(rrset(data, owner, type), keys.ksk, ksk, o)
    : rrsigOver(rrset(data, owner, type), keys.zsk, zsk, o)));
  return after(all(signatures), (rrsigs) => ({
    origin: o.origin, algorithm: keys.ksk.algorithm, keys, ksk, zsk, kskTag, zskTag, ds: dsOf(o.origin, ksk),
    records: ordered([...data, ...rrsigs]), inception: o.inception, expiration: o.expiration,
  }));
}

/** The order a zone file lists its types in at each name. */
const TYPE_ORDER: TypeName[] = ["SOA", "NS", "A", "AAAA", "MX", "TXT", "DNSKEY", "DS", "NSEC"];

/** Records by owner in canonical order, then by type as `TYPE_ORDER` lists them, each RRset followed by its RRSIGs. */
export function ordered(records: readonly Rr[]): Rr[] {
  const rank = (r: Rr) => TYPE_ORDER.indexOf(r.rdata.type === "RRSIG" ? typeName(r.rdata.typeCovered) as TypeName : r.rdata.type) * 2
    + (r.rdata.type === "RRSIG" ? 1 : 0);
  return [...records].sort((a, b) => compareNames(a.owner, b.owner) || rank(a) - rank(b));
}

/** A zone file of `records` (RFC 1035 section 5): a comment, then one record a line, every name fully qualified. */
export function zoneFile(records: readonly Rr[], comment: string): string {
  return [...comment.split("\n").map((l) => `; ${l}`), ...ordered(records).map(presentRr), ""].join("\n");
}

/** The DS as a line of a zone file, which a validator can be given as its trust anchor. */
export const dsLine = (origin: string, ds: DsRdata) => presentRr({ owner: origin, ttl: TTL, rdata: ds });
