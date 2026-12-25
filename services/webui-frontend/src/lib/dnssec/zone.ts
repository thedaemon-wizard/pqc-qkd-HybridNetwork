/**
 * The DNSSEC lab's zone: a few records under lab.example. (a name RFC 2606 reserves, so it is no one's), a key-signing
 * key and a zone-signing key of one algorithm, the DNSKEY RRset signed by the KSK and every other RRset by the ZSK
 * (RFC 4035 section 2.2), the DS of the KSK (SHA-256, RFC 4509) that a parent would publish and a validator is
 * configured with, and its denial of existence, one of two:
 *
 * - NSEC: a chain through the names in canonical order (RFC 4034 section 4, RFC 4035 section 2.3);
 * - NSEC3 (RFC 5155): an NSEC3PARAM at the apex and a chain through the names' hashes in hash order (section 7.1),
 *   SHA-1 with the iterations and salt the reader sets. RFC 9276 section 3.1 says a zone MUST use 0 iterations and
 *   SHOULD use no salt, and does not recommend Opt-Out for a small zone: those are the defaults, and Opt-Out is off.
 *
 * www.lab.example. also publishes the SSHFP records (RFC 4255) it is given, of SSH host keys sshfp.ts makes: the page's
 * zone has two, and a zone signed without them is the same but for that RRset and its RRSIG.
 *
 * The addresses are documentation ones that route nowhere: TEST-NET-1 (RFC 5737) and 2001:db8::/32 (RFC 3849).
 * No server serves the zone. Its file is written in presentation format, with fully qualified names, for another
 * tool to read.
 */
import { after, all, generateKey, type AlgorithmNumber, type KeyPair, type MaybePromise, type Random } from "./algorithms";
import {
  canonicalRrset, compareBytes, compareNames, DNSKEY_PROTOCOL, dsOf, hashedOwner, keyTag, labelCount, nsec3Hash, NSEC3_SHA1, OPT_OUT_FLAG,
  parentOf, presentRr, rdataWire, SEP_FLAG, signedData, TYPE, typeName, ZONE_KEY_FLAG, type DnskeyRdata, type DsRdata,
  type Nsec3ParamRdata, type Nsec3Rdata, type Rdata, type Rr, type RrsigRdata, type SshfpRdata,
  type TypeName,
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

/** NSEC3's parameters as the reader sets them (RFC 5155 section 3.1): the hash is always SHA-1. */
export interface Nsec3Params { iterations: number; salt: Uint8Array; optOut: boolean }
/** How the zone denies existence. */
export type Denial = { kind: "nsec" } | ({ kind: "nsec3" } & Nsec3Params);
export const NSEC: Denial = { kind: "nsec" };
/** RFC 9276 section 3.1: SHA-1, no extra iterations, an empty salt; and no Opt-Out, which it does not recommend for a small zone. */
export const NSEC3_DEFAULT: Denial = { kind: "nsec3", iterations: 0, salt: new Uint8Array(0), optOut: false };
/** The most iterations the page lets a reader set: the largest of RFC 5155 section 10.3's table, for 4096-bit keys. */
export const ITERATIONS_INPUT_MAX = 2500;

export interface ZoneKeys { ksk: KeyPair; zsk: KeyPair }

/** A KSK and a ZSK of `algorithm`, at once except for RSA. */
export function makeKeys(algorithm: AlgorithmNumber, random: Random): MaybePromise<ZoneKeys> {
  return after(all([generateKey(algorithm, random), generateKey(algorithm, random)]), ([ksk, zsk]) => ({ ksk, zsk }));
}

export function dnskeyOf(pair: KeyPair, ksk: boolean): DnskeyRdata {
  const { algorithm, publicKey } = pair;
  return { type: "DNSKEY", flags: ZONE_KEY_FLAG | (ksk ? SEP_FLAG : 0), protocol: DNSKEY_PROTOCOL, algorithm, publicKey };
}

/** The zone's data before it is signed: SOA, NS, TXT, the A and AAAA records of ns1 and www, and www's SSHFP records, if any. */
export function zoneData(origin: string, serial: number, sshfp: readonly SshfpRdata[] = []): Rr[] {
  const rr = (owner: string, rdata: Rdata): Rr => ({ owner, ttl: TTL, rdata });
  return [
    rr(origin, { type: "SOA", mname: `ns1.${origin}`, rname: `hostmaster.${origin}`, serial, ...SOA_TIMERS }),
    rr(origin, { type: "NS", host: `ns1.${origin}` }),
    rr(origin, { type: "TXT", strings: [ZONE_TXT] }),
    rr(`ns1.${origin}`, { type: "A", address: NS1_V4 }),
    rr(`www.${origin}`, { type: "A", address: WWW_V4 }),
    rr(`www.${origin}`, { type: "AAAA", address: WWW_V6 }),
    ...sshfp.map((r) => rr(`www.${origin}`, r)),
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

/** Every name the zone has: each owner, and each empty non-terminal between an owner and the apex (RFC 5155 section 7.1). */
export function namesOf(records: readonly Rr[], origin: string): string[] {
  const names = new Set<string>();
  for (const r of records) {
    for (let n = r.owner; compareNames(n, origin) !== 0 && n !== "."; n = parentOf(n)) names.add(n);
    names.add(origin);
  }
  return [...names].sort(compareNames);
}

/** The NSEC3PARAM of `p` (RFC 5155 section 4): SHA-1, flags 0 (the Opt-Out flag is not used in it, section 4.1.2). */
export const nsec3ParamOf = (p: Nsec3Params): Nsec3ParamRdata =>
  ({ type: "NSEC3PARAM", hashAlgorithm: NSEC3_SHA1, flags: 0, iterations: p.iterations, salt: p.salt });

/**
 * The NSEC3 chain of `records` (RFC 5155 section 7.1): for each name of the zone (`namesOf`), an NSEC3 at the hash of
 * the name with `p`'s salt and iterations, prepended to the apex as one label, listing the types at the original name
 * with RRSIG where it has any (the NSEC3 type itself never, section 3.2.1), the next hashed owner name the next hash in
 * hash order and the last's the first's, the Opt-Out flag as `p` says, and the TTL as the NSEC chain's (RFC 9077).
 * `hashOf` is a way of breaking it (lab.ts): it must agree with `nsec3Hash` but for the name it changes.
 */
export function nsec3Chain(records: readonly Rr[], origin: string, p: Nsec3Params,
  hashOf: (name: string) => Uint8Array = (name) => nsec3Hash(name, p.salt, p.iterations)): Rr[] {
  const entries = namesOf(records, origin).map((name) => {
    const types = [...new Set(records.filter((r) => r.owner === name).map((r) => TYPE[r.rdata.type]))];
    return { name, hash: hashOf(name), types: types.length ? [...types, TYPE.RRSIG].sort((a, b) => a - b) : [] };
  }).sort((a, b) => compareBytes(a.hash, b.hash));
  entries.forEach((e, i) => {
    // A collision: section 7.1 says to choose a new salt and sign again.
    if (i && compareBytes(e.hash, entries[i - 1].hash) === 0) throw new Error(`${e.name} and ${entries[i - 1].name} have the same hash`);
  });
  return entries.map((e, i): Rr => ({ owner: hashedOwner(e.hash, origin), ttl: Math.min(SOA_TIMERS.minimum, TTL),
    rdata: { type: "NSEC3", hashAlgorithm: NSEC3_SHA1, flags: p.optOut ? OPT_OUT_FLAG : 0, iterations: p.iterations, salt: p.salt,
      next: entries[(i + 1) % entries.length].hash, types: e.types } satisfies Nsec3Rdata }));
}

/** The zone's data with its denial of existence: the NSEC chain, or the NSEC3PARAM and the NSEC3 chain. */
export function withDenial(unsigned: readonly Rr[], origin: string, denial: Denial): Rr[] {
  if (denial.kind === "nsec") return [...unsigned, ...nsecChain(unsigned, origin)];
  // The NSEC3PARAM first, so that the apex's NSEC3 lists it.
  const withParam = [...unsigned, { owner: origin, ttl: TTL, rdata: nsec3ParamOf(denial) }];
  return [...withParam, ...nsec3Chain(withParam, origin, denial)];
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
  /** Every record the zone publishes: its data, the DNSKEY RRset, its denial of existence and the RRSIGs. */
  records: Rr[];
  inception: number;
  expiration: number;
  denial: Denial;
}

export interface SignOptions {
  origin: string;
  inception: number;
  expiration: number;
  serial: number;
  denial?: Denial;
  /** The SSHFP records of www's host keys: none unless given. */
  sshfp?: readonly SshfpRdata[];
}

/** The zone, signed: the DNSKEY RRset by the KSK, each other RRset (the NSECs or the NSEC3PARAM and NSEC3s too) by the ZSK. */
export function signZone(keys: ZoneKeys, o: SignOptions): MaybePromise<SignedZone> {
  const ksk = dnskeyOf(keys.ksk, true);
  const zsk = dnskeyOf(keys.zsk, false);
  const kskTag = keyTag(rdataWire(ksk));
  const zskTag = keyTag(rdataWire(zsk));
  const denial = o.denial ?? NSEC;
  const unsigned = [...zoneData(o.origin, o.serial, o.sshfp), { owner: o.origin, ttl: TTL, rdata: ksk }, { owner: o.origin, ttl: TTL, rdata: zsk }];
  const data = withDenial(unsigned, o.origin, denial);
  const signatures = rrsetsOf(data).map(([owner, type]) => (type === "DNSKEY"
    ? rrsigOver(rrset(data, owner, type), keys.ksk, ksk, o)
    : rrsigOver(rrset(data, owner, type), keys.zsk, zsk, o)));
  return after(all(signatures), (rrsigs) => ({
    origin: o.origin, algorithm: keys.ksk.algorithm, keys, ksk, zsk, kskTag, zskTag, ds: dsOf(o.origin, ksk),
    records: ordered([...data, ...rrsigs]), inception: o.inception, expiration: o.expiration, denial,
  }));
}

/** The order a zone file lists its types in at each name. */
const TYPE_ORDER: TypeName[] = ["SOA", "NS", "A", "AAAA", "MX", "TXT", "SSHFP", "DNSKEY", "DS", "NSEC", "NSEC3PARAM", "NSEC3"];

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
