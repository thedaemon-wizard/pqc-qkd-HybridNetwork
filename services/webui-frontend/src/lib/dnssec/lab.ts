/**
 * The DNSSEC lab's run (checklist row 4.4j.3): the zone lab.example. signed with one algorithm (zone.ts), its DS as the
 * validator's trust anchor, and the validator's steps over it (validate.ts), with one way of breaking it applied.
 *
 * Each way of breaking it changes one thing, and the validator must refuse at the step RFC 4035 names:
 *
 * - on the A RRset of www.lab.example.: a byte of its RRSIG's signature changed; the RRSIG made again with a validity
 *   period that has ended, or that has not begun; or made again naming a key tag no DNSKEY has, its signature good over
 *   that tag. Each is refused at the A RRset's RRSIG (section 5.3.1 for the fields and the period, 5.3.3 for the
 *   signature).
 * - on the trust anchor: a byte of the DS's digest changed; or the DS of a key of another algorithm, as a parent keeps
 *   after an algorithm rollover it did not follow. Each is refused where the DS must match a DNSKEY (section 5.2), and
 *   nothing below it can be checked.
 * - on the denial: the NSEC that covers missing.lab.example. left out of the zone, so the NXDOMAIN cannot be proved
 *   (section 5.4).
 *
 * A run is made at once for @noble's algorithms and later for RSA, whose keys and signatures WebCrypto makes.
 */
import {
  after, ALGORITHM_NUMBERS, ALGORITHMS, atOnce, generateKey, type AlgorithmNumber, type KeyPair, type MaybePromise, type Random,
} from "./algorithms";
import { covers, QUESTIONS, responsesOf, sizesOf, STEP, validate, type ResponseId, type Validation } from "./validate";
import { dsOf, nameWire, rrsigTime, type DsRdata, type NsecRdata, type Rr, type RrsigRdata } from "./wire";
import { dnskeyOf, ORIGIN, rrset, rrsigOver, signZone, type SignedZone, type ZoneKeys } from "./zone";

export type DnssecTamperId = "rrsig-byte" | "expired" | "not-yet-valid" | "key-tag" | "ds-digest" | "ds-algorithm" | "nsec-missing";

export interface DnssecTamper {
  id: DnssecTamperId;
  label: string;
  /** The step the validator must stop at, or fail. */
  refusedAt: string;
  /** What it changes: the zone the validator reads, or the DS it is configured with. */
  on: "zone" | "anchor";
}

export const DNSSEC_TAMPERS: readonly DnssecTamper[] = [
  { id: "rrsig-byte", label: "Change a byte of the A RRset's RRSIG", refusedAt: STEP.answerSig, on: "zone" },
  { id: "expired", label: "Let the A RRset's RRSIG expire", refusedAt: STEP.answerSig, on: "zone" },
  { id: "not-yet-valid", label: "Date the A RRset's RRSIG from tomorrow", refusedAt: STEP.answerSig, on: "zone" },
  { id: "key-tag", label: "Sign the A RRset naming a key tag no DNSKEY has", refusedAt: STEP.answerSig, on: "zone" },
  { id: "ds-digest", label: "Change a byte of the DS's digest", refusedAt: STEP.ds, on: "anchor" },
  { id: "ds-algorithm", label: "Keep the DS of a key of another algorithm", refusedAt: STEP.ds, on: "anchor" },
  { id: "nsec-missing", label: "Leave out the NSEC that proves missing.lab.example. does not exist", refusedAt: STEP.nxName, on: "zone" },
];

/**
 * The algorithm of the old key whose DS the parent kept, the zone having moved from it to its own: an ECDSAP256SHA256 zone
 * from RSASHA256, and the others from ECDSAP256SHA256.
 */
export const OLD_ALGORITHM: Record<AlgorithmNumber, AlgorithmNumber> = { 8: 13, 13: 8, 15: 13, 18: 13 };

const DAY = 86400;

export interface DnssecTimes {
  /** The validity period of the zone's RRSIGs. */
  inception: number;
  expiration: number;
  /** The A RRset's RRSIG made again for "expired" and "not yet valid". */
  expired: readonly [number, number];
  notYetValid: readonly [number, number];
}

/** The page's periods around the validator's time: the zone signed from an hour before for 30 days, as signers do. */
export const timesAround = (now: number): DnssecTimes => ({
  inception: now - 3600, expiration: now + 30 * DAY, expired: [now - 31 * DAY, now - DAY], notYetValid: [now + DAY, now + 31 * DAY],
});

export interface DnssecRun {
  algorithm: AlgorithmNumber;
  origin: string;
  /** The validator's time, in seconds. */
  now: number;
  zone: SignedZone;
  /** The zone as the validator reads it: the signed zone, unless a way of breaking it changed it. */
  published: Rr[];
  /** The DS the validator is configured with. */
  anchor: DsRdata;
  tamper: DnssecTamperId | null;
  validation: Validation;
}

const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i] ^= 0x01;
  return o;
};

const isARrsig = (r: Rr, owner: string): r is Rr & { rdata: RrsigRdata } => r.owner === owner && r.rdata.type === "RRSIG" && r.rdata.typeCovered === 1;

/** The zone with the A RRset's RRSIG replaced by `sig`. */
const withARrsig = (records: readonly Rr[], owner: string, sig: Rr) => records.map((r) => (isARrsig(r, owner) ? sig : r));

/** A key tag no key of the zone has, the ZSK's plus one or more. */
export function strayKeyTag(zone: SignedZone): number {
  let t = (zone.zskTag + 1) & 0xffff;
  while (t === zone.kskTag || t === zone.zskTag) t = (t + 1) & 0xffff;
  return t;
}

/** The zone, and the DS, as the validator gets them with `tamper` on. */
function broken(zone: SignedZone, tamper: DnssecTamperId | null, times: DnssecTimes, random: Random): MaybePromise<{ published: Rr[]; anchor: DsRdata }> {
  const www = QUESTIONS.answer.qname;
  const o = zone.origin;
  const records = zone.records;
  const resign = (inception: number, expiration: number, keyTag?: number) =>
    after(rrsigOver(rrset(records, www, "A"), zone.keys.zsk, zone.zsk, { origin: o, inception, expiration, keyTag }),
      (sig) => ({ published: withARrsig(records, www, sig), anchor: zone.ds }));
  switch (tamper) {
    case null: return { published: [...records], anchor: zone.ds };
    case "rrsig-byte":
      return { published: records.map((r) => (isARrsig(r, www) ? { ...r, rdata: { ...r.rdata, signature: flip(r.rdata.signature, 10) } } : r)),
        anchor: zone.ds };
    case "expired": return resign(...times.expired);
    case "not-yet-valid": return resign(...times.notYetValid);
    case "key-tag": return resign(times.inception, times.expiration, strayKeyTag(zone));
    case "ds-digest": return { published: [...records], anchor: { ...zone.ds, digest: flip(zone.ds.digest, 0) } };
    case "ds-algorithm":
      return after(generateKey(OLD_ALGORITHM[zone.algorithm], random), (old) => ({ published: [...records], anchor: dsOf(o, dnskeyOf(old, true)) }));
    case "nsec-missing": {
      const proof = records.find((r): r is Rr & { rdata: NsecRdata } => r.rdata.type === "NSEC"
        && covers(r as Rr & { rdata: NsecRdata }, QUESTIONS.nxdomain.qname, o))!;
      return { published: records.filter((r) => r.owner !== proof.owner
        || !(r.rdata.type === "NSEC" || (r.rdata.type === "RRSIG" && r.rdata.typeCovered === 47))), anchor: zone.ds };
    }
  }
}

export interface RunOptions {
  keys: ZoneKeys;
  /** The validator's time, in seconds. */
  now: number;
  tamper?: DnssecTamperId | null;
  times?: DnssecTimes;
  random: Random;
}

/** One run: the zone signed with `keys`, broken as `tamper` says, and validated from its DS. */
export function runDnssec(o: RunOptions): MaybePromise<DnssecRun> {
  const times = o.times ?? timesAround(o.now);
  const tamper = o.tamper ?? null;
  const serial = Number(`${rrsigTime(times.inception).slice(0, 8)}01`);
  return after(signZone(o.keys, { origin: ORIGIN, inception: times.inception, expiration: times.expiration, serial }), (zone) =>
    after(broken(zone, tamper, times, o.random), ({ published, anchor }) => ({
      algorithm: zone.algorithm, origin: ORIGIN, now: o.now, zone, published, anchor, tamper,
      validation: validate(published, anchor, ORIGIN, o.now),
    })));
}

export interface AlgorithmSizes {
  algorithm: AlgorithmNumber;
  /** Octets of a DNSKEY's RDATA and of an RRSIG's (its signer lab.example.). */
  dnskey: number;
  rrsig: number;
  /** Octets of each of the four responses the validator asks for. */
  responses: Record<ResponseId, number>;
}

/**
 * The sizes the lab's zone has with each algorithm: the zone signed with stand-in keys and signatures of the lengths the
 * algorithm's are (`ALGORITHMS`), so that the four can be set side by side without four zones signed. They are computed
 * from the records' wire format, as `validate` computes the run's own; the run's must be its algorithm's row.
 */
export function sizesFor(algorithm: AlgorithmNumber): AlgorithmSizes {
  const a = ALGORITHMS[algorithm];
  const standIn = (): KeyPair => ({ algorithm, publicKey: new Uint8Array(a.publicKeyOctets), sign: () => new Uint8Array(a.signatureOctets) });
  const zone = atOnce(signZone({ ksk: standIn(), zsk: standIn() }, { origin: ORIGIN, inception: 0, expiration: 0, serial: 1 }));
  return { algorithm, dnskey: 4 + a.publicKeyOctets, rrsig: 18 + nameWire(ORIGIN).length + a.signatureOctets,
    responses: sizesOf(responsesOf(zone.records, ORIGIN)) };
}

/** `sizesFor` each of the four algorithms, in their numbers' order. */
export const SIZE_TABLE: readonly AlgorithmSizes[] = ALGORITHM_NUMBERS.map(sizesFor);
