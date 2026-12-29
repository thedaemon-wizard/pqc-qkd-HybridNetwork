/**
 * The DNSSEC lab's run (checklist rows 4.4j.3 and 4.4j.8): the zone lab.example. signed with one algorithm (zone.ts), its
 * DS as the validator's trust anchor, and the validator's steps over it (validate.ts), with one way of breaking it applied.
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
 * - on an NSEC3 zone (RFC 5155), refused at the step of its section 8 that uses what it breaks:
 *   - www.lab.example.'s NSEC3 at a hash one bit off its own (the chain linked to it, every RRSIG good): nothing matches
 *     www.lab.example., so its no-data answer is not proved (section 8.5);
 *   - a gap in the chain: the NSEC3 covering missing.lab.example.'s hash ends one short of it, so nothing covers that hash
 *     and the NXDOMAIN's next closer name is not proved (sections 8.3 and 8.4);
 *   - the chain signed with `ITERATIONS_ABOVE_LIMIT` iterations, past every count RFC 9276 names: each NSEC3's RRSIG
 *     holds, and the validator refuses it (RFC 9276 section 3.2), so the closest encloser is not proved;
 *   - an NSEC3PARAM whose salt no NSEC3 has: a server goes by it (RFC 5155 sections 4 and 7.3), finds no chain and sends
 *     no NSEC3, so the closest encloser is not proved. A validator never reads the NSEC3PARAM (section 4).
 *
 * A run is made at once for @noble's algorithms and later for RSA, whose keys and signatures WebCrypto makes.
 */
import {
  after, ALGORITHM_NUMBERS, ALGORITHMS, all, atOnce, generateKey, type AlgorithmNumber, type KeyPair, type MaybePromise, type Random,
} from "./algorithms";
import {
  covers, covers3, hashFor, QUESTIONS, responsesOf, sizesOf, STEP, validate, type DenialKind, type ResponseId, type Validation,
} from "./validate";
import {
  compareBytes, concat, dsOf, hashedOwner, nameWire, rrsigTime, TYPE, type DsRdata, type Nsec3Rdata, type NsecRdata, type Rr,
  type RrsigRdata, type SshfpRdata,
} from "./wire";
import {
  dnskeyOf, NSEC, NSEC3_DEFAULT, ordered, ORIGIN, rrset, rrsigOver, signZone, type Denial, type SignedZone, type ZoneKeys,
} from "./zone";

export type DnssecTamperId = "rrsig-byte" | "expired" | "not-yet-valid" | "key-tag" | "ds-digest" | "ds-algorithm" | "nsec-missing"
  | "nsec3-hash" | "nsec3-gap" | "nsec3-iterations" | "nsec3param";

export interface DnssecTamper {
  id: DnssecTamperId;
  label: string;
  /** The step the validator must stop at, or fail. */
  refusedAt: string;
  /** What it changes: the zone the validator reads, or the DS it is configured with. */
  on: "zone" | "anchor";
  /** The denial of existence it breaks, which the zone is signed with when it is on; none for a break of either. */
  denial?: DenialKind;
}

/**
 * The NSEC3 iterations of the break "nsec3-iterations": more than every count RFC 9276 names, the 0 a zone MUST use
 * (section 3.1) and the 100 and 500 its Appendix A found interoperable as the points above which validators answer
 * insecure and SERVFAIL; and more than the 50 BIND 9.21.28's signer allows.
 */
export const ITERATIONS_ABOVE_LIMIT = 501;

export const DNSSEC_TAMPERS: readonly DnssecTamper[] = [
  { id: "rrsig-byte", label: "Change a byte of the A RRset's RRSIG", refusedAt: STEP.answerSig, on: "zone" },
  { id: "expired", label: "Let the A RRset's RRSIG expire", refusedAt: STEP.answerSig, on: "zone" },
  { id: "not-yet-valid", label: "Date the A RRset's RRSIG from tomorrow", refusedAt: STEP.answerSig, on: "zone" },
  { id: "key-tag", label: "Sign the A RRset naming a key tag no DNSKEY has", refusedAt: STEP.answerSig, on: "zone" },
  { id: "ds-digest", label: "Change a byte of the DS's digest", refusedAt: STEP.ds, on: "anchor" },
  { id: "ds-algorithm", label: "Keep the DS of a key of another algorithm", refusedAt: STEP.ds, on: "anchor" },
  { id: "nsec-missing", label: "Leave out the NSEC that proves missing.lab.example. does not exist", refusedAt: STEP.nxName, on: "zone",
    denial: "nsec" },
  { id: "nsec3-hash", label: "Put www.lab.example.'s NSEC3 at a wrong hash, one bit off", refusedAt: STEP.nodata3Type, on: "zone",
    denial: "nsec3" },
  { id: "nsec3-gap", label: "Leave a gap in the NSEC3 chain where missing.lab.example. hashes", refusedAt: STEP.nx3Name, on: "zone",
    denial: "nsec3" },
  { id: "nsec3-iterations", label: "Sign the NSEC3 chain with 501 iterations, past RFC 9276's limit", refusedAt: STEP.nx3Encloser,
    on: "zone", denial: "nsec3" },
  { id: "nsec3param", label: "Publish an NSEC3PARAM whose salt no NSEC3 has", refusedAt: STEP.nx3Encloser, on: "zone", denial: "nsec3" },
];

/** The denial a zone is signed with for `tamper`: the one the break needs, the reader's otherwise (NSEC3 at RFC 9276's defaults). */
export function denialFor(tamper: DnssecTamperId | null, denial: Denial): Denial {
  const needs = DNSSEC_TAMPERS.find((t) => t.id === tamper)?.denial;
  if (!needs || needs === denial.kind) return denial;
  return needs === "nsec" ? NSEC : NSEC3_DEFAULT;
}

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
  /** The denial of existence the zone was signed with (`zone.denial`, which a break of NSEC3's iterations raises). */
  denial: Denial;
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

const isNsec3 = (r: Rr): r is Rr & { rdata: Nsec3Rdata } => r.rdata.type === "NSEC3";

/** `h` less one, as a number of its length: the hash just before it in hash order. */
function lessOne(h: Uint8Array): Uint8Array {
  const out = Uint8Array.from(h);
  for (let i = out.length - 1; i >= 0; i--) {
    if (out[i]--) break;
  }
  return out;
}

/**
 * A salt the NSEC3PARAM of the break "nsec3param" names: the chain's with the octet 0x5a after it, or, where the chain's
 * has the 255 octets a salt may have, without its last, so no NSEC3 has it.
 */
export const mismatchedSalt = (salt: Uint8Array) => (salt.length < 255 ? concat(salt, Uint8Array.of(0x5a)) : salt.subarray(0, 254));

/**
 * The zone with the records `gone` and their RRSIGs taken out and `changed` put in, each of them an RRset of its own
 * that the ZSK signs again over the zone's period: every RRSIG of the zone still holds.
 */
function replaced(zone: SignedZone, gone: readonly Rr[], changed: readonly Rr[]): MaybePromise<Rr[]> {
  const o = { origin: zone.origin, inception: zone.inception, expiration: zone.expiration };
  const signs = (sig: Rr, r: Rr) => sig.owner === r.owner && sig.rdata.type === "RRSIG" && sig.rdata.typeCovered === TYPE[r.rdata.type];
  const kept = zone.records.filter((r) => !gone.includes(r) && !gone.some((g) => signs(r, g)));
  return after(all(changed.map((r) => rrsigOver([r], zone.keys.zsk, zone.zsk, o))), (sigs) => ordered([...kept, ...changed, ...sigs]));
}

/** The zone, and the DS, as the validator gets them with `tamper` on. */
function broken(zone: SignedZone, tamper: DnssecTamperId | null, times: DnssecTimes, random: Random): MaybePromise<{ published: Rr[]; anchor: DsRdata }> {
  const www = QUESTIONS.answer.qname;
  const o = zone.origin;
  const records = zone.records;
  const resign = (inception: number, expiration: number, keyTag?: number) =>
    after(rrsigOver(rrset(records, www, "A"), zone.keys.zsk, zone.zsk, { origin: o, inception, expiration, keyTag }),
      (sig) => ({ published: withARrsig(records, www, sig), anchor: zone.ds }));
  const nsec3 = zone.denial.kind === "nsec3" ? zone.denial : undefined;
  const chain = records.filter(isNsec3);
  const publish = (p: MaybePromise<Rr[]>) => after(p, (published) => ({ published, anchor: zone.ds }));
  switch (tamper) {
    case null: return { published: [...records], anchor: zone.ds };
    case "nsec3-hash": {
      // www's NSEC3 moved to its hash with the last bit flipped, and the NSEC3 before it linked there: one bit off.
      const h = hashFor(nsec3!, www);
      const wrong = flip(h, h.length - 1);
      const at = chain.find((n) => n.owner === hashedOwner(h, o))!;
      const before = chain.find((n) => compareBytes(n.rdata.next, h) === 0)!;
      const moved = { ...at, owner: hashedOwner(wrong, o) };
      const linked = before === at ? { ...moved, rdata: { ...moved.rdata, next: wrong } } : { ...before, rdata: { ...before.rdata, next: wrong } };
      return publish(replaced(zone, before === at ? [at] : [at, before], before === at ? [linked] : [moved, linked]));
    }
    case "nsec3-gap": {
      // The NSEC3 covering missing.lab.example.'s hash, shortened to end one short of it: nothing covers that hash.
      const h = hashFor(nsec3!, QUESTIONS.nxdomain.qname);
      const span = chain.find((n) => covers3(n, h, o))!;
      return publish(replaced(zone, [span], [{ ...span, rdata: { ...span.rdata, next: lessOne(h) } }]));
    }
    case "nsec3-iterations": return { published: [...records], anchor: zone.ds };
    case "nsec3param": {
      const param = records.find((r) => r.owner === o && r.rdata.type === "NSEC3PARAM")!;
      if (param.rdata.type !== "NSEC3PARAM") throw new Error("unreachable");
      return publish(replaced(zone, [param], [{ ...param, rdata: { ...param.rdata, salt: mismatchedSalt(param.rdata.salt) } }]));
    }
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
  /** The SSHFP records www.lab.example. publishes: none unless given (sshfp.ts). */
  sshfp?: readonly SshfpRdata[];
  /** How the zone denies existence: NSEC unless told otherwise, and whatever a break of one of them needs (`denialFor`). */
  denial?: Denial;
}

/** One run: the zone signed with `keys`, broken as `tamper` says, and validated from its DS. */
export function runDnssec(o: RunOptions): MaybePromise<DnssecRun> {
  const times = o.times ?? timesAround(o.now);
  const tamper = o.tamper ?? null;
  const serial = Number(`${rrsigTime(times.inception).slice(0, 8)}01`);
  const chosen = denialFor(tamper, o.denial ?? NSEC);
  // The break of NSEC3's iterations is in how the chain is signed: the zone is signed with them.
  const denial: Denial = tamper === "nsec3-iterations" && chosen.kind === "nsec3" ? { ...chosen, iterations: ITERATIONS_ABOVE_LIMIT } : chosen;
  return after(signZone(o.keys, { origin: ORIGIN, inception: times.inception, expiration: times.expiration, serial, denial,
    sshfp: o.sshfp }), (zone) =>
    after(broken(zone, tamper, times, o.random), ({ published, anchor }) => ({
      algorithm: zone.algorithm, origin: ORIGIN, now: o.now, zone, published, anchor, tamper, denial,
      validation: validate(published, anchor, ORIGIN, o.now, denial.kind),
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
 * from the records' wire format, as `validate` computes the run's own; the run's must be its algorithm's row, for the
 * zone's denial of existence (`denial`, NSEC unless told otherwise: an NSEC3's salt adds to its answers).
 */
export function sizesFor(algorithm: AlgorithmNumber, denial: Denial = NSEC): AlgorithmSizes {
  const a = ALGORITHMS[algorithm];
  const standIn = (): KeyPair => ({ algorithm, publicKey: new Uint8Array(a.publicKeyOctets), sign: () => new Uint8Array(a.signatureOctets) });
  const zone = atOnce(signZone({ ksk: standIn(), zsk: standIn() }, { origin: ORIGIN, inception: 0, expiration: 0, serial: 1, denial }));
  return { algorithm, dnskey: 4 + a.publicKeyOctets, rrsig: 18 + nameWire(ORIGIN).length + a.signatureOctets,
    responses: sizesOf(responsesOf(zone.records, ORIGIN)) };
}

/** `sizesFor` each of the four algorithms, in their numbers' order, for a denial of existence. */
export const sizeTable = (denial: Denial = NSEC): readonly AlgorithmSizes[] => ALGORITHM_NUMBERS.map((a) => sizesFor(a, denial));

/** The table with NSEC, as the page opens. */
export const SIZE_TABLE: readonly AlgorithmSizes[] = sizeTable(NSEC);
