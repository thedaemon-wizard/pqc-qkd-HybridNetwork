/**
 * The DNSSEC lab's validator, a model of the checks a validating resolver makes (RFC 4035 section 5), run in the
 * browser on the records the lab's zone publishes: no query leaves the tab, and the "server" is a function over the
 * zone's records that answers as an authoritative server would (`respond`).
 *
 * From a trust anchor, the DS of the zone's KSK as its parent would publish it, step by step:
 *
 * 1. the DNSKEY RRset is asked for; a DNSKEY with the DS's key tag and algorithm and the Zone Key flag must hash, with
 *    its owner name, to the DS's SHA-256 digest (section 5.2);
 * 2. that key's RRSIG over the DNSKEY RRset must hold (section 5.3), and then every key in the set is trusted;
 * 3. www.lab.example. A: the A RRset's RRSIG must hold under a trusted key;
 * 4. missing.lab.example. A: NXDOMAIN, which NSEC records must prove, one covering the name and one covering the
 *    wildcard at its closest encloser, each with an RRSIG that holds (section 5.4);
 * 5. www.lab.example. MX: no data, which the NSEC at www.lab.example. must prove by listing neither MX nor CNAME.
 *
 * In a zone signed with NSEC3 (RFC 5155), steps 4 and 5 are those of its section 8: the NXDOMAIN needs a closest
 * encloser proof, an NSEC3 matching the closest encloser and one covering the next closer name (section 8.3), and one
 * covering the wildcard at the closest encloser (section 8.4); the no-data answer an NSEC3 matching www.lab.example.
 * that lists neither MX nor CNAME (section 8.5). Each NSEC3 is used only once its RRSIG holds, with hash algorithm 1
 * (section 8.1), flags 0 or 1 (section 8.2) and no more iterations than `NSEC3_ITERATIONS_LIMIT` (RFC 9276). Where the
 * NSEC3 covering the next closer name has the Opt-Out flag, the NXDOMAIN is insecure, not secure (RFC 5155 section 9.2).
 *
 * An RRSIG holds when its fields agree with the RRset and the key (section 5.3.1: owner and class, the signer's name the
 * zone's, the type covered, the Labels field no more than the owner's labels, the validity period around the
 * validator's time, a DNSKEY with its signer's name, algorithm and key tag and the Zone Key flag) and its signature
 * verifies over the signed data (sections 5.3.2 and 5.3.3). The chain stops where the DNSKEY RRset is not secure:
 * nothing below it can be checked, and every answer is bogus.
 */
import { ALGORITHMS, isAlgorithmNumber, verifySignature } from "./algorithms";
import { responseSize, type Response } from "./message";
import {
  compareBytes, compareNames, DIGEST_SHA256, dsDigest, hashOfOwner, isAtOrBelow, keyTag, labelCount, labels, nsec3Hash,
  NSEC3_SHA1, OPT_OUT_FLAG, parentOf, rdataWire, readTypeBitmaps, rrsigTime, saltText, signedData, toBase32Hex, toHex, TYPE, typeBitmaps,
  typeName, ZONE_KEY_FLAG, type DnskeyRdata, type DsRdata, type Nsec3ParamRdata, type Nsec3Rdata, type NsecRdata, type Rr,
  type RrsigRdata, type TypeName,
} from "./wire";
import { ORIGIN } from "./zone";

/**
 * The most NSEC3 iterations this validator accepts: 0. RFC 9276 section 3.1 says a zone MUST use 0; section 3.2 lets a
 * validator answer insecure, or SERVFAIL, for any count above 0, once the NSEC3's RRSIG holds; and section 4 says the
 * point above which a zone is insecure SHOULD be the one above which SERVFAIL begins. So above 0 this validator answers
 * SERVFAIL (bogus here), and says the Extended DNS Error it would give, 27 (section 3.2). RFC 9276's Appendix A found
 * 100 and 500 interoperable as those points when it was published; BIND 9.21.28's dnssec-signzone stops above 50.
 */
export const NSEC3_ITERATIONS_LIMIT = 0;

/** The three questions the validator asks after the DNSKEY RRset, as its steps name them. */
export const QUESTIONS = {
  answer: { qname: `www.${ORIGIN}`, qtype: "A" },
  nxdomain: { qname: `missing.${ORIGIN}`, qtype: "A" },
  nodata: { qname: `www.${ORIGIN}`, qtype: "MX" },
} as const satisfies Record<string, { qname: string; qtype: TypeName }>;

/** The steps' names, which the page's table, the figure and the export give them. */
export const STEP = {
  anchor: "Trust anchor",
  dnskeys: `${ORIGIN} DNSKEY`,
  ds: "The DS matches a DNSKEY",
  dnskeySig: "The DNSKEY RRset's RRSIG",
  answer: `${QUESTIONS.answer.qname} A`,
  answerSig: "The A RRset's RRSIG",
  nxdomain: `${QUESTIONS.nxdomain.qname} A`,
  nxName: "NSEC: no such name",
  nxWildcard: "NSEC: no wildcard",
  nodata: `${QUESTIONS.nodata.qname} MX`,
  nodataType: "NSEC: no MX at www",
  nx3Encloser: "NSEC3: closest encloser",
  nx3Name: "NSEC3: no such name",
  nx3Wildcard: "NSEC3: no wildcard",
  nodata3Type: "NSEC3: no MX at www",
} as const;

export type ResponseId = "dnskeys" | "answer" | "nxdomain" | "nodata";
export type Responses = Record<ResponseId, Response>;
/** Secure, bogus, or, for an NXDOMAIN whose next closer name an Opt-Out NSEC3 covers, insecure (RFC 5155 section 9.2). */
export type Verdict = "secure" | "insecure" | "bogus";
/** Which records deny existence: the validator's steps are named for the one the zone was signed with. */
export type DenialKind = "nsec" | "nsec3";

export interface ValidationStep {
  name: string;
  /** What the step checks, and where that is said. */
  how: string;
  ok: boolean;
  /** What the step found, or why it failed. */
  note: string;
  /** The response the step asked for, for a step that asks. */
  asks?: ResponseId;
}

export interface Validation {
  steps: ValidationStep[];
  /** Where the chain of trust stopped, if it did. */
  stopped?: string;
  /** The first step that failed, if one did. */
  firstFailure?: string;
  verdicts: Record<ResponseId, Verdict>;
  responses: Responses;
  /** Each response's octets, computed from its records (message.ts). */
  sizes: Record<ResponseId, number>;
}

// -- The "server" -------------------------------------------------------------------------------------------------

const isNsec = (r: Rr): r is Rr & { rdata: NsecRdata } => r.rdata.type === "NSEC";
const isRrsig = (r: Rr): r is Rr & { rdata: RrsigRdata } => r.rdata.type === "RRSIG";
const sigsAt = (records: readonly Rr[], owner: string, type: TypeName) =>
  records.filter((r) => isRrsig(r) && r.owner === owner && r.rdata.typeCovered === TYPE[type]);

/**
 * Whether an NSEC record covers `name` (RFC 4034 section 4.1.1): the name sorts after the NSEC's owner and before its
 * next name, or, for the last NSEC of the chain, whose next name is the apex, after its owner and within the zone.
 */
export function covers(nsec: Rr & { rdata: NsecRdata }, name: string, origin: string): boolean {
  if (compareNames(nsec.owner, name) >= 0) return false;
  const last = compareNames(nsec.rdata.next, nsec.owner) <= 0;
  return last ? isAtOrBelow(name, origin) : compareNames(name, nsec.rdata.next) < 0;
}

/** The longest name that is an ancestor of both, the root aside. */
function commonAncestor(a: string, b: string): string {
  const la = labels(a).reverse();
  const lb = labels(b).reverse();
  let n = 0;
  while (n < Math.min(la.length, lb.length) && la[n] === lb[n]) n++;
  return n === 0 ? "." : `${la.slice(0, n).reverse().join(".")}.`;
}

const isNsec3 = (r: Rr): r is Rr & { rdata: Nsec3Rdata } => r.rdata.type === "NSEC3";

/**
 * Whether an NSEC3 covers `hash` (RFC 5155 section 1.3): the hash sorts after the NSEC3's own and before its next hashed
 * owner name, or, for the last NSEC3 of the chain, whose next is the first, after its own or before the next.
 */
export function covers3(nsec3: Rr & { rdata: Nsec3Rdata }, hash: Uint8Array, zone: string): boolean {
  const own = hashOfOwner(nsec3.owner, zone);
  if (!own) return false;
  const after = compareBytes(own, hash) < 0;
  const before = compareBytes(hash, nsec3.rdata.next) < 0;
  return compareBytes(nsec3.rdata.next, own) > 0 ? after && before : after || before;
}

/** Whether an NSEC3 matches `hash`: its owner name is the hash, as one label, prepended to the zone's name. */
export const matches3 = (nsec3: Rr & { rdata: Nsec3Rdata }, hash: Uint8Array, zone: string) => {
  const own = hashOfOwner(nsec3.owner, zone);
  return !!own && compareBytes(own, hash) === 0;
};

/** The hash of `name` with the parameters an NSEC3 (or an NSEC3PARAM) names. */
export const hashFor = (p: { salt: Uint8Array; iterations: number }, name: string) => nsec3Hash(name, p.salt, p.iterations);

/** The name one label longer than `ancestor` on the way down to `qname`. */
const childToward = (qname: string, ancestor: string) => {
  const ls = labels(qname);
  return `${ls.slice(ls.length - labels(ancestor).length - 1).join(".")}.`;
};

/** The zone's NSEC3PARAM at its apex with a Flags field of 0, the one a server goes by (RFC 5155 sections 4 and 7.3). */
export const nsec3ParamIn = (records: readonly Rr[], origin: string) =>
  records.find((r): r is Rr & { rdata: Nsec3ParamRdata } => r.owner === origin && r.rdata.type === "NSEC3PARAM" && r.rdata.flags === 0);

/**
 * What an authoritative server for the zone answers to `qname` `qtype` with the DO bit (RFC 4035 section 3.1): the
 * RRset and its RRSIGs; or, for a name that exists without that type, the SOA and the NSEC at the name; or, for a name
 * that does not exist, NXDOMAIN with the SOA, the NSEC covering the name and the one covering the wildcard at its
 * closest encloser (section 3.1.3), each with its RRSIGs. Only the NSEC records the zone has can be sent.
 *
 * A zone with an NSEC3PARAM is served with NSEC3 instead (RFC 5155 section 7.2), from the chain whose hash algorithm,
 * iterations and salt are the NSEC3PARAM's (sections 4 and 7.3), the names hashed with them: for a name that exists,
 * the NSEC3 matching it (section 7.2.3), or, the chain having none, the one covering its hash; for one that does not,
 * the NSEC3 matching its closest encloser, the one covering the next closer name and the one covering the wildcard at
 * the closest encloser (sections 7.2.1 and 7.2.2), those it has. Its answers are only as good as its chain.
 */
export function respond(records: readonly Rr[], origin: string, qname: string, qtype: TypeName): Response {
  const at = records.filter((r) => r.owner === qname);
  const set = at.filter((r) => r.rdata.type === qtype);
  if (set.length) return { qname, qtype, rcode: "NOERROR", answer: [...set, ...sigsAt(records, qname, qtype)], authority: [] };
  const soa = [...records.filter((r) => r.owner === origin && r.rdata.type === "SOA"), ...sigsAt(records, origin, "SOA")];
  const param = nsec3ParamIn(records, origin);
  if (param) return respond3(records, origin, qname, qtype, param.rdata, soa, at.length > 0);
  if (at.length) {
    return { qname, qtype, rcode: "NOERROR", answer: [], authority: [...soa, ...at.filter(isNsec), ...sigsAt(records, qname, "NSEC")] };
  }
  const nsecs = records.filter(isNsec);
  const owners = new Set(records.map((r) => r.owner));
  let encloser = qname;
  while (!owners.has(encloser) && encloser !== origin && encloser !== ".") encloser = `${labels(encloser).slice(1).join(".")}.`;
  const proofs = [...new Set([nsecs.find((n) => covers(n, qname, origin)), nsecs.find((n) => covers(n, `*.${encloser}`, origin))])]
    .filter((n): n is Rr & { rdata: NsecRdata } => !!n);
  return { qname, qtype, rcode: "NXDOMAIN", answer: [],
    authority: [...soa, ...proofs.flatMap((n) => [n, ...sigsAt(records, n.owner, "NSEC")])] };
}

function respond3(records: readonly Rr[], origin: string, qname: string, qtype: TypeName, param: Nsec3ParamRdata, soa: Rr[],
  hasRecords: boolean): Response {
  const chain = param.hashAlgorithm !== NSEC3_SHA1 ? [] : records.filter(isNsec3).filter((n) => n.rdata.hashAlgorithm === param.hashAlgorithm
    && n.rdata.iterations === param.iterations && toHex(n.rdata.salt) === toHex(param.salt));
  const match = (name: string) => chain.find((n) => matches3(n, hashFor(param, name), origin));
  const cover = (name: string) => chain.find((n) => covers3(n, hashFor(param, name), origin));
  const send = (proofs: (Rr & { rdata: Nsec3Rdata } | undefined)[]) => [...new Set(proofs)]
    .filter((n): n is Rr & { rdata: Nsec3Rdata } => !!n).flatMap((n) => [n, ...sigsAt(records, n.owner, "NSEC3")]);
  // The names the zone has: each owner but the NSEC3s', and each empty non-terminal above one.
  const names = new Set(records.filter((r) => !isNsec3(r) && !(isRrsig(r) && r.rdata.typeCovered === TYPE.NSEC3))
    .flatMap((r) => [r.owner, ...ancestorsWithin(r.owner, origin)]));
  if (hasRecords || names.has(qname)) {
    return { qname, qtype, rcode: "NOERROR", answer: [], authority: [...soa, ...send([match(qname) ?? cover(qname)])] };
  }
  // The closest encloser: the longest ancestor of the name that the zone has.
  let encloser = parentOf(qname);
  while (!names.has(encloser) && encloser !== origin && encloser !== ".") encloser = parentOf(encloser);
  return { qname, qtype, rcode: "NXDOMAIN", answer: [],
    authority: [...soa, ...send([match(encloser), cover(childToward(qname, encloser)), cover(`*.${encloser}`)])] };
}

/** The names between `name` and `origin`, `origin` included and `name` not. */
function ancestorsWithin(name: string, origin: string): string[] {
  const out: string[] = [];
  for (let n = name; compareNames(n, origin) !== 0 && n !== "."; ) {
    n = parentOf(n);
    out.push(n);
  }
  return out;
}

// -- The checks ---------------------------------------------------------------------------------------------------

/** Serial number arithmetic on 32-bit times (RFC 4034 section 3.1.5, RFC 1982): whether a is at or before b. */
const atOrBefore = (a: number, b: number) => ((b - a) >>> 0) < 0x80000000;
const when = (t: number) => `${new Date(t * 1000).toISOString().slice(0, 19)}Z`;
const mnemonic = (a: number) => (isAlgorithmNumber(a) ? `${a} (${ALGORITHMS[a].mnemonic})` : `${a}`);
const short = (b: Uint8Array) => `${toHex(b.subarray(0, 8))}…`;
const isZoneKey = (k: DnskeyRdata) => (k.flags & ZONE_KEY_FLAG) !== 0;

export interface RrsigCheck { ok: boolean; note: string }

/**
 * Whether one of `rrsigs` holds for `rrset` under one of `keys` (RFC 4035 sections 5.3.1 to 5.3.3), and if none does,
 * the first check the first one fails, in the order section 5.3.1 lists them.
 */
export function checkRrsigs(rrset: readonly Rr[], rrsigs: readonly RrsigRdata[], keys: readonly DnskeyRdata[], zone: string,
  now: number): RrsigCheck {
  if (!rrset.length) return { ok: false, note: "there is no RRset to check" };
  if (!rrsigs.length) return { ok: false, note: "no RRSIG covers it" };
  const owner = rrset[0].owner;
  const fails: string[] = [];
  for (const sig of rrsigs) {
    const why = (() => {
      if (compareNames(sig.signer, zone) !== 0) return `the signer's name, ${sig.signer}, is not the zone's, ${zone}`;
      if (sig.typeCovered !== TYPE[rrset[0].rdata.type]) return `it covers ${typeName(sig.typeCovered)}, not ${rrset[0].rdata.type}`;
      if (sig.labels > labelCount(owner)) return `its Labels field, ${sig.labels}, is more than the owner's ${labelCount(owner)} labels`;
      if (!atOrBefore(now, sig.expiration)) return `it expired at ${when(sig.expiration)}, before the validator's time, ${when(now)}`;
      if (!atOrBefore(sig.inception, now)) return `its inception, ${when(sig.inception)}, is after the validator's time, ${when(now)}`;
      const candidates = keys.filter((k) => k.algorithm === sig.algorithm && keyTag(rdataWire(k)) === sig.keyTag);
      if (!candidates.length) {
        return `no DNSKEY the validator trusts has its key tag ${sig.keyTag} and algorithm ${mnemonic(sig.algorithm)}`;
      }
      if (!candidates.some(isZoneKey)) return `the DNSKEY with key tag ${sig.keyTag} does not have the Zone Key flag`;
      const data = signedData(sig, rrset);
      if (!candidates.some((k) => isZoneKey(k) && verifySignature(k.algorithm, k.publicKey, data, sig.signature))) {
        return `the signature does not verify under the DNSKEY with key tag ${sig.keyTag}`;
      }
      return undefined;
    })();
    if (!why) {
      return { ok: true, note: `it verifies under the DNSKEY with key tag ${sig.keyTag}, algorithm ${mnemonic(sig.algorithm)}, `
        + `valid until ${when(sig.expiration)}` };
    }
    fails.push(why);
  }
  return { ok: false, note: fails[0] };
}

/** The records of `section` that are `type` at `owner`. */
const pick = (section: readonly Rr[], owner: string, type: TypeName) => section.filter((r) => r.owner === owner && r.rdata.type === type);
const rrsigsIn = (section: readonly Rr[], owner: string, type: TypeName) =>
  section.filter((r): r is Rr & { rdata: RrsigRdata } => isRrsig(r) && r.owner === owner && r.rdata.typeCovered === TYPE[type]).map((r) => r.rdata);

/** What a response holds, in a few words. */
function describe(r: Response): string {
  const count = (rrs: Rr[], t: TypeName) => rrs.filter((x) => x.rdata.type === t).length;
  const all = [...r.answer, ...r.authority];
  const parts = (["DNSKEY", "A", "SOA", "NSEC", "NSEC3", "RRSIG"] as TypeName[]).filter((t) => count(all, t)).map((t) => `${count(all, t)} ${t}`);
  const shape = r.rcode === "NXDOMAIN" ? "NXDOMAIN" : r.answer.length ? "NOERROR" : "NOERROR, no data";
  return `${shape}: ${parts.join(", ")}; ${responseSize(r).toLocaleString("en-US")} octets`;
}

/** The four responses the validator asks for: the zone's keys, then the three questions. */
export function responsesOf(records: readonly Rr[], origin: string): Responses {
  return {
    dnskeys: respond(records, origin, origin, "DNSKEY"),
    answer: respond(records, origin, QUESTIONS.answer.qname, QUESTIONS.answer.qtype),
    nxdomain: respond(records, origin, QUESTIONS.nxdomain.qname, QUESTIONS.nxdomain.qtype),
    nodata: respond(records, origin, QUESTIONS.nodata.qname, QUESTIONS.nodata.qtype),
  };
}

export const sizesOf = (responses: Responses) =>
  Object.fromEntries(Object.entries(responses).map(([k, r]) => [k, responseSize(r)])) as Record<ResponseId, number>;

// -- NSEC3 (RFC 5155 section 8) -------------------------------------------------------------------------------

/** An NSEC3 of a response, and whether the validator may use it: if not, why. */
interface Nsec3Read { nsec3: Rr & { rdata: Nsec3Rdata }; why?: string; note?: string }

/** A hash as it is shown: the start of its base32hex. */
const hashShown = (h: Uint8Array) => `${toBase32Hex(h).slice(0, 8)}…`;
const labelShown = (owner: string) => `${labels(owner)[0].slice(0, 8)}…`;

/**
 * The NSEC3 records of a response, each read as RFC 5155 section 8 and RFC 9276 have a validator read it: ignored with an
 * unknown hash algorithm (section 8.1) or a Flags field other than 0 or 1 (section 8.2); then its RRSIG must hold; then,
 * the signature checked, as RFC 9276 section 3.2 asks, refused with more iterations than `NSEC3_ITERATIONS_LIMIT`.
 */
function readNsec3s(section: readonly Rr[], keys: readonly DnskeyRdata[], origin: string, now: number): Nsec3Read[] {
  return section.filter(isNsec3).map((nsec3) => {
    const r = nsec3.rdata;
    if (r.hashAlgorithm !== NSEC3_SHA1) {
      return { nsec3, why: `it names hash algorithm ${r.hashAlgorithm}, which RFC 5155 section 8.1 says to ignore, SHA-1 (1) being the only one` };
    }
    if (r.flags & ~OPT_OUT_FLAG) return { nsec3, why: `its Flags field is ${r.flags}, and RFC 5155 section 8.2 says to ignore any but 0 or 1` };
    const c = checkRrsigs([nsec3], rrsigsIn(section, nsec3.owner, "NSEC3"), keys, origin, now);
    if (!c.ok) return { nsec3, why: c.note };
    if (r.iterations > NSEC3_ITERATIONS_LIMIT) {
      return { nsec3, why: `its RRSIG holds, but it has ${r.iterations} iterations: RFC 9276 section 3.1 says a zone MUST use `
        + `${NSEC3_ITERATIONS_LIMIT}, and above that this validator answers SERVFAIL, as section 3.2 lets it, with Extended DNS Error 27` };
    }
    return { nsec3, note: c.note };
  });
}

/** Why no NSEC3 the validator may use proves `what`, from what the response held. */
function noneProves(reads: readonly Nsec3Read[], what: string, searched: string): string {
  if (!reads.length) return `no NSEC3 came back, so nothing proves ${what}`;
  const refused = reads.filter((r) => r.why);
  if (refused.length === reads.length) {
    return `${reads.length} NSEC3 record${reads.length > 1 ? "s" : ""} came back and the validator may use none, so nothing proves ${what}: `
      + `the one at ${labelShown(refused[0].nsec3.owner)}: ${refused[0].why}`;
  }
  return `no NSEC3 in the response ${searched}, so nothing proves ${what}`;
}

/** The steps of an NXDOMAIN and a no-data answer proved with NSEC3 (RFC 5155 sections 8.3 to 8.5). */
function nsec3Steps(responses: Responses, keys: readonly DnskeyRdata[], origin: string, now: number, steps: ValidationStep[],
  verdicts: Record<ResponseId, Verdict>): void {
  // NXDOMAIN: the closest encloser proof and the wildcard at the closest encloser.
  const nx = responses.nxdomain;
  steps.push({ name: STEP.nxdomain, ok: nx.rcode === "NXDOMAIN", asks: "nxdomain",
    how: `the validator asks ${nx.qname} ${nx.qtype}, a name the zone does not have`, note: describe(nx) });
  const reads = readNsec3s(nx.authority, keys, origin, now);
  const usable = reads.filter((r) => !r.why);
  const matchOf = (name: string) => usable.find((r) => matches3(r.nsec3, hashFor(r.nsec3.rdata, name), origin));
  const coverOf = (name: string) => usable.find((r) => covers3(r.nsec3, hashFor(r.nsec3.rdata, name), origin));
  // Section 8.3: the longest ancestor of the name an NSEC3 matches. The name itself matched would say it exists.
  let encloser: string | undefined;
  for (let sname = nx.qname; ; sname = parentOf(sname)) {
    if (matchOf(sname)) {
      encloser = sname;
      break;
    }
    if (compareNames(sname, origin) === 0 || sname === ".") break;
  }
  const apexHash = (r: Nsec3Read | undefined) => (r ? hashShown(hashFor(r.nsec3.rdata, origin)) : "");
  let enclosure: RrsigCheck;
  if (!encloser) {
    enclosure = { ok: false, note: noneProves(reads, `an encloser of ${nx.qname}`,
      `matches ${nx.qname} or an ancestor of it in the zone${usable.length ? ` (${origin} hashes to ${apexHash(usable[0])})` : ""}`) };
  } else if (compareNames(encloser, nx.qname) === 0) {
    enclosure = { ok: false, note: `an NSEC3 matches ${nx.qname} itself, which says the name exists: no NXDOMAIN can be proved (RFC 5155 section 8.3)` };
  } else {
    const m = matchOf(encloser)!;
    const listed = readTypeBitmaps(typeBitmaps(m.nsec3.rdata.types));
    const dname = listed.includes(39);
    const ns = listed.includes(TYPE.NS) && !listed.includes(TYPE.SOA);
    enclosure = dname || ns
      ? { ok: false, note: `the NSEC3 matching ${encloser} lists ${dname ? "DNAME" : "NS without SOA"}, so it is not from this zone but a parent's `
        + "(RFC 5155 section 8.3)" }
      : { ok: true, note: `the NSEC3 at ${labelShown(m.nsec3.owner)} matches ${encloser}, the hash of the name with its salt `
        + `${saltText(m.nsec3.rdata.salt)} and ${m.nsec3.rdata.iterations} iterations; it lists ${listed.map(typeName).join(" ")}, no DNAME and `
        + `no NS without SOA, so it is this zone's (RFC 5155 section 8.3); and ${m.note}` };
  }
  steps.push({ name: STEP.nx3Encloser, ok: enclosure.ok,
    how: `the longest ancestor of ${nx.qname} whose hash an NSEC3 in the response has as its owner, the name itself not matched, and `
      + "that NSEC3 from this zone (no DNAME, no NS without SOA), with an RRSIG that holds and the parameters RFC 5155 section 8 and "
      + "RFC 9276 let it use (RFC 5155 section 8.3)",
    note: enclosure.note });
  // The next closer name: one label below the closest encloser, here the name asked for.
  const ce = encloser && compareNames(encloser, nx.qname) !== 0 ? encloser : origin;
  const nextCloser = childToward(nx.qname, ce);
  const coverStep = (name: string, what: string) => {
    const c = coverOf(name);
    if (!c) {
      const h = usable.length ? ` (${name} hashes to ${hashShown(hashFor(usable[0].nsec3.rdata, name))})` : "";
      return { ok: false, note: noneProves(reads, what, `covers the hash of ${name}${h}`), nsec3: undefined };
    }
    const r = c.nsec3.rdata;
    return { ok: true, nsec3: c.nsec3, note: `the NSEC3 at ${labelShown(c.nsec3.owner)}, whose next hashed owner name is `
      + `${hashShown(r.next)}, covers the hash of ${name}, ${hashShown(hashFor(r, name))}; and ${c.note}` };
  };
  const nameProof = coverStep(nextCloser, `${nextCloser} does not exist`);
  const optOut = !!nameProof.nsec3 && (nameProof.nsec3.rdata.flags & OPT_OUT_FLAG) !== 0;
  steps.push({ name: STEP.nx3Name, ok: nameProof.ok,
    how: `an NSEC3 covering the hash of the next closer name, ${nextCloser}, one label below the closest encloser: its hash sorts after `
      + "the NSEC3's own and before its next hashed owner name, so no name below the encloser leads to the one asked for, with an RRSIG "
      + "that holds (RFC 5155 sections 8.3 and 8.4). If it has the Opt-Out flag, the answer is insecure (section 9.2)",
    note: nameProof.ok && optOut ? `${nameProof.note}. It has the Opt-Out flag, so it does not deny an insecure delegation in its span: `
      + "the NXDOMAIN is insecure, not secure, and the AD bit is not set (RFC 5155 section 9.2)" : nameProof.note });
  const wildcard = `*.${ce}`;
  const wildcardProof = coverStep(wildcard, `no wildcard at ${ce} could have answered`);
  steps.push({ name: STEP.nx3Wildcard, ok: wildcardProof.ok,
    how: `an NSEC3 covering the hash of ${wildcard}, the wildcard at the closest encloser, so that no wildcard could have answered, with `
      + "an RRSIG that holds (RFC 5155 section 8.4)",
    note: wildcardProof.note });
  if (nx.rcode === "NXDOMAIN" && enclosure.ok && nameProof.ok && wildcardProof.ok) verdicts.nxdomain = optOut ? "insecure" : "secure";

  // No data: the NSEC3 matching the name lists neither the type nor CNAME (section 8.5).
  const nd = responses.nodata;
  steps.push({ name: STEP.nodata, ok: nd.rcode === "NOERROR" && !nd.answer.length, asks: "nodata",
    how: `the validator asks ${nd.qname} ${nd.qtype}, a type the name does not have`, note: describe(nd) });
  const ndReads = readNsec3s(nd.authority, keys, origin, now);
  const ndUsable = ndReads.filter((r) => !r.why);
  const at = ndUsable.find((r) => matches3(r.nsec3, hashFor(r.nsec3.rdata, nd.qname), origin));
  let typeCheck: RrsigCheck;
  if (!at) {
    const other = ndUsable[0];
    // In full: a hash one bit off differs from it in its last digit.
    typeCheck = { ok: false, note: other
      ? `no NSEC3 in the response matches the hash of ${nd.qname}, ${toBase32Hex(hashFor(other.nsec3.rdata, nd.qname))}: the one that came back `
        + `is at ${labels(other.nsec3.owner)[0]}${covers3(other.nsec3, hashFor(other.nsec3.rdata, nd.qname), origin)
          ? ", which covers it, as if there were no such name" : ""}, so nothing proves ${nd.qname} has no ${nd.qtype}`
      : noneProves(ndReads, `${nd.qname} has no ${nd.qtype}`, `matches ${nd.qname}`) };
  } else {
    const listed = readTypeBitmaps(typeBitmaps(at.nsec3.rdata.types));
    const present = [TYPE[nd.qtype], 5].filter((t) => listed.includes(t)); // 5: CNAME
    typeCheck = present.length ? { ok: false, note: `the NSEC3 matching ${nd.qname} lists ${present.map(typeName).join(" and ")}` }
      : { ok: true, note: `the NSEC3 at ${labelShown(at.nsec3.owner)} matches ${nd.qname} and lists ${listed.map(typeName).join(" ")}, neither `
        + `${nd.qtype} nor CNAME; and ${at.note}` };
  }
  steps.push({ name: STEP.nodata3Type, ok: typeCheck.ok,
    how: `the NSEC3 whose owner is the hash of ${nd.qname} lists neither ${nd.qtype} nor CNAME in its type bit maps, with an RRSIG that `
      + "holds (RFC 5155 section 8.5)",
    note: typeCheck.note });
  if (typeCheck.ok) verdicts.nodata = "secure";
}

/**
 * The validator's run over `records`, the zone as it is published, from the trust anchor `anchor`, at `now` (seconds).
 * The responses are the ones `respond` gives for each question. `denial` names the steps of the negative answers for the
 * records the zone was signed with: NSEC (RFC 4035 section 5.4) or NSEC3 (RFC 5155 section 8); the checks use only what
 * each response holds.
 */
export function validate(records: readonly Rr[], anchor: DsRdata, origin: string, now: number, denial: DenialKind = "nsec"): Validation {
  const responses = responsesOf(records, origin);
  const sizes = sizesOf(responses);
  const steps: ValidationStep[] = [];
  const verdicts: Record<ResponseId, Verdict> = { dnskeys: "bogus", answer: "bogus", nxdomain: "bogus", nodata: "bogus" };
  const done = (stopped?: string): Validation =>
    ({ steps, stopped, firstFailure: steps.find((s) => !s.ok)?.name, verdicts, responses, sizes });

  steps.push({ name: STEP.anchor, ok: true,
    how: "the DS the validator is configured with, as the zone's parent would publish it: a key tag, an algorithm and a SHA-256 "
      + "digest of the key-signing key (RFC 4034 section 5, RFC 4509)",
    note: `key tag ${anchor.keyTag}, algorithm ${mnemonic(anchor.algorithm)}, digest type ${anchor.digestType} (SHA-256), `
      + `digest ${short(anchor.digest)}` });

  const keys = responses.dnskeys.answer.filter((r): r is Rr & { rdata: DnskeyRdata } => r.rdata.type === "DNSKEY").map((r) => r.rdata);
  steps.push({ name: STEP.dnskeys, ok: keys.length > 0, asks: "dnskeys",
    how: `the validator asks for the zone's keys: ${origin} DNSKEY, with the DO bit`,
    note: keys.length ? `${describe(responses.dnskeys)}; key tags ${keys.map((k) => `${keyTag(rdataWire(k))} (${k.flags})`).join(", ")}`
      : "no DNSKEY came back" });
  if (!keys.length) return done(STEP.dnskeys);

  // RFC 4035 section 5.2: a DNSKEY the DS names, with the Zone Key flag, that hashes to the DS's digest.
  const named = keys.filter((k) => k.algorithm === anchor.algorithm && keyTag(rdataWire(k)) === anchor.keyTag && isZoneKey(k));
  const matched = anchor.digestType === DIGEST_SHA256
    ? named.find((k) => toHex(dsDigest(origin, rdataWire(k))) === toHex(anchor.digest)) : undefined;
  const dsHow = "a DNSKEY with the DS's key tag and algorithm and the Zone Key flag, whose SHA-256 digest over its owner name and "
    + "RDATA is the DS's (RFC 4035 section 5.2)";
  if (!matched) {
    const algs = [...new Set(keys.map((k) => k.algorithm))].map(mnemonic).join(", ");
    const note = named.length
      ? `the DNSKEY with key tag ${anchor.keyTag} hashes to ${short(dsDigest(origin, rdataWire(named[0])))}, not to the DS's `
        + `${short(anchor.digest)}`
      : `no DNSKEY has the DS's key tag ${anchor.keyTag} and algorithm ${mnemonic(anchor.algorithm)}: the zone's keys are of `
        + `algorithm ${algs}. A validator that supports the DS's algorithm finds no key it vouches for, so the zone is bogus `
        + "(RFC 4035 section 5.2); one that supported none of the DS RRset's algorithms would treat the zone as insecure instead";
    steps.push({ name: STEP.ds, ok: false, how: dsHow, note });
    return done(STEP.ds);
  }
  steps.push({ name: STEP.ds, ok: true, how: dsHow,
    note: `the DNSKEY with key tag ${anchor.keyTag} (flags ${matched.flags}) hashes to the DS's digest` });

  const keyCheck = checkRrsigs(pick(responses.dnskeys.answer, origin, "DNSKEY"), rrsigsIn(responses.dnskeys.answer, origin, "DNSKEY"),
    [matched], origin, now);
  steps.push({ name: STEP.dnskeySig, ok: keyCheck.ok,
    how: "the RRSIG by that key over the whole DNSKEY RRset: its fields, its validity period and its signature (RFC 4035 section "
      + "5.3); then every key in the RRset is trusted",
    note: keyCheck.note });
  if (!keyCheck.ok) return done(STEP.dnskeySig);
  verdicts.dnskeys = "secure";

  // The answer.
  const a = responses.answer;
  steps.push({ name: STEP.answer, ok: a.answer.length > 0, asks: "answer",
    how: `the validator asks ${a.qname} ${a.qtype}`, note: describe(a) });
  const aCheck = checkRrsigs(pick(a.answer, a.qname, a.qtype), rrsigsIn(a.answer, a.qname, a.qtype), keys, origin, now);
  steps.push({ name: STEP.answerSig, ok: aCheck.ok,
    how: "the RRSIG over the A RRset, by a key of the trusted DNSKEY RRset: its fields, its validity period and its signature "
      + "(RFC 4035 section 5.3)",
    note: aCheck.note });
  if (aCheck.ok) verdicts.answer = "secure";

  if (denial === "nsec3") {
    nsec3Steps(responses, keys, origin, now, steps, verdicts);
    return done();
  }

  // NXDOMAIN: an NSEC covering the name, and one covering the wildcard at the closest encloser (RFC 4035 section 5.4).
  const nx = responses.nxdomain;
  const nsecs = nx.authority.filter(isNsec);
  steps.push({ name: STEP.nxdomain, ok: nx.rcode === "NXDOMAIN", asks: "nxdomain",
    how: `the validator asks ${nx.qname} ${nx.qtype}, a name the zone does not have`, note: describe(nx) });
  const proof = (name: string) => {
    const n = nsecs.find((x) => covers(x, name, origin));
    if (!n) return { ok: false, note: `no NSEC in the response covers ${name}, so nothing proves it does not exist`, nsec: undefined };
    const c = checkRrsigs([n], rrsigsIn(nx.authority, n.owner, "NSEC"), keys, origin, now);
    return { ok: c.ok, note: c.ok ? `the NSEC ${n.owner} → ${n.rdata.next} covers it, and ${c.note}` : `the NSEC ${n.owner} covers it, but ${c.note}`,
      nsec: n };
  };
  const nameProof = proof(nx.qname);
  steps.push({ name: STEP.nxName, ok: nameProof.ok,
    how: `an NSEC whose owner sorts before ${nx.qname} and whose next name sorts after it, in the canonical order of RFC 4034 `
      + "section 6.1, with an RRSIG that holds (RFC 4035 section 5.4)",
    note: nameProof.note });
  const encloser = nameProof.nsec
    ? [commonAncestor(nx.qname, nameProof.nsec.owner), commonAncestor(nx.qname, nameProof.nsec.rdata.next)]
      .sort((x, y) => labels(y).length - labels(x).length)[0]
    : origin;
  const wildcard = `*.${encloser}`;
  const wildcardProof = proof(wildcard);
  steps.push({ name: STEP.nxWildcard, ok: wildcardProof.ok,
    how: `an NSEC covering ${wildcard}, the wildcard at the closest encloser, so that no wildcard could have answered, with an `
      + "RRSIG that holds (RFC 4035 section 5.4)",
    note: wildcardProof.note });
  if (nx.rcode === "NXDOMAIN" && nameProof.ok && wildcardProof.ok) verdicts.nxdomain = "secure";

  // No data: the NSEC at the name lists neither the type nor CNAME (RFC 4035 section 5.4).
  const nd = responses.nodata;
  steps.push({ name: STEP.nodata, ok: nd.rcode === "NOERROR" && !nd.answer.length, asks: "nodata",
    how: `the validator asks ${nd.qname} ${nd.qtype}, a type the name does not have`, note: describe(nd) });
  const at = nd.authority.filter(isNsec).find((n) => n.owner === nd.qname);
  let typeCheck: RrsigCheck;
  if (!at) typeCheck = { ok: false, note: `no NSEC at ${nd.qname} came back, so nothing proves it has no ${nd.qtype}` };
  else {
    const listed = readTypeBitmaps(typeBitmaps(at.rdata.types));
    const present = [TYPE[nd.qtype], 5].filter((t) => listed.includes(t)); // 5: CNAME
    const c = checkRrsigs([at], rrsigsIn(nd.authority, at.owner, "NSEC"), keys, origin, now);
    typeCheck = present.length ? { ok: false, note: `the NSEC at ${nd.qname} lists ${present.map(typeName).join(" and ")}` }
      : { ok: c.ok, note: c.ok ? `the NSEC at ${nd.qname} lists ${listed.map(typeName).join(" ")}, neither ${nd.qtype} nor CNAME, and ${c.note}`
        : `the NSEC at ${nd.qname} lists no ${nd.qtype}, but ${c.note}` };
  }
  steps.push({ name: STEP.nodataType, ok: typeCheck.ok,
    how: `the NSEC at ${nd.qname} lists neither ${nd.qtype} nor CNAME in its type bit maps (RFC 4034 section 4.1.2), with an RRSIG `
      + "that holds (RFC 4035 section 5.4)",
    note: typeCheck.note });
  if (typeCheck.ok) verdicts.nodata = "secure";

  return done();
}
