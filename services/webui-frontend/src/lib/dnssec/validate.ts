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
 * An RRSIG holds when its fields agree with the RRset and the key (section 5.3.1: owner and class, the signer's name the
 * zone's, the type covered, the Labels field no more than the owner's labels, the validity period around the
 * validator's time, a DNSKEY with its signer's name, algorithm and key tag and the Zone Key flag) and its signature
 * verifies over the signed data (sections 5.3.2 and 5.3.3). The chain stops where the DNSKEY RRset is not secure:
 * nothing below it can be checked, and every answer is bogus.
 */
import { ALGORITHMS, isAlgorithmNumber, verifySignature } from "./algorithms";
import { responseSize, type Response } from "./message";
import {
  compareNames, DIGEST_SHA256, dsDigest, isAtOrBelow, keyTag, labelCount, labels, rdataWire, readTypeBitmaps, rrsigTime, signedData,
  toHex, TYPE, typeBitmaps, typeName, ZONE_KEY_FLAG, type DnskeyRdata, type DsRdata, type NsecRdata, type Rr, type RrsigRdata,
  type TypeName,
} from "./wire";
import { ORIGIN } from "./zone";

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
} as const;

export type ResponseId = "dnskeys" | "answer" | "nxdomain" | "nodata";
export type Responses = Record<ResponseId, Response>;
export type Verdict = "secure" | "bogus";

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

/**
 * What an authoritative server for the zone answers to `qname` `qtype` with the DO bit (RFC 4035 section 3.1): the
 * RRset and its RRSIGs; or, for a name that exists without that type, the SOA and the NSEC at the name; or, for a name
 * that does not exist, NXDOMAIN with the SOA, the NSEC covering the name and the one covering the wildcard at its
 * closest encloser (section 3.1.3), each with its RRSIGs. Only the NSEC records the zone has can be sent.
 */
export function respond(records: readonly Rr[], origin: string, qname: string, qtype: TypeName): Response {
  const at = records.filter((r) => r.owner === qname);
  const set = at.filter((r) => r.rdata.type === qtype);
  if (set.length) return { qname, qtype, rcode: "NOERROR", answer: [...set, ...sigsAt(records, qname, qtype)], authority: [] };
  const soa = [...records.filter((r) => r.owner === origin && r.rdata.type === "SOA"), ...sigsAt(records, origin, "SOA")];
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
  const parts = (["DNSKEY", "A", "SOA", "NSEC", "RRSIG"] as TypeName[]).filter((t) => count(all, t)).map((t) => `${count(all, t)} ${t}`);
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

/**
 * The validator's run over `records`, the zone as it is published, from the trust anchor `anchor`, at `now` (seconds).
 * The responses are the ones `respond` gives for each question.
 */
export function validate(records: readonly Rr[], anchor: DsRdata, origin: string, now: number): Validation {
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
