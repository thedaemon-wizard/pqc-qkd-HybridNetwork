/**
 * What /ca's Merkle Tree Certificates section shows, computed without React so that its tests can run it: one CA
 * with one log, its CA cosigner and two witnesses (ML-DSA-44, -65 or -87, as the reader chooses), a clock that moves
 * only when the reader moves it, and a relying party that updates its landmarks only when the reader says so
 * (draft-ietf-plants-merkle-tree-certs-09 and draft-ietf-tls-trust-anchor-ids-08, Internet-Drafts of 2 December 2026,
 * work in progress).
 *
 * Each time the clock moves the CA issues a batch of entries as standalone certificates and allocates a landmark
 * (section 6.4.2, at most one an hour, each living a week). The site's certificate is the first entry's: the server holds it
 * standalone and, once a landmark covers it, landmark-relative. Its key is the one it is given, on /ca the end entity's
 * (any of the 21 algorithms /ca offers: the subject key is only encoded, hashed into the entry and shown), or else a
 * fresh ML-DSA-44 key, as in CI's fixed worlds. The site may renew it (section 10.4): the CA logs a new
 * entry for the same key and issues it at once, standalone, and the server holds the old certificate beside the new one
 * until the old one expires. For the IDs the relying party sends, the section shows which certificate the server picks
 * (section 8), what the relying party's twelve steps make of it (section 7.2), with its validity checked apart, as RFC
 * 5280 does, and, when that connection fails, the recovery of TAI -08 section 5.6: the client asks again, once, for an
 * ID from the list the server gave.
 *
 * advance and renewSite add to the CA's log, which the world they return shares with the one they were given: a caller
 * runs each once per move, never inside a React state updater, which StrictMode may call twice in development.
 */
import { keyUsageExt, KU, name, setByName } from "./build";
import { bitString, context, decode, integer, oid, readTime, seq, time } from "./der";
import { MtcIssuer } from "./mtcCa";
import {
  decodeMtcProof,
  encodeMtcProof,
  ID_ML_DSA_44,
  landmarkGroupId,
  landmarkId,
  MTC_MAX_SERIAL,
  MTC_MIN_SERIAL,
  mlDsaCosigner,
  mtcCaCertificate,
  mtcCertificate,
  readMtcCaCertificate,
  readTbsCertificate,
  type Cosigner,
  type CosignerSetName,
  type EntryFields,
} from "./mtcCert";
import { LandmarkSequence } from "./mtcLandmarks";
import {
  availableTrustAnchors, chooseCertificate, idsToRequest, landmarkRelativeCandidate, recover, standaloneCandidate,
  type Choice, type LandmarkState, type MtcCandidate, type Outcome,
} from "./mtcSelect";
import { type Interval } from "./mtcTree";
import { acceptTrustedSubtrees, relyingPartyFromCa, verifyMtcCertificate, type CosignerPolicy, type RelyingParty, type Verification } from "./mtcVerify";
import { taiFromDotted, taiName, taiToDotted } from "./tai";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

export const HOUR = 3600n;
export const DAY = 24n * HOUR;
/** The certificates' lifetime and so each landmark's (section 6.4.2): a week. */
export const LIFETIME = 7n * DAY;
/** Where the clock starts: 2026-12-01T00:00:00Z, in seconds since the Epoch. */
export const START = BigInt(Date.UTC(2026, 11, 1) / 1000);
/** The CA ID: under PEN 32473, which RFC 5612 reserves for documentation. */
export const CA_ID = "32473.1";
export const WITNESS_IDS = ["32473.900.1", "32473.900.2"] as const;
/** Entries each hourly batch adds after the site's. */
export const BATCH = 3;
/** The cosigners' algorithm a new world starts with. */
export const DEFAULT_COSIGNERS: CosignerSetName = "ML-DSA-44";
/** Section 10.4 recommends renewing around 75 % of the way through the previous certificate's lifetime. */
export const RENEW_AT = 0.75;

export const POLICIES = {
  ca: { label: "The CA alone" },
  caAndOne: { label: "The CA and one of the two witnesses" },
  caAndBoth: { label: "The CA and both witnesses" },
} as const;
export type PolicyId = keyof typeof POLICIES;

/**
 * When the relying party's landmark state is too old, so that it sends the CA ID alone (section 8.2.1, which gives no
 * measure). The first is the page's default: no landmark it trusts is active any more, or a week since its last update.
 */
export const STALENESS = {
  landmarkOrWeek: { label: "no landmark it trusts is active, or a week after its last update", rule: { seconds: LIFETIME, orNoActiveLandmark: true } },
  hour: { label: "an hour after its last update", rule: { seconds: HOUR } },
  day: { label: "a day after its last update", rule: { seconds: DAY } },
  week: { label: "a week after its last update", rule: { seconds: LIFETIME } },
} as const;
export type StalenessId = keyof typeof STALENESS;
export const DEFAULT_STALENESS: StalenessId = "landmarkOrWeek";

/** What the relying party puts in its ClientHello's trust_anchors. */
export const REQUESTS = {
  state: { label: "its landmark group, or the CA ID once that is too old (section 8.2.1)" },
  newest: { label: "the CA's newest landmark group, taken or not (TAI section 5.2)" },
  empty: { label: "an empty list (TAI sections 5.1 and 5.2)" },
} as const;
export type RequestId = keyof typeof REQUESTS;

/** What the server does when none of its certificates matches. */
export const NO_MATCH = {
  fallback: { label: "sends its newest standalone certificate as the fallback" },
  fail: { label: "ends the handshake (TAI section 5.4)" },
} as const;
export type NoMatchId = keyof typeof NO_MATCH;

export interface Setup {
  request: RequestId;
  noMatch: NoMatchId;
}
export const DEFAULT_SETUP: Setup = { request: "state", noMatch: "fallback" };

/** Ways of breaking the site's standalone certificate, each with the step of section 7.2 that must stop it. */
export const MTC_TAMPERS = [
  { id: "inclusion", label: "Drop a hash from the inclusion proof", step: "10." },
  { id: "key", label: "Swap in another subject key", step: "12." },
  { id: "validity", label: "Stretch the validity a year", step: "12." },
  { id: "order", label: "Put the cosignatures out of order", step: "2." },
  { id: "issuer", label: "Name another CA as issuer", step: "6." },
] as const;
export type MtcTamperId = (typeof MTC_TAMPERS)[number]["id"];

const toSeconds = (d: Date) => BigInt(Math.floor(d.getTime() / 1000));
const toDate = (s: bigint) => new Date(Number(s) * 1000);

/** One of the site's certificates, numbered from 1 in the order the CA issued them. */
export interface SiteCertificate {
  number: number;
  /** Its log entry. */
  index: bigint;
  /** Its standalone form, issued at once (section 6.3). */
  standalone: Uint8Array;
  notBefore: bigint;
  notAfter: bigint;
}

export interface World {
  now: bigint;
  issuer: MtcIssuer;
  cosigners: CosignerSetName;
  ca: Cosigner;
  witnesses: Cosigner[];
  caCertificate: Uint8Array;
  landmarks: LandmarkSequence;
  policy: PolicyId;
  /** The relying party's accepted landmark state, and its trusted subtrees. */
  rpState: LandmarkState | null;
  rp: RelyingParty;
  /** The site's SubjectPublicKeyInfo, the same in every certificate it renews: on /ca, the end entity's. */
  siteSpki: Uint8Array;
  /** The site's certificates, oldest first. */
  site: SiteCertificate[];
  random: (n: number) => Uint8Array;
}

function policyOf(id: PolicyId, ca: Cosigner, witnesses: Cosigner[]): CosignerPolicy {
  const w = witnesses.map((x) => ({ cosigner: x.id }));
  if (id === "ca") return { cosigner: ca.id };
  return { atLeast: 2, of: [{ cosigner: ca.id }, { atLeast: id === "caAndOne" ? 1 : 2, of: w }] };
}

const subjectKey = (random: (n: number) => Uint8Array) => seq(seq(oid(ID_ML_DSA_44)), bitString(ml_dsa44.keygen(random(32)).publicKey));

/** A key the site may be certified for: its SubjectPublicKeyInfo, and its algorithm's name, for the page to show. */
export interface SiteKey {
  spki: Uint8Array;
  algorithm: string;
}

/**
 * The site's key on /ca: the end entity's, encoded as its request carries it and its certificate copies it (the
 * algorithm's OID without parameters, then the key, as RFC 9881 and RFC 10073 encode theirs).
 */
export function siteKeyOf(holder: { alg: { oid: string; name: string }; publicKey: Uint8Array }): SiteKey {
  return { spki: seq(seq(oid(holder.alg.oid)), bitString(holder.publicKey)), algorithm: holder.alg.name };
}

function entryFields(caId: Uint8Array, label: string, from: bigint, spki: Uint8Array): EntryFields {
  return {
    version: context(0, integer(2)),
    issuer: taiName(caId),
    validity: seq(time(toDate(from)), time(toDate(from + LIFETIME))),
    subject: name(`${label} (simulated)`),
    spki,
    extensions: context(3, seq(keyUsageExt([KU.digitalSignature]))),
  };
}

/**
 * A new world at START: the CA certificate, the site's entry and a first batch, issued standalone; no landmark yet. The
 * CA cosigner and the two witnesses sign with `cosigners`. The site's entry carries `siteSpki`, a SubjectPublicKeyInfo of
 * any algorithm (on /ca, the end entity's), or without one a fresh ML-DSA-44 key from `random`.
 */
export function newWorld(policy: PolicyId, random: (n: number) => Uint8Array, cosigners: CosignerSetName = DEFAULT_COSIGNERS,
  siteSpki?: Uint8Array): World {
  const set = setByName(cosigners);
  const caId = taiFromDotted(CA_ID);
  const ca = mlDsaCosigner(set, caId, random(32));
  const witnesses = WITNESS_IDS.map((id) => mlDsaCosigner(set, taiFromDotted(id), random(32)));
  const caCertificate = mtcCaCertificate({ caId, cosignerPublicKey: ca.publicKey, cosignerSet: set, minSerial: MTC_MIN_SERIAL,
    maxSerial: MTC_MAX_SERIAL, notBefore: toDate(START), notAfter: toDate(START + 365n * DAY) });
  const issuer = new MtcIssuer(caId, 1, ca, witnesses);
  const site = siteSpki ?? subjectKey(random);
  const siteIndex = issuer.append(entryFields(caId, "site.example", START, site));
  for (let i = 0; i < BATCH; i++) issuer.append(entryFields(caId, `other-${i}.example`, START, subjectKey(random)));
  const first = issuer.issueStandalone(START);
  const rp = relyingPartyFromCa(readMtcCaCertificate(caCertificate), { cosigners: witnesses, policy: policyOf(policy, ca, witnesses) });
  return { now: START, issuer, cosigners, ca, witnesses, caCertificate, landmarks: new LandmarkSequence([{ treeSize: 0n, expiry: 0n }]),
    policy, rpState: null, rp, siteSpki: site, random,
    site: [{ number: 1, index: siteIndex, standalone: first.certificates.get(siteIndex)!, notBefore: START, notAfter: START + LIFETIME }] };
}

/**
 * Moves the clock on by whole hours. The CA then issues a batch of entries as standalone certificates and allocates a
 * landmark at the new tree size: one landmark per move, and a move is at least an hour, so never more than one an hour
 * (section 6.4.2). The batch goes into the CA's log, which `w` and the world returned share: once per move, then, and
 * not in a state updater (see the head of this file).
 */
export function advance(w: World, hours: number): World {
  if (!(Number.isInteger(hours) && hours >= 1)) throw new RangeError("the clock moves by whole hours, at least one");
  const now = w.now + BigInt(hours) * HOUR;
  for (let i = 0; i < BATCH; i++) w.issuer.append(entryFields(w.issuer.caId, `entry-${w.issuer.size}.example`, now, subjectKey(w.random)));
  w.issuer.issueStandalone(now);
  return { ...w, now, landmarks: w.landmarks.allocate(w.issuer.size, now, LIFETIME) };
}

/**
 * Section 10.4: the site renews its certificate for the same key. The CA logs a new entry, valid for the lifetime from
 * now, and issues it at once as a standalone certificate (section 6.3); its landmark-relative form waits for the next
 * landmark, and for relying parties to take that landmark's subtrees. The server keeps the previous certificate until
 * it expires (see held).
 */
export function renewSite(w: World): World {
  const index = w.issuer.append(entryFields(w.issuer.caId, "site.example", w.now, w.siteSpki));
  const issued = w.issuer.issueStandalone(w.now);
  const number = w.site[w.site.length - 1].number + 1;
  return { ...w, site: [...w.site, { number, index, standalone: issued.certificates.get(index)!, notBefore: w.now, notAfter: w.now + LIFETIME }] };
}

/**
 * The site's certificates the server holds at `now`, oldest first: each until it expires (section 10.4: retain both the
 * new and old certificates until the old one expires), and the newest whatever its age, so that an expired certificate
 * the site has not renewed is still what it sends.
 */
export function held(w: World): SiteCertificate[] {
  return w.site.filter((c, k) => k === w.site.length - 1 || w.now <= c.notAfter);
}

/** Section 7.4: the relying party takes the active landmark subtrees, checked against a checkpoint the CA and a witness signed. */
export function updateRelyingParty(w: World): { world: World; note: string } {
  const reference = w.issuer.checkpoint(w.now, [w.ca, ...w.witnesses]);
  const subtrees = w.issuer.landmarkSubtreesFor(w.landmarks, w.now, reference.treeSize);
  const { accepted, reason } = acceptTrustedSubtrees(w.rp, reference, subtrees);
  const latest = w.landmarks.active(w.now).at(-1);
  if (reason || !latest) {
    return { world: w, note: reason ? `The update was refused: ${reason}.` : "No landmark is active yet: there is nothing to take." };
  }
  const rp = { ...w.rp, trustedSubtrees: accepted };
  return {
    world: { ...w, rp, rpState: { logNumber: 1, landmark: latest.number, updatedAt: w.now, expiry: latest.expiry } },
    note: `The relying party now trusts ${accepted.length} landmark subtrees, up to landmark ${latest.number}.`,
  };
}

export function withPolicy(w: World, policy: PolicyId): World {
  return { ...w, policy, rp: { ...w.rp, policy: policyOf(policy, w.ca, w.witnesses) } };
}

function tampered(cert: Uint8Array, t: MtcTamperId, w: World): Uint8Array {
  const top = decode(cert).children;
  const tbs = readTbsCertificate(top[0].raw);
  const proof = decodeMtcProof(top[2].value.subarray(1));
  const again = (fields: EntryFields, p = encodeMtcProof(proof)) => mtcCertificate(fields, tbs.serial, p);
  switch (t) {
    case "inclusion": return again(tbs.fields, encodeMtcProof({ ...proof, inclusionProof: proof.inclusionProof.subarray(32) }));
    case "key": return again({ ...tbs.fields, spki: subjectKey(w.random) });
    case "validity": return again({ ...tbs.fields, validity: seq(time(toDate(START)), time(toDate(START + 365n * DAY))) });
    case "order": return again(tbs.fields, encodeMtcProof({ ...proof, signatures: [...proof.signatures].reverse() }, { keepOrder: true }));
    case "issuer": return again({ ...tbs.fields, issuer: taiName(taiFromDotted("32473.2")) });
  }
}

/** The landmark holding a subtree of log 1, if one does. */
function landmarkOf(w: World, [start, end]: Interval): number | null {
  const l = w.landmarks.landmarks.slice(1).find((x) => w.landmarks.subtrees(x.number).some(([s, e]) => s === start && e === end));
  return l ? l.number : null;
}

/**
 * The trust anchor IDs the relying party trusts, as TAI -08 section 5.2 configures them: the CA ID, for standalone
 * certificates, and the ID of each active landmark whose subtrees it has taken (sections 7.4 and 8.2), oldest first.
 */
export function trustedIds(w: World): Uint8Array[] {
  const caId = w.issuer.caId;
  const has = ([s, e]: Interval) => w.rp.trustedSubtrees.some((t) => t.logNumber === 1 && t.start === s && t.end === e);
  const landmarks = w.landmarks.active(w.now).filter((l) => w.landmarks.subtrees(l.number).filter(([s, e]) => s < e).every(has));
  return [caId, ...landmarks.map((l) => landmarkId(caId, 1, l.number))];
}

/** One connection: what the relying party asked for, what the server sent and listed, and how it ended. */
export interface Attempt {
  /** The IDs of the ClientHello's trust_anchors (dotted), and why. */
  requested: { ids: string[]; why: string };
  choice: Choice;
  /** The trust anchor IDs of the server's EncryptedExtensions (TAI section 5.6), dotted, or null when it sent none. */
  available: string[] | null;
  sent: Uint8Array | null;
  verification: Verification | null;
  /** Whether now is inside the validity of what was sent. */
  validNow: boolean | null;
  outcome: Outcome;
}

/** A row of the server's candidates. */
export interface CandidateRow {
  candidate: MtcCandidate;
  /** Which of the site's certificates it is a form of. */
  certificate: number;
  bytes: number;
  /** How many cosignatures its MTCProof carries, and their bytes; null when the MTCProof does not decode. */
  cosignatures: { count: number; bytes: number } | null;
}

export interface View {
  now: Date;
  treeSize: bigint;
  landmarks: { number: number; treeSize: bigint; expiry: Date; active: boolean }[];
  /** The site's certificates: whether the server still holds each, and how much of its lifetime has gone. */
  site: { number: number; index: bigint; notBefore: Date; notAfter: Date; held: boolean; lifetimeUsed: number }[];
  candidates: MtcCandidate[];
  certificates: Map<MtcCandidate, Uint8Array>;
  rows: CandidateRow[];
  /** The first connection, and the second when the client recovered (TAI section 5.6): at most one retry. */
  attempts: Attempt[];
  /** The trust anchor IDs the relying party trusts (dotted). */
  trusted: string[];
  /** What the relying party did after a first connection that failed (TAI section 5.6); null when that one succeeded. */
  recovery: { retryWith: string | null; why: string } | null;
  /** The first connection's request and choice. */
  requested: { ids: string[]; why: string };
  choice: Choice;
  /** The connection it ended with: the first, or the retry. */
  last: Attempt;
  /** The certificate the last connection ended with, its relying party's verdict, and whether now is inside its validity. */
  sent: Uint8Array | null;
  verification: Verification | null;
  validNow: boolean | null;
}

function cosignaturesOf(cert: Uint8Array): CandidateRow["cosignatures"] {
  try {
    const proof = decodeMtcProof(decode(cert).children[2].value.subarray(1));
    return { count: proof.signatures.length, bytes: proof.signatures.reduce((n, s) => n + s.signature.length, 0) };
  } catch {
    return null;
  }
}

/** What the relying party puts in trust_anchors, by `setup.request`. */
function firstRequest(w: World, staleness: StalenessId, request: RequestId): { ids: Uint8Array[]; why: string } {
  const caId = w.issuer.caId;
  if (request === "empty") return { ids: [], why: "an empty list, which TAI section 5.1 allows; section 5.2 lets a client leave out trust anchors it trusts" };
  if (request === "newest") {
    const latest = w.landmarks.latest.number;
    if (latest === 0) return { ids: [caId], why: "the CA has no landmark yet: the CA ID alone" };
    return { ids: [landmarkGroupId(caId, 1, latest)], why: `the landmark group of the CA's newest landmark, ${latest}, whether it has taken that landmark or not (TAI section 5.2 lets a client send trust anchors it does not trust)` };
  }
  return idsToRequest(caId, w.rpState, w.now, STALENESS[staleness].rule);
}

function attempt(w: World, candidates: MtcCandidate[], certificates: Map<MtcCandidate, Uint8Array>, ids: Uint8Array[], why: string): Attempt {
  const choice = chooseCertificate(candidates, ids);
  const list = availableTrustAnchors(candidates, ids);
  const sent = choice.chosen ? certificates.get(choice.chosen)! : null;
  const verification = sent ? verifyMtcCertificate(sent, w.rp) : null;
  let validNow: boolean | null = null;
  if (sent) {
    const [from, to] = decode(readTbsCertificate(decode(sent).children[0].raw).fields.validity).children.map((n) => toSeconds(readTime(n)));
    validNow = from <= w.now && w.now <= to;
  }
  let outcome: Outcome;
  if (!sent || !verification) {
    outcome = { kind: "connection error", why: "the server sent no certificate and ended the handshake" };
  } else if (!verification.ok) {
    outcome = { kind: "untrusted certificate", why: `it stops at step ${verification.steps.at(-1)!.step.split(" ")[0].replace(/\.$/, "")} of section 7.2` };
  } else if (!validNow) {
    // It verified, so it chains to a trust anchor the relying party trusts: the landmark whose subtree accepted it, or the CA.
    const l = verification.trusted ? landmarkOf(w, [verification.trusted.start, verification.trusted.end]) : null;
    const anchor = l === null ? w.issuer.caId : landmarkId(w.issuer.caId, 1, l);
    outcome = { kind: "rejected", anchor, why: "it is outside its validity" };
  } else {
    outcome = { kind: "accepted" };
  }
  return { requested: { ids: ids.map(taiToDotted), why }, choice, available: list && list.map(taiToDotted), sent, verification, validNow, outcome };
}

/**
 * What the section draws for the world as it is, the site's newest standalone certificate broken by `tamper` if given,
 * for the relying party's request and the server's answer to no match that `setup` names.
 */
export function view(w: World, staleness: StalenessId, tamper?: MtcTamperId, setup: Partial<Setup> = {}): View {
  const { request, noMatch } = { ...DEFAULT_SETUP, ...setup };
  const caId = w.issuer.caId;
  const certificates = new Map<MtcCandidate, Uint8Array>();
  const candidates: MtcCandidate[] = [];
  const rows: CandidateRow[] = [];
  const add = (candidate: MtcCandidate, cert: Uint8Array, number: number) => {
    candidates.push(candidate);
    certificates.set(candidate, cert);
    rows.push({ candidate, certificate: number, bytes: cert.length, cosignatures: cosignaturesOf(cert) });
  };
  const holding = held(w);
  const newest = holding[holding.length - 1];
  if (tamper) {
    // While it is broken the server holds only the broken certificate.
    add(standaloneCandidate(caId, { index: newest.index, fallback: noMatch === "fallback" }), tampered(newest.standalone, tamper, w), newest.number);
  } else {
    for (const c of holding) {
      add(standaloneCandidate(caId, { index: c.index, fallback: noMatch === "fallback" && c === newest }), c.standalone, c.number);
      const relative = w.issuer.landmarkRelative(c.index, w.landmarks);
      if (relative) add(landmarkRelativeCandidate(caId, 1, relative.landmark, c.index), relative.certificate, c.number);
    }
  }

  const req = firstRequest(w, staleness, request);
  const attempts = [attempt(w, candidates, certificates, req.ids, req.why)];
  const trusted = trustedIds(w);
  let recovery: View["recovery"] = null;
  const first = attempts[0];
  if (first.outcome.kind !== "accepted") {
    const r = recover(first.outcome, first.available && first.available.map(taiFromDotted), trusted);
    recovery = { retryWith: r.retryWith && taiToDotted(r.retryWith), why: r.why };
    if (r.retryWith) {
      attempts.push(attempt(w, candidates, certificates, [r.retryWith], `${taiToDotted(r.retryWith)} alone, the ID it took from the server's list (TAI section 5.6)`));
    }
  }
  const last = attempts[attempts.length - 1];
  return {
    now: toDate(w.now),
    treeSize: w.issuer.size,
    landmarks: w.landmarks.landmarks.slice(1).map((l) => ({ number: l.number, treeSize: l.treeSize, expiry: toDate(l.expiry), active: w.landmarks.isActive(l, w.now) })),
    site: w.site.map((c) => ({ number: c.number, index: c.index, notBefore: toDate(c.notBefore), notAfter: toDate(c.notAfter),
      held: holding.includes(c), lifetimeUsed: Number(w.now - c.notBefore) / Number(c.notAfter - c.notBefore) })),
    candidates,
    certificates,
    rows,
    attempts,
    trusted: trusted.map(taiToDotted),
    recovery,
    requested: first.requested,
    choice: first.choice,
    last,
    sent: last.sent,
    verification: last.verification,
    validNow: last.validNow,
  };
}
