/**
 * What /ca's Merkle Tree Certificates section shows, computed without React so that its tests can run it: one CA
 * with one log, its CA cosigner and two witnesses (ML-DSA-44), a clock that moves only when the reader moves it, and a
 * relying party that updates its landmarks only when the reader says so (draft-ietf-plants-merkle-tree-certs-09 and
 * draft-ietf-tls-trust-anchor-ids-08, Internet-Drafts of 2 December 2026, work in progress).
 *
 * Each time the clock moves the CA issues a batch of entries as standalone certificates and allocates a landmark
 * (section 6.4.2, at most one an hour, each living a week). The site's certificate is the first entry's: the server holds it
 * standalone and, once a landmark covers it, landmark-relative. For the IDs the relying party sends, the section
 * shows which the server picks (section 8) and what the relying party's twelve steps make of it (section 7.2), with
 * its validity checked apart, as RFC 5280 does.
 */
import { keyUsageExt, KU, name } from "./build";
import { bitString, context, decode, integer, oid, readTime, seq, time } from "./der";
import { MtcIssuer } from "./mtcCa";
import {
  decodeMtcProof,
  encodeMtcProof,
  ID_ML_DSA_44,
  mlDsa44Cosigner,
  MTC_MAX_SERIAL,
  MTC_MIN_SERIAL,
  mtcCaCertificate,
  mtcCertificate,
  readMtcCaCertificate,
  readTbsCertificate,
  type Cosigner,
  type EntryFields,
} from "./mtcCert";
import { LandmarkSequence } from "./mtcLandmarks";
import { chooseCertificate, idsToRequest, landmarkRelativeCandidate, standaloneCandidate, type Choice, type LandmarkState, type MtcCandidate } from "./mtcSelect";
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

export const POLICIES = {
  ca: { label: "The CA alone" },
  caAndOne: { label: "The CA and one of the two witnesses" },
  caAndBoth: { label: "The CA and both witnesses" },
} as const;
export type PolicyId = keyof typeof POLICIES;

export const STALENESS = {
  hour: { label: "an hour", seconds: HOUR },
  day: { label: "a day", seconds: DAY },
  week: { label: "a week", seconds: LIFETIME },
} as const;
export type StalenessId = keyof typeof STALENESS;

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

export interface World {
  now: bigint;
  issuer: MtcIssuer;
  ca: Cosigner;
  witnesses: Cosigner[];
  caCertificate: Uint8Array;
  landmarks: LandmarkSequence;
  policy: PolicyId;
  /** The relying party's accepted landmark state, and its trusted subtrees. */
  rpState: LandmarkState | null;
  rp: RelyingParty;
  siteIndex: bigint;
  /** The site's standalone certificate, issued with the first batch (section 6.3). */
  siteStandalone: Uint8Array;
  random: (n: number) => Uint8Array;
}

function policyOf(id: PolicyId, ca: Cosigner, witnesses: Cosigner[]): CosignerPolicy {
  const w = witnesses.map((x) => ({ cosigner: x.id }));
  if (id === "ca") return { cosigner: ca.id };
  return { atLeast: 2, of: [{ cosigner: ca.id }, { atLeast: id === "caAndOne" ? 1 : 2, of: w }] };
}

function entryFields(caId: Uint8Array, label: string, from: bigint, random: (n: number) => Uint8Array): EntryFields {
  return {
    version: context(0, integer(2)),
    issuer: taiName(caId),
    validity: seq(time(toDate(from)), time(toDate(from + LIFETIME))),
    subject: name(`${label} (simulated)`),
    spki: seq(seq(oid(ID_ML_DSA_44)), bitString(ml_dsa44.keygen(random(32)).publicKey)),
    extensions: context(3, seq(keyUsageExt([KU.digitalSignature]))),
  };
}

/** A new world at START: the CA certificate, the site's entry and a first batch, issued standalone; no landmark yet. */
export function newWorld(policy: PolicyId, random: (n: number) => Uint8Array): World {
  const caId = taiFromDotted(CA_ID);
  const ca = mlDsa44Cosigner(caId, random(32));
  const witnesses = WITNESS_IDS.map((id) => mlDsa44Cosigner(taiFromDotted(id), random(32)));
  const caCertificate = mtcCaCertificate({ caId, cosignerPublicKey: ca.publicKey, minSerial: MTC_MIN_SERIAL, maxSerial: MTC_MAX_SERIAL,
    notBefore: toDate(START), notAfter: toDate(START + 365n * DAY) });
  const issuer = new MtcIssuer(caId, 1, ca, witnesses);
  const siteIndex = issuer.append(entryFields(caId, "site.example", START, random));
  for (let i = 0; i < BATCH; i++) issuer.append(entryFields(caId, `other-${i}.example`, START, random));
  const first = issuer.issueStandalone(START);
  const rp = relyingPartyFromCa(readMtcCaCertificate(caCertificate), {
    cosigners: witnesses.map((w) => [w.id, w.publicKey]), policy: policyOf(policy, ca, witnesses) });
  return { now: START, issuer, ca, witnesses, caCertificate, landmarks: new LandmarkSequence([{ treeSize: 0n, expiry: 0n }]),
    policy, rpState: null, rp, siteIndex, siteStandalone: first.certificates.get(siteIndex)!, random };
}

/**
 * Moves the clock on by whole hours. The CA then issues a batch of entries as standalone certificates and allocates a
 * landmark at the new tree size: one landmark per move, and a move is at least an hour, so never more than one an hour
 * (section 6.4.2).
 */
export function advance(w: World, hours: number): World {
  if (!(Number.isInteger(hours) && hours >= 1)) throw new RangeError("the clock moves by whole hours, at least one");
  const now = w.now + BigInt(hours) * HOUR;
  for (let i = 0; i < BATCH; i++) w.issuer.append(entryFields(w.issuer.caId, `entry-${w.issuer.size}.example`, now, w.random));
  w.issuer.issueStandalone(now);
  return { ...w, now, landmarks: w.landmarks.allocate(w.issuer.size, now, LIFETIME) };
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
    world: { ...w, rp, rpState: { logNumber: 1, landmark: latest.number, updatedAt: w.now } },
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
    case "key": return again({ ...tbs.fields, spki: seq(seq(oid(ID_ML_DSA_44)), bitString(ml_dsa44.keygen(w.random(32)).publicKey)) });
    case "validity": return again({ ...tbs.fields, validity: seq(time(toDate(START)), time(toDate(START + 365n * DAY))) });
    case "order": return again(tbs.fields, encodeMtcProof({ ...proof, signatures: [...proof.signatures].reverse() }, { keepOrder: true }));
    case "issuer": return again({ ...tbs.fields, issuer: taiName(taiFromDotted("32473.2")) });
  }
}

export interface View {
  now: Date;
  treeSize: bigint;
  landmarks: { number: number; treeSize: bigint; expiry: Date; active: boolean }[];
  requested: { ids: string[]; why: string };
  candidates: MtcCandidate[];
  certificates: Map<MtcCandidate, Uint8Array>;
  choice: Choice;
  /** The chosen certificate, its relying party's verdict, and whether now is inside its validity. */
  sent: Uint8Array | null;
  verification: Verification | null;
  validNow: boolean | null;
}

/** What the section draws for the world as it is, the site's standalone certificate broken by `tamper` if given. */
export function view(w: World, staleness: StalenessId, tamper?: MtcTamperId): View {
  const caId = w.issuer.caId;
  const certificates = new Map<MtcCandidate, Uint8Array>();
  const standalone = standaloneCandidate(caId);
  certificates.set(standalone, tamper ? tampered(w.siteStandalone, tamper, w) : w.siteStandalone);
  const candidates: MtcCandidate[] = [standalone];
  const relative = w.issuer.landmarkRelative(w.siteIndex, w.landmarks);
  if (relative && !tamper) {
    const c = landmarkRelativeCandidate(caId, 1, relative.landmark);
    candidates.push(c);
    certificates.set(c, relative.certificate);
  }
  const req = idsToRequest(caId, w.rpState, w.now, STALENESS[staleness].seconds);
  const choice = chooseCertificate(candidates, req.ids);
  const sent = choice.chosen ? certificates.get(choice.chosen)! : null;
  const verification = sent ? verifyMtcCertificate(sent, w.rp) : null;
  let validNow: boolean | null = null;
  if (sent) {
    const [from, to] = decode(readTbsCertificate(decode(sent).children[0].raw).fields.validity).children.map((n) => toSeconds(readTime(n)));
    validNow = from <= w.now && w.now <= to;
  }
  return {
    now: toDate(w.now),
    treeSize: w.issuer.size,
    landmarks: w.landmarks.landmarks.slice(1).map((l) => ({ number: l.number, treeSize: l.treeSize, expiry: toDate(l.expiry), active: w.landmarks.isActive(l, w.now) })),
    requested: { ids: req.ids.map(taiToDotted), why: req.why },
    candidates,
    certificates,
    choice,
    sent,
    verification,
    validNow,
  };
}
