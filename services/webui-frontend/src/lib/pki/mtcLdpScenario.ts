/**
 * /ca's Landmark Distribution Point model (mtcLdp.ts) as a scene. A Merkle Tree CA and two witnesses issue a site's
 * landmark-relative certificate whose ldpBaseURIs names an LDP. A relying party outside any browser's landmark
 * distribution (the draft's section 1.1.2) trusts the CA, the witnesses and a cosigner policy, but no landmark subtree.
 * The LDP answers from the CA's log. The reader breaks the LDP, the certificate, the clock or the relying party's
 * policy, one way at a time, and sees which of section 6's steps refuses it, or, for the draft's open points, that
 * nothing does.
 *
 * Nothing is fetched over a network: `serve` is the LDP, a function of the CA's log. Keys come from the seeds the page
 * draws and are kept nowhere else.
 */
import { keyUsageExt, KU, name, setByName } from "./build";
import { bitString, context, integer, oid, seq, time } from "./der";
import { MtcIssuer } from "./mtcCa";
import {
  ID_ML_DSA_44, mlDsaCosigner, mtcCaCertificate, MTC_MAX_SERIAL, MTC_MIN_SERIAL, readMtcCaCertificate,
  type CosignerSetName, type Cosigner, type EntryFields,
} from "./mtcCert";
import {
  encodeCheckpoint, encodeResponse, LDP_CONTENT_TYPE, ldpExtension, readRequest, verifyWithLdp,
  type Fetched, type LandmarkSubtreeProof, type LdpVerification,
} from "./mtcLdp";
import { LandmarkSequence } from "./mtcLandmarks";
import { CA_ID, DAY, HOUR, LIFETIME, START, WITNESS_IDS, type PolicyId } from "./mtcScenario";
import { isValidSubtree, type Interval } from "./mtcTree";
import { relyingPartyFromCa, type CosignerPolicy, type RelyingParty } from "./mtcVerify";
import { taiFromDotted, taiName } from "./tai";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

/** The LDP the site's certificate names (RFC 2606 reserves .example). */
export const LDP_BASE = "https://ldp.example/mtc";
/** A location a relying party may be configured to fetch from instead (issue 6: local policy). */
export const CONFIGURED_BASE = "https://ldp.configured.example/mtc";
/** The URI a tampered certificate names instead of LDP_BASE: the same length, so only those bytes change. */
export const REWRITTEN_BASE = "https://bad.example/mtc";
/** Entries in each hourly batch, and the hours of landmarks before the scene starts. */
const BATCH = 3;
const LANDMARK_HOURS = 3;

export type ChainShape = "direct" | "viaLandmark";
export const CHAINS: Record<ChainShape, string> = {
  direct: "one proof, from the certificate's subtree straight to the checkpoint",
  viaLandmark: "two proofs, through the latest landmark's tree (section 5.2's chain)",
};
export const MAX_AGES = { hour: { label: "an hour", seconds: HOUR }, day: { label: "a day", seconds: DAY } } as const;
export type MaxAgeId = keyof typeof MAX_AGES;

/** Ways to break the exchange; `step` is the section 6 step expected to refuse it, or null where -00 accepts it. */
export const LDP_FAULTS = [
  { id: "proofByte", label: "The LDP flips a byte in the first consistency proof", step: "7." },
  { id: "signatureByte", label: "The LDP flips a byte in the CA's checkpoint cosignature", step: "6." },
  { id: "stale", label: "The LDP sends a checkpoint signed two days ago", step: "6." },
  { id: "trailing", label: "A byte is added after the response", step: "4." },
  { id: "otherRange", label: "The LDP answers for another subtree", step: "4." },
  { id: "serverError", label: "The LDP answers HTTP 503", step: "4." },
  { id: "notOctetStream", label: "The LDP answers with Content-Type text/html", step: "4." },
  { id: "uriRewritten", label: "The certificate's LDP URI is rewritten to another host, which relays the real LDP's answers (issues 6 and 7)", step: "7." },
  { id: "configuredOnly", label: "The relying party fetches only from a location it is configured with (issue 6)", step: "3." },
  { id: "notLandmark", label: "The site's entry is presented proven in itself alone, a subtree no landmark has", step: "5." },
  { id: "notLandmarkRewritten", label: "The same, and the LDP rewrites the list to make it a landmark subtree (issue 4)", step: null },
  { id: "secondApart", label: "With a policy of the CA and both witnesses, the second witness signed the checkpoint one second after the others (issue 5)", step: "6." },
] as const;
export type LdpFaultId = (typeof LDP_FAULTS)[number]["id"];

export interface LdpWorld {
  now: bigint;
  issuer: MtcIssuer;
  ca: Cosigner;
  witnesses: Cosigner[];
  caCertificate: Uint8Array;
  landmarks: LandmarkSequence;
  /** The relying party as configured: the CA, both witnesses and a cosigner policy; no trusted subtree. */
  rp: RelyingParty;
  site: { index: bigint; certificate: Uint8Array; landmark: number; subtree: Interval };
  /** The site's entry proven in [index, index + 1) and nothing else: a valid subtree that is no landmark's. */
  alone: Uint8Array;
}

const toDate = (s: bigint) => new Date(Number(s) * 1000);

function policyOf(id: PolicyId, ca: Cosigner, witnesses: Cosigner[]): CosignerPolicy {
  const w = witnesses.map((x) => ({ cosigner: x.id }));
  if (id === "ca") return { cosigner: ca.id };
  return { atLeast: 2, of: [{ cosigner: ca.id }, { atLeast: id === "caAndOne" ? 1 : 2, of: w }] };
}

function fields(caId: Uint8Array, label: string, from: bigint, spki: Uint8Array, ldp?: string): EntryFields {
  const exts = [keyUsageExt([KU.digitalSignature]), ...(ldp ? [ldpExtension([ldp])] : [])];
  return {
    version: context(0, integer(2)),
    issuer: taiName(caId),
    validity: seq(time(toDate(from)), time(toDate(from + LIFETIME))),
    subject: name(`${label} (simulated)`),
    spki,
    extensions: context(3, seq(...exts)),
  };
}

const subjectKey = (random: (n: number) => Uint8Array) => seq(seq(oid(ID_ML_DSA_44)), bitString(ml_dsa44.keygen(random(32)).publicKey));

/**
 * A new scene: at START the site's entry (its certificate naming LDP_BASE) and a batch, then three hourly batches each
 * with a landmark (section 6.4.2), then one more batch, so that the log has grown past the latest landmark. The site's
 * certificate is landmark-relative, to landmark 1. The clock stands half an hour after the last batch.
 */
export function newLdpWorld(random: (n: number) => Uint8Array, cosigners: CosignerSetName, policy: PolicyId, siteSpki?: Uint8Array): LdpWorld {
  const set = setByName(cosigners);
  const caId = taiFromDotted(CA_ID);
  const ca = mlDsaCosigner(set, caId, random(32));
  const witnesses = WITNESS_IDS.map((id) => mlDsaCosigner(set, taiFromDotted(id), random(32)));
  const caCertificate = mtcCaCertificate({ caId, cosignerPublicKey: ca.publicKey, cosignerSet: set, minSerial: MTC_MIN_SERIAL,
    maxSerial: MTC_MAX_SERIAL, notBefore: toDate(START), notAfter: toDate(START + 365n * DAY) });
  const issuer = new MtcIssuer(caId, 1, ca, witnesses);
  const siteIndex = issuer.append(fields(caId, "site.example", START, siteSpki ?? subjectKey(random), LDP_BASE));
  const batch = (at: bigint) => {
    for (let i = 0; i < BATCH; i++) issuer.append(fields(caId, `entry-${issuer.size}.example`, at, subjectKey(random)));
    issuer.issueStandalone(at);
  };
  batch(START);
  let landmarks = new LandmarkSequence([{ treeSize: 0n, expiry: 0n }]);
  let now = START;
  for (let h = 0; h < LANDMARK_HOURS; h++) {
    now += HOUR;
    batch(now);
    landmarks = landmarks.allocate(issuer.size, now, LIFETIME);
  }
  now += HOUR;
  batch(now);
  now += HOUR / 2n;
  const relative = issuer.landmarkRelative(siteIndex, landmarks);
  if (!relative) throw new Error("no landmark covers the site's entry");
  const rp = relyingPartyFromCa(readMtcCaCertificate(caCertificate), { cosigners: witnesses, policy: policyOf(policy, ca, witnesses) });
  return {
    now, issuer, ca, witnesses, caCertificate, landmarks, rp,
    site: { index: siteIndex, certificate: relative.certificate, landmark: relative.landmark, subtree: relative.subtree },
    alone: issuer.certificate(siteIndex, [siteIndex, siteIndex + 1n], []),
  };
}

export interface ServeOptions {
  chain: ChainShape;
  fault?: LdpFaultId | null;
  /** The LDP's clock: the scene's. */
  now: bigint;
}

/**
 * The list an LDP that rewrites it sends: a landmark inserted at tree size index + 1, so that [index, index + 1) is one
 * of its subtrees, then the real ones, written in -08's format. Nothing in the response covers the list (issue 4).
 */
function rewrittenList(w: LdpWorld, now: bigint): string {
  const lm = w.landmarks.landmarks;
  const at = w.site.index + 1n;
  const first = lm[1];
  const inserted = [lm[0], ...(at < first.treeSize ? [{ ...first, treeSize: at }] : []), ...lm.slice(1)];
  return new LandmarkSequence(inserted.map(({ treeSize, expiry }) => ({ treeSize, expiry }))).format(now);
}

/** The LDP: answers a request URI from the CA's log, with the fault given, as section 5 describes (or breaks it). */
export function serve(w: LdpWorld, url: string, o: ServeOptions): Fetched {
  const fault = o.fault ?? null;
  if (fault === "serverError") return { status: 503, contentType: "text/plain" };
  const req = readRequest(url);
  if (!req.ok) return { status: 400, contentType: "text/plain" };
  // The host a rewritten certificate names relays the real LDP: what it can send is only what the log proves.
  if (req.base !== LDP_BASE && req.base !== REWRITTEN_BASE) return { status: 404, contentType: "text/plain" };
  const size = w.issuer.size;
  let { start, end } = req;
  if (!isValidSubtree(start, end) || end > size) return { status: 404, contentType: "text/plain" };
  if (fault === "otherRange") {
    // The landmark subtree after the asked one, as a confused or replaying LDP might answer.
    const other = w.landmarks.subtrees(Math.min(w.site.landmark + 1, w.landmarks.latest.number)).find(([s, e]) => s < e && (s !== start || e !== end));
    if (other) [start, end] = other;
  }

  const latest = w.landmarks.latest.treeSize;
  const proof = (s: bigint, e: bigint, n: bigint): LandmarkSubtreeProof => ({
    sourceStart: s, sourceEnd: e, sourceRoot: w.issuer.hash(s, e), targetTreeSize: n, targetRoot: w.issuer.hash(0n, n),
    consistencyProof: w.issuer.subtreeConsistencyProof(s, e, n),
  });
  const proofs = o.chain === "viaLandmark" && end <= latest && latest < size
    ? [proof(start, end, latest), proof(0n, latest, size)]
    : [proof(start, end, size)];
  if (fault === "proofByte") {
    const p = proofs[0];
    const flipped = p.consistencyProof.slice();
    if (flipped.length > 0) flipped[0] ^= 0x01;
    proofs[0] = { ...p, consistencyProof: flipped };
  }

  const timestamp = fault === "stale" ? o.now - 2n * DAY : o.now;
  const signed = fault === "secondApart"
    ? [...w.issuer.checkpoint(timestamp, [w.ca, w.witnesses[0]]).signatures, ...w.issuer.checkpoint(timestamp + 1n, [w.witnesses[1]]).signatures]
    : w.issuer.checkpoint(timestamp, [w.ca, ...w.witnesses]).signatures;
  const signatures = signed.map(({ cosignerId, signature }) => ({ cosignerId, signature }));
  if (fault === "signatureByte") {
    const s = signatures[0].signature.slice();
    s[10] ^= 0x01;
    signatures[0] = { ...signatures[0], signature: s };
  }
  const checkpoint = encodeCheckpoint({ treeSize: size, rootHash: w.issuer.hash(0n, size), timestamp, signatures });
  const landmarks = fault === "notLandmarkRewritten" ? rewrittenList(w, o.now) : w.landmarks.format(o.now);
  let body = encodeResponse({ landmarks, checkpoint, proofs });
  if (fault === "trailing") body = Uint8Array.from([...body, 0]);
  return { status: 200, contentType: fault === "notOctetStream" ? "text/html" : LDP_CONTENT_TYPE, body };
}

/** The site's certificate with its LDP URI's bytes rewritten in place: the TBSCertificate changes, so its entry hash does. */
export function withRewrittenUri(certificate: Uint8Array): Uint8Array {
  const from = new TextEncoder().encode(LDP_BASE);
  const to = new TextEncoder().encode(REWRITTEN_BASE);
  if (from.length !== to.length) throw new Error("the rewritten URI is not the same length");
  outer: for (let i = 0; i + from.length <= certificate.length; i++) {
    for (let j = 0; j < from.length; j++) if (certificate[i + j] !== from[j]) continue outer;
    const out = certificate.slice();
    out.set(to, i);
    return out;
  }
  throw new Error("the certificate does not name the LDP");
}

export interface Run {
  fault: LdpFaultId | null;
  /** The certificate presented. */
  certificate: Uint8Array;
  verification: LdpVerification;
  /** The relying party's and the LDP's clock. */
  now: bigint;
}

export interface RunOptions {
  chain: ChainShape;
  maxAge: MaxAgeId;
  fault?: LdpFaultId | null;
  /** The relying party to verify with (by default the scene's, which trusts no subtree). */
  rp?: RelyingParty;
}

/** One verification of the site's certificate by the relying party, with the LDP answering. */
export function run(w: LdpWorld, o: RunOptions): Run {
  const fault = o.fault ?? null;
  const now = w.now;
  const certificate = fault === "uriRewritten" ? withRewrittenUri(w.site.certificate)
    : fault === "notLandmark" || fault === "notLandmarkRewritten" ? w.alone
    : w.site.certificate;
  // Issue 5 shows only where the policy needs every cosignature the checkpoint carries.
  const rp = fault === "secondApart" ? { ...(o.rp ?? w.rp), policy: policyOf("caAndBoth", w.ca, w.witnesses) } : o.rp ?? w.rp;
  const verification = verifyWithLdp(certificate, rp, {
    now,
    maxCheckpointAge: MAX_AGES[o.maxAge].seconds,
    allowedBases: fault === "configuredOnly" ? [CONFIGURED_BASE] : null,
    ldp: (url) => serve(w, url, { chain: o.chain, fault, now }),
  });
  return { fault, certificate, verification, now };
}
