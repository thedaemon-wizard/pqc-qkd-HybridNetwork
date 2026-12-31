/**
 * Landmark Distribution Point fetching for Merkle Tree Certificates, as LDP_DRAFT (drafts.ts) defines it: an
 * Internet-Draft of 27 November 2026, Informational, work in progress. A model in the browser.
 *
 * A relying party given a landmark-relative certificate whose subtree it does not trust asks a Landmark Distribution
 * Point (LDP) the certificate names for the active landmarks, a cosigned checkpoint and a chain of subtree consistency
 * proofs from the certificate's subtree to that checkpoint, and checks them in the nine steps of the draft's section 6.
 * This module has:
 * - the certificate extension listing the LDPs' base URIs (section 4): non-critical, absolute HTTPS URIs without a query
 *   or a fragment. Its OID is "{ id-pe TBD }" in the draft, which IANA has not assigned, so the model uses one from the
 *   arc RFC 5612 reserves for documentation (LDP_EXTENSION_OID), as /ca's MTC section does for its CA ID;
 * - the request (section 5.1): the base URI with `st` and `ed`, decimals in their shortest form, each exactly once;
 * - the response (sections 5.2 to 5.4) in the TLS presentation language, read strictly: the active-landmark list (MTC
 *   -08's format, which the LDP draft cites and lib/pki/mtcLandmarks.ts writes and reads), a checkpoint with one
 *   timestamp and its cosignatures, and the proof set;
 * - the verifier of section 6 around MTC's own (mtcVerify.ts), and the cache of section 7.
 * It rests on the MTC draft as /ca does (drafts.ts): tree, cosignatures, log IDs and certificates. Nothing is fetched
 * over the network: the LDP is a function the page calls (mtcLdpScenario.ts).
 *
 * Where -00 leaves something open, the model says so where it shows it, citing the draft's issue tracker
 * (github.com/ietf-plants-wg/mtc-ldp): the landmark list is not covered by the checkpoint's cosignatures (issue 4); one
 * timestamp for every cosignature of a checkpoint (issue 5); URIs read from a certificate before it is authenticated
 * (issue 6); and section 6 step 1 "validates" MTC fields it can only check before the proofs arrive (issue 7).
 */
import { concat, decode, octetString, oid, readBoolean, readOid, readTime, seq, tlv, TAG, type DerNode } from "./der";
import { logId as makeLogId, readTbsCertificate, verifyCosignature, type Cosignature } from "./mtcCert";
import { parseLandmarks } from "./mtcLandmarks";
import { findSubtrees, HASH_SIZE, isValidSubtree, sameHash, splitHashes, verifyConsistencyProof, type Hash } from "./mtcTree";
import { fewestFor, policySatisfied, STEPS as MTC_STEPS, verifyMtcCertificate, type RelyingParty, type Step, type TrustedSubtree, type Verification } from "./mtcVerify";
import { Reader } from "./tai";

/** id-pe-ldpBaseURIs is "TBD" in the draft; this one is under PEN 32473 (RFC 5612, for documentation). */
export const LDP_EXTENSION_OID = "1.3.6.1.4.1.32473.68.1";
/** Section 5.3: a successful response's media type. */
export const LDP_CONTENT_TYPE = "application/octet-stream";

/** Section 9: limits a relying party SHOULD impose. The model's values. */
export interface LdpLimits {
  maxUriLength: number;
  maxResponseBytes: number;
  maxProofs: number;
}
export const DEFAULT_LIMITS: LdpLimits = { maxUriLength: 2048, maxResponseBytes: 1 << 20, maxProofs: 64 };

const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const ascii = (s: string) => new TextEncoder().encode(s);

function uint(v: bigint, bytes: number): Uint8Array {
  if (v < 0n || v >= 1n << BigInt(8 * bytes)) throw new RangeError(`${v} does not fit ${bytes} bytes`);
  const out = new Uint8Array(bytes);
  for (let i = bytes - 1, x = v; i >= 0; i--, x >>= 8n) out[i] = Number(x & 0xffn);
  return out;
}
const vector = (b: Uint8Array, lengthBytes: number) => concat(uint(BigInt(b.length), lengthBytes), b);

// --- The extension (section 4) ---------------------------------------------------------------------------------------

/** An Extension whose value is the LDPs' base URIs (a SEQUENCE OF IA5String), non-critical unless asked otherwise. */
export function ldpExtension(uris: readonly string[], options: { critical?: boolean } = {}): Uint8Array {
  if (uris.length === 0) throw new RangeError("the extension lists at least one base URI");
  const list = seq(...uris.map((u) => tlv(TAG.IA5String, ascii(u))));
  return seq(oid(LDP_EXTENSION_OID), ...(options.critical ? [tlv(TAG.BOOLEAN, Uint8Array.of(0xff))] : []), octetString(list));
}

export interface LdpExtension {
  uris: string[];
  critical: boolean;
}

/** The extension in a TBSCertificate's [3] extensions element, or null when it has none; malformed ones throw. */
export function readLdpExtension(extensions: Uint8Array | undefined): LdpExtension | null {
  if (!extensions) return null;
  const list = decode(extensions).children[0];
  if (!list || list.tag !== TAG.SEQUENCE) throw new RangeError("the extensions are not a SEQUENCE");
  const ext = list.children.find((e) => e.children[0] && readOid(e.children[0]) === LDP_EXTENSION_OID);
  if (!ext) return null;
  let critical = false;
  let value: DerNode = ext.children[1];
  if (value?.tag === TAG.BOOLEAN) {
    critical = readBoolean(value);
    value = ext.children[2];
  }
  if (!value || value.tag !== TAG.OCTET_STRING) throw new RangeError("the extension's value is not an OCTET STRING");
  const seqNode = decode(value.value);
  if (seqNode.tag !== TAG.SEQUENCE) throw new RangeError("LandmarkDistributionPoints is not a SEQUENCE");
  if (seqNode.children.length === 0) throw new RangeError("LandmarkDistributionPoints is empty (SIZE (1..MAX))");
  const uris = seqNode.children.map((n, k) => {
    if (n.tag !== TAG.IA5String) throw new RangeError(`base URI ${k + 1} is not an IA5String`);
    if (n.value.some((b) => b > 0x7f)) throw new RangeError(`base URI ${k + 1} has a byte above 0x7f`);
    return new TextDecoder().decode(n.value);
  });
  return { uris, critical };
}

/** Section 4's rules for one base URI, and section 9's length limit: why it may not be used, or null. */
export function uriProblem(uri: string, limits: LdpLimits = DEFAULT_LIMITS): string | null {
  if (uri.length > limits.maxUriLength) return `it is ${uri.length} characters, above this relying party's limit of ${limits.maxUriLength}`;
  if (!/^https:\/\//i.test(uri)) return "it is not an absolute HTTPS URI";
  if (uri.includes("?")) return "it has a query component (section 4: MUST NOT)";
  if (uri.includes("#")) return "it has a fragment (section 4: MUST NOT)";
  try {
    const u = new URL(uri);
    if (u.protocol !== "https:" || !u.hostname) return "it is not an absolute HTTPS URI";
  } catch {
    return "it does not parse as a URI";
  }
  return null;
}

// --- The request (section 5.1) ---------------------------------------------------------------------------------------

/** The request URI: the base with st and ed, the MTCProof's start and end, as decimals in their shortest form. */
export function requestUrl(base: string, start: bigint, end: bigint): string {
  return `${base}?st=${start.toString()}&ed=${end.toString()}`;
}

const DECIMAL = /^(0|[1-9][0-9]*)$/;

export type LdpRequest = { ok: true; base: string; start: bigint; end: bigint } | { ok: false; reason: string };

/** The server's reading of a request: st and ed exactly once each, shortest-form decimals (section 5.1). */
export function readRequest(url: string): LdpRequest {
  const q = url.indexOf("?");
  if (q < 0) return { ok: false, reason: "no query: st and ed are missing" };
  const base = url.slice(0, q);
  const values: Record<string, string[]> = {};
  for (const part of url.slice(q + 1).split("&")) {
    const eq = part.indexOf("=");
    const [k, v] = eq < 0 ? [part, ""] : [part.slice(0, eq), part.slice(eq + 1)];
    (values[k] ??= []).push(v);
  }
  for (const k of ["st", "ed"]) {
    const v = values[k] ?? [];
    if (v.length === 0) return { ok: false, reason: `${k} is missing` };
    if (v.length > 1) return { ok: false, reason: `${k} appears ${v.length} times` };
    if (!DECIMAL.test(v[0])) return { ok: false, reason: `${k}=${v[0]} is not a decimal in its shortest form` };
  }
  return { ok: true, base, start: BigInt(values.st[0]), end: BigInt(values.ed[0]) };
}

// --- The response (sections 5.2 to 5.4) ------------------------------------------------------------------------------

/** Section 5.2: a consistency proof from a source subtree to a larger target tree. */
export interface LandmarkSubtreeProof {
  sourceStart: bigint;
  sourceEnd: bigint;
  sourceRoot: Hash;
  targetTreeSize: bigint;
  targetRoot: Hash;
  /** The proof's hashes, concatenated (MTC section 4.4). */
  consistencyProof: Uint8Array;
}

/** Section 5.4: a whole tree's hash, one timestamp, and cosignatures over MTC's CosignedSubtree with start 0. */
export interface LandmarkCheckpoint {
  treeSize: bigint;
  rootHash: Hash;
  timestamp: bigint;
  signatures: Cosignature[];
}

/** Section 5.3: what one successful response carries. */
export interface LdpResponse {
  /** The active-landmark list, text with its newlines. */
  landmarks: string;
  /** The checkpoint as encoded (an opaque vector in the response). */
  checkpoint: Uint8Array;
  proofs: LandmarkSubtreeProof[];
}

const hashValue = (h: Hash) => {
  if (h.length !== HASH_SIZE) throw new RangeError(`a HashValue is ${HASH_SIZE} bytes, not ${h.length}`);
  return h;
};

export function encodeProof(p: LandmarkSubtreeProof): Uint8Array {
  return concat(uint(p.sourceStart, 6), uint(p.sourceEnd, 6), hashValue(p.sourceRoot), uint(p.targetTreeSize, 6),
    hashValue(p.targetRoot), vector(p.consistencyProof, 2));
}

export function encodeCheckpoint(c: LandmarkCheckpoint): Uint8Array {
  if (c.signatures.length === 0) throw new RangeError("a checkpoint has at least one cosignature");
  return concat(uint(c.treeSize, 6), hashValue(c.rootHash), uint(c.timestamp, 8),
    vector(concat(...c.signatures.map((s) => concat(vector(s.cosignerId, 1), vector(s.signature, 2)))), 3));
}

export function encodeResponse(r: LdpResponse): Uint8Array {
  if (r.proofs.length === 0) throw new RangeError("a proof set has at least one proof");
  return concat(vector(ascii(r.landmarks), 3), vector(r.checkpoint, 3), vector(concat(...r.proofs.map(encodeProof)), 2));
}

function readHash(r: Reader): Hash {
  return r.take(HASH_SIZE).slice();
}

/** Reads a checkpoint, refusing an empty signature list and trailing bytes; a zero timestamp is the verifier's to refuse. */
export function decodeCheckpoint(bytes: Uint8Array): LandmarkCheckpoint {
  const r = new Reader(bytes);
  const treeSize = r.uint(6);
  const rootHash = readHash(r);
  const timestamp = r.uint(8);
  const list = new Reader(r.vector(3));
  r.end("LandmarkCheckpoint");
  const signatures: Cosignature[] = [];
  while (!list.done()) {
    const cosignerId = list.vector(1);
    if (cosignerId.length === 0) throw new RangeError("a cosigner_id is not empty");
    signatures.push({ cosignerId: cosignerId.slice(), signature: list.vector(2).slice() });
  }
  if (signatures.length === 0) throw new RangeError("the checkpoint has no cosignature (signatures<1..2^24-1>)");
  return { treeSize, rootHash, timestamp, signatures };
}

/** Reads one LandmarkDistributionResponse strictly: vector bounds, whole hashes, the proof count limit, no trailing data. */
export function decodeResponse(bytes: Uint8Array, limits: LdpLimits = DEFAULT_LIMITS): LdpResponse {
  if (bytes.length > limits.maxResponseBytes) throw new RangeError(`the response is ${bytes.length} bytes, above the limit of ${limits.maxResponseBytes}`);
  const r = new Reader(bytes);
  const landmarkBytes = r.vector(3);
  if (landmarkBytes.length === 0) throw new RangeError("the landmark list is empty (landmarks<1..2^24-1>)");
  const checkpoint = r.vector(3).slice();
  if (checkpoint.length === 0) throw new RangeError("the checkpoint is empty (checkpoint<1..2^24-1>)");
  const set = new Reader(r.vector(2));
  r.end("LandmarkDistributionResponse");
  const proofs: LandmarkSubtreeProof[] = [];
  while (!set.done()) {
    if (proofs.length === limits.maxProofs) throw new RangeError(`more than ${limits.maxProofs} proofs`);
    const p: LandmarkSubtreeProof = {
      sourceStart: set.uint(6), sourceEnd: set.uint(6), sourceRoot: readHash(set),
      targetTreeSize: set.uint(6), targetRoot: readHash(set), consistencyProof: set.vector(2).slice(),
    };
    if (!splitHashes(p.consistencyProof)) throw new RangeError(`proof ${proofs.length + 1}'s consistency_proof is not whole ${HASH_SIZE}-byte hashes`);
    proofs.push(p);
  }
  if (proofs.length === 0) throw new RangeError("the proof set is empty (proofs<1..2^16-1>)");
  let landmarks: string;
  try {
    landmarks = new TextDecoder("utf-8", { fatal: true }).decode(landmarkBytes);
  } catch {
    throw new RangeError("the landmark list is not UTF-8");
  }
  return { landmarks, checkpoint, proofs };
}

// --- The verifier (section 6) and its cache (section 7) --------------------------------------------------------------

/** One HTTP exchange, as the page's LDP model answers it. */
export interface Fetched {
  status: number;
  contentType?: string;
  body?: Uint8Array;
}

export interface LdpOptions {
  /** Seconds since the Epoch. */
  now: bigint;
  /** The oldest checkpoint this relying party takes, in seconds (section 5.4: "acceptable under local freshness policy"). */
  maxCheckpointAge: bigint;
  /** How far a checkpoint's timestamp may be ahead of this relying party's clock, in seconds. */
  maxClockSkew?: bigint;
  /** The LDP: a function of the page (mtcLdpScenario.ts serve), not a network request. */
  ldp: (url: string) => Fetched;
  /**
   * Base URIs this relying party fetches from, or null to fetch any the certificate lists. Issue 6 of the draft asks
   * whether following URIs from a certificate that is not authenticated yet is AIA's problem again; the draft plans a
   * local policy or an authenticated channel.
   */
  allowedBases?: readonly string[] | null;
  limits?: LdpLimits;
}

/** Section 6's steps, as the page and the tests show them. */
export const LDP_STEPS = {
  path: "1. the certificate's validity, and MTC's checks before any proof arrives (issue 7: checks, not yet validation)",
  subtree: "2. [start, end) is a valid subtree and the inclusion proof gives its hash",
  uri: "3. a base URI from the certificate's ldpBaseURIs that this relying party fetches from",
  response: "4. exactly one response, read strictly, for the range asked",
  landmarks: "5. [start, end) is an active landmark subtree (issue 4: the list is not cosigned)",
  checkpoint: "6. the checkpoint's cosignatures satisfy the policy, for this log, and it is recent",
  proofs: "7. each consistency proof verifies, chained in order (MTC section 4.4.3)",
  matches: "8. the last proof ends at the checkpoint's tree size and root",
  accepted: "9. accepted: the subtree is now trusted, and cached (section 7)",
} as const;

export interface LdpVerification {
  ok: boolean;
  /** MTC's own verification, first; it ends at its step 12 when the subtree is not trusted and nothing is cosigned. */
  mtc: Verification;
  steps: Step[];
  /** The request URIs sent, in order. */
  requested: string[];
  /** Whether MTC's verification accepted the certificate without asking an LDP (a trusted, perhaps cached, subtree). */
  withoutLdp: boolean;
  /** The relying party after the verification: with the subtree added to its trusted subtrees when it was accepted. */
  rp: RelyingParty;
  /** The response that was checked, when one was. */
  response?: LdpResponse;
  checkpoint?: LandmarkCheckpoint;
}

/**
 * Section 6: verifies a certificate for `rp`, asking an LDP when MTC's own verification stops because no trusted subtree
 * matches and no cosignature satisfies the policy. Steps stop at the first that fails. On success the subtree joins the
 * relying party's trusted subtrees (section 7), so the next certificate in it is verified without a request.
 */
export function verifyWithLdp(certificate: Uint8Array, rp: RelyingParty, o: LdpOptions): LdpVerification {
  const limits = o.limits ?? DEFAULT_LIMITS;
  const steps: Step[] = [];
  const requested: string[] = [];
  const mtc = verifyMtcCertificate(certificate, rp);
  const result = (ok: boolean, more: Partial<LdpVerification> = {}): LdpVerification =>
    ({ ok, mtc, steps, requested, withoutLdp: false, rp, ...more });
  const fail = (step: string, detail: string, more: Partial<LdpVerification> = {}) => {
    steps.push({ step, ok: false, detail });
    return result(false, more);
  };
  const pass = (step: string, detail: string) => steps.push({ step, ok: true, detail });

  if (mtc.ok) {
    pass(LDP_STEPS.path, mtc.by === "trusted subtree"
      ? "the subtree is trusted already: MTC's own verification accepts it, and no LDP is asked (section 6, last paragraph)"
      : "the certificate's cosignatures satisfy the policy: no LDP is needed");
    return result(true, { withoutLdp: true });
  }
  const stopped = mtc.steps[mtc.steps.length - 1];
  if (stopped.step !== MTC_STEPS.cosigned || !mtc.subtree) {
    return fail(LDP_STEPS.path, `MTC's ${stopped.step.split(" ")[0]} step refused it: ${stopped.detail}`);
  }
  // The validity of RFC 5280 section 4.1.2, which the draft's step 1 and step 9 ("all ... certificate path ... checks") take in.
  const [notBefore, notAfter] = decode(readTbsCertificate(decode(certificate).children[0].raw).fields.validity).children
    .map((n) => BigInt(Math.floor(readTime(n).getTime() / 1000)));
  if (o.now < notBefore || o.now > notAfter) return fail(LDP_STEPS.path, "the certificate is not valid at this relying party's time (its validity, RFC 5280 section 4.1.2)");
  pass(LDP_STEPS.path, `valid now; MTC's steps 1 to 11 pass; no trusted subtree is [${mtc.subtree.start}, ${mtc.subtree.end}) and nothing is cosigned`);
  const subtree = mtc.subtree;
  if (!isValidSubtree(subtree.start, subtree.end)) return fail(LDP_STEPS.subtree, `[${subtree.start}, ${subtree.end}) is not a valid subtree`);
  pass(LDP_STEPS.subtree, `[${subtree.start}, ${subtree.end}) of log ${subtree.logNumber}, hash ${hexOf(subtree.hash).slice(0, 16)}…`);

  // Step 3. The extension is in the TBSCertificate the inclusion proof has just covered (section 9).
  let ext: LdpExtension | null;
  try {
    ext = readLdpExtension(readTbsCertificate(decode(certificate).children[0].raw).fields.extensions);
  } catch (e) {
    return fail(LDP_STEPS.uri, `ldpBaseURIs is malformed: ${(e as Error).message}`);
  }
  if (!ext) return fail(LDP_STEPS.uri, "the certificate has no ldpBaseURIs extension: there is nowhere to ask");
  if (ext.critical) return fail(LDP_STEPS.uri, "ldpBaseURIs is marked critical (section 4: MUST be non-critical)");
  const usable: string[] = [];
  const refused: string[] = [];
  for (const uri of ext.uris) {
    const problem = uriProblem(uri, limits);
    if (problem) refused.push(`${uri}: ${problem}`);
    else if (o.allowedBases && !o.allowedBases.includes(uri)) refused.push(`${uri}: not a location this relying party fetches from (issue 6)`);
    else usable.push(uri);
  }
  if (usable.length === 0) return fail(LDP_STEPS.uri, `no base URI may be used: ${refused.join("; ")}`);
  let response: LdpResponse | null = null;
  const tried: string[] = [];
  for (const base of usable) {
    const url = requestUrl(base, subtree.start, subtree.end);
    requested.push(url);
    const got = o.ldp(url);
    if (got.status !== 200 || !got.body) {
      tried.push(`${url}: HTTP ${got.status}`);
      continue;
    }
    if (got.contentType !== LDP_CONTENT_TYPE) {
      tried.push(`${url}: Content-Type ${got.contentType ?? "absent"}, not ${LDP_CONTENT_TYPE}`);
      continue;
    }
    try {
      response = decodeResponse(got.body, limits);
      break;
    } catch (e) {
      tried.push(`${url}: ${(e as Error).message}`);
    }
  }
  if (!response) {
    pass(LDP_STEPS.uri, `asked ${requested.length} LDP${requested.length === 1 ? "" : "s"}${refused.length ? `; left out ${refused.join("; ")}` : ""}`);
    return fail(LDP_STEPS.response, `no valid response (a failed retrieval MUST NOT make the certificate acceptable): ${tried.join("; ")}`);
  }
  pass(LDP_STEPS.uri, `asked ${requested[requested.length - 1]}${refused.length ? `; left out ${refused.join("; ")}` : ""}`);
  const first = response.proofs[0];
  if (first.sourceStart !== subtree.start || first.sourceEnd !== subtree.end) {
    return fail(LDP_STEPS.response, `the first proof is for [${first.sourceStart}, ${first.sourceEnd}), not the range asked, [${subtree.start}, ${subtree.end})`, { response });
  }
  pass(LDP_STEPS.response, `${response.proofs.length} proof${response.proofs.length === 1 ? "" : "s"}, a ${response.checkpoint.length}-byte checkpoint, ${response.landmarks.split("\n").length - 1} landmark lines; nothing after them`);

  // Step 5. mtc-tlog v0.2.0's format (section 6.4.3 of MTC -08): the latest number, then the active landmarks and one
  // expired, newest first.
  let listed;
  try {
    listed = parseLandmarks(response.landmarks, o.now);
  } catch (e) {
    return fail(LDP_STEPS.landmarks, `the landmark list does not parse: ${(e as Error).message}`, { response });
  }
  const active = listed.landmarks.slice(0, -1);
  const isLandmarkSubtree = active.some((l, k) => {
    const before = listed.landmarks[k + 1];
    return findSubtrees(before.treeSize, l.treeSize).some(([s, e]) => s === subtree.start && e === subtree.end);
  });
  if (!isLandmarkSubtree) {
    return fail(LDP_STEPS.landmarks, `[${subtree.start}, ${subtree.end}) is not a subtree of an active landmark (${active.map((l) => `landmark ${l.number}`).join(", ") || "none active"})`, { response });
  }
  pass(LDP_STEPS.landmarks, `a subtree of an active landmark in the list; the list itself is not covered by the cosignatures (issue 4)`);

  // Step 6.
  let checkpoint: LandmarkCheckpoint;
  try {
    checkpoint = decodeCheckpoint(response.checkpoint);
  } catch (e) {
    return fail(LDP_STEPS.checkpoint, `the checkpoint is malformed: ${(e as Error).message}`, { response });
  }
  if (checkpoint.timestamp === 0n) return fail(LDP_STEPS.checkpoint, "the checkpoint's timestamp is zero (section 5.4: MUST be nonzero)", { response, checkpoint });
  const log = makeLogId(rp.caId, subtree.logNumber);
  const signed = new Set<string>();
  for (const s of checkpoint.signatures) {
    const key = rp.cosigners.get(hexOf(s.cosignerId));
    if (!key) continue;
    const input = { cosignerId: s.cosignerId, logId: log, start: 0n, end: checkpoint.treeSize, subtreeHash: checkpoint.rootHash, timestamp: checkpoint.timestamp };
    if (verifyCosignature(key, input, s.signature)) signed.add(hexOf(s.cosignerId));
  }
  if (!policySatisfied(rp.policy, signed)) {
    return fail(LDP_STEPS.checkpoint, `${signed.size} of ${checkpoint.signatures.length} cosignatures verify at the checkpoint's one timestamp, which the policy does not accept`, { response, checkpoint });
  }
  const age = o.now - checkpoint.timestamp;
  if (age > o.maxCheckpointAge) {
    return fail(LDP_STEPS.checkpoint, `the checkpoint is ${age} s old; this relying party takes at most ${o.maxCheckpointAge} s`, { response, checkpoint });
  }
  if (-age > (o.maxClockSkew ?? 300n)) return fail(LDP_STEPS.checkpoint, `the checkpoint is dated ${-age} s ahead of this relying party's clock`, { response, checkpoint });
  pass(LDP_STEPS.checkpoint, `${signed.size} cosignatures verify for this log at one timestamp, where the policy asks for at least ${fewestFor(rp.policy)}; ${age} s old, where ${o.maxCheckpointAge} s is the oldest taken; tree size ${checkpoint.treeSize}`);

  // Step 7: the chain, section 5.2's rules, and each proof by MTC's algorithm.
  let previous: LandmarkSubtreeProof | null = null;
  for (const [k, p] of response.proofs.entries()) {
    const which = `proof ${k + 1}`;
    if (!(p.sourceStart < p.sourceEnd && p.sourceEnd <= p.targetTreeSize)) {
      return fail(LDP_STEPS.proofs, `${which}: source [${p.sourceStart}, ${p.sourceEnd}) is not inside a tree of ${p.targetTreeSize}`, { response, checkpoint });
    }
    const expectedRoot = previous ? previous.targetRoot : subtree.hash;
    if (previous) {
      if (p.sourceStart !== 0n || p.sourceEnd !== previous.targetTreeSize) {
        return fail(LDP_STEPS.proofs, `${which}: its source is [${p.sourceStart}, ${p.sourceEnd}), not the previous target [0, ${previous.targetTreeSize})`, { response, checkpoint });
      }
      if (p.targetTreeSize <= previous.targetTreeSize) {
        return fail(LDP_STEPS.proofs, `${which}: its target size ${p.targetTreeSize} is not above the previous ${previous.targetTreeSize}`, { response, checkpoint });
      }
    }
    if (!sameHash(p.sourceRoot, expectedRoot)) {
      return fail(LDP_STEPS.proofs, `${which}: its source root is not ${previous ? "the previous target root" : "the hash the inclusion proof gives"}`, { response, checkpoint });
    }
    const v = verifyConsistencyProof(p.targetTreeSize, p.sourceStart, p.sourceEnd, p.consistencyProof, expectedRoot, p.targetRoot);
    if (!v.ok) return fail(LDP_STEPS.proofs, `${which}: ${v.reason}`, { response, checkpoint });
    previous = p;
  }
  const last = response.proofs[response.proofs.length - 1];
  pass(LDP_STEPS.proofs, response.proofs.map((p) => `[${p.sourceStart}, ${p.sourceEnd}) → ${p.targetTreeSize}`).join(", then "));

  // Step 8.
  if (last.targetTreeSize !== checkpoint.treeSize || !sameHash(last.targetRoot, checkpoint.rootHash)) {
    return fail(LDP_STEPS.matches, `the last proof ends at ${last.targetTreeSize}, the checkpoint is of ${checkpoint.treeSize}${last.targetTreeSize === checkpoint.treeSize ? " with another root" : ""}`, { response, checkpoint });
  }
  pass(LDP_STEPS.matches, `tree size ${checkpoint.treeSize} and its root`);

  // Step 9, and section 7: MTC's verification again, now with the subtree trusted.
  const trusted: TrustedSubtree = { logNumber: subtree.logNumber, start: subtree.start, end: subtree.end, hash: subtree.hash };
  const after: RelyingParty = { ...rp, trustedSubtrees: [...rp.trustedSubtrees, trusted] };
  const again = verifyMtcCertificate(certificate, after);
  if (!again.ok) return fail(LDP_STEPS.accepted, `MTC's verification still refuses it: ${again.steps[again.steps.length - 1].detail}`, { response, checkpoint });
  pass(LDP_STEPS.accepted, `MTC's verification accepts it by the trusted subtree [${trusted.start}, ${trusted.end})`);
  return result(true, { rp: after, response, checkpoint });
}
