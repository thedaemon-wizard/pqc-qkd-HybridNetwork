/**
 * A relying party's checks on a Merkle Tree certificate, draft-ietf-plants-merkle-tree-certs-09 sections 7.1 to 7.5
 * (an Internet-Draft of 2 December 2026, work in progress).
 *
 * The configuration of section 7.1: the CA ID, its cosigners with their keys, a cosigner policy, trusted subtrees and
 * revoked serial ranges, the CA's own part read from its CA certificate. The twelve steps of section 7.2 each become a
 * named check, so that a certificate broken in one way fails at the step that finds it and the steps after it are not
 * run. Section 7.2 replaces only the signature check of path validation: the validity period is checked apart from
 * it, as RFC 5280 section 6.1.3 does.
 *
 * Trusted subtrees are accepted as section 7.4 asks: each must be consistent with a reference checkpoint that the
 * cosigners the policy requires have signed. Cosigners here sign with ML-DSA (44, 65 or 87), pure, with an empty
 * context; the relying party knows each one's set, the CA cosigner's from its CA certificate (section 7.1).
 */
import { decode, equalBytes, readOid } from "./der";
import { mlDsaSet } from "./mldsaKeys";
import {
  decodeMtcProof,
  entryHashSinglePass,
  ID_ALG_MTC_PROOF,
  logId as makeLogId,
  readTbsCertificate,
  splitSerial,
  verifyCosignature,
  type CosignerKey,
  type MtcCa,
  type MtcProof,
} from "./mtcCert";
import { evaluateInclusionProof, sameHash, verifyConsistencyProof, type Hash } from "./mtcTree";
import { readRelativeOid } from "./tai";

const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** Section 7.3: which sets of cosigners must have signed. A cosigner by its ID, or k of several policies. */
export type CosignerPolicy = { cosigner: Uint8Array } | { atLeast: number; of: CosignerPolicy[] };

export interface TrustedSubtree {
  logNumber: number;
  start: bigint;
  end: bigint;
  hash: Hash;
}

/** Section 7.1's configuration. */
export interface RelyingParty {
  caId: Uint8Array;
  /** Cosigner ID (hex) to its public key and ML-DSA set (section 5.3.3). */
  cosigners: Map<string, CosignerKey>;
  policy: CosignerPolicy;
  trustedSubtrees: TrustedSubtree[];
  /** Half-open ranges [from, to) of revoked serial numbers. */
  revoked: [bigint, bigint][];
}

/**
 * Section 7.1: the configuration a CA certificate gives, with the CA's cosigner required and no trusted subtree yet.
 * The CA cosigner's set is the one its certificate's Merkle Tree CA extension names; other cosigners come with theirs.
 */
export function relyingPartyFromCa(ca: MtcCa, more: { cosigners?: readonly CosignerKey[]; policy?: CosignerPolicy } = {}): RelyingParty {
  const own: CosignerKey = { id: ca.caId, publicKey: ca.cosignerPublicKey, set: mlDsaSet(ca.cosignerAlgorithm) };
  const cosigners = new Map<string, CosignerKey>([own, ...(more.cosigners ?? [])].map((c) => [hexOf(c.id), { id: c.id, publicKey: c.publicKey, set: c.set }]));
  return {
    caId: ca.caId,
    cosigners,
    policy: more.policy ?? { cosigner: ca.caId },
    trustedSubtrees: [],
    revoked: [[0n, ca.minSerial], [ca.maxSerial + 1n, 2n ** 64n]],
  };
}

/** Whether the cosigners in `signed` (hex IDs) satisfy the policy. */
export function policySatisfied(policy: CosignerPolicy, signed: ReadonlySet<string>): boolean {
  if ("cosigner" in policy) return signed.has(hexOf(policy.cosigner));
  return policy.of.filter((p) => policySatisfied(p, signed)).length >= policy.atLeast;
}

/** The fewest cosignatures that can satisfy the policy. */
export const fewestFor = (policy: CosignerPolicy): number =>
  "cosigner" in policy ? 1 : policy.of.map(fewestFor).sort((a, b) => a - b).slice(0, policy.atLeast).reduce((a, b) => a + b, 0);

export interface Step {
  step: string;
  ok: boolean;
  detail: string;
}

/** The names of section 7.2's steps, as the page and the tests show them. */
export const STEPS = {
  algorithm: "1. the TBSCertificate's signature is id-alg-mtcProof, without parameters",
  proof: "2. the signature value decodes as an MTCProof",
  serial: "3. the serial number is from 0 to 2^64 - 1",
  revoked: "4. the serial number is not in a revoked range",
  logNumber: "5. the log number is not zero",
  logId: "6. the log ID is built from the issuer's CA ID",
  entry: "7-9. the entry hash is rebuilt from the TBSCertificate",
  inclusion: "10. the inclusion proof evaluates to a subtree hash",
  trusted: "11. a trusted subtree, if one matches, has that hash",
  cosigned: "12. the cosignatures satisfy the cosigner policy",
} as const;

export interface Verification {
  ok: boolean;
  steps: Step[];
  /** How the subtree was accepted, when it was. */
  by?: "trusted subtree" | "cosignatures";
  /** The trusted subtree that accepted it, when one did. */
  trusted?: TrustedSubtree;
  /** The cosigners whose signatures verified (dotted is up to the caller), as hex IDs. */
  signedBy?: string[];
  /**
   * The subtree the certificate's inclusion proof evaluates to, once step 10 has passed, whatever happens after it:
   * what a relying party without that subtree asks a Landmark Distribution Point about (mtcLdp.ts).
   */
  subtree?: TrustedSubtree;
}

/**
 * Section 7.2: verifies the signature of a certificate whose issuer is the Merkle Tree CA `rp` trusts. It stops at the
 * first step that fails, as the section aborts there.
 */
export function verifyMtcCertificate(certificate: Uint8Array, rp: RelyingParty): Verification {
  const steps: Step[] = [];
  let subtree: TrustedSubtree | undefined;
  const fail = (step: string, detail: string): Verification => ({ ok: false, steps: [...steps, { step, ok: false, detail }], subtree });
  const pass = (step: string, detail: string) => steps.push({ step, ok: true, detail });

  const top = decode(certificate).children;
  const tbs = readTbsCertificate(top[0].raw);
  const sigAlg = tbs.signature.children;
  if (!(sigAlg.length === 1 && readOid(sigAlg[0]) === ID_ALG_MTC_PROOF)) {
    return fail(STEPS.algorithm, sigAlg.length === 1 ? `it is ${readOid(sigAlg[0])}` : "it has parameters");
  }
  // RFC 5280 section 4.1.1: the certificate's signatureAlgorithm MUST be the TBSCertificate's signature field. A
  // certificate that names another algorithm outside is refused here, as BoringSSL's test cert_33_8.pem expects.
  if (!equalBytes(top[1].raw, tbs.signature.raw)) {
    return fail(STEPS.algorithm, "the certificate's signatureAlgorithm is not its TBSCertificate's signature (RFC 5280 section 4.1.1)");
  }
  pass(STEPS.algorithm, "id-alg-mtcProof, no parameters, inside and out");

  let proof: MtcProof;
  const value = top[2].value;
  if (top[2].tag !== 0x03 || value[0] !== 0) return fail(STEPS.proof, "the signature value is not a whole number of bytes");
  try {
    proof = decodeMtcProof(value.subarray(1));
  } catch (e) {
    return fail(STEPS.proof, (e as Error).message);
  }
  pass(STEPS.proof, `subtree [${proof.start}, ${proof.end}), ${proof.inclusionProof.length / 32} hashes, ${proof.signatures.length} cosignatures`);

  const serial = tbs.serial;
  if (serial < 0n || serial > 2n ** 64n - 1n) return fail(STEPS.serial, `serial ${serial}`);
  pass(STEPS.serial, `serial ${serial}`);
  const revoked = rp.revoked.find(([from, to]) => from <= serial && serial < to);
  if (revoked) return fail(STEPS.revoked, `${serial} is in [${revoked[0]}, ${revoked[1]})`);
  pass(STEPS.revoked, `not in ${rp.revoked.length} revoked ranges`);

  const { logNumber, index } = splitSerial(serial);
  if (logNumber === 0n) return fail(STEPS.logNumber, "log number 0");
  pass(STEPS.logNumber, `log ${logNumber}, index ${index}`);

  let caId: Uint8Array;
  try {
    const atv = decode(tbs.fields.issuer).children[0].children[0].children;
    caId = readRelativeOid(atv[1]);
  } catch (e) {
    return fail(STEPS.logId, `the issuer is not a CA ID's name: ${(e as Error).message}`);
  }
  if (hexOf(caId) !== hexOf(rp.caId)) return fail(STEPS.logId, "the issuer is not this relying party's CA");
  const log = makeLogId(caId, Number(logNumber));
  pass(STEPS.logId, `log ID built from the issuer`);

  const entryHash = entryHashSinglePass(top[0].raw, proof.extensionsWire);
  pass(STEPS.entry, "MTCLogEntry rebuilt, the subject's key hashed");

  const evaluated = evaluateInclusionProof(proof.start, proof.end, index, entryHash, proof.inclusionProof);
  if (!evaluated.ok) return fail(STEPS.inclusion, evaluated.reason);
  pass(STEPS.inclusion, `entry ${index} in [${proof.start}, ${proof.end})`);
  subtree = { logNumber: Number(logNumber), start: proof.start, end: proof.end, hash: evaluated.hash };

  const trusted = rp.trustedSubtrees.find((t) => BigInt(t.logNumber) === logNumber && t.start === proof.start && t.end === proof.end);
  if (trusted) {
    if (!sameHash(trusted.hash, evaluated.hash)) return fail(STEPS.trusted, "the trusted subtree has another hash");
    pass(STEPS.trusted, `trusted subtree [${trusted.start}, ${trusted.end}) of log ${trusted.logNumber}`);
    return { ok: true, steps, by: "trusted subtree", trusted, subtree };
  }
  pass(STEPS.trusted, "no trusted subtree is this one");

  const signed = new Set<string>();
  for (const s of proof.signatures) {
    const key = rp.cosigners.get(hexOf(s.cosignerId));
    if (!key) continue; // unrecognized cosigners MUST be ignored
    const input = { cosignerId: s.cosignerId, logId: log, start: proof.start, end: proof.end, subtreeHash: evaluated.hash };
    // verifyMlDsa refuses a signature whose length is not the cosigner's set's (FIPS 204 Table 2).
    if (verifyCosignature(key, input, s.signature)) signed.add(hexOf(s.cosignerId));
  }
  if (!policySatisfied(rp.policy, signed)) return fail(STEPS.cosigned, `${signed.size} recognized cosignatures verify, which the policy does not accept`);
  pass(STEPS.cosigned, `${signed.size} cosignatures verify and satisfy the policy`);
  return { ok: true, steps, by: "cosignatures", signedBy: [...signed], subtree };
}

/** A checkpoint: a log's size and root hash, with cosignatures that carry a timestamp. */
export interface Checkpoint {
  logNumber: number;
  treeSize: bigint;
  rootHash: Hash;
  signatures: { cosignerId: Uint8Array; timestamp: bigint; signature: Uint8Array }[];
}

/**
 * Section 7.4: the landmark subtrees a relying party may trust, given a reference checkpoint at least as large as the
 * latest of them, its cosignatures, and a consistency proof from each subtree to it. A subtree whose proof fails, and
 * every newer one, is left out, as the section allows.
 */
export function acceptTrustedSubtrees(
  rp: RelyingParty,
  reference: Checkpoint,
  subtrees: { start: bigint; end: bigint; hash: Hash; consistencyProof: Uint8Array }[],
): { accepted: TrustedSubtree[]; reason?: string } {
  const log = makeLogId(rp.caId, reference.logNumber);
  const signed = new Set<string>();
  for (const s of reference.signatures) {
    const key = rp.cosigners.get(hexOf(s.cosignerId));
    if (!key) continue;
    const input = { cosignerId: s.cosignerId, logId: log, start: 0n, end: reference.treeSize, subtreeHash: reference.rootHash, timestamp: s.timestamp };
    if (verifyCosignature(key, input, s.signature)) signed.add(hexOf(s.cosignerId));
  }
  if (!policySatisfied(rp.policy, signed)) return { accepted: [], reason: "the reference checkpoint's cosignatures do not satisfy the policy" };
  const accepted: TrustedSubtree[] = [];
  for (const t of subtrees) {
    const v = verifyConsistencyProof(reference.treeSize, t.start, t.end, t.consistencyProof, t.hash, reference.rootHash);
    if (!v.ok) return { accepted, reason: `[${t.start}, ${t.end}): ${v.reason}` };
    accepted.push({ logNumber: reference.logNumber, start: t.start, end: t.end, hash: t.hash });
  }
  return { accepted };
}
