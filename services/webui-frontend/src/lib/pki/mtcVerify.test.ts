/**
 * Issuing and verifying Merkle Tree certificates end to end, draft-ietf-plants-merkle-tree-certs-09 sections 6.3,
 * 6.4.4 and 7.1 to 7.4 (checklist row 4.4h.24): a CA with two external cosigners issues standalone certificates and,
 * once a landmark is allocated, landmark-relative ones; a relying party configured from the CA certificate verifies
 * them by the twelve steps of section 7.2, accepts landmark subtrees as section 7.4 asks, and each way of breaking a
 * certificate fails at the one step that finds it.
 */
import { describe, expect, it } from "vitest";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { keyUsageExt, KU, name } from "./build";
import { bitString, concat, context, decode, integer, oid, seq, time } from "./der";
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
  type EntryFields,
} from "./mtcCert";
import { LandmarkSequence } from "./mtcLandmarks";
import { acceptTrustedSubtrees, relyingPartyFromCa, STEPS, verifyMtcCertificate, type CosignerPolicy, type RelyingParty } from "./mtcVerify";
import { taiFromDotted, taiName } from "./tai";

const seed = (n: number) => new Uint8Array(32).fill(n);
const caId = taiFromDotted("32473.1");
const ca = mlDsa44Cosigner(caId, seed(1));
const witnesses = [mlDsa44Cosigner(taiFromDotted("32473.900.1"), seed(2)), mlDsa44Cosigner(taiFromDotted("32473.900.2"), seed(3))];
const caCert = mtcCaCertificate({ caId, cosignerPublicKey: ca.publicKey, cosignerSet: ca.set, minSerial: MTC_MIN_SERIAL, maxSerial: MTC_MAX_SERIAL,
  notBefore: new Date("2026-12-01T00:00:00Z"), notAfter: new Date("2027-12-01T00:00:00Z") });
// The CA, and one of the two witnesses.
const policy: CosignerPolicy = { atLeast: 2, of: [{ cosigner: caId }, { atLeast: 1, of: witnesses.map((w) => ({ cosigner: w.id })) }] };
const rp = (): RelyingParty => relyingPartyFromCa(readMtcCaCertificate(caCert), { cosigners: witnesses, policy });

const fieldsFor = (i: number): EntryFields => ({
  version: context(0, integer(2)),
  issuer: taiName(caId),
  validity: seq(time(new Date("2026-12-01T00:00:00Z")), time(new Date("2026-12-08T00:00:00Z"))),
  subject: name(`site ${i}.example (simulated)`),
  spki: seq(seq(oid(ID_ML_DSA_44)), bitString(ml_dsa44.keygen(seed(100 + i)).publicKey)),
  extensions: context(3, seq(keyUsageExt([KU.digitalSignature]))),
});

/** A log of 13 entries in two batches, a landmark at 13, and the certificates of each kind. */
function scenario() {
  const issuer = new MtcIssuer(caId, 1, ca, witnesses);
  for (let i = 0; i < 5; i++) issuer.append(fieldsFor(i));
  const first = issuer.issueStandalone(1_764_547_200n);
  for (let i = 5; i < 13; i++) issuer.append(fieldsFor(i));
  const second = issuer.issueStandalone(1_764_547_260n);
  const landmarks = new LandmarkSequence([{ treeSize: 0n, expiry: 0n }]).allocate(issuer.size, 1_764_547_300n, 7n * 86_400n);
  return { issuer, first, second, landmarks };
}

/** The certificate with its TBSCertificate's fields changed and the same MTCProof. */
function withFields(cert: Uint8Array, change: (f: EntryFields) => EntryFields, serial?: bigint): Uint8Array {
  const top = decode(cert).children;
  const tbs = readTbsCertificate(top[0].raw);
  return mtcCertificate(change(tbs.fields), serial ?? tbs.serial, top[2].value.subarray(1));
}

/** The certificate with its MTCProof changed. */
function withProof(cert: Uint8Array, change: (p: ReturnType<typeof decodeMtcProof>) => Uint8Array): Uint8Array {
  const top = decode(cert).children;
  const tbs = readTbsCertificate(top[0].raw);
  return mtcCertificate(tbs.fields, tbs.serial, change(decodeMtcProof(top[2].value.subarray(1))));
}

const failedAt = (v: ReturnType<typeof verifyMtcCertificate>) => (v.ok ? null : v.steps[v.steps.length - 1].step);

describe("standalone certificates, sections 6.3 and 7.2", () => {
  const { issuer, first, second } = scenario();

  it("covers each batch with the two subtrees of section 4.5, and issues one certificate per new entry", () => {
    expect(first.subtrees).toEqual([[0n, 4n], [4n, 5n]]);
    expect(second.subtrees).toEqual([[4n, 8n], [8n, 13n]]);
    expect([...first.certificates.keys()]).toEqual([0n, 1n, 2n, 3n, 4n]);
    expect([...second.certificates.keys()]).toEqual([5n, 6n, 7n, 8n, 9n, 10n, 11n, 12n]);
    expect(issuer.checkpoints).toEqual([0n, 5n, 13n]);
  });

  it("each verifies by its cosignatures: the CA and both witnesses, which the policy accepts", () => {
    for (const cert of [...first.certificates.values(), ...second.certificates.values()]) {
      const v = verifyMtcCertificate(cert, rp());
      expect(v.ok).toBe(true);
      expect(v.by).toBe("cosignatures");
      expect(v.steps.map((s) => s.step)).toEqual(Object.values(STEPS));
    }
  });

  it("verifies with the CA and one witness, and not with the witnesses alone or the CA alone", () => {
    const cert = (signers: typeof witnesses) => issuer.certificate(10n, [8n, 13n], issuer.cosign([8n, 13n], signers));
    expect(verifyMtcCertificate(cert([ca, witnesses[1]]), rp()).ok).toBe(true);
    expect(failedAt(verifyMtcCertificate(cert(witnesses), rp()))).toBe(STEPS.cosigned);
    expect(failedAt(verifyMtcCertificate(cert([ca]), rp()))).toBe(STEPS.cosigned);
    // A relying party whose policy is the CA alone (section 7.3) accepts it.
    const caOnly = relyingPartyFromCa(readMtcCaCertificate(caCert));
    expect(verifyMtcCertificate(cert([ca]), caOnly).ok).toBe(true);
  });

  it("does not count a cosigner the policy names but whose key it was not given, whatever the signature", () => {
    const party = rp();
    party.cosigners.delete(Array.from(witnesses[0].id, (x) => x.toString(16).padStart(2, "0")).join(""));
    party.cosigners.delete(Array.from(witnesses[1].id, (x) => x.toString(16).padStart(2, "0")).join(""));
    const signatures = [...issuer.cosign([8n, 13n], [ca]), { cosignerId: witnesses[0].id, signature: new Uint8Array(2420) }];
    expect(failedAt(verifyMtcCertificate(issuer.certificate(9n, [8n, 13n], signatures), party))).toBe(STEPS.cosigned);
  });

  it("ignores a cosignature from a cosigner it does not know, as a GREASE one", () => {
    const signatures = [...issuer.cosign([8n, 13n]), { cosignerId: taiFromDotted("32473.4242"), signature: Uint8Array.of(1, 2, 3) }];
    expect(verifyMtcCertificate(issuer.certificate(9n, [8n, 13n], signatures), rp()).ok).toBe(true);
  });
});

describe("each way of breaking a certificate fails at the step of section 7.2 that finds it", () => {
  const { issuer, second } = scenario();
  const good = second.certificates.get(10n)!;
  const unrevoked = (): RelyingParty => ({ ...rp(), revoked: [] });

  it.each([
    ["the TBSCertificate's signature names another algorithm", () => {
      const tbs = decode(decode(good).children[0].raw).children;
      tbs[2] = decode(seq(oid(ID_ML_DSA_44)));
      const top = decode(good).children;
      return seq(seq(...tbs.map((n) => n.raw)), top[1].raw, top[2].raw);
    }, STEPS.algorithm, rp],
    // RFC 5280 section 4.1.1, as BoringSSL's cert_33_8.pem has it (checklist row 4.4h.68).
    ["the certificate's signatureAlgorithm names another algorithm than its TBSCertificate's signature", () => {
      const top = decode(good).children;
      return seq(top[0].raw, seq(oid(ID_ML_DSA_44)), top[2].raw);
    }, STEPS.algorithm, rp],
    ["a byte after the MTCProof", () => withProof(good, (p) => concat(encodeMtcProof(p), Uint8Array.of(0))), STEPS.proof, rp],
    ["cosignatures out of order", () => withProof(good, (p) => encodeMtcProof({ ...p, signatures: [...p.signatures].reverse() }, { keepOrder: true })), STEPS.proof, rp],
    ["a serial past the CA's maxSerial", () => withFields(good, (f) => f, 2n ** 64n), STEPS.serial, rp],
    ["a serial below minSerial, revoked by the CA certificate", () => withFields(good, (f) => f, 10n), STEPS.revoked, rp],
    ["log number 0, where no range revokes it", () => withFields(good, (f) => f, 10n), STEPS.logNumber, unrevoked],
    ["another CA as issuer", () => withFields(good, (f) => ({ ...f, issuer: taiName(taiFromDotted("32473.2")) })), STEPS.logId, rp],
    ["an inclusion proof one hash short", () => withProof(good, (p) => encodeMtcProof({ ...p, inclusionProof: p.inclusionProof.subarray(32) })), STEPS.inclusion, rp],
    ["the subject's key replaced", () => withFields(good, (f) => ({ ...f, spki: seq(seq(oid(ID_ML_DSA_44)), bitString(ml_dsa44.keygen(seed(99)).publicKey)) })), STEPS.cosigned, rp],
    ["the validity changed", () => withFields(good, (f) => ({ ...f, validity: seq(time(new Date("2026-12-01T00:00:00Z")), time(new Date("2027-12-01T00:00:00Z"))) })), STEPS.cosigned, rp],
    ["a log entry extension added to the proof", () => withProof(good, (p) => encodeMtcProof({ ...p, extensions: [{ type: 1, data: Uint8Array.of(1) }] })), STEPS.cosigned, rp],
    ["a cosignature by the right key over another subtree", () => withProof(good, (p) => encodeMtcProof({ ...p, signatures: issuer.cosign([0n, 8n]) })), STEPS.cosigned, rp],
  ] as const)("%s", (_, make, step, party) => {
    const v = verifyMtcCertificate(make(), party());
    expect(failedAt(v)).toBe(step);
    expect(v.steps.slice(0, -1).every((s) => s.ok)).toBe(true);
  });
});

describe("landmark-relative certificates and trusted subtrees, sections 6.4.4 and 7.4", () => {
  const { issuer, landmarks } = scenario();
  const now = 1_764_547_400n;
  const reference = issuer.checkpoint(now, [ca, witnesses[0]]);
  const subtrees = issuer.landmarkSubtreesFor(landmarks, now, reference.treeSize);

  it("are built from landmark 1's subtree with no cosignature, and fail where no subtree is trusted (section 8.2 asks for a signal first)", () => {
    const rel = issuer.landmarkRelative(10n, landmarks)!;
    expect(rel.landmark).toBe(1);
    expect(rel.subtree).toEqual([8n, 13n]);
    expect(decodeMtcProof(decode(rel.certificate).children[2].value.subarray(1)).signatures).toEqual([]);
    expect(failedAt(verifyMtcCertificate(rel.certificate, rp()))).toBe(STEPS.cosigned);
  });

  it("verify by step 11 once the landmark subtrees are trusted, each consistent with a cosigned checkpoint", () => {
    const party = rp();
    const { accepted, reason } = acceptTrustedSubtrees(party, reference, subtrees);
    expect(reason).toBeUndefined();
    expect(accepted.map((t) => [t.start, t.end])).toEqual([[0n, 8n], [8n, 13n]]);
    party.trustedSubtrees = accepted;
    for (const index of [0n, 7n, 8n, 12n]) {
      const v = verifyMtcCertificate(issuer.landmarkRelative(index, landmarks)!.certificate, party);
      expect([v.ok, v.by]).toEqual([true, "trusted subtree"]);
    }
  });

  it("refuses the subtrees when the checkpoint's cosigners do not satisfy the policy, or a consistency proof fails", () => {
    expect(acceptTrustedSubtrees(rp(), issuer.checkpoint(now, witnesses), subtrees).accepted).toEqual([]);
    const broken = subtrees.map((t, k) => (k === 1 ? { ...t, hash: issuer.hash(0n, 8n) } : t));
    const partial = acceptTrustedSubtrees(rp(), reference, broken);
    expect(partial.accepted).toHaveLength(1);
    expect(partial.reason).toMatch(/step 9/);
  });

  it("a trusted subtree with another hash fails step 11 and does not fall back to cosignatures", () => {
    const party = rp();
    party.trustedSubtrees = [{ logNumber: 1, start: 8n, end: 13n, hash: issuer.hash(0n, 8n) }];
    // Even a standalone certificate with good cosignatures for [8, 13) fails, as the step says.
    const standalone = issuer.certificate(10n, [8n, 13n], issuer.cosign([8n, 13n]));
    expect(failedAt(verifyMtcCertificate(standalone, party))).toBe(STEPS.trusted);
  });
});
