/**
 * /pki's CMS checks beyond one composite signer (cmsSigned.ts), each with a control that fails: a detached signature
 * checked with the content given beside it (RFC 5652 section 5.2); several SignerInfos, each checked and reported on its
 * own; ML-DSA alone (RFC 9882), SLH-DSA (RFC 9814) and ECDSA (RFC 5753) held to their rules for the digest and the
 * signed attributes; an "unsupported" state apart from "fails"; RFC 5752's multiple-signatures attribute, which a
 * stripped or altered companion fails; and RFC 3161 time-stamp tokens over each signature, their imprint, their
 * signature and their TSA's extKeyUsage. Every fixture is made here, with the page's own code. Checklist row 4.4f.24.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { mlDsaParty, name, type Party } from "./build";
import { issueSigner, issueTsa, type IssuedSigner } from "./cmsLab";
import { DIGEST_BY_NAME } from "./cmsDigests";
import {
  compositeCmsSigner, ecdsaCmsSigner, makeSignedData, signerOf, timeStampToken, verifySignedData, withSignatureChanged,
  withSignerRemoved, type CmsSigner, type SignedDataVerdict, type SignerInfoOptions,
} from "./cmsSigned";
import { COMPOSITE_BY_NAME, readCompositePrivateKey } from "./composite";
import { context, decode, fromBase64, integer, octetString, oid, seq, tlv } from "./der";
import { setOf } from "./cms";
import { CMS_OID, OID, TRAD_OID } from "./oids";
import { encodeTstInfo, readGeneralizedTime, readTstInfo } from "./tsp";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";
import { readCertificate } from "./x509";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";

const CONTENT = new TextEncoder().encode("A contract the CMS lab signs several ways\n");
const OTHER = new TextEncoder().encode("A contract the CMS lab did not sign\n");
const AT = new Date(Date.UTC(2026, 11, 11, 3, 0, 0));
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

let ca: Party;
const s: Record<string, IssuedSigner> = {};
let composite: CmsSigner;

beforeAll(async () => {
  ca = mlDsaParty("ML-DSA-87", "Lab CMS CA (simulated)", random);
  for (const kind of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192f", "ECDSA P-256", "ECDSA P-384", "Ed25519"] as const) {
    s[kind] = await issueSigner(kind, ca, { at: AT, random });
  }
  s.tsa = await issueTsa("ML-DSA-65", ca, { at: AT, random });
  s["tsa-ecdsa"] = await issueTsa("ECDSA P-256", ca, { at: AT, random });
  s["tsa-slh"] = await issueTsa("SLH-DSA-SHA2-128f", ca, { at: AT, random });
  s["tsa-not-critical"] = await issueTsa("ML-DSA-65", ca, { at: AT, random, ekuCritical: false });
  s["tsa-two-purposes"] = await issueTsa("ML-DSA-65", ca, { at: AT, random, purposes: ["1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9"] });
  const t = APPENDIX_E.tests.find((x) => x.tcId === "id-MLDSA65-ECDSA-P256-SHA512")!;
  composite = compositeCmsSigner(signerOf(await readCompositePrivateKey(COMPOSITE_BY_NAME[t.tcId], fromBase64(t.sk))), readCertificate(fromBase64(t.x5c)));
}, 60_000);

const certs = (...names: string[]) => [...names.map((n) => s[n].signer.cert), composite.cert];
const verify = (der: Uint8Array, content?: Uint8Array, ...names: string[]) =>
  verifySignedData(der, { certificates: certs(...(names.length ? names : Object.keys(s))), content });
const failing = (r: SignedDataVerdict) => [...r.checks, ...r.signers.flatMap((x) => x.checks)].filter((c) => !c.ok).map((c) => c.name);
const signerBy = (r: SignedDataVerdict, alg: string) => r.signers.find((x) => x.signatureAlgorithm === alg)!;
const signed = (signers: (CmsSigner | { signer: CmsSigner; options?: SignerInfoOptions })[], more: Partial<Parameters<typeof makeSignedData>[0]> = {}) =>
  makeSignedData({ content: CONTENT, signers: signers.map((x) => ("signer" in x ? x : { signer: x, options: { signedAttributes: { signingTime: AT } } })), ...more });

describe("a detached signature (RFC 5652 section 5.2)", () => {
  it("verifies with the content given beside it, cannot be checked without it, and fails with another content", async () => {
    const der = await signed([s["ML-DSA-65"].signer], { detached: true });
    const given = verify(der, CONTENT);
    expect(given.status).toBe("verified");
    expect(given.contentSource).toBe("given");
    const none = verify(der);
    expect(none.status).toBe("unsupported");
    expect(none.signers[0].unsupported).toMatch(/carries no eContent and no content was given beside it \(a detached signature/);
    const other = verify(der, OTHER);
    expect(other.status).toBe("fails");
    expect(failing(other)).toEqual(["the message-digest attribute is the content's digest"]);
    expect(other.signers[0].checks.find((c) => !c.ok)!.detail).toMatch(/content given beside it/);
  });

  it("a composite, detached the same way", async () => {
    const der = await signed([composite], { detached: true });
    expect(verify(der, CONTENT).status).toBe("verified");
    expect(failing(verify(der, OTHER))).toEqual(["the message-digest attribute is the content's digest"]);
  });

  it("fails when the content given is not the eContent it carries", async () => {
    const der = await signed([s["ML-DSA-65"].signer]);
    const r = verify(der, OTHER);
    expect(r.checks.find((c) => c.name === "the content given is the one it carries")).toMatchObject({ ok: false });
    expect(r.status).toBe("fails");
  });
});

describe("several SignerInfos, each checked on its own", () => {
  it("a composite, ECDSA, ML-DSA and SLH-DSA over one content all verify, and the verdict lists each", async () => {
    const der = await signed([composite, s["ECDSA P-256"].signer, s["ML-DSA-65"].signer, s["SLH-DSA-SHA2-128f"].signer], { detached: true });
    const r = verify(der, CONTENT);
    expect(failing(r)).toEqual([]);
    expect(r.status).toBe("verified");
    expect(r.signers.map((x) => x.status)).toEqual(["verified", "verified", "verified", "verified"]);
    expect(r.signers.map((x) => x.signatureAlgorithm).sort()).toEqual(
      ["MLDSA65-ECDSA-P256-SHA512", "ML-DSA-65", "SLH-DSA-SHA2-128f", "ecdsa-with-SHA256"].sort());
    expect(r.summary.split("\n")).toHaveLength(4);
    expect(r.checks.map((c) => c.name)).not.toContain("one signer");
  });

  it("one changed signature fails that SignerInfo alone; the others still verify", async () => {
    const der = await signed([s["ECDSA P-256"].signer, s["ML-DSA-65"].signer, s["SLH-DSA-SHA2-128f"].signer]);
    const at = verify(der).signers.findIndex((x) => x.signatureAlgorithm === "ML-DSA-65");
    const r = verify(withSignatureChanged(der, at));
    expect(r.status).toBe("fails");
    expect(r.signers.filter((x) => x.status === "fails").map((x) => x.signatureAlgorithm)).toEqual(["ML-DSA-65"]);
    expect(r.signers.filter((x) => x.status === "verified")).toHaveLength(2);
    expect(failing(r)).toEqual(["the ML-DSA signature verifies"]);
    expect(r.summary).toMatch(/ML-DSA-65[^\n]*: fails/);
  });

  it("a SignerInfo that does not parse fails alone", async () => {
    const der = await signed([s["ECDSA P-256"].signer, s["ML-DSA-65"].signer]);
    const sd = decode(der).children[1].children[0];
    const infos = sd.children[sd.children.length - 1].children.map((n) => n.raw);
    const bad = seq(oid(CMS_OID.signedData), context(0, seq(...sd.children.slice(0, -1).map((n) => n.raw), setOf([infos[0], seq(integer(1))]))));
    const r = verify(bad);
    expect(r.signers.map((x) => x.status).sort()).toEqual(["fails", "verified"]);
    expect(failing(r)).toEqual(["the SignerInfo parses"]);
  });
});

describe("ML-DSA alone in the CMS (RFC 9882)", () => {
  it("each set signs and verifies, with signed attributes and without", async () => {
    for (const set of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]) {
      for (const signedAttributes of [{ signingTime: AT }, false] as const) {
        const r = verify(await signed([{ signer: s[set].signer, options: { signedAttributes } }]));
        expect(failing(r), `${set} ${!!signedAttributes}`).toEqual([]);
        expect(r.signers[0].status).toBe("verified");
        if (!signedAttributes) expect(r.signers[0].notes.join(" ")).toMatch(/ignore digestAlgorithm/);
        else expect(r.signers[0].notes).toEqual([]);
      }
    }
  });

  it("a digest outside RFC 9882 Table 1 for the set verifies with a note (a verifier MAY refuse it)", async () => {
    const r = verify(await signed([{ signer: s["ML-DSA-87"].signer, options: { digest: DIGEST_BY_NAME["SHA-256"], signedAttributes: {} } }]));
    expect(r.status).toBe("verified");
    expect(r.signers[0].notes.join(" ")).toMatch(/not among RFC 9882 Table 1's digests for ML-DSA-87/);
    expect(verify(await signed([{ signer: s["ML-DSA-87"].signer, options: { digest: DIGEST_BY_NAME.SHAKE256, signedAttributes: {} } }])).status).toBe("verified");
  });

  it("NULL parameters fail on the signature algorithm, and are a note on a SHA-2 digest (RFC 5754 section 2)", async () => {
    const r = verify(await signed([{ signer: s["ML-DSA-65"].signer, options: { nullParameters: true, signedAttributes: {} } }]));
    expect(failing(r)).toEqual(["the signature algorithm is ML-DSA, parameters absent"]);
    expect(r.signers[0].notes.join(" ")).toMatch(/NULL parameters/);
  });

  it("a certificate of another set fails, and so does a changed signature", async () => {
    const wrong = { ...s["ML-DSA-65"].signer, cert: s["ML-DSA-44"].signer.cert };
    expect(failing(verify(await signed([wrong])))).toEqual(["the certificate's key is the same ML-DSA set", "the ML-DSA signature verifies"]);
    expect(failing(verify(withSignatureChanged(await signed([s["ML-DSA-65"].signer]))))).toEqual(["the ML-DSA signature verifies"]);
  });
});

describe("SLH-DSA in the CMS (RFC 9814)", () => {
  it("SLH-DSA-SHA2-128f verifies with SHA-256 or SHA-512, and without signed attributes with a note", async () => {
    for (const digest of [DIGEST_BY_NAME["SHA-256"], DIGEST_BY_NAME["SHA-512"]]) {
      const r = verify(await signed([{ signer: s["SLH-DSA-SHA2-128f"].signer, options: { digest, signedAttributes: {} } }]));
      expect(failing(r), digest.name).toEqual([]);
      expect(r.signers[0].checks.find((c) => c.name === "SignerInfo.digestAlgorithm is at least twice the tree's hash")!.detail).toMatch(/at least 256/);
    }
    const bare = verify(await signed([{ signer: s["SLH-DSA-SHA2-128f"].signer, options: { signedAttributes: false } }]));
    expect(bare.status).toBe("verified");
    expect(bare.signers[0].notes.join(" ")).toMatch(/SHOULD include them/);
  });

  it("SLH-DSA-SHA2-128s, the set of the small signatures, verifies", async () => {
    const one = await issueSigner("SLH-DSA-SHA2-128s", ca, { at: AT, random });
    const r = verifySignedData(await signed([one.signer]), { certificates: [one.signer.cert] });
    expect(failing(r)).toEqual([]);
    expect(r.signers[0].signatureAlgorithm).toBe("SLH-DSA-SHA2-128s");
  }, 60_000);

  it("SHA-256 is too short for SLH-DSA-SHA2-192f, and a digest left out of digestAlgorithms fails (both MUST)", async () => {
    const short = verify(await signed([{ signer: s["SLH-DSA-SHA2-192f"].signer, options: { digest: DIGEST_BY_NAME["SHA-256"], signedAttributes: {} } }]));
    expect(failing(short)).toEqual(["SignerInfo.digestAlgorithm is at least twice the tree's hash"]);
    const unlisted = verify(await signed([s["SLH-DSA-SHA2-128f"].signer], { omitFromDigestAlgorithms: true }));
    expect(failing(unlisted)).toEqual(["SignedData.digestAlgorithms lists its digest"]);
  });

  it("a key of another set fails, and so does a changed signature", async () => {
    const wrong = { ...s["SLH-DSA-SHA2-128f"].signer, cert: s["SLH-DSA-SHA2-192f"].signer.cert };
    expect(failing(verify(await signed([wrong])))).toEqual(["the certificate's key is the same SLH-DSA set", "the SLH-DSA signature verifies"]);
    expect(failing(verify(withSignatureChanged(await signed([s["SLH-DSA-SHA2-128f"].signer]))))).toEqual(["the SLH-DSA signature verifies"]);
  });
});

describe("ECDSA in the CMS (RFC 5753), the curve from the signer's certificate", () => {
  it("P-256 and P-384, each with SHA-256, SHA-384 and SHA-512, verify", async () => {
    for (const curve of ["ECDSA P-256", "ECDSA P-384"]) {
      for (const d of ["SHA-256", "SHA-384", "SHA-512"] as const) {
        const r = verify(await signed([{ signer: s[curve].signer, options: { digest: DIGEST_BY_NAME[d], signedAttributes: {} } }]));
        expect(failing(r), `${curve} ${d}`).toEqual([]);
        expect(r.signers[0].signatureAlgorithm).toBe(`ecdsa-with-${d.replace("-", "")}`);
        expect(r.signers[0].checks.find((c) => c.name === "the ECDSA signature verifies")!.detail).toContain(curve.replace("ECDSA ", ""));
      }
    }
  });

  it("a digestAlgorithm other than the hash the signature algorithm names fails (RFC 5753 section 2.1.1)", async () => {
    const base = s["ECDSA P-256"].signer;
    const mixed: CmsSigner = { ...base, signatureOid: () => TRAD_OID.ecdsaWithSHA256,
      sign: async (m) => p256.sign(sha256(m), new Uint8Array(32).fill(7), { prehash: false, format: "der" }) };
    const r = verify(await signed([{ signer: mixed, options: { digest: DIGEST_BY_NAME["SHA-512"], signedAttributes: {} } }]));
    expect(failing(r)).toContain("SignerInfo.digestAlgorithm is the hash the signature algorithm names");
  });

  it("a certificate whose key is not ECDSA fails, and so does a changed signature", async () => {
    const wrong = { ...s["ECDSA P-256"].signer, cert: s["ML-DSA-65"].signer.cert };
    expect(failing(verify(await signed([wrong])))).toEqual(["the certificate's key is an ECDSA key on a curve this page knows", "the ECDSA signature verifies"]);
    expect(failing(verify(withSignatureChanged(await signed([s["ECDSA P-384"].signer]))))).toEqual(["the ECDSA signature verifies"]);
  });
});

describe("the unsupported state, apart from fails", () => {
  it("an Ed25519 SignerInfo is unsupported; beside a verified one the verdict is unsupported, not fails", async () => {
    const der = await signed([s["ML-DSA-65"].signer, s.Ed25519.signer]);
    const r = verify(der);
    expect(signerBy(r, "Ed25519").status).toBe("unsupported");
    expect(signerBy(r, "Ed25519").unsupported).toMatch(/Ed25519 is not a signature algorithm this page checks in the CMS/);
    expect(signerBy(r, "ML-DSA-65").status).toBe("verified");
    expect(r.status).toBe("unsupported");
    expect(r.ok).toBe(false);
    expect(failing(r)).toEqual([]);
    const at = r.signers.findIndex((x) => x.signatureAlgorithm === "ML-DSA-65");
    expect(verify(withSignatureChanged(der, at)).status).toBe("fails");
  });

  it("a SignerInfo whose certificate is neither given nor carried is unsupported", async () => {
    const r = verifySignedData(await signed([s["ML-DSA-65"].signer]), { certificates: [] });
    expect(r.status).toBe("unsupported");
    expect(r.signers[0].unsupported).toMatch(/no certificate given or carried matches its issuerAndSerialNumber/);
    const carried = verifySignedData(await signed([s["ML-DSA-65"].signer], { includeCertificates: true }), { certificates: [] });
    expect(carried.status).toBe("verified");
    expect(carried.signers[0].certificateSource).toBe("carried");
  });
});

describe("RFC 5752's multiple-signatures attribute", () => {
  const three = () => [s["ECDSA P-256"].signer, s["ML-DSA-65"].signer, s["SLH-DSA-SHA2-128f"].signer];

  it("binds one signer's three SignerInfos: each accounts for the other two", async () => {
    const r = verify(await signed(three(), { multipleSignatures: true }));
    expect(failing(r)).toEqual([]);
    for (const x of r.signers) expect(x.multipleSignatures).toEqual({ values: 2, others: 2, matches: 2, present: true });
  });

  it("with each SignerInfo's own digest as algID (SHA-256, SHA-512, SHA-256)", async () => {
    const r = verify(await signed([
      { signer: s["ECDSA P-256"].signer, options: { digest: DIGEST_BY_NAME["SHA-256"], signedAttributes: {} } },
      { signer: s["ML-DSA-65"].signer, options: { digest: DIGEST_BY_NAME["SHA-512"], signedAttributes: {} } },
      { signer: s["SLH-DSA-SHA2-128f"].signer, options: { digest: DIGEST_BY_NAME["SHA-256"], signedAttributes: {} } },
    ], { multipleSignatures: true }));
    expect(failing(r)).toEqual([]);
  });

  it("a SignerInfo stripped after signing leaves both others short: neither is to be considered present", async () => {
    const der = await signed(three(), { multipleSignatures: true });
    const at = verify(der).signers.findIndex((x) => x.signatureAlgorithm === "SLH-DSA-SHA2-128f");
    const r = verify(withSignerRemoved(der, at));
    expect(r.signers).toHaveLength(2);
    expect(r.status).toBe("fails");
    for (const x of r.signers) {
      expect(x.multipleSignatures).toEqual({ values: 2, others: 1, matches: 1, present: false });
      expect(x.checks.find((c) => !c.ok)!.detail).toMatch(/names a SignerInfo that is not here/);
    }
    // without the attribute nothing tells: the two that remain verify
    const plain = await signed(three());
    expect(verify(withSignerRemoved(plain, 0)).status).toBe("verified");
  });

  it("one hash altered before signing fails that SignerInfo alone", async () => {
    const r = verify(await signed(three(), { multipleSignatures: true, alterMultipleSignatures: 0 }));
    const ecdsa = signerBy(r, "ecdsa-with-SHA256");
    expect(ecdsa.status).toBe("fails");
    expect(ecdsa.multipleSignatures).toEqual({ values: 2, others: 2, matches: 1, present: false });
    expect(r.signers.filter((x) => x.status === "verified")).toHaveLength(2);
  });

  it("one signer is the certificates' subject, or an rfc822Name they share; two signers each point outside themselves", async () => {
    const mail = seq(oid(OID.subjectAltName), octetString(seq(tlv(0x81, new TextEncoder().encode("signer@example.org")))));
    const a = await issueSigner("ML-DSA-65", ca, { at: AT, random, subject: name("Signer A"), extensions: [mail] });
    const b = await issueSigner("ECDSA P-256", ca, { at: AT, random, subject: name("Signer B"), extensions: [mail] });
    const c = await issueSigner("ECDSA P-256", ca, { at: AT, random, subject: name("Signer C") });
    const shared = verifySignedData(await signed([a.signer, b.signer], { multipleSignatures: true }), { certificates: [a.signer.cert, b.signer.cert] });
    expect(failing(shared)).toEqual([]);
    const apart = verifySignedData(await signed([a.signer, c.signer], { multipleSignatures: true }), { certificates: [a.signer.cert, c.signer.cert] });
    expect(apart.signers.map((x) => x.multipleSignatures)).toEqual([
      { values: 1, others: 0, matches: 0, present: false }, { values: 1, others: 0, matches: 0, present: false }]);
  });
});

describe("RFC 3161 time-stamp tokens in id-aa-timeStampToken", () => {
  const stamped = (tsa: string, o: Parameters<typeof timeStampToken>[2] = {}, change?: (t: Uint8Array) => Uint8Array) =>
    async (sig: Uint8Array) => {
      const t = await timeStampToken(s[tsa].signer, sig, { genTime: AT, ...o });
      return change ? change(t) : t;
    };
  const withStamp = (signer: CmsSigner, timeStamp: SignerInfoOptions["timeStamp"]) => ({ signer, options: { signedAttributes: {}, timeStamp } });

  it("a token over each signature, by ML-DSA, ECDSA and SLH-DSA TSAs, verifies: imprint, signature, extKeyUsage", async () => {
    const der = await signed([
      withStamp(s["ECDSA P-256"].signer, stamped("tsa")), withStamp(s["ML-DSA-65"].signer, stamped("tsa-ecdsa")),
      withStamp(s["SLH-DSA-SHA2-128f"].signer, stamped("tsa-slh", { imprintDigest: DIGEST_BY_NAME["SHA-256"] })),
    ]);
    const r = verify(der);
    expect(failing(r)).toEqual([]);
    for (const x of r.signers) {
      expect(x.timeStamps).toHaveLength(1);
      expect(x.timeStamps[0].status).toBe("verified");
      expect(x.timeStamps[0].genTime).toEqual(AT);
      expect(x.checks.find((c) => c.name === "time-stamp token 1 verifies")!.detail).toMatch(/Lab TSA \(simulated\) at 20261211030000Z/);
    }
  });

  it("a token over another value fails its imprint check, and with it the SignerInfo", async () => {
    const r = verify(await signed([withStamp(s["ML-DSA-65"].signer, stamped("tsa", { imprintOf: OTHER }))]));
    expect(r.signers[0].status).toBe("fails");
    expect(failing(r)).toEqual(["time-stamp token 1 verifies"]);
    expect(r.signers[0].timeStamps[0].checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["the messageImprint is the hash of this SignerInfo's signature value"]);
  });

  it("a TSA whose extKeyUsage is not critical, or not time-stamping alone, fails (RFC 3161 section 2.3)", async () => {
    for (const tsa of ["tsa-not-critical", "tsa-two-purposes"]) {
      const r = verify(await signed([withStamp(s["ML-DSA-65"].signer, stamped(tsa))]));
      expect(r.signers[0].timeStamps[0].checks.filter((c) => !c.ok).map((c) => c.name), tsa).toEqual(["the TSA's certificate is for time-stamping alone"]);
    }
  });

  it("a token whose signature was changed, or that does not name its TSA's certificate, fails", async () => {
    const changed = verify(await signed([withStamp(s["ML-DSA-65"].signer, stamped("tsa", {}, (t) => withSignatureChanged(t)))]));
    expect(changed.signers[0].timeStamps[0].checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["the TSA's signature verifies"]);
    const unnamed = verify(await signed([withStamp(s["ML-DSA-65"].signer, stamped("tsa", { omitSigningCertificate: true }))]));
    expect(unnamed.signers[0].timeStamps[0].checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["the token names the TSA's certificate"]);
  });

  it("a token whose TSA's certificate is neither given nor carried is unsupported; carried, it verifies", async () => {
    const none = verifySignedData(await signed([withStamp(s["ML-DSA-65"].signer, stamped("tsa"))]), { certificates: [s["ML-DSA-65"].signer.cert] });
    expect(none.signers[0].status).toBe("unsupported");
    expect(none.signers[0].unsupported).toMatch(/time-stamp token 1 cannot be checked here: the TSA's signature cannot be checked here/);
    const carried = verifySignedData(await signed([withStamp(s["ML-DSA-65"].signer, stamped("tsa", { includeCertificate: true }))]), { certificates: [s["ML-DSA-65"].signer.cert] });
    expect(carried.signers[0].status).toBe("verified");
  });
});

describe("the TSTInfo and its GeneralizedTime", () => {
  it("reads a fraction of a second, refuses trailing zeros, and reads back what it writes", () => {
    const gt = (t: string) => decode(tlv(0x18, new TextEncoder().encode(t)));
    expect(readGeneralizedTime(gt("20261202000000.5Z")).date.toISOString()).toBe("2026-12-02T00:00:00.500Z");
    expect(() => readGeneralizedTime(gt("20261202000000.50Z"))).toThrow(/RFC 3161 section 2.4.2/);
    expect(() => readGeneralizedTime(gt("20261202000000"))).toThrow();
    const t = readTstInfo(encodeTstInfo({ policy: "2.999.3161", imprintAlgorithm: TRAD_OID.sha512, imprint: new Uint8Array(64).fill(9), serial: 42n, genTime: AT }));
    expect(t).toMatchObject({ version: 1, policy: "2.999.3161", imprintAlgorithm: TRAD_OID.sha512, serial: 42n, genTime: AT, genTimeText: "20261211030000Z" });
  });
});
