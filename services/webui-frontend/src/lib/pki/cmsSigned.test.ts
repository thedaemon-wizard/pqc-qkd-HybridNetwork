/**
 * RFC 10082's SignedData with a Composite ML-DSA signer (cmsSigned.ts): Appendix B verifies with RFC 10073
 * Appendix E's certificate, every one of the 18 composites signs and verifies with Appendix E's own keys, and
 * each way of making a SignedData differently from RFC 10082 is caught by the check it breaks. The checks of the
 * composite SignerInfo are its own; the SignedData's (the ContentInfo, the content) are the verdict's.
 * Checklist row 4.4f.21.
 */
import { describe, expect, it } from "vitest";

import {
  cmsDigestOf, compositeSignedData, signerOf, verifySignedData, withContentChanged, withSignatureHalfChanged, type SignedDataVerdict,
} from "./cmsSigned";
import { COMPOSITES, COMPOSITE_BY_NAME, readCompositePrivateKey } from "./composite";
import { context, decode, fromBase64, integer, oid, seq, set, type DerNode } from "./der";
import { CMS_OID, TRAD_OID } from "./oids";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";
import { CONTENT, SIGNED_DATA, SIGNER_TCID } from "./vectors/rfc10082AppendixB";
import { makeChain } from "./build";
import { readCertificate, type Certificate } from "./x509";

const CASE = Object.fromEntries(APPENDIX_E.tests.map((t) => [t.tcId, t]));
const certOf = (tcId: string) => readCertificate(fromBase64(CASE[tcId].x5c));
const privOf = async (tcId: string, ctx?: Uint8Array) =>
  signerOf(await readCompositePrivateKey(COMPOSITE_BY_NAME[tcId], fromBase64(CASE[tcId].sk)), ctx);
const TEXT = new TextEncoder().encode("A message signed by the CA Lab with a Composite ML-DSA key");
const AT = new Date(Date.UTC(2026, 11, 6, 5, 0, 0));
/** The SignedData checked with `cert` at hand: what /pki's section does with the end entity's certificate. */
const verifyCompositeSignedData = (der: Uint8Array, cert: Certificate) => verifySignedData(der, { certificates: [cert] });
const failing = (r: SignedDataVerdict) => [...r.checks, ...r.signers.flatMap((s) => s.checks)].filter((c) => !c.ok).map((c) => c.name);
const one = (r: SignedDataVerdict) => r.signers[0];

/** Table 1 of RFC 10082 section 3.4, as printed. */
const TABLE_1: Record<string, string> = {
  "id-MLDSA44-RSA2048-PSS-SHA256": "id-sha256", "id-MLDSA44-RSA2048-PKCS15-SHA256": "id-sha256",
  "id-MLDSA44-Ed25519-SHA512": "id-sha512", "id-MLDSA44-ECDSA-P256-SHA256": "id-sha256",
  "id-MLDSA65-RSA3072-PSS-SHA512": "id-sha512", "id-MLDSA65-RSA3072-PKCS15-SHA512": "id-sha512",
  "id-MLDSA65-RSA4096-PSS-SHA512": "id-sha512", "id-MLDSA65-RSA4096-PKCS15-SHA512": "id-sha512",
  "id-MLDSA65-ECDSA-P256-SHA512": "id-sha512", "id-MLDSA65-ECDSA-P384-SHA512": "id-sha512",
  "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512": "id-sha512", "id-MLDSA65-Ed25519-SHA512": "id-sha512",
  "id-MLDSA87-ECDSA-P384-SHA512": "id-sha512", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512": "id-sha512",
  "id-MLDSA87-Ed448-SHAKE256": "id-shake256", "id-MLDSA87-RSA3072-PSS-SHA512": "id-sha512",
  "id-MLDSA87-RSA4096-PSS-SHA512": "id-sha512", "id-MLDSA87-ECDSA-P521-SHA512": "id-sha512",
};
const TABLE_OID: Record<string, string> = { "id-sha256": TRAD_OID.sha256, "id-sha512": TRAD_OID.sha512, "id-shake256": TRAD_OID.shake256 };

/** The SignerInfo's signature OCTET STRING of a ContentInfo, as a node over the same bytes. */
function signatureNode(der: Uint8Array): DerNode {
  const sd = decode(der).children[1].children[0].children;
  const si = sd[sd.length - 1].children[0].children;
  return si[si.length - 1];
}
const offsetOf = (der: Uint8Array, part: Uint8Array) => part.byteOffset - der.byteOffset;
const flipped = (der: Uint8Array, at: number) => { const c = der.slice(); c[at] ^= 0x01; return c; };

describe("RFC 10082 Table 1", () => {
  it("each composite's CMS digest is the one the table names", () => {
    expect(COMPOSITES.map((a) => a.name).sort()).toEqual(Object.keys(TABLE_1).sort());
    for (const a of COMPOSITES) expect(cmsDigestOf(a).oid, a.name).toBe(TABLE_OID[TABLE_1[a.name]]);
  });
});

describe("RFC 10082 Appendix B", () => {
  it("verifies with the certificate of RFC 10073 Appendix E's tcId, check by check", () => {
    const r = verifyCompositeSignedData(fromBase64(SIGNED_DATA), certOf(SIGNER_TCID));
    expect(failing(r)).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.status).toBe("verified");
    expect(one(r).alg?.name).toBe(SIGNER_TCID);
    expect(one(r).verdict).toMatchObject({ mldsa: true, traditional: true });
    expect(new TextDecoder().decode(r.content)).toBe(CONTENT);
    expect(one(r).signingTime?.toISOString()).toBe("2026-01-21T20:39:20.000Z");
    // the RFC's own example has no CMSAlgorithmProtection, which its section 5 says SHOULD be there: a note, not a failure
    expect(one(r).notes).toEqual([expect.stringMatching(/no CMSAlgorithmProtection attribute: RFC 10082 section 5 says it SHOULD/)]);
    expect(r.notes).toEqual([]);
  });

  it("fails on one changed byte of its content, its ML-DSA half or its ECDSA half", () => {
    const der = fromBase64(SIGNED_DATA);
    const cert = certOf(SIGNER_TCID);
    const content = decode(der).children[1].children[0].children[2].children[1].children[0].value;
    expect(failing(verifyCompositeSignedData(flipped(der, offsetOf(der, content)), cert)))
      .toEqual(["the message-digest attribute is the content's digest"]);
    const sig = signatureNode(der).value;
    const mldsaHalf = verifyCompositeSignedData(flipped(der, offsetOf(der, sig) + 10), cert);
    expect(one(mldsaHalf).verdict).toMatchObject({ mldsa: false, traditional: true });
    const ecdsaHalf = verifyCompositeSignedData(flipped(der, offsetOf(der, sig) + sig.length - 5), cert);
    expect(one(ecdsaHalf).verdict).toMatchObject({ mldsa: true, traditional: false });
  });

  it("cannot be checked with another tcId's certificate: the example carries none, and that one is not its signer's", () => {
    const r = verifyCompositeSignedData(fromBase64(SIGNED_DATA), certOf("id-MLDSA65-ECDSA-P384-SHA512"));
    expect(r.status).toBe("unsupported");
    expect(one(r).status).toBe("unsupported");
    expect(one(r).unsupported).toMatch(/no certificate given or carried matches its issuerAndSerialNumber/);
    expect(r.ok).toBe(false);
  });
});

describe("every composite signs and verifies with RFC 10073 Appendix E's keys", () => {
  for (const alg of COMPOSITES) {
    it(alg.name, async () => {
      const priv = await privOf(alg.name);
      const cert = certOf(alg.name);
      for (const signedAttributes of [{ signingTime: AT }, false] as const) {
        const der = await compositeSignedData(priv, cert, TEXT, { signedAttributes, includeCertificate: true });
        const r = verifyCompositeSignedData(der, cert);
        expect(failing(r), String(!!signedAttributes)).toEqual([]);
        expect(r.status).toBe("verified");
        expect(r.content).toEqual(TEXT);
        if (signedAttributes) {
          expect(one(r).signingTime).toEqual(AT);
          expect(one(r).checks.map((c) => c.name)).toContain("the CMSAlgorithmProtection attribute names the SignerInfo's algorithms");
          expect(one(r).notes).toEqual([]);
        } else expect(one(r).notes.join(" ")).toMatch(/no signed attributes/);
        // the page's break buttons: each half fails on its own, and a changed content fails its own check
        expect(one(verifyCompositeSignedData(withSignatureHalfChanged(der, alg, "mldsa"), cert)).verdict).toMatchObject({ mldsa: false, traditional: true });
        expect(one(verifyCompositeSignedData(withSignatureHalfChanged(der, alg, "traditional"), cert)).verdict).toMatchObject({ mldsa: true, traditional: false });
        expect(failing(verifyCompositeSignedData(withContentChanged(der), cert))).toEqual(signedAttributes
          ? ["the message-digest attribute is the content's digest"] : ["the composite signature verifies, both halves"]);
      }
    }, 30_000);
  }
});

describe("made differently from RFC 10082, caught by the check it breaks", () => {
  const NAME = "id-MLDSA65-ECDSA-P256-SHA512";

  it("SHA-256 in SignerInfo.digestAlgorithm for a SHA-512 composite", async () => {
    const der = await compositeSignedData(await privOf(NAME), certOf(NAME), TEXT,
      { digestAlgorithm: cmsDigestOf(COMPOSITE_BY_NAME["id-MLDSA44-ECDSA-P256-SHA256"]) });
    expect(failing(verifyCompositeSignedData(der, certOf(NAME))))
      .toEqual(["SignerInfo.digestAlgorithm is the composite's pre-hash, parameters absent"]);
  });

  it("NULL parameters in the AlgorithmIdentifiers", async () => {
    const der = await compositeSignedData(await privOf(NAME), certOf(NAME), TEXT, { nullParameters: true });
    expect(failing(verifyCompositeSignedData(der, certOf(NAME)))).toEqual([
      "the signature algorithm is a Composite ML-DSA, parameters absent",
      "SignerInfo.digestAlgorithm is the composite's pre-hash, parameters absent",
    ]);
  });

  it("no message-digest attribute", async () => {
    const der = await compositeSignedData(await privOf(NAME), certOf(NAME), TEXT, { omitMessageDigest: true });
    expect(failing(verifyCompositeSignedData(der, certOf(NAME)))).toEqual(["the message-digest attribute is the content's digest"]);
  });

  it("a context string other than the empty one", async () => {
    const der = await compositeSignedData(await privOf(NAME, new TextEncoder().encode("cms")), certOf(NAME), TEXT);
    const r = verifyCompositeSignedData(der, certOf(NAME));
    expect(failing(r)).toEqual(["the composite signature verifies, both halves"]);
    expect(one(r).verdict).toMatchObject({ mldsa: false, traditional: false });
  });

  it("CMSAlgorithmProtection naming another composite: the substitution RFC 6211 catches, though the signature itself verifies", async () => {
    const der = await compositeSignedData(await privOf(NAME), certOf(NAME), TEXT,
      { protectionSignatureAlgorithm: COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P384-SHA512"].oid });
    const r = verifyCompositeSignedData(der, certOf(NAME));
    expect(failing(r)).toEqual(["the CMSAlgorithmProtection attribute names the SignerInfo's algorithms"]);
    expect(one(r).verdict).toMatchObject({ mldsa: true, traditional: true });
  });

  it("CMSAlgorithmProtection left out is a SHOULD: verified, with a note", async () => {
    const r = verifyCompositeSignedData(await compositeSignedData(await privOf(NAME), certOf(NAME), TEXT, { omitAlgorithmProtection: true }), certOf(NAME));
    expect(r.ok).toBe(true);
    expect(one(r).notes.join(" ")).toMatch(/no CMSAlgorithmProtection attribute/);
  });

  it("the digest left out of digestAlgorithms is a SHOULD: verified, with a note", async () => {
    const der = await compositeSignedData(await privOf(NAME), certOf(NAME), TEXT, { omitFromDigestAlgorithms: true });
    const r = verifyCompositeSignedData(der, certOf(NAME));
    expect(r.ok).toBe(true);
    expect(one(r).notes.join(" ")).toMatch(/SHOULD/);
  });
});

describe("the signer named by its subjectKeyIdentifier (RFC 5652 section 5.3)", () => {
  it("versions 3 and 3, verified against the /pki chain's end entity, not its root's", async () => {
    const chain = await makeChain("ML-DSA-65", "id-MLDSA65-ECDSA-P256-SHA512");
    const alg = COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P256-SHA512"];
    const der = await compositeSignedData({ alg, sign: chain.leaf.sign }, chain.leaf.cert, TEXT, { sid: "subjectKeyIdentifier" });
    const r = verifyCompositeSignedData(der, chain.leaf.cert);
    expect(failing(r)).toEqual([]);
    expect(one(r).checks.find((c) => c.name === "the versions are the ones RFC 5652 sets")!.detail).toMatch(/version 3, SignerInfo version 3, sid subjectKeyIdentifier/);
    const byRoot = verifyCompositeSignedData(der, chain.root.cert);
    expect(one(byRoot).status).toBe("unsupported");
    expect(one(byRoot).unsupported).toMatch(/no certificate given or carried matches its subjectKeyIdentifier/);
  }, 30_000);

  it("refuses to name a signer whose certificate has no subjectKeyIdentifier", async () => {
    const NAME = "id-MLDSA65-ECDSA-P256-SHA512";
    await expect(compositeSignedData(await privOf(NAME), certOf(NAME), TEXT, { sid: "subjectKeyIdentifier" })).rejects.toThrow(/no subjectKeyIdentifier/);
  });
});

describe("a SignedData with no SignerInfo and no content", () => {
  it("is unsigned, not verified, and not called a detached signature", async () => {
    const NAME = "id-MLDSA65-ECDSA-P256-SHA512";
    // RFC 5652 section 5.1: version 1, no digest algorithms, id-data without eContent, no SignerInfo.
    const empty = seq(oid(CMS_OID.signedData), context(0, seq(integer(1n), set(), seq(oid(CMS_OID.data)), set())));
    const r = verifyCompositeSignedData(empty, certOf(NAME));
    expect(r.status).toBe("unsigned");
    expect(r.ok).toBe(false);
    expect(r.signers).toEqual([]);
    expect(r.notes).toEqual(["no eContent, and no SignerInfo to sign one: a SignedData that carries certificates only"]);
    expect(r.summary).toBe("no SignerInfo: nothing is signed");
    expect(`${r.summary} ${r.notes.join(" ")}`).not.toMatch(/detached/);
  });
});
