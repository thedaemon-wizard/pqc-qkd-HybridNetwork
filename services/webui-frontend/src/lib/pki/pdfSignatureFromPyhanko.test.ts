/**
 * The page's CMS checks read every PDF signature of the CI job `pyhanko` (checklist rows 4.4f.31 and 4.4f.32), once
 * tools/pyhanko/pyhanko_agrees.py has made them in the directory pdfSignatureExport.test.ts wrote: pyHanko 0.38.2's own
 * signatures with ML-DSA-65 ("sign") and the lab's SignedData pyHanko embedded ("embed"). For each case of cases.tsv the
 * page's code reads the PDF itself (testPdfSignature.ts: the /ByteRange, which must leave out only /Contents, and the
 * SignedData in /Contents), checks the SignedData with verifySignedData, the bytes the /ByteRange names given as its
 * detached content (RFC 5652 section 5.2), and checks the path from the case's trust anchor down through the
 * certificates the SignedData carries to its signer with checkCertificatePath, /ca's path check (RFC 5280 section 6.1).
 * A case verifies when every check of both passes, and must give the verdict cases.tsv gives, which pyHanko is held to
 * too; each refusal fails exactly the checks pinned here:
 * - one byte of the page's text changed: the message-digest attribute, and nothing else;
 * - the signer named by another end entity's certificate of the same issuing CA: the ML-DSA signature, and nothing
 *   else (each such certificate carries the key it names, so its path is good);
 * - another root of the same name: the intermediate CA's signature and authority key identifier, and nothing of the
 *   SignedData.
 * What each SignedData carries is pinned too: pyHanko's /adbe.pkcs7.detached signature has content-type, signing-time,
 * CMSAlgorithmProtection, message-digest and signingCertificateV2 among its signed attributes, its PAdES one
 * (/ETSI.CAdES.detached) content-type, message-digest and signingCertificateV2, and the lab's content-type,
 * signing-time, CMSAlgorithmProtection and message-digest; each carries its signer's certificate, the issuing CA's and
 * the intermediate's, and not the root. Two differences on pyHanko's side, both changed on pyHanko's master on
 * 2026-12-06 (commit 5140382c3c) after the release, are pinned where they show as notes: pyHanko 0.38.2 writes SHA-512
 * with NULL parameters (asn1crypto's DigestAlgorithm adds them), which RFC 9882 section 3.3 says to omit and RFC 5754
 * section 2 has a verifier accept; and asked for no digest it signs ML-DSA-65 with SHA-256, not among RFC 9882 Table 1's
 * for ML-DSA-65: the page verifies pyhanko-default-digest.pdf with that note, which section 3.3 lets it do, and
 * pyHanko's own validator refuses it. pyHanko's PAdES signature carries no CMSAlgorithmProtection (pyHanko adds it only
 * outside PAdES), which RFC 9882 section 4 says SHOULD be there: a note. Without PYHANKO_DIR the file is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { verifySignedData } from "./cmsSigned";
import { decode, equalBytes, pemBlocks, readOid } from "./der";
import { checkCertificatePath } from "./hierarchy";
import { CMS_ATTR_OID } from "./oids";
import { readPdfSignature } from "./testPdfSignature";
import { readCertificate, type Certificate } from "./x509";

const DIR = process.env.PYHANKO_DIR;
const cases = DIR ? readFileSync(join(DIR, "cases.tsv"), "utf8").split("\n").filter(Boolean).map((l) => l.split("\t")) : [];
const pem = (f: string) => readCertificate(pemBlocks(readFileSync(join(DIR!, f), "utf8"), "CERTIFICATE")[0]);

const NULL_SHA512 = "its digestAlgorithm SHA-512 has NULL parameters, which RFC 9882 section 3.3 says to omit; RFC 5754 section 2 has a verifier accept them";
const NO_PROTECTION = "no CMSAlgorithmProtection attribute: RFC 9882 section 4 says it SHOULD be included, against algorithm substitution (RFC 6211)";
const A = CMS_ATTR_OID;
const PYHANKO_ATTRS = [A.contentType, A.signingTime, A.cmsAlgorithmProtection, A.messageDigest, A.signingCertificateV2];
const PADES_ATTRS = [A.contentType, A.messageDigest, A.signingCertificateV2];
const LAB_ATTRS = [A.contentType, A.signingTime, A.cmsAlgorithmProtection, A.messageDigest];
const MESSAGE_DIGEST = "the message-digest attribute is the content's digest";
const SIGNATURE = "the ML-DSA signature verifies";
const OTHER_ROOT = ["signature verifies over the TBSCertificate", "authority key identifier is the issuer's"];
const PATH_NAMES = ["root CA", "intermediate CA", "issuing CA", "end entity"];

interface Pinned { attrs: string[]; notes: string[]; cms: string[]; path: string[]; signer: string }
const pyhanko = (o: Partial<Pinned> = {}): Pinned => ({ attrs: PYHANKO_ATTRS, notes: [NULL_SHA512], cms: [], path: [], signer: "end-entity.pem", ...o });
const lab = (o: Partial<Pinned> = {}): Pinned => ({ attrs: LAB_ATTRS, notes: [], cms: [], path: [], signer: "end-entity.pem", ...o });
/** What the page's checks give each case: the signed attributes, the notes, and the checks that fail. */
const PINNED: Record<string, Pinned> = {
  "pyhanko-ml-dsa-65.pdf root.pem": pyhanko(),
  "pyhanko-pades.pdf root.pem": pyhanko({ attrs: PADES_ATTRS, notes: [NULL_SHA512, NO_PROTECTION] }),
  "pyhanko-byte-changed.pdf root.pem": pyhanko({ cms: [MESSAGE_DIGEST] }),
  "pyhanko-wrong-certificate.pdf root.pem": pyhanko({ cms: [SIGNATURE], signer: "other-end-entity.pem" }),
  "pyhanko-ml-dsa-65.pdf other-root.pem": pyhanko({ path: OTHER_ROOT }),
  "lab-ml-dsa-65.pdf root.pem": lab(),
  "lab-byte-changed.pdf root.pem": lab({ cms: [MESSAGE_DIGEST] }),
  "lab-wrong-certificate.pdf root.pem": lab({ cms: [SIGNATURE], signer: "other-end-entity.pem" }),
  "lab-ml-dsa-65.pdf other-root.pem": lab({ path: OTHER_ROOT }),
};

/** The certificates a SignedData carries (RFC 5652 section 5.1, certificates [0] IMPLICIT), in their order. */
function carried(cms: Uint8Array): Certificate[] {
  const signedData = decode(cms).children[1].children[0];
  const certs = signedData.children.find((c) => c.tag === 0xa0);
  return certs ? certs.children.map((c) => readCertificate(c.raw)) : [];
}

/** The SignerInfo's signed attributes' types, in the order its DER SET OF has them. */
function signedAttributeTypes(cms: Uint8Array): string[] {
  const signerInfos = decode(cms).children[1].children[0].children.at(-1)!;
  const attrs = signerInfos.children[0].children.find((c) => c.tag === 0xa0);
  return attrs ? attrs.children.map((a) => readOid(a.children[0])) : [];
}

/** The page's verdict on a PDF against a trust anchor: the SignedData's checks, then the path to its signer. */
function check(pdf: string, root: string) {
  const sig = readPdfSignature(new Uint8Array(readFileSync(join(DIR!, pdf))));
  expect(sig.cms).not.toBeNull();
  const cms = sig.cms!;
  const v = verifySignedData(cms, { content: sig.signedBytes });
  const anchor = pem(root);
  const certs = carried(cms);
  const signer = v.signers[0]?.certificate;
  const path: Certificate[] = signer ? [signer] : [];
  while (path.length && path.length < 4 && !equalBytes(path[0].issuer.raw, anchor.subject.raw)) {
    const up = certs.find((c) => equalBytes(c.subject.raw, path[0].issuer.raw));
    if (!up) break;
    path.unshift(up);
  }
  const pathChecks = checkCertificatePath([anchor, ...path], new Date(), { names: PATH_NAMES });
  return { sig, cms, v, certs, path, pathChecks };
}

describe.skipIf(!DIR)("pyHanko 0.38.2's PDF signatures and the lab's, read by the page", () => {
  it("lists the nine cases pyHanko is held to as well", () => {
    expect(cases.map(([pdf, root, expected]) => `${pdf} ${root} ${expected}`)).toEqual(Object.keys(PINNED).map((k) =>
      `${k} ${PINNED[k].cms.length || PINNED[k].path.length ? "refused" : "verifies"}`));
  });

  it.each(cases)("%s against %s: the page reads the PDF, checks the SignedData and the path, and %s", (pdf, root, expected) => {
    const pinned = PINNED[`${pdf} ${root}`];
    const { v, cms, certs, path, pathChecks } = check(pdf, root);
    expect(v.contentSource).toBe("given");
    expect(v.signers).toHaveLength(1);
    const [s] = v.signers;
    expect([s.family, s.signatureAlgorithm, s.digestAlgorithm, s.certificateSource]).toEqual(["ml-dsa", "ML-DSA-65", "SHA-512", "carried"]);
    expect(equalBytes(s.certificate!.raw, pem(pinned.signer).raw)).toBe(true);
    expect(signedAttributeTypes(cms)).toEqual(pinned.attrs);
    expect(s.signingCertificate).toBe(pinned.attrs.includes(A.signingCertificateV2) ? "names it" : undefined);
    expect([...v.notes, ...s.notes]).toEqual(pinned.notes);
    // It carries its signer's, the issuing CA's and the intermediate's certificates, and not the root.
    const expectedCarried = [pinned.signer, "issuing.pem", "intermediate.pem"].map((f) => pem(f).raw);
    expect(certs.map((c) => c.raw).sort((a, b) => a.length - b.length || Buffer.compare(Buffer.from(a), Buffer.from(b))))
      .toEqual(expectedCarried.sort((a, b) => a.length - b.length || Buffer.compare(Buffer.from(a), Buffer.from(b))));
    expect(path).toHaveLength(3);
    expect([...v.checks, ...s.checks].filter((c) => !c.ok).map((c) => c.name)).toEqual(pinned.cms);
    // The intermediate's checks against the anchor are the only ones of the path that may fail.
    expect(pathChecks.map((cs) => cs.filter((c) => !c.ok).map((c) => c.name))).toEqual([[], pinned.path, [], []]);
    const verdict = v.status === "verified" && pathChecks.every((cs) => cs.every((c) => c.ok)) ? "verifies" : "refused";
    expect(verdict).toBe(expected);
  });

  it("verifies pyhanko-default-digest.pdf, SHA-256 with ML-DSA-65, with the note RFC 9882 Table 1 gives, where pyHanko refuses it", () => {
    const { v, pathChecks } = check("pyhanko-default-digest.pdf", "root.pem");
    const [s] = v.signers;
    expect([v.status, s.digestAlgorithm]).toEqual(["verified", "SHA-256"]);
    expect([...v.notes, ...s.notes]).toEqual([
      "its digestAlgorithm SHA-256 has NULL parameters, which RFC 9882 section 3.3 says to omit; RFC 5754 section 2 has a verifier accept them",
      "SHA-256 is not among RFC 9882 Table 1's digests for ML-DSA-65; section 3.3 lets a verifier refuse it (MAY)",
    ]);
    expect(pathChecks.flat().filter((c) => !c.ok)).toEqual([]);
  });
});
