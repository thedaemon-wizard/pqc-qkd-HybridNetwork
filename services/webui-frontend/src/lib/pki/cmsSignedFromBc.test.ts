/**
 * /pki's CMS checks read Bouncy Castle 1.87's SignedData with Composite ML-DSA, in the CI job `enterprise-pki`
 * (checklist row 4.4f.22), after tools/enterprise-pki/CmsSignedAgrees.java has had Bouncy Castle sign content.txt with
 * each of the 18 composites' RFC 10073 Appendix E keys (CMSSignedDataGenerator, signed attributes, the certificate
 * included), in the directory src/lib/pki/cmsSignedExport.test.ts wrote: each, in DER, passes every check of the page's,
 * its digest the one RFC 10082 Table 1 names, and its content the one both signed. Bouncy Castle's default encoding is
 * BER with indefinite lengths, which the page, reading DER only, refuses: a known difference, pinned here on the one
 * written that way. Without CMS_SIGNED_DIR the file is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { cmsDigestOf, verifySignedData } from "./cmsSigned";
import { COMPOSITES } from "./composite";
import { fromBase64 } from "./der";
import { readCertificate, type Certificate } from "./x509";

const DIR = process.env.CMS_SIGNED_DIR;
const verifyCompositeSignedData = (der: Uint8Array, cert: Certificate) => verifySignedData(der, { certificates: [cert] });
const pem = (f: string) => fromBase64(readFileSync(join(DIR!, f), "utf8").replace(/-----[^-]+-----/g, ""));

describe.skipIf(!DIR)("Bouncy Castle 1.87's SignedData with Composite ML-DSA, read by the page", () => {
  it.each(COMPOSITES.map((a) => [a.name]))("bc-%s.p7s passes every check of the page's", (name) => {
    const alg = COMPOSITES.find((a) => a.name === name)!;
    const r = verifyCompositeSignedData(new Uint8Array(readFileSync(join(DIR!, `bc-${name}.p7s`))), readCertificate(pem(`${name}.pem`)));
    const all = [...r.checks, ...r.signers.flatMap((s) => s.checks)];
    expect(all.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
    expect(r.signers.map((s) => s.status)).toEqual(["verified"]);
    expect(r.signers[0].checks.find((c) => c.name.startsWith("SignerInfo.digestAlgorithm"))!.detail).toContain(cmsDigestOf(alg).name);
    expect(r.content).toEqual(new Uint8Array(readFileSync(join(DIR!, "content.txt"))));
    expect([...r.notes, ...r.signers[0].notes]).toEqual([]);
  });

  it("refuses Bouncy Castle's default BER encoding, which has indefinite lengths: a known difference", () => {
    const name = "id-MLDSA65-ECDSA-P256-SHA512";
    const r = verifyCompositeSignedData(new Uint8Array(readFileSync(join(DIR!, `bc-ber-${name}.p7s`))), readCertificate(pem(`${name}.pem`)));
    expect(r.ok).toBe(false);
    expect(r.checks.map((c) => c.detail).join(" ")).toMatch(/indefinite length is not DER/);
  });
});
