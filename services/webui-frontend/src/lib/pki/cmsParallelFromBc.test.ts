/**
 * /pki's CMS checks read Bouncy Castle 1.87's SignedData beyond one composite signer, in the CI job `enterprise-pki`
 * (checklist row 4.4f.25), after tools/enterprise-pki/CmsParallelAgrees.java has made its own in the directory
 * src/lib/pki/cmsParallelExport.test.ts wrote: with keys and certificates Bouncy Castle made (bc-*.pem), a detached
 * ML-DSA-65 SignedData, one without signed attributes, ML-DSA-87, SLH-DSA-SHA2-128F, ECDSA with SHA-256, SHA-384 and
 * SHA-512, three signers in one detached SignedData, and two signers each time-stamped by Bouncy Castle's
 * TimeStampTokenGenerator (bc-cases.tsv lists them). Each passes every check of the page's, every SignerInfo and every
 * token verified; one bit changed in any of Bouncy Castle's signatures fails that SignerInfo alone. Without
 * CMS_PARALLEL_DIR the file is skipped.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { verifySignedData, withSignatureChanged } from "./cmsSigned";
import { pemBlocks } from "./der";
import { readCertificate } from "./x509";

const DIR = process.env.CMS_PARALLEL_DIR;
const cases = DIR ? readFileSync(join(DIR, "bc-cases.tsv"), "utf8").split("\n").filter(Boolean).map((l) => l.split("\t")) : [];
const certs = DIR ? readdirSync(DIR).filter((f) => /^bc-.*\.pem$/.test(f)).map((f) => readCertificate(pemBlocks(readFileSync(join(DIR, f), "utf8"), "CERTIFICATE")[0])) : [];
const content = DIR ? new Uint8Array(readFileSync(join(DIR, "content.txt"))) : new Uint8Array();

describe.skipIf(!DIR)("Bouncy Castle 1.87's SignedData beyond one composite signer, read by the page", () => {
  it("lists the nine Bouncy Castle makes", () => {
    expect(cases.map((c) => c[0])).toEqual(["bc-ml-dsa-65-detached.p7s", "bc-ml-dsa-65-direct.p7s", "bc-ml-dsa-87.p7s", "bc-slh-dsa-sha2-128f.p7s",
      "bc-ecdsa-p256-sha256.p7s", "bc-ecdsa-p256-sha512.p7s", "bc-ecdsa-p384-sha384.p7s", "bc-parallel.p7s", "bc-stamped.p7s"]);
  });

  it.each(cases)("%s: every SignerInfo and every time-stamp token verifies", (file, contentFile, signers, tokens) => {
    const der = new Uint8Array(readFileSync(join(DIR!, file)));
    const r = verifySignedData(der, { content: contentFile === "-" ? undefined : content, certificates: certs });
    const failing = [...r.checks, ...r.signers.flatMap((x) => x.checks)].filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`);
    expect(failing).toEqual([]);
    expect(r.status).toBe("verified");
    expect(r.contentSource).toBe(contentFile === "-" ? "eContent" : "given");
    expect(r.signers).toHaveLength(Number(signers));
    expect(r.signers.flatMap((x) => x.timeStamps).filter((t) => t.status === "verified")).toHaveLength(Number(tokens));
    // the control: one bit of each signature changed fails that SignerInfo alone
    for (let i = 0; i < r.signers.length; i++) {
      const broken = verifySignedData(withSignatureChanged(der, i), { content: contentFile === "-" ? undefined : content, certificates: certs });
      expect(broken.signers.map((x) => x.status), `${file} #${i}`).toEqual(r.signers.map((_, j) => (j === i ? "fails" : "verified")));
    }
  });
});
