/**
 * /pki's CMS checks read the SignedData with ML-DSA alone (RFC 9882) that wolfSSL 5.9.4 makes, in the CI job `wolfssl`
 * (checklist row 4.4f.27), after tools/enterprise-pki/wolfssl_pki.c's cms-sign has made them in the directory
 * cmsMlDsaExport.test.ts wrote, with its certificates and keys, one file for each line of sign.tsv.
 *
 * Seven pass every check of the page's, their one signer verified: SHA-512 with wolfSSL's default NULL digest
 * parameters, SHA-512 with them omitted, SHAKE256, detached, and two without signed attributes. Three differences
 * from RFC 9882 and RFC 5652, all on wolfSSL's side, are pinned, each where it shows and nowhere else:
 * - wolfSSL writes the digest AlgorithmIdentifier with NULL parameters unless told to omit them
 *   (pkcs7->hashParamsAbsent); RFC 9882 section 3.3 says that for id-sha512 they MUST be omitted, and RFC 5754
 *   section 2 has a verifier accept them, so the page verifies it and says so in a note;
 * - wolfSSL carries no CMSAlgorithmProtection attribute, which RFC 9882 section 4 says SHOULD be included: a note;
 * - naming its signer by subjectKeyIdentifier, wolfSSL writes the SignerInfo as version 3 but the SignedData as version
 *   1 (wolfcrypt/src/pkcs7.c writes 3 only for RFC 4108's firmware packages), where RFC 5652 section 5.1 says the
 *   SignedData's version MUST be 3 when any SignerInfo's is: the page fails that check, and its ML-DSA signature
 *   still verifies.
 * One bit changed in each of wolfSSL's signatures fails it. Without WOLFSSL_CMS_DIR the file is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { verifySignedData, withSignatureChanged } from "./cmsSigned";
import { pemBlocks } from "./der";
import { readCertificate } from "./x509";

const DIR = process.env.WOLFSSL_CMS_DIR;
const lines = DIR ? readFileSync(join(DIR, "sign.tsv"), "utf8").split("\n").filter(Boolean).map((l) => l.split("\t")) : [];
const certs = DIR ? ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"].map((s) => readCertificate(pemBlocks(readFileSync(join(DIR, `${s}.pem`), "utf8"), "CERTIFICATE")[0])) : [];
const content = DIR ? new Uint8Array(readFileSync(join(DIR, "content.txt"))) : new Uint8Array();

const NULL_PARAMETERS = "its digestAlgorithm SHA-512 has NULL parameters, which RFC 9882 section 3.3 says to omit; RFC 5754 section 2 has a verifier accept them";
const NO_PROTECTION = "no CMSAlgorithmProtection attribute: RFC 9882 section 4 says it SHOULD be included, against algorithm substitution (RFC 6211)";
const NO_ATTRIBUTES = "no signed attributes: the signature is over the content itself, and RFC 9882 section 3.3 has a verifier ignore digestAlgorithm (section 3.2 prefers signed attributes)";
const VERSIONS = "the versions are the ones RFC 5652 sets";

/** What the page says of each mode of cms-sign: its status, the checks that fail, the notes, the digest and the sid. */
const EXPECTED: Record<string, { status: string; failing: string[]; notes: string[]; digest: string; sid: RegExp }> = {
  sha512: { status: "verified", failing: [], notes: [NULL_PARAMETERS, NO_PROTECTION], digest: "SHA-512", sid: /^issuerAndSerialNumber/ },
  "sha512-absent": { status: "verified", failing: [], notes: [NO_PROTECTION], digest: "SHA-512", sid: /^issuerAndSerialNumber/ },
  shake256: { status: "verified", failing: [], notes: [NO_PROTECTION], digest: "SHAKE256", sid: /^issuerAndSerialNumber/ },
  detached: { status: "verified", failing: [], notes: [NO_PROTECTION], digest: "SHA-512", sid: /^issuerAndSerialNumber/ },
  direct: { status: "verified", failing: [], notes: [NO_ATTRIBUTES], digest: "SHA-512", sid: /^issuerAndSerialNumber/ },
  ski: { status: "fails", failing: [VERSIONS], notes: [NO_PROTECTION], digest: "SHA-512", sid: /^subjectKeyIdentifier/ },
};

describe.skipIf(!DIR)("wolfSSL 5.9.4's SignedData with ML-DSA alone, read by the page", () => {
  it("lists the eight wolfSSL makes", () => {
    expect(lines.map((l) => l[0])).toEqual(["wolfssl-ml-dsa-44-sha512.p7s", "wolfssl-ml-dsa-65-sha512-absent.p7s",
      "wolfssl-ml-dsa-87-sha512-absent.p7s", "wolfssl-ml-dsa-87-shake256.p7s", "wolfssl-ml-dsa-65-detached.p7s",
      "wolfssl-ml-dsa-44-direct.p7s", "wolfssl-ml-dsa-87-direct.p7s", "wolfssl-ml-dsa-65-ski.p7s"]);
  });

  it.each(lines)("%s: the page's checks give what is pinned for its mode, and a changed signature fails", (file, cert, key, mode) => {
    // The signer's certificate and key wolfSSL was given are the page's, of the set the file names.
    expect([cert, key]).toEqual([`${file.split("-").slice(1, 4).join("-")}.pem`, `${file.split("-").slice(1, 4).join("-")}.key`]);
    const der = new Uint8Array(readFileSync(join(DIR!, file)));
    const given = mode === "detached" ? content : undefined;
    const r = verifySignedData(der, { content: given, certificates: certs });
    const e = EXPECTED[mode];
    expect(r.status).toBe(e.status);
    expect(r.contentSource).toBe(mode === "detached" ? "given" : "eContent");
    expect(r.signers).toHaveLength(1);
    const [s] = r.signers;
    expect([s.family, s.digestAlgorithm]).toEqual(["ml-dsa", e.digest]);
    expect(s.sid).toMatch(e.sid);
    expect([...r.checks, ...s.checks].filter((c) => !c.ok).map((c) => c.name)).toEqual(e.failing);
    expect([...r.notes, ...s.notes]).toEqual(e.notes);
    // The ML-DSA signature itself verifies, the SKID one too: the version is its one fault.
    expect(s.checks.find((c) => c.name === "the ML-DSA signature verifies")?.ok).toBe(true);
    if (mode === "ski") {
      expect(s.checks.find((c) => c.name === VERSIONS)?.detail).toMatch(/^SignedData version 1, SignerInfo version 3, sid subjectKeyIdentifier/);
    }
    const broken = verifySignedData(withSignatureChanged(der), { content: given, certificates: certs });
    expect(broken.status).toBe("fails");
    expect(broken.signers[0].checks.find((c) => c.name === "the ML-DSA signature verifies")?.ok).toBe(false);
  });
});
