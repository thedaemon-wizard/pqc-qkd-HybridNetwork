/**
 * What wolfSSL 5.9.4 signs, read by /ca's CRL checks (checklist row 4.4h.93): two CRLs of /ca's issuing CA, which
 * tools/enterprise-pki/wolfssl_pki.c's crl makes in the CI job `wolfssl` with wolfSSL's wc_MakeCRL_ex and signs with
 * wc_SignCRL_ex2 and the issuing CA's ML-DSA-65 key, in the directory crlSignerExport.test.ts wrote with /ca's own
 * hierarchy: crl-empty.pem, with no entry and cRLNumber 1, and crl-revoked.pem, listing the end entity, cRLNumber 2.
 *
 * Each passes every check /ca makes of a CRL but the two its missing authorityKeyIdentifier fails: wc_MakeCRL_ex writes
 * the cRLNumber and no other extension, and RFC 5280 section 5.2.1 says a conforming CRL issuer MUST include the
 * authority key identifier in every CRL, so /ca's form check names it ("no authorityKeyIdentifier") and its issuer
 * check, which matches that identifier with the issuing CA's subjectKeyIdentifier (section 6.3.3 (b)), fails with it.
 * The issuer name is the certificate's issuer byte for byte, and the ML-DSA-65 signature verifies over the
 * TBSCertList. The CRL listing the end entity also fails "not revoked", as it must. Its entry carries no reasonCode,
 * though the RevokedCert wolfSSL was given has one (keyCompromise): wc_MakeCRL_ex writes an entry's serial and date
 * alone, which RFC 5280 section 5.3.1 allows. One byte of the signature changed fails the signature check too.
 * Without WOLFSSL_CRL_DIR the file is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CRL_CHECK, checkRevocation, crlCheckName, readCrl } from "./crl";
import { pemBlocks } from "./der";
import { checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { readCertificate } from "./x509";

const DIR = process.env.WOLFSSL_CRL_DIR;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
const SIGNATURE = crlCheckName("signature verifies over the TBSCertList");

describe.skipIf(!DIR)("the CRLs wolfSSL 5.9.4 signs for /ca's issuing CA, read by /ca's checks", () => {
  const certs = DIR ? FILES.map((f) => readCertificate(pemBlocks(readFileSync(join(DIR, `${f}.pem`), "utf8"), "CERTIFICATE")[0])) : [];
  const der = (name: string) => pemBlocks(readFileSync(join(DIR!, `${name}.pem`), "utf8"), "X509 CRL")[0];
  const failing = (crlDer: Uint8Array, at: Date) => checkRevocation(readCrl(crlDer), certs[3], certs[2], at).filter((c) => !c.ok);

  it("is the CRL of /ca's own hierarchy, which passes every check of its path", () => {
    const at = new Date(readCrl(der("crl-empty")).thisUpdate.getTime() + 60_000);
    const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: certs[i], der: certs[i].raw })), madeAt: at } as unknown as Hierarchy;
    expect(checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}`))).toEqual([]);
    expect(certs[2].spkiOid).toBe("2.16.840.1.101.3.4.3.18");
  });

  it("its CRL with no entry fails only the two checks of its missing authorityKeyIdentifier; its ML-DSA-65 signature verifies", () => {
    const crl = readCrl(der("crl-empty"));
    const at = new Date(crl.thisUpdate.getTime() + 60_000);
    const fails = failing(der("crl-empty"), at);
    expect(fails.map((c) => c.name)).toEqual([CRL_CHECK.form, CRL_CHECK.issuer]);
    expect(fails[0].detail).toMatch(/^version v2, cRLNumber 1, no authorityKeyIdentifier/);
    expect(fails[1].detail).toMatch(/^the CRL's issuer is the certificate's issuer, byte for byte; its authorityKeyIdentifier is not/);
    expect([crl.version, crl.number, crl.revoked.length, crl.authorityKeyId]).toEqual([2, 1n, 0, undefined]);
    expect(checkRevocation(crl, certs[3], certs[2], at).find((c) => c.name === SIGNATURE)?.ok).toBe(true);
  });

  it("its CRL listing the end entity fails those two and, as it must, not revoked; the entry has no reasonCode", () => {
    const crl = readCrl(der("crl-revoked"));
    const at = new Date(crl.thisUpdate.getTime() + 60_000);
    expect(failing(der("crl-revoked"), at).map((c) => c.name)).toEqual([CRL_CHECK.form, CRL_CHECK.issuer, CRL_CHECK.notRevoked]);
    expect(crl.number).toBe(2n);
    expect(crl.revoked.map((r) => [r.serial, r.reason])).toEqual([[certs[3].serial, undefined]]);
  });

  it("one byte of its signature changed, the signature check fails too", () => {
    const good = der("crl-empty");
    const changed = good.slice();
    changed[changed.length - 1] ^= 0x01;
    const at = new Date(readCrl(good).thisUpdate.getTime() + 60_000);
    expect(failing(changed, at).map((c) => c.name)).toEqual([CRL_CHECK.form, SIGNATURE, CRL_CHECK.issuer]);
  });
});
