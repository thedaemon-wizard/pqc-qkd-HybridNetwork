/**
 * What cfssl 1.7.2 makes, read by /ca's checks (checklist row 4.4h.16): an ML-DSA hierarchy of /ca's shape -- a root
 * (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an issuing CA (ML-DSA-65, pathLen 0) and an end entity
 * (ML-DSA-44) -- and two CRLs of its issuing CA, one with no entry and one listing the end entity, as
 * tools/enterprise-pki/cfssl_hierarchy.sh makes them.
 *
 * The path passes every check /ca makes of its own hierarchy. Each CRL passes every check but one: cfssl makes its
 * CRLs with Go's deprecated Certificate.CreateCRL, which Go documents as not producing an RFC 5280 conformant v2 CRL,
 * and they carry no cRLNumber, which RFC 5280 section 5.2.3 says a conforming CRL issuer MUST include. They are v2
 * and carry the authority key identifier. The CRL that lists the end entity fails "not revoked" too, as it must.
 *
 * fixtures/cfssl-1.7.2/ holds a set made on 2026-12-01 with cfssl 1.7.2 built from its source with Go 1.27.4 (the
 * certificates and the CRLs; the private keys were not kept). With CFSSL_DIR set, the set the CI job enterprise-pki
 * makes with the cfssl it builds from submodules/cfssl is checked too. Each set is checked at the time its CRLs were
 * made, plus a minute, so the fixtures do not age out.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { pemBlocks } from "./der";
import { checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
/** id-ml-dsa-87, -65, -65 and -44 (RFC 9881), tier by tier. */
const ML_DSA = ["2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.17"];

const dirs = [join(HERE, "fixtures", "cfssl-1.7.2"), process.env.CFSSL_DIR].filter((d): d is string => !!d);

describe.each(dirs.map((d) => [d] as const))("what cfssl 1.7.2 made, read by /ca's checks: %s", (dir) => {
  const certs: Certificate[] = FILES.map((f) => readCertificate(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "CERTIFICATE")[0]));
  const crl = (name: string) => readCrl(pemBlocks(readFileSync(join(dir, `${name}.pem`), "utf8"), "X509 CRL")[0]);
  const empty = crl("crl-empty");
  const revoked = crl("crl-revoked");
  const at = new Date(empty.thisUpdate.getTime() + 60_000);
  // The hierarchy as /ca holds its own, without the parties' keys, which checkPath does not use.
  const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: certs[i], der: certs[i].raw })), madeAt: at } as unknown as Hierarchy;

  it("is an ML-DSA hierarchy of /ca's shape", () => {
    expect(certs.map((c) => c.spkiOid)).toEqual(ML_DSA);
  });

  it("passes every check /ca makes of its own path", () => {
    const failing = checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`));
    expect(failing).toEqual([]);
  });

  it("its CRL with no entry fails only the form check, for its missing cRLNumber", () => {
    const checks = checkRevocation(empty, certs[3], certs[2], at);
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.form]);
    expect(checks.find((c) => c.name === CRL_CHECK.form)!.detail).toMatch(/^version v2, no cRLNumber, authorityKeyIdentifier present/);
    expect([empty.version, empty.number, empty.revoked.length]).toEqual([2, undefined, 0]);
  });

  it("its CRL listing the end entity fails the form check and, as it must, not revoked", () => {
    const checks = checkRevocation(revoked, certs[3], certs[2], at);
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.form, CRL_CHECK.notRevoked]);
    expect(revoked.revoked.map((r) => r.serial)).toEqual([certs[3].serial]);
  });
});
