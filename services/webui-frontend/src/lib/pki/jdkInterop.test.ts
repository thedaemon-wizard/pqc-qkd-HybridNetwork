/**
 * What the JDK's keytool makes, read by /ca's checks (checklist row 4.4h.97): an ML-DSA hierarchy of /ca's shape -- a
 * root (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an issuing CA (ML-DSA-65, pathLen 0) and an end entity
 * (ML-DSA-44) -- each tier but the root with the PKCS #10 request its issuer signed from, and a CRL of its issuing CA
 * listing the end entity, as tools/jdk/jdk_hierarchy.sh makes them with keytool -genkeypair, -certreq, -gencert and
 * -gencrl (JEP 497's ML-DSA, in the SUN provider).
 *
 * The path passes every check /ca makes of its own hierarchy, and each request every check /ca's CA makes of one. Two
 * things keytool writes differ from what the RFCs ask, and are pinned here:
 *   - its requests' PEM label is "NEW CERTIFICATE REQUEST", which RFC 7468 section 7 says is in wide use, though a
 *     generator MUST write "CERTIFICATE REQUEST" (a parser MAY take both);
 *   - its CRL carries neither a cRLNumber nor an authorityKeyIdentifier, which RFC 5280 sections 5.2.3 and 5.2.1 say a
 *     conforming CRL issuer MUST include, so it fails the form check and, having no key identifier to match the issuing
 *     CA's, the issuer check (section 6.3.3 (b)); it is v2 for its entry's reasonCode, and fails "not revoked", as it
 *     must. keytool -gencrl is a command keytool's help does not list, and it takes no empty list.
 *
 * fixtures/jdk-27.0.1-patch1/ holds a set made on 2026-12-12 with the Temurin image the CI job jdk pins by digest (JDK
 * 27.0.1 with its first emergency patch, JEP 322's PATCH element; the certificates, the requests and the CRL, no keys).
 * With JDK_DIR set, the set the job makes with the same image is checked too. Each set is checked at the time its CRL was
 * made, plus a minute, so the fixtures do not age out. The other direction, the JDK's CertPathValidator on /ca's own
 * hierarchies, is tools/jdk/JdkX509Agrees.java.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { checkRequest, readRequest } from "./csr";
import { pemBlocks } from "./der";
import { checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
/** id-ml-dsa-87, -65, -65 and -44 (RFC 9881), tier by tier. */
const ML_DSA = ["2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.17"];
/** keyCompromise (RFC 5280 section 5.3.1), the reason tools/jdk/jdk_hierarchy.sh gives keytool. */
const KEY_COMPROMISE = 1;

const dirs = [join(HERE, "fixtures", "jdk-27.0.1-patch1"), process.env.JDK_DIR].filter((d): d is string => !!d);

describe.each(dirs.map((d) => [d] as const))("what the JDK's keytool made, read by /ca's checks: %s", (dir) => {
  const text = (name: string) => readFileSync(join(dir, `${name}.pem`), "utf8");
  const certs: Certificate[] = FILES.map((f) => readCertificate(pemBlocks(text(f), "CERTIFICATE")[0]));
  const crl = readCrl(pemBlocks(text("crl-revoked"), "X509 CRL")[0]);
  const at = new Date(crl.thisUpdate.getTime() + 60_000);
  // The hierarchy as /ca holds its own, without the parties' keys, which checkPath does not use.
  const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: certs[i], der: certs[i].raw })), madeAt: at } as unknown as Hierarchy;

  it("is an ML-DSA hierarchy of /ca's shape", () => {
    expect(certs.map((c) => c.spkiOid)).toEqual(ML_DSA);
  });

  it("passes every check /ca makes of its own path", () => {
    const failing = checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`));
    expect(failing).toEqual([]);
  });

  it("its three requests pass every check /ca's CA makes of a request, and carry the keys their certificates certify", () => {
    FILES.slice(1).forEach((f, i) => {
      const req = readRequest(pemBlocks(text(`${f}-request`), "NEW CERTIFICATE REQUEST")[0]);
      expect(checkRequest(req).filter((c) => !c.ok).map((c) => `${f}: ${c.name}: ${c.detail}`)).toEqual([]);
      expect(req.spkiOid).toBe(certs[i + 1].spkiOid);
      expect(req.publicKey).toEqual(certs[i + 1].publicKey);
    });
  });

  it("its requests carry the PEM label \"NEW CERTIFICATE REQUEST\", where RFC 7468 section 7 has a generator write \"CERTIFICATE REQUEST\"", () => {
    for (const f of FILES.slice(1)) {
      expect(pemBlocks(text(`${f}-request`), "NEW CERTIFICATE REQUEST")).toHaveLength(1);
      expect(text(`${f}-request`)).not.toMatch(/-----BEGIN CERTIFICATE REQUEST-----/);
    }
  });

  it("its CRL fails the form and issuer checks, for its missing cRLNumber and key identifier, and, as it must, not revoked", () => {
    const checks = checkRevocation(crl, certs[3], certs[2], at);
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.form, CRL_CHECK.issuer, CRL_CHECK.notRevoked]);
    expect(checks.find((c) => c.name === CRL_CHECK.form)!.detail).toMatch(/^version v2, no cRLNumber, no authorityKeyIdentifier/);
    expect(checks.find((c) => c.name === CRL_CHECK.issuer)!.detail)
      .toMatch(/^the CRL's issuer is the certificate's issuer, byte for byte; its authorityKeyIdentifier is not/);
    expect([crl.version, crl.number, crl.authorityKeyId]).toEqual([2, undefined, undefined]);
    expect(crl.revoked.map((r) => [r.serial, r.reason])).toEqual([[certs[3].serial, KEY_COMPROMISE]]);
  });
});
