/**
 * What EJBCA Community Edition 9.6.3 makes, read by /ca's checks (checklist row 4.4h.95). tools/enterprise-pki/ejbca/
 * starts the official image, pinned by digest, with no network, and has its command-line interface make two
 * hierarchies of /ca's shape: a root, an intermediate CA, an issuing CA and an end entity, one in ML-DSA alone and one in
 * RFC 10073's composites (EJBCA's documentation says its composites follow draft-ietf-lamps-pq-composite-sigs-13); each
 * issuing CA's two CRLs, one with no entry and one listing the end entity. The end entity's ML-DSA-44 key and request
 * are made by OpenSSL outside EJBCA, which signs the request under its ENDUSER profile.
 *
 * Every path passes every check /ca makes of its own hierarchy (the composite signatures verify over RFC 10073's M',
 * as /ca builds it), every CRL carries a cRLNumber and passes, the one listing the end entity failing "not revoked"
 * alone, as it must, and a changed byte in an issuing CA's signature is refused.
 *
 * fixtures/ejbca-ce-9.6.3/ holds a set made on 2026-12-12 (the certificates and CRLs; no key was kept). With EJBCA_DIR
 * set, the set the CI job enterprise-pki makes is checked too. Each set is checked a minute after its later CRL.
 */
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { COMPOSITES } from "./composite";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { pemBlocks } from "./der";
import { checkCertificatePath, checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
const ML_DSA: Record<string, string> = {
  "ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18", "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
};
const oidOf = (spec: string) => ML_DSA[spec] ?? COMPOSITES.find((c) => c.name === `id-${spec}`)!.oid;
/** The two hierarchies, tier by tier, as tools/enterprise-pki/ejbca is asked to make them in CI. */
const HIERARCHIES: Record<string, string[]> = {
  mldsa: ["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"],
  comp1: ["MLDSA87-ECDSA-P384-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-P384-SHA512", "ML-DSA-44"],
};

const sets = [join(HERE, "fixtures", "ejbca-ce-9.6.3"), process.env.EJBCA_DIR].filter((d): d is string => !!d);

describe.each(sets.map((s) => [s] as const))("what EJBCA CE 9.6.3 made, read by /ca's checks: %s", (set) => {
  it("is the two hierarchies, and no more", () => {
    expect(readdirSync(set).sort()).toEqual(Object.keys(HIERARCHIES).sort());
  });

  describe.each(Object.entries(HIERARCHIES))("%s", (name, specs) => {
    const dir = join(set, name);
    const cert = (f: string): Certificate => readCertificate(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "CERTIFICATE")[0]);
    const certs = FILES.map(cert);
    const crl = (f: string) => readCrl(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "X509 CRL")[0]);
    const empty = crl("crl-empty");
    const revoked = crl("crl-revoked");
    const at = new Date(Math.max(empty.thisUpdate.getTime(), revoked.thisUpdate.getTime()) + 60_000);
    const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: certs[i], der: certs[i].raw })), madeAt: at } as unknown as Hierarchy;

    it(`has the keys it was asked for: ${specs.join(", ")}`, () => {
      expect(certs.map((c) => c.spkiOid)).toEqual(specs.map(oidOf));
    });

    it("passes every check /ca makes of its own path", () => {
      expect(checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`))).toEqual([]);
    });

    it("its CRL with no entry passes every check, and carries a cRLNumber", () => {
      expect(checkRevocation(empty, certs[3], certs[2], at).filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
      expect([empty.version, typeof empty.number, empty.revoked.length]).toEqual([2, "bigint", 0]);
    });

    it("its CRL listing the end entity fails only not revoked, as it must", () => {
      const checks = checkRevocation(revoked, certs[3], certs[2], at, empty.number);
      expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.notRevoked]);
      expect(revoked.revoked.map((r) => r.serial)).toEqual([certs[3].serial]);
    });

    it("a changed byte in the issuing CA's signature is refused", () => {
      const changed = Uint8Array.from(certs[2].raw);
      changed[changed.length - 1] ^= 0x01;
      const failing = checkCertificatePath([certs[0], certs[1], readCertificate(changed)], at, { endsWithEndEntity: false })[2]
        .filter((c) => !c.ok).map((c) => c.name);
      expect(failing.length).toBeGreaterThan(0);
      expect(failing.every((n) => /verif/.test(n))).toBe(true);
    });
  });
});
