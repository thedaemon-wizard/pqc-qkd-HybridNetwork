/**
 * What XiPKI 6.7.2's CA engine makes, read by /ca's checks (checklist row 4.4h.88). tools/enterprise-pki/xipki/ starts
 * the engine (CaManagerImpl, the class XiPKI's ca.war starts) in one Java process with an embedded H2 database and has
 * it make seven hierarchies of /ca's shape -- a root, an intermediate CA (pathLen 1), an issuing CA (pathLen 0) and an
 * end entity -- one in ML-DSA alone and six in RFC 10073's composites, the first in /ca's own default order, the other
 * five passing the 15 composites XiPKI signs with through the three CA tiers; each issuing CA's two CRLs, one with no
 * entry and one listing the end entity; one end entity of each of the 18 key types XiPKI accepts from the first
 * composite hierarchy's issuing CA; and two ML-KEM-768 end entities whose keys the CA makes.
 *
 * Every path passes every check /ca makes of its own hierarchy, and every CRL passes every check (XiPKI's CRLs carry a
 * cRLNumber), the one listing the end entity failing "not revoked" alone, as it must. Every end entity of the sweep
 * passes. Both ML-KEM end entities pass, the one made under this repository's kem768 profile and the one made under
 * XiPKI's own tls profile, keyEncipherment alone in each as RFC 9935 section 5 allows: 6.7.2 gives an ML-KEM key no
 * other key usage (xipki/xipki#406), where 6.7.1's tls profile added dataEncipherment, which /ca's check refused.
 * XiPKI 6.7.2 has none of RFC 10073's three RSA PKCS#1 v1.5 composites (.38, .42 and .44, commented out in its source).
 *
 * fixtures/xipki-6.7.2/ holds a set made on 2026-12-19 (UTC) with the release tarball (the certificates and CRLs; no
 * key was kept). With XIPKI_DIR set, the set the CI job enterprise-pki makes is checked too. Each set is checked at the
 * time its CRLs were made, plus a minute, so the fixtures do not age out.
 */
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { COMPOSITES } from "./composite";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { pemBlocks } from "./der";
import { checkCertificatePath, checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { keyUsage, readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
const ML_DSA: Record<string, string> = {
  MLDSA44: "2.16.840.1.101.3.4.3.17", MLDSA65: "2.16.840.1.101.3.4.3.18", MLDSA87: "2.16.840.1.101.3.4.3.19",
};
/** XiPKI's keyspec of each composite it signs with, and RFC 10073's name of the same algorithm. */
const XIPKI_COMPOSITE: Record<string, string> = {
  "MLDSA44-RSA2048": "id-MLDSA44-RSA2048-PSS-SHA256", "MLDSA44-ED25519": "id-MLDSA44-Ed25519-SHA512",
  "MLDSA44-P256": "id-MLDSA44-ECDSA-P256-SHA256", "MLDSA65-RSA3072": "id-MLDSA65-RSA3072-PSS-SHA512",
  "MLDSA65-RSA4096": "id-MLDSA65-RSA4096-PSS-SHA512", "MLDSA65-P256": "id-MLDSA65-ECDSA-P256-SHA512",
  "MLDSA65-P384": "id-MLDSA65-ECDSA-P384-SHA512", "MLDSA65-BP256": "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
  "MLDSA65-ED25519": "id-MLDSA65-Ed25519-SHA512", "MLDSA87-P384": "id-MLDSA87-ECDSA-P384-SHA512",
  "MLDSA87-BP384": "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "MLDSA87-ED448": "id-MLDSA87-Ed448-SHAKE256",
  "MLDSA87-RSA3072": "id-MLDSA87-RSA3072-PSS-SHA512", "MLDSA87-RSA4096": "id-MLDSA87-RSA4096-PSS-SHA512",
  "MLDSA87-P521": "id-MLDSA87-ECDSA-P521-SHA512",
};
const oidOf = (spec: string) => ML_DSA[spec] ?? COMPOSITES.find((c) => c.name === XIPKI_COMPOSITE[spec])!.oid;
/** The seven hierarchies, tier by tier, as tools/enterprise-pki/xipki is asked to make them in CI. */
const HIERARCHIES: Record<string, string[]> = {
  mldsa: ["MLDSA87", "MLDSA65", "MLDSA65", "MLDSA44"],
  comp1: ["MLDSA87-P384", "MLDSA65-P384", "MLDSA65-P384", "MLDSA44-P256"],
  comp2: ["MLDSA87-ED448", "MLDSA65-RSA4096", "MLDSA65-RSA3072", "MLDSA44-RSA2048"],
  comp3: ["MLDSA87-RSA4096", "MLDSA65-BP256", "MLDSA65-ED25519", "MLDSA44-ED25519"],
  comp4: ["MLDSA87-BP384", "MLDSA87-P521", "MLDSA87-RSA3072", "MLDSA65-P384"],
  comp5: ["MLDSA44-P256", "MLDSA44-RSA2048", "MLDSA44-ED25519", "MLDSA65-P256"],
  comp6: ["MLDSA65-P256", "MLDSA65-P256", "MLDSA65-P256", "MLDSA44-P256"],
};
const ML_KEM_768 = "2.16.840.1.101.3.4.4.2";

const sets = [join(HERE, "fixtures", "xipki-6.7.2"), process.env.XIPKI_DIR].filter((d): d is string => !!d);

describe.each(sets.map((s) => [s] as const))("what XiPKI 6.7.2 made, read by /ca's checks: %s", (set) => {
  it("is the seven hierarchies, the sweep of 18 and the two ML-KEM end entities, and no more", () => {
    expect(readdirSync(set).sort()).toEqual(Object.keys(HIERARCHIES).sort());
    expect(readdirSync(join(set, "comp1")).filter((f) => f.startsWith("sweep-"))).toHaveLength(18);
    expect(readdirSync(join(set, "mldsa")).filter((f) => f.startsWith("sweep-")).sort())
      .toEqual(["sweep-kem-kem768.pem", "sweep-kem-tlskem768.pem"]);
  });

  describe.each(Object.entries(HIERARCHIES))("%s", (name, specs) => {
    const dir = join(set, name);
    const cert = (f: string): Certificate => readCertificate(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "CERTIFICATE")[0]);
    const certs = FILES.map(cert);
    const crl = (f: string) => readCrl(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "X509 CRL")[0]);
    const empty = crl("crl-empty");
    const revoked = crl("crl-revoked");
    const at = new Date(empty.thisUpdate.getTime() + 60_000);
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
  });

  describe("comp1's issuing CA: one end entity of each of the 18 key types XiPKI accepts", () => {
    const dir = join(set, "comp1");
    const cert = (f: string): Certificate => readCertificate(pemBlocks(readFileSync(join(dir, f), "utf8"), "CERTIFICATE")[0]);
    const chain = FILES.slice(0, 3).map((f) => cert(`${f}.pem`));
    const at = new Date(cert("3-end-entity.pem").notBefore.getTime() + 120_000);
    const specs = [...Object.keys(ML_DSA), ...Object.keys(XIPKI_COMPOSITE)];

    it.each(specs)("%s passes every check of its path", (spec) => {
      const ee = cert(`sweep-${spec}.pem`);
      expect(ee.spkiOid).toBe(oidOf(spec));
      expect(checkCertificatePath([...chain, ee], at)[3].filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
    });
  });

  describe("two ML-KEM-768 end entities whose keys the CA made", () => {
    const dir = join(set, "mldsa");
    const cert = (f: string): Certificate => readCertificate(pemBlocks(readFileSync(join(dir, f), "utf8"), "CERTIFICATE")[0]);
    const chain = FILES.slice(0, 3).map((f) => cert(`${f}.pem`));
    const at = new Date(cert("3-end-entity.pem").notBefore.getTime() + 120_000);
    const failing = (f: string) => {
      const ee = cert(f);
      expect(ee.spkiOid).toBe(ML_KEM_768);
      return checkCertificatePath([...chain, ee], at)[3].filter((c) => !c.ok).map((c) => c.name);
    };

    it("under the kem768 profile (keyEncipherment alone), it passes every check", () => {
      expect(failing("sweep-kem-kem768.pem")).toEqual([]);
    });

    it("under XiPKI's own tls profile, it has keyEncipherment alone (RFC 9935 section 5) and passes every check", () => {
      expect(keyUsage(cert("sweep-kem-tlskem768.pem"))).toEqual(["keyEncipherment"]);
      expect(failing("sweep-kem-tlskem768.pem")).toEqual([]);
    });
  });
});
