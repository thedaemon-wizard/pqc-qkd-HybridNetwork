/**
 * What OpenBao's PKI secrets engine makes (2.7.3 for the fixtures below, 2.7.4 in the CI job openbao), read by /ca's checks (checklist row 4.4h.65): an ML-DSA hierarchy of
 * /ca's shape -- a root (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an issuing CA (ML-DSA-65, pathLen 0)
 * and an end entity (ML-DSA-44) -- the requests OpenBao made for its two CAs below the root, a second end entity issued
 * by a role left with OpenBao's default key usage, and two CRLs of the issuing CA, before and after the end entity is
 * revoked, as tools/enterprise-pki/openbao_hierarchy.py makes them.
 *
 * They agree with /ca: the path passes every check /ca makes of its own, each request every check its CA makes of a
 * request, the empty CRL every check of a CRL (OpenBao's CRLs are the v2 CRLs RFC 5280 section 5.2 describes, with a
 * cRLNumber and the authority key identifier), and the next fails only "not revoked", its number increasing on the last.
 *
 * One difference, pinned: a role left with its default key_usage (DigitalSignature, KeyAgreement, KeyEncipherment)
 * writes all three into an ML-DSA end entity as they are, and RFC 9881 section 5 says that an ML-DSA certificate's
 * keyUsage MUST NOT have keyEncipherment or keyAgreement set: that certificate fails "key usage allowed for an ML-DSA
 * key", and nothing else. The end entity whose role names DigitalSignature alone passes.
 *
 * fixtures/openbao-2.7.3/ holds a set made on 2026-12-04 by `bao server -dev` in OpenBao's own image of 2.7.3, pinned by
 * digest as the CI job pins it (the certificates, the requests and the CRLs; the keys stayed in OpenBao). With
 * OPENBAO_DIR set, the set the CI job openbao makes is checked too. Each set is checked a minute after its last CRL was
 * made, so the fixtures do not age out.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { checkRequest, readRequest } from "./csr";
import { pemBlocks } from "./der";
import { checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { basicConstraints, readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
/** id-ml-dsa-87, -65, -65 and -44 (RFC 9881), tier by tier. */
const ML_DSA = ["2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.17"];

const dirs = [join(HERE, "fixtures", "openbao-2.7.3"), process.env.OPENBAO_DIR].filter((d): d is string => !!d);

describe.each(dirs.map((d) => [d] as const))("what OpenBao made, read by /ca's checks: %s", (dir) => {
  const read = (name: string, label: string) => pemBlocks(readFileSync(join(dir, `${name}.pem`), "utf8"), label)[0];
  const certs: Certificate[] = FILES.map((f) => readCertificate(read(f, "CERTIFICATE")));
  const defaultUsage = readCertificate(read("3-end-entity-default-usage", "CERTIFICATE"));
  const empty = readCrl(read("crl-empty", "X509 CRL"));
  const revoked = readCrl(read("crl-revoked", "X509 CRL"));
  const at = new Date(revoked.thisUpdate.getTime() + 60_000);
  // The hierarchy as /ca holds its own, without the parties' keys, which checkPath does not use.
  const hierarchy = (tiers: Certificate[]) =>
    ({ tiers: TIERS.map((tier, i) => ({ tier, cert: tiers[i], der: tiers[i].raw })), madeAt: at }) as unknown as Hierarchy;
  const failing = (h: Hierarchy) => checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`));

  it("is an ML-DSA hierarchy of /ca's shape", () => {
    expect(certs.map((c) => c.spkiOid)).toEqual(ML_DSA);
    expect(certs.map((c) => basicConstraints(c))).toEqual([{ cA: true }, { cA: true, pathLen: 1 }, { cA: true, pathLen: 0 }, undefined]);
  });

  it("passes every check /ca makes of its own path", () => {
    expect(failing(hierarchy(certs))).toEqual([]);
  });

  it("its two CA requests pass every check /ca's CA makes of a request, and carry the keys their certificates certify", () => {
    ["1-intermediate", "2-issuing"].forEach((f, i) => {
      const req = readRequest(read(`${f}-request`, "CERTIFICATE REQUEST"));
      expect(checkRequest(req).filter((c) => !c.ok).map((c) => `${f}: ${c.name}: ${c.detail}`)).toEqual([]);
      expect(req.spkiOid).toBe(certs[i + 1].spkiOid);
      expect(req.publicKey).toEqual(certs[i + 1].publicKey);
    });
  });

  it("its CRL with no entry passes every check /ca makes of a CRL", () => {
    const checks = checkRevocation(empty, certs[3], certs[2], at);
    expect(checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
    expect([empty.version, empty.number !== undefined, empty.revoked.length]).toEqual([2, true, 0]);
  });

  it("its next CRL, listing the end entity, fails only not revoked, as it must, its number increasing on the last", () => {
    const checks = checkRevocation(revoked, certs[3], certs[2], at, empty.number);
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.notRevoked]);
    expect(checks.find((c) => c.name === CRL_CHECK.increases)?.ok).toBe(true);
    expect(revoked.revoked.map((r) => r.serial)).toEqual([certs[3].serial]);
  });

  it("the end entity of a role with OpenBao's default key usage fails only RFC 9881 section 5's key usage rule", () => {
    expect(failing(hierarchy([...certs.slice(0, 3), defaultUsage]))).toEqual([
      "end entity: key usage allowed for an ML-DSA key: keyUsage includes keyEncipherment, keyAgreement, which RFC 9881 section 5 does not allow",
    ]);
  });
});
