/**
 * What pyca/cryptography makes, read by /ca's checks (checklist row 4.4h.49): an ML-DSA hierarchy of /ca's
 * shape -- a root (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an issuing CA (ML-DSA-65, pathLen 0) and an
 * end entity (ML-DSA-44) -- each tier but the root with the PKCS#10 request its issuer signed from, and two CRLs of
 * its issuing CA, one with no entry (cRLNumber 1) and the next listing the end entity (cRLNumber 2), as
 * tools/enterprise-pki/pyca_hierarchy.py makes them.
 *
 * Unlike cfssl's, pyca's CRLs are the v2 CRLs RFC 5280 section 5.2 describes, with a cRLNumber and the authority key
 * identifier: the empty one passes every check /ca makes of a CRL, and the one listing the end entity fails only "not
 * revoked", as it must, with its number increasing on the empty one's.
 *
 * fixtures/pyca-50.0.2/ holds a set made on 2026-12-03 with the cryptography 50.0.2 wheel that
 * tools/enterprise-pki/lamps-requirements.txt pinned with its hash then (the certificates, the requests and the CRLs;
 * the private keys were not kept). With PYCA_DIR set, the set the CI job enterprise-pki makes with the wheel that file
 * pins now, 51.0.1 since 2026-12-18, is checked too. Each set is checked at the time its CRLs were made, plus a minute, so the fixtures do not age out. The
 * other direction, pyca's X.509 verifier on /ca's own hierarchies, is tools/enterprise-pki/pyca_x509_agrees.py.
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

const dirs = [join(HERE, "fixtures", "pyca-50.0.2"), process.env.PYCA_DIR].filter((d): d is string => !!d);

describe.each(dirs.map((d) => [d] as const))("what pyca/cryptography made, read by /ca's checks: %s", (dir) => {
  const read = (name: string, label: string) => pemBlocks(readFileSync(join(dir, `${name}.pem`), "utf8"), label)[0];
  const certs: Certificate[] = FILES.map((f) => readCertificate(read(f, "CERTIFICATE")));
  const empty = readCrl(read("crl-empty", "X509 CRL"));
  const revoked = readCrl(read("crl-revoked", "X509 CRL"));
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

  it("its three requests pass every check /ca's CA makes of a request, and carry the keys their certificates certify", () => {
    FILES.slice(1).forEach((f, i) => {
      const req = readRequest(read(`${f}-request`, "CERTIFICATE REQUEST"));
      expect(checkRequest(req).filter((c) => !c.ok).map((c) => `${f}: ${c.name}: ${c.detail}`)).toEqual([]);
      expect(req.spkiOid).toBe(certs[i + 1].spkiOid);
      expect(req.publicKey).toEqual(certs[i + 1].publicKey);
    });
  });

  it("its CRL with no entry passes every check /ca makes of a CRL", () => {
    const checks = checkRevocation(empty, certs[3], certs[2], at);
    expect(checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
    expect([empty.version, empty.number, empty.revoked.length]).toEqual([2, 1n, 0]);
  });

  it("its next CRL, listing the end entity, fails only not revoked, as it must, its number increasing on the last", () => {
    const checks = checkRevocation(revoked, certs[3], certs[2], at, empty.number);
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.notRevoked]);
    expect(checks.find((c) => c.name === CRL_CHECK.increases)?.ok).toBe(true);
    expect([revoked.number, revoked.revoked.map((r) => r.serial)]).toEqual([2n, [certs[3].serial]]);
  });
});
