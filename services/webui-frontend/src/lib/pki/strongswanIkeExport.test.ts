/**
 * /ca issues the certificates two charon daemons authenticate each other with in IKEv2 (CI job images, checklist row
 * 4.4h.99). tools/strongswan-pki/ike_pair.sh has strongSwan 6.2.0's pki make each peer's key and PKCS#10 request (pki
 * --gen, pki --req) under STRONGSWAN_IKE_DIR/<kind>/, for two kinds:
 *   - ml-dsa: ML-DSA-65 keys, issued by an issuing CA of /ca's ML-DSA hierarchy (ML-DSA-87, -65, -65);
 *   - composite: id-MLDSA65-ECDSA-P384-SHA512 keys (RFC 10073), issued by an issuing CA of the page's default
 *     composites (id-MLDSA87-ECDSA-P384-SHA512, then id-MLDSA65-ECDSA-P384-SHA512 twice).
 * This reads each request with /ca's checks (it must pass every check /ca's CA makes of one), has /ca's issuing CA sign
 * an end-entity certificate for its key and subject (cA FALSE, digitalSignature), checks the path from /ca's root as
 * /ca checks its own, and writes the three CA certificates and the two end entities beside the requests. The private
 * keys never leave strongSwan; no CRL is written and charon is not asked for revocation.
 *
 * Without STRONGSWAN_IKE_DIR the file is skipped.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { issue, keyIdentifier, KU } from "./build";
import { checkRequest, readRequest } from "./csr";
import { pemBlocks, toPem } from "./der";
import { checkCertificatePath, COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy, type Hierarchy } from "./hierarchy";
import { readCertificate } from "./x509";

const OUT = process.env.STRONGSWAN_IKE_DIR;
const DAY_MS = 86_400_000;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const KINDS: [string, (at: Date) => Promise<Hierarchy>][] = [
  ["ml-dsa", async (at) => makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], at, random)],
  ["composite", (at) => makeHierarchy(COMPOSITE_DEFAULT, at, random)],
];

describe.skipIf(!OUT)("/ca issues the certificates of two charon daemons, from the requests strongSwan made", () => {
  it.each(KINDS)("%s", async (kind, hierarchy) => {
    const dir = join(OUT!, kind);
    const at = new Date();
    const h = await hierarchy(at);
    const cas = h.tiers.slice(0, 3);
    const notBefore = new Date(h.madeAt.getTime() - 60_000);
    for (const peer of ["alice", "bob"]) {
      const file = join(dir, `${peer}-request.pem`);
      expect(existsSync(file), `${file} (made by pki --req)`).toBe(true);
      const req = readRequest(pemBlocks(readFileSync(file, "utf8"), "CERTIFICATE REQUEST")[0]);
      expect(checkRequest(req).filter((c) => !c.ok).map((c) => `${peer}: ${c.name}: ${c.detail}`)).toEqual([]);
      const der = await issue({
        subject: { alg: { oid: req.spkiOid }, publicKey: req.publicKey, name: req.subject.raw, keyId: keyIdentifier(req.publicKey),
          spkiAlgorithm: req.spkiAlgorithm.raw },
        issuer: cas[2].party, notBefore, notAfter: new Date(h.madeAt.getTime() + 30 * DAY_MS), ca: false,
        usages: [KU.digitalSignature], random,
      });
      const cert = readCertificate(der);
      const failing = checkCertificatePath([...cas.map((t) => t.cert!), cert], new Date(at.getTime() + 60_000))[3]
        .filter((c) => !c.ok).map((c) => `${peer}: ${c.name}: ${c.detail}`);
      expect(failing).toEqual([]);
      writeFileSync(join(dir, `${peer}-cert.pem`), toPem("CERTIFICATE", der));
    }
    cas.forEach((t, i) => writeFileSync(join(dir, `ca-${i}.pem`), toPem("CERTIFICATE", t.der!)));
  }, 60_000);
});
