/**
 * Let's Encrypt's Boulder issues, and /ca's relying party verifies (checklist row 4.4h.91). The CI job boulder runs
 * Boulder v0.20261214.0 (submodules/boulder) from its own docker-compose.yml with its test/config-next configuration, a
 * test configuration of Boulder's and not what Let's Encrypt runs in production; there tools/boulder-acme has an
 * ML-DSA-44 ACME account get a Merkle Tree certificate for an ML-DSA-44 key under the profile mtcshortlived. With
 * BOULDER_MTC_DIR naming a directory holding that certificate (mtc.pem) and the certificate of the MTCA that profile
 * names, mtca-1 (mtca.pem, made afresh by Boulder's bsetup on each run), this reads the MTCA certificate as /ca's relying party is configured from one
 * (section 7.1 of draft-ietf-plants-merkle-tree-certs-09) and verifies the certificate by section 7.2: its CA ID is
 * 44947.4.1, its cosigner and subject keys ML-DSA-44, and the MTCA's own cosignature satisfies relyingPartyFromCa's
 * default policy. A copy with one byte of its ML-DSA-44 key changed gives another entry hash, so the cosignature no longer
 * holds and step 12 refuses it. Without BOULDER_MTC_DIR the file is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { pemBlocks, readOid } from "./der";
import { ID_ALG_MTC_PROOF, ID_ML_DSA_44, readMtcCaCertificate } from "./mtcCert";
import { relyingPartyFromCa, STEPS, verifyMtcCertificate } from "./mtcVerify";
import { taiToDotted } from "./tai";
import { readCertificate, subjectAltNames } from "./x509";

const DIR = process.env.BOULDER_MTC_DIR;

describe.skipIf(!DIR)("the Merkle Tree certificate Boulder issued to an ML-DSA-44 account, read by /ca's relying party", () => {
  const read = (name: string) => pemBlocks(readFileSync(join(DIR!, name), "utf8"), "CERTIFICATE")[0];

  it("verifies it by the MTCA's cosignature", () => {
    const ca = readMtcCaCertificate(read("mtca.pem"));
    expect(taiToDotted(ca.caId)).toBe("44947.4.1");
    expect(ca.cosignerAlgorithm).toBe(ID_ML_DSA_44);
    const der = read("mtc.pem");
    const cert = readCertificate(der);
    expect(cert.spkiOid).toBe(ID_ML_DSA_44);
    expect(readOid(cert.outerAlgorithm.children[0])).toBe(ID_ALG_MTC_PROOF);
    expect(subjectAltNames(cert)).toHaveLength(1);
    const v = verifyMtcCertificate(der, relyingPartyFromCa(ca));
    expect(v.ok, JSON.stringify(v.steps)).toBe(true);
    expect(v.by).toBe("cosignatures");
    expect(v.steps.map((s) => s.step)).toEqual(Object.values(STEPS));
  });

  it("refuses a copy with one byte of its ML-DSA-44 key changed, at the cosigner policy", () => {
    const ca = readMtcCaCertificate(read("mtca.pem"));
    const der = read("mtc.pem");
    const key = readCertificate(der).publicKey;
    const at = der.findIndex((_, i) => key.subarray(0, 32).every((b, j) => der[i + j] === b));
    expect(at).toBeGreaterThan(0);
    const changed = der.slice();
    changed[at] ^= 0x01;
    const v = verifyMtcCertificate(changed, relyingPartyFromCa(ca));
    expect(v.ok).toBe(false);
    expect(v.steps.at(-1)!.step).toBe(STEPS.cosigned);
    expect(v.steps.filter((s) => !s.ok)).toHaveLength(1);
  });
});
