/**
 * What .NET 11's EnvelopedCms seals to /ca's ML-KEM certificates, read by /ca's own CMS code (checklist row 4.4h.51).
 *
 * In the CI job enterprise-pki, tools/dotnet-cms (run in the dotnet/sdk:11.0 container) seals a short message to the
 * end entity's ML-KEM-512, -768 and -1024 certificates that /ca's CMP exchanges issued (cmp/ml-dsa-<set>-certificate.pem
 * of what enterprisePkiExport.test.ts writes), naming the recipient by its subject key identifier.
 *
 * .NET 11 seals with HKDF with SHA-384 and AES-256 key wrap for every set, and the choice is fixed in its code
 * (ManagedPal.Kem.cs of System.Security.Cryptography.Pkcs). RFC 9936 section 2.1 makes HKDF with SHA-256 mandatory to
 * implement, and AES-128 key wrap for ML-KEM-512, and lets implementations support others; /ca reads HKDF with SHA-384
 * and SHA-512 too (cms.test.ts), so with the end entity's key in its seed form (cmp/ml-dsa-<set>-ee-kem.der, RFC 9935)
 * its opener finds the recipient by the subject key identifier, passes every step and reads .NET's message, its kdf
 * step naming HKDF with SHA-384. Another key of the same set does not unwrap. .NET in turn reads /ca's envelopes, which
 * use the mandatory algorithms (tools/dotnet-cms).
 *
 * Runs only with PKI_EXPORT_DIR (the export) and DOTNET_SEALED_DIR (what .NET wrote) set.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { subjectKeyId } from "./build";
import { MANDATORY_WRAP, OPEN_STEP, openEnvelope, readEnvelope } from "./cms";
import { equalBytes, pemBlocks, readOid } from "./der";
import { readMlKemPrivateKeyInfo, type MlKemSetName } from "./mlkemKeys";
import { readCertificate } from "./x509";

const EXPORT = process.env.PKI_EXPORT_DIR ?? "";
const SEALED = process.env.DOTNET_SEALED_DIR ?? "";
const SETS: MlKemSetName[] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
/** id-alg-hkdf-with-sha384 (RFC 8619). */
const HKDF_SHA384 = "1.2.840.113549.1.9.16.3.29";
const AES256_WRAP = MANDATORY_WRAP["ML-KEM-768"].oid;

function holderFor(label: string) {
  const cmp = join(EXPORT, "enterprise-pki", "cmp");
  const key = readMlKemPrivateKeyInfo(readFileSync(join(cmp, `${label}-ee-kem.der`)));
  const certificate = readCertificate(pemBlocks(readFileSync(join(cmp, `${label}-certificate.pem`), "utf8"), "CERTIFICATE")[0]);
  const keyId = subjectKeyId(certificate);
  if (!key.seed || !keyId) throw new Error(`${label}: no seed or no subject key identifier`);
  return { set: key.set, secretKey: key.set.impl.keygen(Uint8Array.from(key.seed)).secretKey, keyId };
}

describe.skipIf(!EXPORT || !SEALED)("what .NET 11 seals to /ca's ML-KEM certificates, opened by /ca's CMS code", () => {
  it.each(SETS)("%s: HKDF with SHA-384 and AES-256 key wrap; every step passes and the message is .NET's", (set) => {
    const label = `ml-dsa-${set}`;
    const path = join(SEALED, `${label}.der`);
    expect(existsSync(path)).toBe(true);
    const der = readFileSync(path);
    const holder = holderFor(label);
    const env = readEnvelope(der);
    expect([env.type, env.kemRecipients.length, env.cipher]).toEqual(["enveloped", 1, "aes256-cbc"]);
    const r = env.kemRecipients[0];
    expect(r.kemOid).toBe(holder.set.oid);
    expect(equalBytes(r.keyId!, holder.keyId)).toBe(true);
    expect([readOid(r.kdf.children[0]), r.kdf.children.length, r.wrapOid, r.kekLength]).toEqual([HKDF_SHA384, 1, AES256_WRAP, 32]);
    const opened = openEnvelope(der, holder);
    expect(opened.steps.filter((s) => !s.ok).map((s) => `${s.name}: ${s.detail}`)).toEqual([]);
    expect(opened.steps.find((s) => s.name === OPEN_STEP.kdf)!.detail).toContain("HKDF with SHA-384");
    expect(new TextDecoder().decode(opened.content)).toBe(`sealed by .NET 11 to ${label}`);
  });

  it.each(SETS)("%s: opened with another key of the same set, it is refused at the key unwrap", (set) => {
    const label = `ml-dsa-${set}`;
    const holder = holderFor(label);
    const other = { ...holder, secretKey: holder.set.impl.keygen(new Uint8Array(64).fill(7)).secretKey };
    const opened = openEnvelope(readFileSync(join(SEALED, `${label}.der`)), other);
    expect(opened.content).toBeUndefined();
    expect(opened.steps.filter((s) => !s.ok).map((s) => s.name)).toEqual([OPEN_STEP.unwrap]);
  });
});
