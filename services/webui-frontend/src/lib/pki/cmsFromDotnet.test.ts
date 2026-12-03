/**
 * What .NET 11's EnvelopedCms seals to /ca's ML-KEM certificates, read by /ca's own CMS code (checklist row 4.4h.51).
 *
 * In the CI job enterprise-pki, tools/dotnet-cms (run in the dotnet/sdk:11.0 container) seals a short message to the
 * end entity's ML-KEM-512, -768 and -1024 certificates that /ca's CMP exchanges issued (cmp/ml-dsa-<set>-certificate.pem
 * of what enterprisePkiExport.test.ts writes), naming the recipient by its subject key identifier.
 *
 * .NET 11 seals with HKDF with SHA-384 and AES-256 key wrap for every set, and the choice is fixed in its code
 * (ManagedPal.Kem.cs of System.Security.Cryptography.Pkcs). RFC 9936 section 2.1 makes HKDF with SHA-256 mandatory to
 * implement, and AES-128 key wrap for ML-KEM-512, and lets implementations support others. /ca reads only the mandatory
 * KDF (cms.test.ts holds it to refusing HKDF with SHA-384), so its opener finds the recipient by the subject key
 * identifier, checks kem and kemct, and stops at the kdf step, the only one that fails. Taking HKDF with SHA-384 where
 * /ca takes HKDF with SHA-256, the end entity's key in its seed form (cmp/ml-dsa-<set>-ee-kem.der, RFC 9935) opens each
 * envelope to .NET's message, so the difference is the KDF alone; another key of the same set does not unwrap. .NET in
 * turn reads /ca's envelopes, which use the mandatory algorithms (tools/dotnet-cms).
 *
 * Runs only with PKI_EXPORT_DIR (the export) and DOTNET_SEALED_DIR (what .NET wrote) set.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { aeskw, cbc } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { subjectKeyId } from "./build";
import { cmsOriForKemOtherInfo, MANDATORY_WRAP, OPEN_STEP, openEnvelope, readEnvelope } from "./cms";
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

/** RFC 9629 section 5 with HKDF-SHA384 in place of HKDF-SHA256: decapsulate, derive the KEK, unwrap, decrypt. */
function openWithSha384(der: Uint8Array, secretKey: Uint8Array, set: ReturnType<typeof holderFor>["set"]): Uint8Array {
  const env = readEnvelope(der);
  const r = env.kemRecipients[0];
  const sharedSecret = set.impl.decapsulate(r.kemct, secretKey);
  const kek = hkdf(sha384, sharedSecret, new Uint8Array(0), cmsOriForKemOtherInfo(r.wrapOid, r.kekLength, r.ukm), r.kekLength);
  const cek = aeskw(kek).decrypt(r.encryptedKey);
  return cbc(cek, env.iv).decrypt(env.encryptedContent);
}

describe.skipIf(!EXPORT || !SEALED)("what .NET 11 seals to /ca's ML-KEM certificates, read by /ca's CMS code", () => {
  it.each(SETS)("%s: HKDF with SHA-384 and AES-256 key wrap; /ca's opener stops at the kdf step alone", (set) => {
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
    expect(opened.content).toBeUndefined();
    expect(opened.steps.filter((s) => !s.ok).map((s) => s.name)).toEqual([OPEN_STEP.kdf]);
    expect(opened.steps.find((s) => !s.ok)!.detail).toContain(HKDF_SHA384);
  });

  it.each(SETS)("%s: with HKDF-SHA384 the end entity's key opens it to .NET's message; another key does not unwrap", (set) => {
    const label = `ml-dsa-${set}`;
    const der = readFileSync(join(SEALED, `${label}.der`));
    const holder = holderFor(label);
    expect(new TextDecoder().decode(openWithSha384(der, holder.secretKey, holder.set))).toBe(`sealed by .NET 11 to ${label}`);
    const other = holder.set.impl.keygen(new Uint8Array(64).fill(7)).secretKey;
    expect(() => openWithSha384(der, other, holder.set)).toThrow();
  });
});
