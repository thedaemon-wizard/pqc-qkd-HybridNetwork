/**
 * `/ca`'s ML-DSA hierarchy, written out with its issuing CA's private key, for another implementation to sign the
 * issuing CA's CRLs with: wolfSSL 5.9.4 in the CI job `wolfssl` (checklist row 4.4h.93; tools/enterprise-pki/wolfssl_pki.c's
 * crl). With PKI_EXPORT_DIR set, /ca's code makes the hierarchy it makes of its own (an ML-DSA-87 root, two ML-DSA-65
 * CAs, an ML-DSA-44 end entity), the issuing CA's key from a seed this file keeps, and writes under wolfssl/crl/:
 * 0-root.pem, 1-intermediate.pem, 2-issuing.pem and 3-end-entity.pem, and 2-issuing.key, the issuing CA's key, PKCS #8
 * in RFC 9881 section 6's seed form, which the page reads back first. The hierarchy, its own CRL included, passes every
 * check /ca makes before anything is written. Without PKI_EXPORT_DIR the file is skipped.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { mlDsaParty } from "./build";
import { equalBytes, integer, octetString, oid, seq, tlv, toPem } from "./der";
import { checkPath, COMMON_NAME, hierarchyOf } from "./hierarchy";
import { checkPrivateKey, ML_DSA, readPrivateKeyInfo } from "./mldsaKeys";

const OUT = process.env.PKI_EXPORT_DIR;
const ML_DSA_65 = ML_DSA["2.16.840.1.101.3.4.3.18"];
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

describe.skipIf(!OUT)("/ca's hierarchy and its issuing CA's key, written out for wolfSSL to sign CRLs with", () => {
  it("writes the four tiers and the issuing CA's key in the seed form", async () => {
    const dir = join(OUT!, "wolfssl", "crl");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const seed = random(32);
    const parties = [mlDsaParty("ML-DSA-87", COMMON_NAME.root, random), mlDsaParty("ML-DSA-65", COMMON_NAME.intermediate, random),
      mlDsaParty("ML-DSA-65", COMMON_NAME.issuing, () => seed), mlDsaParty("ML-DSA-44", COMMON_NAME["end entity"], random)];
    const h = await hierarchyOf(parties, new Date(), random);
    const failing = checkPath(h, new Date(h.madeAt.getTime() + 60_000))
      .flatMap((r) => [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`));
    expect(failing).toEqual([]);
    const issuing = h.tiers[2].cert!;
    expect(issuing.spkiOid).toBe(ML_DSA_65.oid);
    expect(equalBytes(ML_DSA_65.impl.keygen(seed).publicKey, issuing.publicKey)).toBe(true);
    const key = seq(integer(0), seq(oid(ML_DSA_65.oid)), octetString(tlv(0x80, seed)));
    expect(checkPrivateKey(readPrivateKeyInfo(key), issuing.publicKey).checks.filter((c) => !c.ok)).toEqual([]);
    ["0-root", "1-intermediate", "2-issuing", "3-end-entity"].forEach((stem, i) =>
      writeFileSync(join(dir, `${stem}.pem`), toPem("CERTIFICATE", h.tiers[i].der!)));
    writeFileSync(join(dir, "2-issuing.key"), toPem("PRIVATE\x20KEY", key));
  });
});
