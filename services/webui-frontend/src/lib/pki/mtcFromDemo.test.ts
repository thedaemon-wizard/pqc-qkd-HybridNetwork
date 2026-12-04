/**
 * The other direction of checklist row 4.4h.28: the PLANTS working group's demo issues, and /ca's relying party
 * verifies. With MTC_DEMO_DIR naming the directory where the CI job enterprise-pki ran `demo generate` on the
 * configuration mtcExport.test.ts writes (config.json; out/, what the demo wrote; generate.txt, what it printed), this
 * reads the demo's CA certificate as /ca's relying party is configured from one (section 7.1), takes the witnesses'
 * keys from the configuration's test-only seeds, trusts the landmark subtrees the demo printed, and verifies each of its
 * certificates by section 7.2: the standalone ones by their cosignatures, the landmark-relative ones by a trusted
 * subtree. The CERTIFICATE PROPERTIES block the demo writes beside each must carry, byte for byte, the trust anchor ID
 * and group patterns /ca computes for that kind of certificate (draft-ietf-plants-merkle-tree-certs-09 section 8.2.1,
 * draft-ietf-tls-trust-anchor-ids-08 section 7). The demo, written for TAI -07, also writes -07's
 * trust_anchor_negotiation property (type 2, empty) beside each landmark-relative certificate; -08 reserves that type
 * and a reader ignores it, so it must be there exactly so, and nothing else may be. Without MTC_DEMO_DIR the file is
 * skipped.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { setByName } from "./build";
import { decode, fromBase64, hex, pemBlocks } from "./der";
import { mtcCaExtensionValue, readMtcCaCertificate, ID_PE_MTC_CA_SHA256 } from "./mtcCert";
import { landmarkRelativeCandidate, standaloneCandidate } from "./mtcSelect";
import { relyingPartyFromCa, verifyMtcCertificate, type CosignerPolicy } from "./mtcVerify";
import { decodeCertificateProperties, encodeCertificateProperties, RESERVED_PROPERTY_TYPE, taiFromDotted, taiToDotted } from "./tai";
import { readCertificate } from "./x509";

const DIR = process.env.MTC_DEMO_DIR;

describe.skipIf(!DIR)("certificates the PLANTS demo issues, verified by /ca's relying party", () => {
  it("verifies every standalone certificate by its cosignatures and every landmark-relative one by a trusted subtree, with /ca's certificate properties", () => {
    const config = JSON.parse(readFileSync(join(DIR!, "config.json"), "utf8")) as {
      Cosigners: { CosignerID: string; PrivateKey: string }[];
    };
    // The test-only seeds are the last 32 bytes of each PKCS#8 (RFC 9881's seed form); the configuration names mldsa44.
    const mlDsa44 = setByName("ML-DSA-44");
    const keys = config.Cosigners.map((c) => ({
      id: taiFromDotted(c.CosignerID),
      publicKey: ml_dsa44.keygen(fromBase64(c.PrivateKey).subarray(-32)).publicKey,
      set: mlDsa44,
    }));
    const caDer = pemBlocks(readFileSync(join(DIR!, "out", "ca_cert.pem"), "utf8"), "CERTIFICATE")[0];
    const ca = readMtcCaCertificate(caDer);
    expect(taiToDotted(ca.caId)).toBe("32473.1");
    expect(hex(ca.cosignerPublicKey)).toBe(hex(keys[0].publicKey));
    expect([ca.minSerial, ca.maxSerial]).toEqual([2n ** 48n, 2n ** 49n - 1n]);
    // The demo's Merkle Tree CA extension is the one /ca would write for the same serial range.
    const ext = readCertificate(caDer).extensions.find((e) => e.oid === ID_PE_MTC_CA_SHA256)!;
    expect(hex(ext.value)).toBe(hex(mtcCaExtensionValue(mlDsa44, ca.minSerial, ca.maxSerial)));

    const policy: CosignerPolicy = { atLeast: 2, of: [{ cosigner: ca.caId }, { atLeast: 1, of: keys.slice(1).map((k) => ({ cosigner: k.id })) }] };
    const rp = relyingPartyFromCa(ca, { cosigners: keys.slice(1), policy });
    for (const m of readFileSync(join(DIR!, "generate.txt"), "utf8").matchAll(/Landmark subtree \[(\d+), (\d+)\) with hash (\S+)/g)) {
      rp.trustedSubtrees.push({ logNumber: 1, start: BigInt(m[1]), end: BigInt(m[2]), hash: fromBase64(m[3]) });
    }
    expect(rp.trustedSubtrees).toHaveLength(2);

    const files = readdirSync(join(DIR!, "out")).filter((f) => /^cert_\d+_\d\.pem$/.test(f)).sort();
    expect(files).toHaveLength(16);
    const standalone = hex(encodeCertificateProperties(standaloneCandidate(ca.caId).properties));
    const relativeProps = landmarkRelativeCandidate(ca.caId, 1, 1).properties;
    // What the demo writes for a landmark-relative certificate: /ca's two properties and -07's type 2, empty.
    const relative = hex(encodeCertificateProperties({ ...relativeProps, others: [{ type: RESERVED_PROPERTY_TYPE, data: new Uint8Array(0) }] }));
    const seen = { cosignatures: 0, subtree: 0 };
    for (const f of files) {
      const text = readFileSync(join(DIR!, "out", f), "utf8");
      const cert = pemBlocks(text, "CERTIFICATE")[0];
      const props = hex(pemBlocks(text, "CERTIFICATE PROPERTIES")[0]);
      const v = verifyMtcCertificate(cert, rp);
      expect(v.ok, `${f}: ${v.steps.at(-1)?.detail}`).toBe(true);
      if (f.endsWith("_0.pem")) {
        expect(v.by, f).toBe("cosignatures");
        expect(props, f).toBe(standalone);
        seen.cosignatures++;
      } else {
        expect(v.by, f).toBe("trusted subtree");
        expect(props, f).toBe(relative);
        // Read as -08 reads it: the reserved type is set aside, and the rest is exactly /ca's.
        const read = decodeCertificateProperties(pemBlocks(text, "CERTIFICATE PROPERTIES")[0]);
        expect(hex(encodeCertificateProperties({ id: read.id, groups: read.groups })), f).toBe(hex(encodeCertificateProperties(relativeProps)));
        seen.subtree++;
      }
      expect(decode(cert).children.length).toBe(3);
    }
    expect(seen).toEqual({ cosignatures: 8, subtree: 8 });
  });
});
