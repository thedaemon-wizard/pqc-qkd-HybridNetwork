/**
 * /pki's CMS SignedData with Composite ML-DSA (RFC 10082), written out for Bouncy Castle 1.87 in the CI job
 * `enterprise-pki` (checklist row 4.4f.22). With PKI_EXPORT_DIR set, this writes under enterprise-pki/cms-signed/:
 * - for each of RFC 10073's 18 composites, its Appendix E certificate (<name>.pem) and its private key as Appendix E
 *   prints it in PKCS #8 (<name>.key), so that Bouncy Castle signs with the same key the page does;
 * - content.txt, the message both sign;
 * - the page's SignedData for each composite, each checked by the page first: <name>.p7s with signed attributes and the
 *   certificate, <name>-bare.p7s without signed attributes, and <name>-content.p7s, <name>-mldsa.p7s and
 *   <name>-traditional.p7s, the first with one bit changed in the content, the ML-DSA half or the traditional half;
 * - rfc10082-appendix-b.p7s, RFC 10082's own example, which verifies with id-MLDSA65-ECDSA-P256-SHA512.pem;
 * - protection.p7s, signed with id-MLDSA65-ECDSA-P256-SHA512 but its CMSAlgorithmProtection attribute naming
 *   id-MLDSA65-ECDSA-P384-SHA512: the algorithm substitution RFC 6211 makes a verifier refuse;
 * - ski.p7s, signed by the end entity of a /pki chain made now (id-MLDSA65-ECDSA-P256-SHA512 under ML-DSA-65) and
 *   naming it by its subjectKeyIdentifier, SignedData and SignerInfo version 3, with that end entity's ski-leaf.pem;
 * - cases.tsv: each SignedData, the certificate to check it with, and whether it verifies.
 * Without PKI_EXPORT_DIR the file is skipped.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  compositeSignedData, signerOf, verifySignedData, withContentChanged, withSignatureHalfChanged,
} from "./cmsSigned";
import { makeChain } from "./build";
import { COMPOSITES, COMPOSITE_BY_NAME, readCompositePrivateKey } from "./composite";
import { fromBase64, toPem } from "./der";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";
import { SIGNED_DATA, SIGNER_TCID } from "./vectors/rfc10082AppendixB";
import { readCertificate, type Certificate } from "./x509";

const OUT = process.env.PKI_EXPORT_DIR;
const verifyCompositeSignedData = (der: Uint8Array, cert: Certificate) => verifySignedData(der, { certificates: [cert] });
const CONTENT = new TextEncoder().encode("A message the CA Lab and Bouncy Castle 1.87 each sign with a Composite ML-DSA key\n");

describe.skipIf(!OUT)("/pki's CMS SignedData with Composite ML-DSA, written out", () => {
  it("writes the certificates and keys, the content, the page's SignedData and the cases", async () => {
    const dir = join(OUT!, "enterprise-pki", "cms-signed");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const write = (f: string, b: Uint8Array | string) => writeFileSync(join(dir, f), b);
    write("content.txt", CONTENT);
    const cases: string[] = [];
    for (const alg of COMPOSITES) {
      const t = APPENDIX_E.tests.find((x) => x.tcId === alg.name)!;
      const certDer = fromBase64(t.x5c);
      const cert = readCertificate(certDer);
      write(`${alg.name}.pem`, toPem("CERTIFICATE", certDer));
      write(`${alg.name}.key`, toPem("PRIVATE\x20KEY", fromBase64(t.sk_pkcs8)));
      const signer = signerOf(await readCompositePrivateKey(alg, fromBase64(t.sk)));
      const made = await compositeSignedData(signer, cert, CONTENT, { signedAttributes: { signingTime: new Date() }, includeCertificate: true });
      const bare = await compositeSignedData(signer, cert, CONTENT, { signedAttributes: false });
      const variants: [string, Uint8Array, "verifies" | "refused"][] = [
        [`${alg.name}.p7s`, made, "verifies"],
        [`${alg.name}-bare.p7s`, bare, "verifies"],
        [`${alg.name}-content.p7s`, withContentChanged(made), "refused"],
        [`${alg.name}-mldsa.p7s`, withSignatureHalfChanged(made, alg, "mldsa"), "refused"],
        [`${alg.name}-traditional.p7s`, withSignatureHalfChanged(made, alg, "traditional"), "refused"],
      ];
      for (const [file, der, expected] of variants) {
        expect(verifyCompositeSignedData(der, cert).ok ? "verifies" : "refused", file).toBe(expected);
        write(file, der);
        cases.push(`${file}\t${alg.name}.pem\t${expected}`);
      }
    }
    const appendixB = fromBase64(SIGNED_DATA);
    expect(verifyCompositeSignedData(appendixB, readCertificate(fromBase64(APPENDIX_E.tests.find((x) => x.tcId === SIGNER_TCID)!.x5c))).ok).toBe(true);
    write("rfc10082-appendix-b.p7s", appendixB);
    cases.push(`rfc10082-appendix-b.p7s\t${SIGNER_TCID}.pem\tverifies`);
    const p256 = "id-MLDSA65-ECDSA-P256-SHA512";
    const p256Cert = readCertificate(fromBase64(APPENDIX_E.tests.find((x) => x.tcId === p256)!.x5c));
    const protection = await compositeSignedData(
      signerOf(await readCompositePrivateKey(COMPOSITE_BY_NAME[p256], fromBase64(APPENDIX_E.tests.find((x) => x.tcId === p256)!.sk))),
      p256Cert, CONTENT, { protectionSignatureAlgorithm: COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P384-SHA512"].oid });
    expect(verifyCompositeSignedData(protection, p256Cert).ok).toBe(false);
    write("protection.p7s", protection);
    cases.push(`protection.p7s\t${p256}.pem\trefused`);
    const chain = await makeChain("ML-DSA-65", "id-MLDSA65-ECDSA-P256-SHA512");
    const ski = await compositeSignedData({ alg: COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P256-SHA512"], sign: chain.leaf.sign }, chain.leaf.cert, CONTENT,
      { signedAttributes: { signingTime: new Date() }, sid: "subjectKeyIdentifier" });
    expect(verifyCompositeSignedData(ski, chain.leaf.cert).ok).toBe(true);
    write("ski.p7s", ski);
    write("ski-leaf.pem", toPem("CERTIFICATE", chain.leaf.der));
    cases.push("ski.p7s\tski-leaf.pem\tverifies");
    write("cases.tsv", `${cases.join("\n")}\n`);
    expect(cases).toHaveLength(COMPOSITES.length * 5 + 3);
  }, 120_000);
});
