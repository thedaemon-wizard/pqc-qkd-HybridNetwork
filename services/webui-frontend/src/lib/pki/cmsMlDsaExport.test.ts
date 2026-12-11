/**
 * /pki's CMS SignedData with ML-DSA alone (RFC 9882), written out for wolfSSL 5.9.4 in the CI job `wolfssl` (checklist
 * row 4.4f.27). With PKI_EXPORT_DIR set, this writes under wolfssl/cms-ml-dsa/:
 * - content.txt, the content every SignedData signs, carried or detached;
 * - ml-dsa-44.pem, ml-dsa-65.pem and ml-dsa-87.pem: an ML-DSA-87 CA's end entities, made now, each with its private key
 *   (ml-dsa-*.key, PKCS #8 in RFC 9881 section 6's seed form, which the page reads back first), so that wolfSSL can
 *   sign as them too; their certificates carry a subjectKeyIdentifier, as /pki's do;
 * - SignedData the page makes and checks first, every one of which wolfSSL must verify: for each set, one with signed
 *   attributes (content-type, message-digest with SHA-512, CMSAlgorithmProtection) and one without (the signature over
 *   the content, SHA-512 named in digestAlgorithm as RFC 9882 section 3.3 asks); ML-DSA-65 detached; ML-DSA-87 with
 *   SHAKE256, which section 3.3 says SHOULD be supported; ML-DSA-44 naming its signer by subjectKeyIdentifier; and three
 *   wolfSSL must refuse: ML-DSA-65 with one bit of the content changed, ML-DSA-65 with one bit of the signature changed,
 *   and ML-DSA-87 without signed attributes and one bit of the signature changed;
 * - cases.tsv: "<file> <content file, or - when it is carried> <certificate> <verifies or refused>" for
 *   tools/enterprise-pki/wolfssl_pki.c's cms-verify;
 * - sign.tsv: "<file> <certificate> <key> <mode>", what wolfSSL then makes for the page to read
 *   (cmsMlDsaFromWolfssl.test.ts): SHA-512 with its default NULL digest parameters and without them, SHAKE256,
 *   detached, without signed attributes, and naming the signer by subjectKeyIdentifier.
 * Without PKI_EXPORT_DIR the file is skipped.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { mlDsaParty, setByName, type SetName } from "./build";
import { issueSigner, type IssuedSigner } from "./cmsLab";
import { DIGEST_BY_NAME } from "./cmsDigests";
import { makeSignedData, verifySignedData, withContentChanged, withSignatureChanged, type SignerInfoOptions } from "./cmsSigned";
import { equalBytes, integer, octetString, oid, seq, tlv, toPem } from "./der";
import { checkPrivateKey, readPrivateKeyInfo } from "./mldsaKeys";
import { readCertificate } from "./x509";

const OUT = process.env.PKI_EXPORT_DIR;
const CONTENT = new TextEncoder().encode("A contract /pki and wolfSSL 5.9.4 each sign with ML-DSA alone\n");
const SETS: SetName[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const stem = (set: SetName) => set.toLowerCase();

/** A signer of `set` the CA issues, its key from a seed kept here: issueSigner draws the 32-byte seed first. */
async function signerWithSeed(set: SetName, ca: ReturnType<typeof mlDsaParty>): Promise<IssuedSigner & { key: Uint8Array }> {
  const seed = random(32);
  let first = true;
  const issued = await issueSigner(set, ca, { random: (n) => (first && n === 32 ? ((first = false), seed) : random(n)) });
  const cert = readCertificate(issued.der);
  expect(equalBytes(setByName(set).impl.keygen(seed).publicKey, cert.publicKey)).toBe(true);
  const key = seq(integer(0), seq(oid(setByName(set).oid)), octetString(tlv(0x80, seed)));
  const read = readPrivateKeyInfo(key);
  expect([read.set.name, read.form]).toEqual([set, "seed"]);
  expect(checkPrivateKey(read, cert.publicKey).checks.filter((c) => !c.ok)).toEqual([]);
  return { ...issued, key };
}

describe.skipIf(!OUT)("/pki's CMS SignedData with ML-DSA alone, written out for wolfSSL", () => {
  it("writes the certificates and keys, the page's SignedData, and what wolfSSL is to check and make", async () => {
    const dir = join(OUT!, "wolfssl", "cms-ml-dsa");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const write = (f: string, b: Uint8Array | string) => writeFileSync(join(dir, f), b);
    write("content.txt", CONTENT);
    const ca = mlDsaParty("ML-DSA-87", "Lab CMS CA (simulated)", random);
    const signers = {} as Record<SetName, IssuedSigner & { key: Uint8Array }>;
    for (const set of SETS) {
      signers[set] = await signerWithSeed(set, ca);
      write(`${stem(set)}.pem`, toPem("CERTIFICATE", signers[set].der));
      write(`${stem(set)}.key`, toPem("PRIVATE\x20KEY", signers[set].key));
    }
    const certs = SETS.map((s) => readCertificate(signers[s].der));

    const cases: string[] = [];
    /** Makes a SignedData, checks it as the page does, and writes it with the line wolfSSL is held to. */
    const make = async (file: string, set: SetName, o: SignerInfoOptions, detached = false, expected = "verifies",
      breakIt?: (der: Uint8Array) => Uint8Array) => {
      const good = await makeSignedData({ content: CONTENT, detached, includeCertificates: true,
        signers: [{ signer: signers[set].signer, options: o }] });
      const ok = verifySignedData(good, { content: detached ? CONTENT : undefined, certificates: certs });
      expect([...ok.checks, ...ok.signers.flatMap((x) => x.checks)].filter((c) => !c.ok)).toEqual([]);
      expect(ok.status).toBe("verified");
      const der = breakIt ? breakIt(good) : good;
      if (breakIt) expect(verifySignedData(der, { content: detached ? CONTENT : undefined, certificates: certs }).status).toBe("fails");
      write(file, der);
      cases.push([file, detached ? "content.txt" : "-", `${stem(set)}.pem`, expected].join("\t"));
    };
    for (const set of SETS) {
      await make(`${stem(set)}-attrs.p7s`, set, {});
      await make(`${stem(set)}-direct.p7s`, set, { signedAttributes: false });
    }
    await make("ml-dsa-65-detached.p7s", "ML-DSA-65", {}, true);
    await make("ml-dsa-87-shake256.p7s", "ML-DSA-87", { digest: DIGEST_BY_NAME.SHAKE256 });
    await make("ml-dsa-44-ski.p7s", "ML-DSA-44", { sid: "subjectKeyIdentifier" });
    await make("ml-dsa-65-content-changed.p7s", "ML-DSA-65", {}, false, "refused", withContentChanged);
    await make("ml-dsa-65-signature-changed.p7s", "ML-DSA-65", {}, false, "refused", (d) => withSignatureChanged(d));
    await make("ml-dsa-87-direct-signature-changed.p7s", "ML-DSA-87", { signedAttributes: false }, false, "refused",
      (d) => withSignatureChanged(d));
    write("cases.tsv", cases.join("\n") + "\n");
    expect(cases).toHaveLength(12);

    // What wolfSSL makes for the page: each mode of tools/enterprise-pki/wolfssl_pki.c's cms-sign.
    const sign = [["ml-dsa-44", "sha512"], ["ml-dsa-65", "sha512-absent"], ["ml-dsa-87", "sha512-absent"], ["ml-dsa-87", "shake256"],
      ["ml-dsa-65", "detached"], ["ml-dsa-44", "direct"], ["ml-dsa-87", "direct"], ["ml-dsa-65", "ski"]]
      .map(([s, mode]) => [`wolfssl-${s}-${mode}.p7s`, `${s}.pem`, `${s}.key`, mode].join("\t"));
    write("sign.tsv", sign.join("\n") + "\n");
  });
});
