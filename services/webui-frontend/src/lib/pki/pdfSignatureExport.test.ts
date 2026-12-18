/**
 * What pyHanko 0.38.2 signs PDFs with in the CI job `pyhanko`, made by /ca's code, and the lab's own SignedData over
 * the byte range of a PDF pyHanko prepared (checklist rows 4.4f.31 and 4.4f.32). Two steps, each skipped without its
 * variable.
 *
 * With PYHANKO_EXPORT_DIR set, this writes under pyhanko/, checking the hierarchy first as /ca checks one:
 * - root.pem, intermediate.pem, issuing.pem and end-entity.pem: an ML-DSA hierarchy of /ca's (makeMlDsaHierarchy;
 *   ML-DSA-87 at the root, ML-DSA-65 below it), made now; the end entity asserts digitalSignature alone, as /ca issues
 *   it;
 * - end-entity.key: the end entity's private key, PKCS #8 in RFC 9881 section 6's seed form, read back first;
 * - other-end-entity.pem: a certificate the same issuing CA issues for another ML-DSA-65 key, of the same subject, for
 *   the cases that name the wrong certificate;
 * - other-root.pem: the root of a second hierarchy, of the same name and another key, for the cases checked against a
 *   trust anchor the signer does not chain to.
 *
 * With PYHANKO_LAB_SIGN_DIR set (the same directory, once tools/pyhanko/pyhanko_agrees.py's "sign" has written
 * lab-prepared.pdf, a PDF with a signature field and a /Contents of zeros), the lab reads the prepared PDF's /ByteRange
 * itself and makes two detached SignedData over the bytes it names (RFC 5652 section 5.2, RFC 9882): lab-ml-dsa-65.p7s,
 * signed by the end entity, with signed attributes (content-type, signing-time, message-digest with SHA-512,
 * CMSAlgorithmProtection) and the end entity, the intermediate and the issuing CA in its certificates; and
 * lab-wrong-certificate.p7s, signed with the same key but naming other-end-entity.pem, which carries it. Each is checked
 * by the page first, the first to verify and the second to fail at its signature, and each must fit the room pyHanko
 * reserved. "embed" then puts them in the prepared PDF.
 */
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { setByName } from "./build";
import { issueSigner } from "./cmsLab";
import { makeSignedData, mlDsaCmsSigner, verifySignedData } from "./cmsSigned";
import { equalBytes, octetString, oid, integer, pemBlocks, seq, tlv, toPem } from "./der";
import { checkPath, makeMlDsaHierarchy, TIERS } from "./hierarchy";
import { checkPrivateKey, readPrivateKeyInfo } from "./mldsaKeys";
import { readPdfSignature } from "./testPdfSignature";
import { readCertificate, type Certificate } from "./x509";

const EXPORT = process.env.PYHANKO_EXPORT_DIR;
const SIGN = process.env.PYHANKO_LAB_SIGN_DIR;
const SETS = ["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-65"] as const;
const FILES = ["root.pem", "intermediate.pem", "issuing.pem", "end-entity.pem"];
const ML_DSA_65 = setByName("ML-DSA-65");
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

describe.skipIf(!EXPORT)("/ca's ML-DSA hierarchy, written out for pyHanko", () => {
  it("writes the hierarchy, the end entity's key, another end entity and another root", async () => {
    const dir = join(EXPORT!, "pyhanko");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const write = (f: string, b: string) => writeFileSync(join(dir, f), b);
    const now = new Date();

    // makeMlDsaHierarchy draws each tier's 32-byte seed first, root first: the fourth is the end entity's.
    const seeds: Uint8Array[] = [];
    const h = makeMlDsaHierarchy(SETS, now, (n) => {
      const b = random(n);
      if (n === 32 && seeds.length < TIERS.length) seeds.push(b);
      return b;
    });
    expect(checkPath(h, now).flatMap((t) => [...t.request, ...t.checks]).filter((c) => !c.ok)).toEqual([]);
    h.tiers.forEach((t, i) => write(FILES[i], toPem("CERTIFICATE", t.der!)));
    const ee = h.tiers[3].cert!;
    expect(equalBytes(ML_DSA_65.impl.keygen(seeds[3]).publicKey, ee.publicKey)).toBe(true);
    const key = seq(integer(0), seq(oid(ML_DSA_65.oid)), octetString(tlv(0x80, seeds[3])));
    const read = readPrivateKeyInfo(key);
    expect([read.set.name, read.form]).toEqual(["ML-DSA-65", "seed"]);
    expect(checkPrivateKey(read, ee.publicKey).checks.filter((c) => !c.ok)).toEqual([]);
    write("end-entity.key", toPem("PRIVATE\x20KEY", key));

    // Another key of the same subject, its certificate from the same issuing CA.
    const other = await issueSigner("ML-DSA-65", h.tiers[2].party, { subject: ee.subject.raw, at: now });
    const otherCert = readCertificate(other.der);
    expect(equalBytes(otherCert.subject.raw, ee.subject.raw) && equalBytes(otherCert.issuer.raw, ee.issuer.raw)).toBe(true);
    expect(equalBytes(otherCert.publicKey, ee.publicKey)).toBe(false);
    write("other-end-entity.pem", toPem("CERTIFICATE", other.der));

    const second = makeMlDsaHierarchy(SETS, now, random);
    const otherRoot = second.tiers[0].cert!;
    expect(equalBytes(otherRoot.subject.raw, h.tiers[0].cert!.subject.raw)).toBe(true);
    expect(equalBytes(otherRoot.publicKey, h.tiers[0].cert!.publicKey)).toBe(false);
    write("other-root.pem", toPem("CERTIFICATE", second.tiers[0].der!));
  });
});

const pem = (dir: string, f: string) => readCertificate(pemBlocks(readFileSync(join(dir, f), "utf8"), "CERTIFICATE")[0]);

describe.skipIf(!SIGN)("the lab's SignedData over the byte range of the PDF pyHanko prepared", () => {
  it("reads the /ByteRange, signs what it names twice, and checks each SignedData before writing it", async () => {
    const dir = join(SIGN!, "pyhanko");
    const prepared = readPdfSignature(new Uint8Array(readFileSync(join(dir, "lab-prepared.pdf"))));
    expect(prepared.cms).toBeNull();
    const [, intermediate, issuing, ee] = FILES.map((f) => pem(dir, f));
    const otherEe = pem(dir, "other-end-entity.pem");
    const key = readPrivateKeyInfo(pemBlocks(readFileSync(join(dir, "end-entity.key"), "utf8"), "PRIVATE\x20KEY")[0]);
    const secretKey = key.set.impl.keygen(key.seed!).secretKey;
    expect(equalBytes(key.set.impl.keygen(key.seed!).publicKey, ee.publicKey)).toBe(true);

    const make = (cert: Certificate) => makeSignedData({
      content: prepared.signedBytes, detached: true, includeCertificates: true,
      extraCertificates: [intermediate.raw, issuing.raw],
      signers: [{ signer: mlDsaCmsSigner(ML_DSA_65, secretKey, cert), options: { signedAttributes: { signingTime: new Date() } } }],
    });
    const good = await make(ee);
    const wrong = await make(otherEe);
    const all = [intermediate, issuing, ee];
    const ok = verifySignedData(good, { content: prepared.signedBytes, certificates: all });
    expect([...ok.checks, ...ok.signers.flatMap((s) => s.checks)].filter((c) => !c.ok)).toEqual([]);
    expect([ok.status, ok.contentSource, ok.signers[0].digestAlgorithm]).toEqual(["verified", "given", "SHA-512"]);
    const refused = verifySignedData(wrong, { content: prepared.signedBytes, certificates: [...all, otherEe] });
    expect(refused.status).toBe("fails");
    expect([...refused.checks, ...refused.signers.flatMap((s) => s.checks)].filter((c) => !c.ok).map((c) => c.name))
      .toEqual(["the ML-DSA signature verifies"]);
    for (const der of [good, wrong]) expect(der.length).toBeLessThanOrEqual(prepared.capacity);
    writeFileSync(join(dir, "lab-ml-dsa-65.p7s"), good);
    writeFileSync(join(dir, "lab-wrong-certificate.p7s"), wrong);
  });
});
