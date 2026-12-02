/**
 * The CMP exchange of an ML-KEM certificate by the indirect method (RFC 9810): for each of
 * ML-KEM-512, -768 and -1024 the four messages go cr, cp, certConf, pkiconf between the end
 * entity and its issuing CA, every check passes and the CA publishes the certificate; the
 * messages are laid out and tagged as the CMP and CRMF modules say; and each way of
 * breaking the exchange stops the party `CMP_TAMPERS` names, at the message it names, on
 * the check that finds it, the certificate unpublished. A request in cmp2000 is answered
 * with the error RFC 9810 section 7 asks for: unsupportedVersion, in cmp2021, protected.
 */
import { describe, expect, it } from "vitest";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHMS } from "./build";
import {
  CERT_HASHES, certHashFor, CMP_CHECK, CMP_TAMPERS, errorBody, readCertConf, readCp, readCr, readError, readPkiMessage, runCmp, BODY,
  UNSUPPORTED_VERSION, type CmpTamperId,
} from "./cmp";
import { OPEN_STEP, readEnvelope } from "./cms";
import { context, decode, hex, oid, seq } from "./der";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy } from "./hierarchy";
import { ML_KEM_BY_NAME, type MlKemSetName } from "./mlkemKeys";
import { CMS_OID, TRAD_OID } from "./oids";
import { keyUsage, readCertificate } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 10, 30, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("cmp hierarchy"));
const LATER = new Date(h.madeAt.getTime() + 60_000);
const SETS: MlKemSetName[] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
const failing = (run: Awaited<ReturnType<typeof runCmp>>) => run.checks.filter((c) => !c.ok).map((c) => `${c.by} / ${c.on}: ${c.name}`);

describe.each(SETS)("%s, end to end", (name) => {
  const set = ML_KEM_BY_NAME[name];
  const running = runCmp(h, set, seeded(`cmp/${name}`), LATER);

  it("sends cr, cp, certConf and pkiconf between the end entity and the issuing CA, every check passing", async () => {
    const run = await running;
    expect(run.messages.map((m) => [m.name, m.from])).toEqual([
      ["cr", "end entity"], ["cp", "issuing CA"], ["certConf", "end entity"], ["pkiconf", "issuing CA"]]);
    expect(failing(run)).toEqual([]);
    expect(run.stop).toBeUndefined();
    expect(run.published).toBe(true);
    expect(run.opened.map((s) => s.name)).toEqual(Object.values(OPEN_STEP));
  });

  it("issues the end entity a certificate for its ML-KEM key, keyEncipherment alone, from the issuing CA", async () => {
    const run = await running;
    const cert = readCertificate(run.certificate!);
    const cr = readCr(readPkiMessage(run.messages[0].der).body);
    expect(hex(cert.publicKey)).toBe(hex(decode(cr.spki!).children[1].value.subarray(1)));
    expect(cert.spkiOid).toBe(set.oid);
    expect(keyUsage(cert)).toEqual(["keyEncipherment"]);
    expect(hex(cert.issuer.raw)).toBe(hex(h.tiers[2].cert!.subject.raw));
    expect(hex(cert.subject.raw)).toBe(hex(h.tiers[3].cert!.subject.raw));
  });

  it("wraps with the key RFC 9936 makes mandatory for the set, and encrypts the certificate with AES-CBC of the same size", async () => {
    const run = await running;
    const env = readCp(readPkiMessage(run.messages[1].der).body).envelopedData!;
    const e = readEnvelope(seq(oid(CMS_OID.envelopedData), context(0, env)));
    const wide = name !== "ML-KEM-512";
    expect([e.version, e.contentType, e.cipher, e.kemRecipients[0].wrapOid, e.kemRecipients[0].kekLength])
      .toEqual([3n, CMS_OID.data, wide ? "aes256-cbc" : "aes128-cbc", wide ? CMS_OID.aes256Wrap : CMS_OID.aes128Wrap, wide ? 32 : 16]);
    expect(e.kemRecipients[0].kemct.length).toBe(set.ctBytes);
  });
});

describe("the messages, as the CMP and CRMF modules lay them out", () => {
  const running = runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded("cmp/layout"), LATER);

  it("are cmp2021, share one transactionID, and chain each recipNonce to the nonce it answers", async () => {
    const run = await running;
    const read = run.messages.map((m) => readPkiMessage(m.der));
    expect(read.map((m) => m.pvno)).toEqual([3n, 3n, 3n, 3n]);
    expect(new Set(read.map((m) => hex(m.transactionID!))).size).toBe(1);
    for (let i = 1; i < 4; i++) expect(hex(read[i].recipNonce!)).toBe(hex(read[i - 1].senderNonce!));
    expect(read.map((m) => m.bodyType)).toEqual([BODY.cr, BODY.cp, BODY.certConf, BODY.pkiconf]);
  });

  it("asks for proof of possession by keyEncipherment, subsequentMessage encrCert: a2 03 81 01 00", async () => {
    const run = await running;
    const msg = readPkiMessage(run.messages[0].der).body.children[0];
    expect(hex(msg.children[1].raw)).toBe("a203810100");
    const template = msg.children[0].children[1];
    expect(template.children.map((c) => c.tag)).toEqual([0xa5, 0xa6]); // subject [5], publicKey [6]
  });

  it("returns the certificate as encryptedCert [1] holding EncryptedKey's envelopedData [0], an EnvelopedData's contents", async () => {
    const run = await running;
    const keyPair = readPkiMessage(run.messages[1].der).body.children[0].children[0].children[2];
    const encryptedCert = keyPair.children[0];
    expect([encryptedCert.tag, encryptedCert.children[0].tag]).toEqual([0xa1, 0xa0]);
    expect(encryptedCert.children[0].children[0].tag).toBe(0x02); // version 3, the first field of EnvelopedData
  });

  it("confirms with the certificate's SHA-512 hash and SHA-512 named in hashAlg, and is acknowledged with b3 02 05 00", async () => {
    const run = await running;
    const status = readCertConf(readPkiMessage(run.messages[2].der).body);
    expect([status.hashAlg, status.certReqId, hex(status.certHash)]).toEqual([TRAD_OID.sha512, 0n, hex(sha512(run.certificate!))]);
    const pkiconf = decode(run.messages[3].der).children[1];
    expect(hex(pkiconf.raw)).toBe("b3020500");
  });
});

describe("each way of breaking it", () => {
  const expected: Record<CmpTamperId, string[]> = {
    "cr-protection": [CMP_CHECK.protection],
    "cp-protection": [CMP_CHECK.protection],
    "kem-ciphertext": [OPEN_STEP.unwrap],
    "wrapped-key": [OPEN_STEP.unwrap],
    "other-key": [OPEN_STEP.unwrap],
    "cert-hash": [CMP_CHECK.certHash],
    "version": [CMP_CHECK.version],
  };

  it.each(CMP_TAMPERS.map((t) => [t.id, t] as const))("%s stops the party and message it names, unpublished", async (id, t) => {
    const run = await runCmp(h, ML_KEM_BY_NAME["ML-KEM-512"], seeded(`cmp/broken/${id}`), LATER, id);
    expect(run.stop).toMatchObject({ by: t.stops, on: t.on });
    expect(run.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(expected[id]);
    expect(run.published).toBe(false);
    expect(run.messages.map((m) => m.name)).not.toContain("pkiconf");
    expect(run.messages.at(-1)!.name).toBe(id === "version" ? "error" : t.on);
  });
});

describe("a request in cmp2000", () => {
  const running = runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded("cmp/version"), LATER, "version");

  it("is answered with an error, unsupportedVersion, and the end entity's checks of it pass", async () => {
    const run = await running;
    expect(run.messages.map((m) => [m.name, m.from])).toEqual([["cr", "end entity"], ["error", "issuing CA"]]);
    expect(run.stop).toEqual({ by: "issuing CA", on: "cr", why: CMP_CHECK.version });
    expect(run.checks.find((c) => c.name === CMP_CHECK.version && c.on === "cr")!.detail).toBe("pvno 2, cmp2000");
    const read = run.checks.filter((c) => c.on === "error");
    expect([read.every((c) => c.ok && c.by === "end entity"), read.map((c) => c.name)]).toEqual([true, [CMP_CHECK.body,
      CMP_CHECK.version, CMP_CHECK.protection, CMP_CHECK.signer, CMP_CHECK.transaction, CMP_CHECK.nonce, CMP_CHECK.unsupported]]);
  });

  it("in cmp2021, answering the request's transaction and nonce, its failInfo the one bit 22, DER 03 04 01 00 00 02", async () => {
    const run = await running;
    const cr = readPkiMessage(run.messages[0].der);
    const error = readPkiMessage(run.messages[1].der);
    expect([cr.pvno, error.pvno, error.bodyType]).toEqual([2n, 3n, BODY.error]);
    expect([hex(error.transactionID!), hex(error.recipNonce!)]).toEqual([hex(cr.transactionID!), hex(cr.senderNonce!)]);
    expect([hex(error.sender.raw), hex(error.recipient.raw)]).toEqual([hex(cr.recipient.raw), hex(cr.sender.raw)]);
    expect(hex(error.extraCerts[0])).toBe(hex(h.tiers[2].der!));
    expect(readError(error.body)).toEqual({ status: 2n, failInfo: [UNSUPPORTED_VERSION],
      statusString: ["pvno 2 is not supported; this CA supports cmp2021 (pvno 3) alone"] });
    expect(UNSUPPORTED_VERSION).toBe(22);
    expect(hex(decode(errorBody(UNSUPPORTED_VERSION, "x")).children[0].children[0].children[2].raw)).toBe("030401000002");
  });
});

describe("a hierarchy of the composite default", () => {
  it("runs the exchange with composite protection on both sides", async () => {
    const hc = await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("cmp/composite"));
    const run = await runCmp(hc, ML_KEM_BY_NAME["ML-KEM-1024"], seeded("cmp/composite/run"), new Date(hc.madeAt.getTime() + 60_000));
    expect(failing(run)).toEqual([]);
    expect(run.published).toBe(true);
    expect(readPkiMessage(run.messages[0].der).protectionAlg!.children.length).toBe(1);
  });
});

describe("the hash of certConf (RFC 9810 section 5.3.18)", () => {
  it("is SHA-512 named in hashAlg for ML-DSA, which names no hash, and a composite's own pre-hash without hashAlg", () => {
    for (const a of ALGORITHMS) {
      const { hash, inHashAlg } = certHashFor(a.oid);
      if (a.kind === "ml-dsa") expect([a.name, hash.name, inHashAlg]).toEqual([a.name, "SHA-512", true]);
      else expect([a.name, hash.name, inHashAlg]).toEqual([a.name, { SHA256: "SHA-256", SHA512: "SHA-512", SHAKE256: "SHAKE256/64" }[a.name.split("-").at(-1)!], false]);
    }
    expect(CERT_HASHES.find((h) => h.name === "SHAKE256/64")!.hash(new Uint8Array(1)).length).toBe(64);
  });

  const issuedBy = async (issuing: string) => {
    const algs = ["id-MLDSA87-ECDSA-P384-SHA512", "id-MLDSA65-ECDSA-P384-SHA512", issuing, "id-MLDSA44-ECDSA-P256-SHA256"];
    const hc = await makeHierarchy(algs, AT, seeded(`cmp/hash/${issuing}`));
    return runCmp(hc, ML_KEM_BY_NAME["ML-KEM-768"], seeded(`cmp/hash/${issuing}/run`), new Date(hc.madeAt.getTime() + 60_000));
  };

  it.each([
    ["id-MLDSA44-ECDSA-P256-SHA256", (m: Uint8Array) => sha256(m)],
    ["id-MLDSA87-Ed448-SHAKE256", (m: Uint8Array) => shake256(m, { dkLen: 64 })],
    ["id-MLDSA65-ECDSA-P256-SHA512", (m: Uint8Array) => sha512(m)],
  ] as const)("a certificate %s signed is confirmed with that hash and no hashAlg, and published", async (issuing, hash) => {
    const run = await issuedBy(issuing);
    expect(failing(run)).toEqual([]);
    const status = readCertConf(readPkiMessage(run.messages[2].der).body);
    expect([status.hashAlg, hex(status.certHash)]).toEqual([undefined, hex(hash(run.certificate!))]);
    expect(run.checks.find((c) => c.name === CMP_CHECK.hashAlg)!.detail).toMatch(/no hashAlg, as RFC 9810 section 5\.3\.18 asks/);
    expect(run.published).toBe(true);
  });
});
