/**
 * A first certificate by CMP for an end entity that holds none, its messages protected with PBMAC1 from a shared
 * secret (RFC 9810 Appendix C.4, RFC 9481 section 6.1.2): for each ML-DSA set, each hash and both kinds of hierarchy
 * the four messages go ir, ip, certConf, pkiconf between the end entity and the issuing CA, every check passes and the
 * CA publishes the certificate; the messages are laid out and tagged as the CMP and CRMF modules say; PBMAC1 is what
 * Node's own PBKDF2 and HMAC (OpenSSL's) compute; the parameters a party refuses are the ones the lab says, each with
 * where its number comes from; and each way of breaking the exchange stops the party `CMP_MAC_TAMPERS` names, on the
 * check that finds it, the CA answering with the failInfo it names, the certificate unpublished.
 */
import { createHmac, pbkdf2Sync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ALGORITHM_BY_OID, SET_NAMES, setByName } from "./build";
import { FAIL_INFO, failInfo, readCertConf, readError, readPkiMessage, runCmp } from "./cmp";
import {
  caAnswersIr, checkCmpMacExchange, CMP_MAC_CHECK, CMP_MAC_TAMPERS, DEFAULT_ITERATIONS, describeProtectionAlg, LAB_CMP_REFERENCE,
  LAB_CMP_SECRET_SENTENCE, labCmpSecret, MAC_BODY, MAC_HASH_NAMES, passwordBasedMac, passwordBasedMacAlgorithm, pbmac1, pbmac1Algorithm,
  PBMAC1_POLICY, pbmac1Refusal, readIp, readIr, readProtectionAlg, referenceName, runCmpMac, type CmpMacRun, type CmpMacTamperId,
  type MacHashName, type ProtectionAlg,
} from "./cmpMac";
import { decode, hex, integer, octetString, oid, readOid, seq, TAG, tlv } from "./der";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy } from "./hierarchy";
import { verifyMlDsa } from "./mldsaKeys";
import { ML_KEM_BY_NAME } from "./mlkemKeys";
import { MAC_OID, TRAD_OID } from "./oids";
import { commonName, keyUsage, readCertificate } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const utf8 = (s: string) => new TextEncoder().encode(s);
const AT = new Date(Date.UTC(2026, 11, 13, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("cmp mac hierarchy"));
const LATER = new Date(h.madeAt.getTime() + 60_000);
const lab = labCmpSecret();
const failing = (run: Pick<CmpMacRun, "checks">) => run.checks.filter((c) => !c.ok).map((c) => `${c.by} / ${c.on}: ${c.name}`);
type Pbmac1 = Extract<ProtectionAlg, { kind: "pbmac1" }>;
const pbmac1Of = (der: Uint8Array) => readProtectionAlg(readPkiMessage(der).protectionAlg!) as Pbmac1;
const NODE_HASH: Record<MacHashName, string> = { "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" };

describe("the lab's shared secret", () => {
  it("is the SHA-256 of a published sentence as 64 hexadecimal characters, under a fixed reference", () => {
    expect(lab.reference).toBe(LAB_CMP_REFERENCE);
    expect(lab.text).toBe(hex(sha256(utf8(LAB_CMP_SECRET_SENTENCE))));
    expect(lab.text).toMatch(/^[0-9a-f]{64}$/);
    expect(hex(lab.secret)).toBe(hex(utf8(lab.text)));
    expect(LAB_CMP_SECRET_SENTENCE).toMatch(/published test value, not a secret/);
  });
});

describe("PBMAC1 (RFC 8018 section 7.1)", () => {
  const message = utf8("the DER of a ProtectedPart would go here");

  it.each(MAC_HASH_NAMES)("with HMAC-%s is Node's PBKDF2 and HMAC, the key as long as the hash's output", (hash) => {
    const salt = seeded(`salt ${hash}`)(16);
    const a = readProtectionAlg(decode(pbmac1Algorithm({ salt, iterations: 1500, hash }))) as Pbmac1;
    const length = { "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 }[hash];
    expect([a.kind, a.kdf, hex(a.salt!), a.iterations, a.keyLength]).toEqual(["pbmac1", MAC_OID.pbkdf2, hex(salt), 1500n, BigInt(length)]);
    expect(a.prf).toBe(a.mac);
    const key = pbkdf2Sync(lab.secret, salt, 1500, length, NODE_HASH[hash]);
    expect(hex(pbmac1(lab.secret, a, message))).toBe(createHmac(NODE_HASH[hash], key).update(message).digest("hex"));
    expect(pbmac1(lab.secret, a, message)).toHaveLength(length);
    expect(pbmac1Refusal(a)).toBeNull();
  });

  it("is encoded as id-PBMAC1 { id-PBKDF2 { salt, count, key length, prf }, mac }, the HMACs with NULL parameters", () => {
    const der = pbmac1Algorithm({ salt: new Uint8Array(16), iterations: 10_000, hash: "SHA-256" });
    const [id, params] = decode(der).children;
    expect(readOid(id)).toBe(MAC_OID.pbmac1);
    const [kdf, mac] = params.children;
    expect(readOid(kdf.children[0])).toBe(MAC_OID.pbkdf2);
    expect(kdf.children[1].children.map((c) => c.tag)).toEqual([TAG.OCTET_STRING, TAG.INTEGER, TAG.INTEGER, TAG.SEQUENCE]);
    expect([readOid(mac.children[0]), mac.children[1].tag, mac.children[1].value.length]).toEqual([MAC_OID.hmacWithSha256, TAG.NULL, 0]);
    expect(hex(kdf.children[1].children[3].raw)).toBe(hex(mac.raw));
    // The arcs RFC 8018 and RFC 9481 give, written out.
    expect(MAC_OID.pbmac1.split(".")).toEqual(["1", "2", "840", "113549", "1", "5", "14"]);
    expect(MAC_OID.pbkdf2.split(".")).toEqual(["1", "2", "840", "113549", "1", "5", "12"]);
    expect(MAC_OID.hmacWithSha256.split(".")).toEqual(["1", "2", "840", "113549", "2", "9"]);
    expect(MAC_OID.hmacWithSha512.split(".")).toEqual(["1", "2", "840", "113549", "2", "11"]);
    expect(MAC_OID.passwordBasedMac.split(".")).toEqual(["1", "2", "840", "113533", "7", "66", "13"]);
  });

  it("reads a prf left out as HMAC-SHA-1, its default, and a key length left out as none", () => {
    const bare = seq(oid(MAC_OID.pbmac1), seq(seq(oid(MAC_OID.pbkdf2), seq(octetString(new Uint8Array(16)), integer(10_000))),
      seq(oid(MAC_OID.hmacWithSha256))));
    const a = readProtectionAlg(decode(bare)) as Pbmac1;
    expect([a.prf, a.keyLength, a.mac]).toEqual([MAC_OID.hmacWithSha1, undefined, MAC_OID.hmacWithSha256]);
    expect(pbmac1Refusal(a)).toMatch(/the PRF is HMAC-SHA-1/);
    expect(() => pbmac1(lab.secret, a, message)).toThrow(/cannot be computed/);
  });
});

describe("the parameters this lab's parties take, and where each number comes from", () => {
  const base: Pbmac1 = { kind: "pbmac1", kdf: MAC_OID.pbkdf2, salt: new Uint8Array(16), iterations: 10_000n, keyLength: 32n,
    prf: MAC_OID.hmacWithSha256, mac: MAC_OID.hmacWithSha256 };
  const refusal = (change: Partial<Pbmac1>) => pbmac1Refusal({ ...base, ...change });

  it("takes PBKDF2 with HMAC-SHA-256, -384 or -512, a salt of 8 octets or more, 1,000 to 1,000,000 iterations, a key as long as the MAC", () => {
    expect(refusal({})).toBeNull();
    expect(refusal({ salt: new Uint8Array(8), iterations: 1_000n })).toBeNull();
    expect(refusal({ iterations: 1_000_000n })).toBeNull();
    expect(refusal({ prf: MAC_OID.hmacWithSha512, mac: MAC_OID.hmacWithSha512, keyLength: 64n })).toBeNull();
    expect(refusal({ prf: MAC_OID.hmacWithSha384, mac: MAC_OID.hmacWithSha256 })).toBeNull();
    expect(PBMAC1_POLICY).toEqual({ minSaltBytes: 8, minIterations: 1_000, maxIterations: 1_000_000 });
  });

  it("refuses a short salt and a low count as below what RFC 8018 recommends, without calling either a requirement", () => {
    expect(refusal({ salt: new Uint8Array(7) })).toBe("the salt is 7 octets, under the 8 RFC 8018 section 4.1 recommends");
    expect(refusal({ iterations: 999n })).toBe("the iteration count is 999, under the 1,000 RFC 8018 section 4.2 recommends as a minimum");
    for (const r of [refusal({ salt: new Uint8Array(7) }), refusal({ iterations: 999n })]) expect(r).not.toMatch(/MUST|require/i);
  });

  it("refuses, as its own limits, a count over a million, a key length left out or not the MAC's, and other algorithms", () => {
    expect(refusal({ iterations: 1_000_001n })).toMatch(/over this party's limit of 1,000,000 for a message it has not authenticated yet/);
    expect(refusal({ keyLength: undefined })).toMatch(/no key length is given/);
    expect(refusal({ keyLength: 20n })).toMatch(/the key length is 20 octets, not the 32 of HMAC-SHA-256's output, which this party asks for/);
    expect(refusal({ prf: MAC_OID.hmacWithSha1 })).toMatch(/the PRF is HMAC-SHA-1/);
    expect(refusal({ mac: MAC_OID.hmacWithSha1 })).toMatch(/the MAC is HMAC-SHA-1/);
    expect(refusal({ kdf: "1.2.840.113549.1.5.13" })).toMatch(/not PBKDF2, the one RFC 8018 section 7.1 allows/);
    expect(refusal({ salt: undefined })).toMatch(/not given as an octet string/);
  });
});

describe("PasswordBasedMac (RFC 9810 section 5.1.3 on shared secret information), which the page can send and its CA does not take", () => {
  it("applies SHA-256 the given number of times, first to the secret with the salt appended, and keys HMAC-SHA-256 with the result", () => {
    const salt = seeded("pbm salt")(16);
    const message = utf8("a ProtectedPart");
    let key = sha256(new Uint8Array([...lab.secret, ...salt]));
    for (let i = 1; i < 300; i++) key = sha256(key);
    expect(hex(passwordBasedMac(lab.secret, { salt, iterations: 300 }, message))).toBe(createHmac("sha256", key).update(message).digest("hex"));
    expect(hex(passwordBasedMac(lab.secret, { salt, iterations: 1 }, message)))
      .toBe(createHmac("sha256", sha256(new Uint8Array([...lab.secret, ...salt]))).update(message).digest("hex"));
  });

  it("is read back with its salt, one-way function, count and MAC, and said in words", () => {
    const a = readProtectionAlg(decode(passwordBasedMacAlgorithm({ salt: new Uint8Array(16), iterations: 10_000 })));
    expect(a).toMatchObject({ kind: "passwordBasedMac", owf: TRAD_OID.sha256, iterations: 10_000n, mac: MAC_OID.hmacWithSha256 });
    expect(describeProtectionAlg(a)).toBe("PasswordBasedMac: SHA-256 as the one-way function, 10000 times, 16 octets of salt; HMAC-SHA-256");
    expect(readProtectionAlg(decode(seq(oid(h.tiers[2].party.alg.oid))))).toEqual({ kind: "other", oid: h.tiers[2].party.alg.oid });
  });
});

describe.each(SET_NAMES)("an %s key, end to end", (setName) => {
  const running = runCmpMac(h, seeded(`cmp mac/${setName}`), LATER, undefined, { set: setName });

  it("sends ir, ip, certConf and pkiconf between the end entity and the issuing CA, every check passing", async () => {
    const run = await running;
    expect(run.messages.map((m) => [m.name, m.from])).toEqual([
      ["ir", "end entity"], ["ip", "issuing CA"], ["certConf", "end entity"], ["pkiconf", "issuing CA"]]);
    expect(failing(run)).toEqual([]);
    expect(run.stop).toBeUndefined();
    expect(run.published).toBe(true);
    expect([run.reference, run.choice.hash, run.choice.iterations, run.choice.salt.length]).toEqual([LAB_CMP_REFERENCE, "SHA-256", DEFAULT_ITERATIONS, 16]);
  });

  it("issues the end entity a certificate for its new key, digitalSignature alone, under the issuing CA", async () => {
    const run = await running;
    const cert = readCertificate(run.certificate!);
    const set = setByName(setName);
    expect(cert.spkiOid).toBe(set.oid);
    expect(hex(cert.publicKey)).toBe(hex(set.impl.keygen(run.keySeed).publicKey));
    expect(keyUsage(cert)).toEqual(["digitalSignature"]);
    expect(commonName(cert.subject)).toBe(LAB_CMP_REFERENCE);
    expect(hex(cert.issuer.raw)).toBe(hex(h.tiers[2].cert!.subject.raw));
    expect(hex(run.trustAnchor!)).toBe(hex(h.tiers[0].der!));
  });

  it("proves possession with a signature of the new key over the DER of the certReq, without poposkInput", async () => {
    const run = await running;
    const ir = readIr(readPkiMessage(run.messages[0].der).body);
    const set = setByName(setName);
    expect(ir.pop).toMatchObject({ kind: "signature", hasInput: false });
    if (ir.pop.kind !== "signature") throw new Error("no signature");
    expect(readOid(ir.pop.algorithm.children[0])).toBe(set.oid);
    expect(ir.pop.signature).toHaveLength(set.sigBytes);
    expect(verifyMlDsa(set, set.impl.keygen(run.keySeed).publicKey, ir.certReq, ir.pop.signature)).toBe(true);
    expect(ir.certReqId).toBe(0n);
  });
});

describe.each(MAC_HASH_NAMES)("PBMAC1 with HMAC-%s, at 1,000 iterations", (hash) => {
  it("completes, every message protected with the request's parameters", async () => {
    const run = await runCmpMac(h, seeded(`cmp mac hash/${hash}`), LATER, undefined, { hash, iterations: 1_000 });
    expect(failing(run)).toEqual([]);
    expect(run.published).toBe(true);
    const algs = run.messages.map((m) => hex(readPkiMessage(m.der).protectionAlg!.raw));
    expect(new Set(algs).size).toBe(1);
    const a = pbmac1Of(run.messages[0].der);
    expect(describeProtectionAlg(a)).toBe(`PBMAC1: PBKDF2 with HMAC-${hash}, 16 octets of salt, 1000 iterations and a key of ${{ "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 }[hash]} octets; HMAC-${hash}`);
    for (const m of run.messages) {
      const read = readPkiMessage(m.der);
      const key = pbkdf2Sync(lab.secret, a.salt!, 1_000, Number(a.keyLength), NODE_HASH[hash]);
      expect(hex(read.protection!), m.name).toBe(createHmac(NODE_HASH[hash], key).update(read.protectedPart).digest("hex"));
    }
  });
});

describe("under the page's default hierarchy, composites at every tier", () => {
  it("completes: the certificate is signed with the issuing CA's composite, and certConf's hash is its pre-hash, unnamed", async () => {
    const composite = await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("cmp mac composite hierarchy"));
    const run = await runCmpMac(composite, seeded("cmp mac composite"), new Date(composite.madeAt.getTime() + 60_000));
    expect(failing(run)).toEqual([]);
    expect(run.published).toBe(true);
    const cert = readCertificate(run.certificate!);
    expect(ALGORITHM_BY_OID[readOid(cert.outerAlgorithm.children[0])].name).toBe(COMPOSITE_DEFAULT[2]);
    expect(readCertConf(readPkiMessage(run.messages[2].der).body).hashAlg).toBeUndefined();
    // Under ML-DSA alone the hash is SHA-512, named in hashAlg (RFC 9810 section 5.3.18).
    const plain = await runCmpMac(h, seeded("cmp mac plain"), LATER);
    expect(readCertConf(readPkiMessage(plain.messages[2].der).body).hashAlg).toBe(TRAD_OID.sha512);
  });
});

describe("the messages, as the CMP and CRMF modules lay them out", () => {
  const running = runCmpMac(h, seeded("cmp mac/layout"), LATER);

  it("are cmp2021, share one transactionID, and chain each recipNonce to the nonce it answers", async () => {
    const read = (await running).messages.map((m) => readPkiMessage(m.der));
    expect(read.map((m) => m.pvno)).toEqual([3n, 3n, 3n, 3n]);
    expect(new Set(read.map((m) => hex(m.transactionID!))).size).toBe(1);
    expect(read[0].recipNonce).toBeUndefined();
    for (let i = 1; i < 4; i++) expect(hex(read[i].recipNonce!)).toBe(hex(read[i - 1].senderNonce!));
    expect(read.map((m) => m.senderNonce!.length)).toEqual([16, 16, 16, 16]);
  });

  it("carry the bodies ir [0], ip [1], certConf [24] and pkiconf [19]", async () => {
    const read = (await running).messages.map((m) => readPkiMessage(m.der));
    expect(read.map((m) => m.bodyType)).toEqual([MAC_BODY.ir, MAC_BODY.ip, MAC_BODY.certConf, MAC_BODY.pkiconf]);
    expect([MAC_BODY.ir, MAC_BODY.ip, MAC_BODY.certConf, MAC_BODY.pkiconf, MAC_BODY.error]).toEqual([0, 1, 24, 19, 23]);
  });

  it("name the reference in every senderKID, and in the end entity's sender as a commonName alone (RFC 9483 section 4.1.5)", async () => {
    const read = (await running).messages.map((m) => readPkiMessage(m.der));
    for (const m of read) expect(new TextDecoder().decode(m.senderKID!)).toBe(LAB_CMP_REFERENCE);
    expect(hex(read[0].sender.raw)).toBe(hex(referenceName(LAB_CMP_REFERENCE)));
    expect(hex(read[2].sender.raw)).toBe(hex(referenceName(LAB_CMP_REFERENCE)));
    expect(hex(read[1].sender.raw)).toBe(hex(h.tiers[2].cert!.subject.raw));
    expect(hex(read[1].recipient.raw)).toBe(hex(referenceName(LAB_CMP_REFERENCE)));
  });

  it("carry no protection certificate: none in ir, certConf and pkiconf, and in ip the two CA certificates of the new one's chain", async () => {
    const read = (await running).messages.map((m) => readPkiMessage(m.der));
    expect(read.map((m) => m.extraCerts.length)).toEqual([0, 2, 0, 0]);
    expect(read[1].extraCerts.map(hex)).toEqual([hex(h.tiers[2].der!), hex(h.tiers[1].der!)]);
    // ir, certConf and pkiconf end with the protection: header, body and [0], and no [1].
    expect(decode((await running).messages[0].der).children.map((c) => c.tag)).toEqual([TAG.SEQUENCE, 0xa0, 0xa0]);
  });

  it("return the certificate in the clear, accepted, with the root alone in caPubs", async () => {
    const run = await running;
    const ip = readIp(readPkiMessage(run.messages[1].der).body);
    expect([ip.certReqId, ip.status, ip.failInfo]).toEqual([0n, 0n, []]);
    expect(hex(ip.certificate!)).toBe(hex(run.certificate!));
    expect(ip.caPubs.map(hex)).toEqual([hex(h.tiers[0].der!)]);
    // certOrEncCert is certificate [0], explicit, around the Certificate itself.
    const body = readPkiMessage(run.messages[1].der).body;
    const response = body.children[1].children[0];
    expect(response.children[2].children[0].tag).toBe(0xa0);
    expect(hex(response.children[2].children[0].children[0].raw)).toBe(hex(run.certificate!));
  });

  it("are PBMAC1-protected, a 32-octet MAC over the DER of header and body", async () => {
    const run = await running;
    for (const m of run.messages) {
      const read = readPkiMessage(m.der);
      const [header, body] = decode(m.der).children;
      expect(hex(read.protectedPart)).toBe(hex(seq(header.raw, body.raw)));
      expect(hex(read.protection!)).toBe(hex(pbmac1(lab.secret, pbmac1Of(m.der), read.protectedPart)));
      expect(read.protection).toHaveLength(32);
    }
  });
});

describe("each way of breaking the exchange", () => {
  const broken = (id: CmpMacTamperId) => runCmpMac(h, seeded(`cmp mac broken/${id}`), LATER, id);
  const FAILS: Record<CmpMacTamperId, string[]> = {
    "wrong-secret": [CMP_MAC_CHECK.mac],
    "salt-changed": [CMP_MAC_CHECK.mac],
    "iterations-changed": [CMP_MAC_CHECK.mac],
    "truncated-mac": [CMP_MAC_CHECK.mac],
    "unknown-reference": [CMP_MAC_CHECK.reference],
    "password-based-mac": [CMP_MAC_CHECK.algorithm],
    "weak-iterations": [CMP_MAC_CHECK.parameters],
    "short-salt": [CMP_MAC_CHECK.parameters],
    pop: [CMP_MAC_CHECK.pop],
    "ip-mac": [CMP_MAC_CHECK.mac],
  };

  it.each(CMP_MAC_TAMPERS.map((t) => [t.label, t.id, t.stops, t.on] as const))("%s: stops the %s at the %s, unpublished", async (_label, id, stops, on) => {
    const run = await broken(id);
    expect(run.stop).toMatchObject({ by: stops, on });
    expect(run.published).toBe(false);
    expect(run.checks.filter((c) => !c.ok && c.by === stops && c.on === on).map((c) => c.name)).toEqual(FAILS[id]);
    expect(run.messages.some((m) => m.name === "certConf")).toBe(false);
  });

  it.each(CMP_MAC_TAMPERS.filter((t) => t.on === "ir" && t.id !== "pop").map((t) => [t.id, t.failInfo] as const))(
    "%s: the CA answers with an error it signs, failInfo %s, which the end entity reads without a trust anchor", async (id, failInfo) => {
      const run = await broken(id);
      expect(run.messages.map((m) => m.name)).toEqual(["ir", "error"]);
      const error = readPkiMessage(run.messages[1].der);
      const e = readError(error.body);
      expect([e.status, e.failInfo.map((b) => FAIL_INFO[b])]).toEqual([2n, [failInfo]]);
      // Signed with the issuing CA's key, its certificate in extraCerts (RFC 9810 section 5.3.21), in cmp2021.
      expect(readOid(error.protectionAlg!.children[0])).toBe(h.tiers[2].party.alg.oid);
      expect(error.extraCerts.map(hex)).toEqual([hex(h.tiers[2].der!)]);
      expect(error.pvno).toBe(3n);
      const mine = run.checks.filter((c) => c.by === "end entity" && c.on === "error");
      expect(mine.map((c) => [c.name, c.ok])).toEqual([[CMP_MAC_CHECK.body, true], [CMP_MAC_CHECK.version, true], [CMP_MAC_CHECK.errorSigned, true],
        [CMP_MAC_CHECK.transaction, true], [CMP_MAC_CHECK.nonce, true], [CMP_MAC_CHECK.rejection, true]]);
      expect(mine[2].detail).toMatch(/holds no trust anchor yet, so it cannot tell whose certificate that is, and it stops either way/);
    });

  it("says of a wrong secret, a changed salt or count and a short MAC that the MAC is not the CA's, and of the short one its length", async () => {
    for (const id of ["wrong-secret", "salt-changed", "iterations-changed"] as const) {
      const c = (await broken(id)).checks.find((x) => x.name === CMP_MAC_CHECK.mac)!;
      expect(c.detail, id).toBe("the protection is not the MAC this party computes with its secret over the ProtectedPart");
    }
    expect((await broken("truncated-mac")).checks.find((x) => x.name === CMP_MAC_CHECK.mac)!.detail)
      .toBe("the protection is 16 octets, and HMAC-SHA-256 gives 32");
  });

  it("computes no MAC for a reference it does not know, an algorithm it does not take, or parameters it refuses", async () => {
    for (const id of ["unknown-reference", "password-based-mac", "weak-iterations", "short-salt"] as const) {
      expect((await broken(id)).checks.some((c) => c.name === CMP_MAC_CHECK.mac), id).toBe(false);
    }
    expect((await broken("unknown-reference")).checks.find((c) => c.name === CMP_MAC_CHECK.reference)!.detail)
      .toBe("this party holds no secret information under the reference senderKID gives");
  });

  it("says what it does with PasswordBasedMac and why: a correct MAC of the older kind, refused for its algorithm", async () => {
    const run = await broken("password-based-mac");
    const ir = readPkiMessage(run.messages[0].der);
    const alg = readProtectionAlg(ir.protectionAlg!);
    expect(alg.kind).toBe("passwordBasedMac");
    if (alg.kind !== "passwordBasedMac") throw new Error("not PasswordBasedMac");
    // The request's MAC is a correct PasswordBasedMac for the lab's secret: the CA refuses the algorithm, not the value.
    expect(hex(ir.protection!)).toBe(hex(passwordBasedMac(lab.secret, { salt: alg.salt, iterations: Number(alg.iterations) }, ir.protectedPart)));
    const check = run.checks.find((c) => c.name === CMP_MAC_CHECK.algorithm)!;
    expect(check.detail).toBe("PasswordBasedMac: SHA-256 as the one-way function, 10000 times, 16 octets of salt; HMAC-SHA-256. This party takes "
      + "PBMAC1 alone: RFC 9481 section 7.1 lists PasswordBasedMac as optional and recommends PBMAC1 instead, and RFC 9810 section 5.1.3 on shared secret information "
      + "keeps it for backward compatibility");
    expect(readError(readPkiMessage(run.messages[1].der).body).statusString.join(" ")).toContain("This party takes PBMAC1 alone");
  });

  it("says of 100 iterations and of a 4-octet salt what RFC 8018 recommends, and the MAC it never checked was a correct one", async () => {
    const weak = await broken("weak-iterations");
    expect(weak.checks.find((c) => c.name === CMP_MAC_CHECK.parameters)!.detail).toBe("the iteration count is 100, under the 1,000 RFC 8018 section 4.2 recommends as a minimum");
    const ir = readPkiMessage(weak.messages[0].der);
    expect(hex(ir.protection!)).toBe(hex(pbmac1(lab.secret, pbmac1Of(weak.messages[0].der), ir.protectedPart)));
    const short = await broken("short-salt");
    expect(short.checks.find((c) => c.name === CMP_MAC_CHECK.parameters)!.detail).toBe("the salt is 4 octets, under the 8 RFC 8018 section 4.1 recommends");
  });

  it("answers a broken proof of possession with an ip that rejects, badPOP, MAC-protected, and the end entity sends no certConf", async () => {
    const run = await broken("pop");
    expect(run.messages.map((m) => m.name)).toEqual(["ir", "ip"]);
    const ip = readPkiMessage(run.messages[1].der);
    const rep = readIp(ip.body);
    expect([rep.status, rep.failInfo.map((b) => FAIL_INFO[b]), rep.certificate, rep.caPubs]).toEqual([2n, ["badPOP"], undefined, []]);
    expect(hex(ip.protection!)).toBe(hex(pbmac1(lab.secret, pbmac1Of(run.messages[1].der), ip.protectedPart)));
    expect(run.stop).toEqual({ by: "issuing CA", on: "ir", why: CMP_MAC_CHECK.pop });
    const accepted = run.checks.find((c) => c.by === "end entity" && c.name === CMP_MAC_CHECK.accepted)!;
    expect(accepted.ok).toBe(false);
    expect(accepted.detail).toMatch(/^status 2 \(rejection\), failInfo badPOP: .* it sends no certConf \(RFC 9483 section 4\.1\.1\)$/);
  });

  it("stops the end entity at a response whose MAC has a changed byte, before it reads the certificate", async () => {
    const run = await broken("ip-mac");
    expect(run.messages.map((m) => m.name)).toEqual(["ir", "ip"]);
    expect(run.certificate).toBeUndefined();
    expect(run.checks.some((c) => c.name === CMP_MAC_CHECK.path)).toBe(false);
  });
});

describe("an exchange read as another implementation's would be (checkCmpMacExchange)", () => {
  it("passes the page's own, and stops where a message was changed", async () => {
    const run = await runCmpMac(h, seeded("cmp mac/reread"), LATER);
    const secrets = { [lab.reference]: lab.secret };
    const reread = checkCmpMacExchange({ secrets, messages: run.messages }, LATER);
    expect(failing(reread)).toEqual([]);
    expect(reread.published).toBe(true);
    expect(hex(reread.certificate!)).toBe(hex(run.certificate!));
    expect(reread.checks.map((c) => [c.by, c.on, c.name])).toEqual(run.checks.map((c) => [c.by, c.on, c.name]));
    // Another secret under the reference: the CA stops at ir.
    const other = checkCmpMacExchange({ secrets: { [lab.reference]: utf8("another secret") }, messages: run.messages }, LATER);
    expect(other.stop).toMatchObject({ by: "issuing CA", on: "ir", why: CMP_MAC_CHECK.mac });
    // The certConf of another run: its transaction is not this one's.
    const second = await runCmpMac(h, seeded("cmp mac/reread 2"), LATER);
    const mixed = checkCmpMacExchange({ secrets, messages: [run.messages[0], run.messages[1], second.messages[2], run.messages[3]] }, LATER);
    expect(mixed.stop?.on).toBe("certConf");
    expect(mixed.published).toBe(false);
    // A message that does not decode stops its reader.
    const cut = checkCmpMacExchange({ secrets, messages: [{ ...run.messages[0], der: run.messages[0].der.subarray(0, 40) }] }, LATER);
    expect(cut.checks.at(-1)).toMatchObject({ name: CMP_MAC_CHECK.decodes, ok: false });
  });

  it("refuses a root that extraCerts carries and caPubs does not: only what the MAC covers is trusted", async () => {
    const run = await runCmpMac(h, seeded("cmp mac/capubs"), LATER);
    const ip = decode(run.messages[1].der);
    const [header, body, protection] = ip.children;
    // The same ip with the root moved from caPubs to extraCerts would need a new MAC; here the body is left alone and
    // another hierarchy's CA certificates are put in extraCerts instead: the path no longer reaches the root in caPubs.
    const other = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("another hierarchy"));
    const swapped = seq(header.raw, body.raw, protection.raw, tlv(0xa1, seq(other.tiers[2].der!, other.tiers[1].der!)));
    const reread = checkCmpMacExchange({ secrets: { [lab.reference]: lab.secret }, messages: [run.messages[0], { ...run.messages[1], der: swapped }] }, LATER);
    expect(reread.stop).toMatchObject({ by: "end entity", on: "ip", why: CMP_MAC_CHECK.path });
    expect(reread.checks.find((c) => c.name === CMP_MAC_CHECK.mac && c.on === "ip")!.ok).toBe(true);
  });
});

describe("the failInfo of a request refused for more than one thing (RFC 9483 section 3.5, RFC 9810's PKIFailureInfo)", () => {
  it("a signed cr where a MAC-protected ir was due: wrongIntegrity, badRequest, and badMessageCheck for a senderKID that names no secret", async () => {
    const signed = await runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded("cmp mac/signed"), LATER);
    const answered = await caAnswersIr(h, { [lab.reference]: lab.secret }, signed.messages[0].der, seeded("ca signed"), LATER);
    expect(answered.protection?.kind).toBe("other");
    expect(answered.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CMP_MAC_CHECK.body, CMP_MAC_CHECK.algorithm, CMP_MAC_CHECK.reference]);
    expect(answered.checks.find((c) => c.name === CMP_MAC_CHECK.algorithm)!.detail)
      .toBe("a signature, ML-DSA-44: every message of this exchange is MAC-protected (RFC 9483 section 4.1.5)");
    const e = readError(readPkiMessage(answered.error!).body);
    expect(e.failInfo.map((b) => FAIL_INFO[b])).toEqual(["badMessageCheck", "badRequest", "wrongIntegrity"]);
    // The bits are 1, 2 and 12 of the named BIT STRING, DER dropping the trailing zero bits: 3 unused bits, 0x60 0x08.
    expect(hex(failInfo([1, 2, 12]))).toBe("0303036008");
    expect(hex(failInfo([0]))).toBe("03020780");
  });

  it("a request in cmp2000 protected with PasswordBasedMac, as OpenSSL's cmp sends one: badAlg and unsupportedVersion", async () => {
    const old = await runCmpMac(h, seeded("cmp mac/cmp2000"), LATER, "password-based-mac");
    const [header, body, protection] = decode(old.messages[0].der).children;
    // The same message with pvno 2: the first field of the header. Its MAC no longer matters: the CA computes none.
    const fields = header.children.map((c, i) => (i === 0 ? integer(2) : c.raw));
    const answered = await caAnswersIr(h, { [lab.reference]: lab.secret }, seq(seq(...fields), body.raw, protection.raw), seeded("ca cmp2000"), LATER);
    expect(answered.checks.filter((c) => !c.ok).map((c) => [c.name, c.detail.split(":")[0]]))
      .toEqual([[CMP_MAC_CHECK.version, "pvno 2, cmp2000"], [CMP_MAC_CHECK.algorithm, "PasswordBasedMac"]]);
    const error = readPkiMessage(answered.error!);
    expect(readError(error.body).failInfo.map((b) => FAIL_INFO[b])).toEqual(["badAlg", "unsupportedVersion"]);
    expect(error.pvno).toBe(3n);
  });
});

describe("a request another implementation sends (caAnswersIr)", () => {
  it("is answered with nothing when it passes, and with a signed error naming every header check that failed", async () => {
    const good = await runCmpMac(h, seeded("cmp mac/answers"), LATER);
    const answered = await caAnswersIr(h, { [lab.reference]: lab.secret }, good.messages[0].der, seeded("ca"), LATER);
    expect(answered.error).toBeUndefined();
    expect(answered.checks.every((c) => c.ok)).toBe(true);
    expect(answered.protection?.kind).toBe("pbmac1");
    const old = await runCmpMac(h, seeded("cmp mac/answers old"), LATER, "password-based-mac");
    const refused = await caAnswersIr(h, { [lab.reference]: lab.secret }, old.messages[0].der, seeded("ca 2"), LATER);
    expect(refused.protection?.kind).toBe("passwordBasedMac");
    expect(readError(readPkiMessage(refused.error!).body).failInfo.map((b) => FAIL_INFO[b])).toEqual(["badAlg"]);
  });
});
