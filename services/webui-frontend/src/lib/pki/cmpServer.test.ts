/**
 * /ca's issuing CA as a server (cmpServer.ts), with the page's own end entity's messages and with requests the page's
 * parties never send: each exchange served whole and read back by the page's own checks of the other party, its CA's
 * answers to the page's broken requests the same as in the page's run, and the answers that are the server's own
 * (checklist row 4.4h.106; the suite's run is cmpSiemens.test.ts).
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  BODY, certConfBody, certHashFor, checkCmpExchange, crBody, encodeHeader, FAIL_INFO, protectedMessage, PVNO_CMP2021, readCp, readError,
  readPkiMessage, runCmp, CMP_TAMPERS, type CmpTamperId,
} from "./cmp";
import {
  checkCmpMacExchange, CMP_MAC_TAMPERS, labCmpSecret, MAC_BODY, pbmac1, readIp, readProtectionAlg, referenceName, runCmpMac,
  type CmpMacTamperId,
} from "./cmpMac";
import { labCmpServer } from "./cmpServer";
import { keyIdentifier } from "./build";
import { openBareEnvelopedData } from "./cms";
import { bitString, context, decode, equalBytes, hex, oid, readOid, seq, tlv } from "./der";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy, type Hierarchy } from "./hierarchy";
import { ML_DSA } from "./mldsaKeys";
import { ML_KEM_BY_NAME } from "./mlkemKeys";
import { checkSignature, readCertificate } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`cmp server/${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 18, 12));
const lab = labCmpSecret();
const SECRETS = { [lab.reference]: lab.secret };
const mlDsa = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("ml-dsa hierarchy"));
const LATER = new Date(mlDsa.madeAt.getTime() + 60_000);
const server = (h: Hierarchy, label: string) => labCmpServer(h, SECRETS, seeded(label), () => LATER);
const failInfoOf = (der: Uint8Array) => {
  const m = readPkiMessage(der);
  return readError(m.body).failInfo.map((b) => FAIL_INFO[b]);
};
/** Whether the issuing CA of `h` signed `der`: its protection under the key of the CA's certificate, first in its extraCerts. */
function signedByCa(h: Hierarchy, der: Uint8Array): boolean {
  const m = readPkiMessage(der);
  return equalBytes(m.extraCerts[0], h.tiers[2].der!) && checkSignature({ outerAlgorithm: m.protectionAlg!, signature: m.protection!,
    tbs: m.protectedPart }, h.tiers[2].cert!.publicKey, "ProtectedPart").every((c) => c.ok);
}

/** A certConf for the ip `ip`, MAC-protected as the ir `ir` was, with the hash of `certificate` (cmp.ts, certHashFor). */
function macCertConf(ir: Uint8Array, ip: Uint8Array, certificate: Uint8Array, change?: "certHash"): Uint8Array {
  const irRead = readPkiMessage(ir);
  const ipRead = readPkiMessage(ip);
  const mine = certHashFor(readOid(readCertificate(certificate).outerAlgorithm.children[0]));
  let hash = mine.hash.hash(certificate);
  if (change) hash = Uint8Array.from(hash, (v, i) => (i === 0 ? v ^ 0x01 : v));
  const header = encodeHeader({ sender: referenceName(lab.reference), recipient: ipRead.sender.raw, messageTime: LATER,
    protectionAlg: irRead.protectionAlg!.raw, senderKID: irRead.senderKID!, transactionID: irRead.transactionID!,
    senderNonce: seeded("cc nonce")(16), recipNonce: ipRead.senderNonce! });
  const body = certConfBody(hash, 0n, mine.inHashAlg ? mine.hash.oid : undefined);
  const a = readProtectionAlg(irRead.protectionAlg!);
  if (a.kind !== "pbmac1") throw new Error("not PBMAC1");
  return seq(header, body, context(0, bitString(pbmac1(lab.secret, a, seq(header, body)))));
}

describe.each([
  ["an ML-DSA hierarchy", async () => mlDsa],
  ["the page's default composite hierarchy", () => makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("composite hierarchy"))],
] as const)("the PBMAC1 exchange, served, under %s", (_name, make) => {
  it("answers the page's ir with an ip, and its certConf with a pkiconf, which the page's end entity's checks take whole", async () => {
    const h = await make();
    const run = await runCmpMac(h, seeded("mac run"), LATER);
    const srv = server(h, "mac");
    const ir = run.messages[0].der;
    const ip = await srv.answer(ir);
    const issued = readIp(readPkiMessage(ip).body).certificate!;
    const certConf = macCertConf(ir, ip, issued);
    const pkiconf = await srv.answer(certConf);
    expect(srv.records.map((r) => [r.body, r.readBy, r.answer.body, r.serverOwn])).toEqual([
      ["ir", "PBMAC1 exchange", "ip", undefined], ["certConf", "PBMAC1 exchange", "pkiconf", undefined]]);
    // The CA's checks of the ir are the page's run's, name for name.
    expect(srv.records[0].checks.map((c) => [c.name, c.ok])).toEqual(run.checks.filter((c) => c.on === "ir").map((c) => [c.name, c.ok]));
    const read = checkCmpMacExchange({ secrets: SECRETS, messages: [
      { name: "ir", from: "end entity", der: ir }, { name: "ip", from: "issuing CA", der: ip },
      { name: "certConf", from: "end entity", der: certConf }, { name: "pkiconf", from: "issuing CA", der: pkiconf }] }, LATER);
    expect(read.checks.filter((c) => !c.ok)).toEqual([]);
    expect(read.published).toBe(true);
    expect(equalBytes(read.trustAnchor!, h.tiers[0].der!)).toBe(true);
    // The transaction is over: the same certConf again is no longer allowed in it (RFC 9483 section 3.5, badRequest).
    expect(failInfoOf(await srv.answer(certConf))).toEqual(["badRequest"]);
  });
});

describe("the PBMAC1 exchange's CA, served, answers the page's broken irs as the page's run does", () => {
  it.each(CMP_MAC_TAMPERS.filter((t) => t.on === "ir").map((t) => [t.label, t.id, t.failInfo] as const))("%s", async (_label, id, expected) => {
    const run = await runCmpMac(mlDsa, seeded(`mac tamper ${id}`), LATER, id as CmpMacTamperId);
    const srv = server(mlDsa, `mac tamper ${id}`);
    const answer = await srv.answer(run.messages[0].der);
    const inRun = run.messages[1];
    const m = readPkiMessage(answer);
    expect([m.bodyType === MAC_BODY.error ? "error" : "ip", srv.records[0].serverOwn]).toEqual([inRun.name, undefined]);
    const bits = m.bodyType === MAC_BODY.error ? failInfoOf(answer) : readIp(m.body).failInfo.map((b) => FAIL_INFO[b]);
    expect(bits).toContain(expected);
    expect(srv.records[0].checks.map((c) => [c.name, c.ok])).toEqual(run.checks.filter((c) => c.on === "ir").map((c) => [c.name, c.ok]));
    if (m.bodyType === MAC_BODY.error) expect(signedByCa(mlDsa, answer)).toBe(true);
  });
});

describe.each([
  ["an ML-DSA hierarchy", async () => mlDsa],
  ["the page's default composite hierarchy", () => makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("composite hierarchy"))],
] as const)("the ML-KEM exchange, served, under %s", (_name, make) => {
  it("answers the page's cr with a cp, and its certConf with a pkiconf, which the page's end entity's checks take whole", async () => {
    const h = await make();
    const set = ML_KEM_BY_NAME["ML-KEM-768"];
    const run = await runCmp(h, set, seeded("kem run"), LATER);
    const srv = server(h, "kem");
    const cr = run.messages[0].der;
    const cp = await srv.answer(cr);
    // The end entity opens the certificate with its ML-KEM key, and confirms it signed with its certificate.
    const ee = h.tiers[3];
    const cpRead = readPkiMessage(cp);
    const keys = set.impl.keygen(run.keySeed);
    const opened = openBareEnvelopedData(readCp(cpRead.body).envelopedData!, { set, secretKey: keys.secretKey, keyId: keyIdentifier(keys.publicKey) },
      { ignoreRid: true });
    expect(opened.steps.filter((st) => !st.ok)).toEqual([]);
    const issued = opened.content!;
    const mine = certHashFor(readOid(readCertificate(issued).outerAlgorithm.children[0]));
    const header = encodeHeader({ sender: ee.party.name, recipient: h.tiers[2].party.name, messageTime: LATER, protectionAlg: seq(oid(ee.party.alg.oid)),
      senderKID: ee.party.keyId, transactionID: cpRead.transactionID!, senderNonce: seeded("kem cc")(16), recipNonce: cpRead.senderNonce! });
    const certConf = await protectedMessage(header, certConfBody(mine.hash.hash(issued), readCp(cpRead.body).certReqId,
      mine.inHashAlg ? mine.hash.oid : undefined), ee.party, [ee.der!]);
    const pkiconf = await srv.answer(certConf);
    const read = checkCmpExchange({ set, ca: h.tiers[2].der!, ee: ee.der!, issued, keySeed: run.keySeed, messages: [
      { name: "cr", from: "end entity", der: cr }, { name: "cp", from: "issuing CA", der: cp },
      { name: "certConf", from: "end entity", der: certConf }, { name: "pkiconf", from: "issuing CA", der: pkiconf }] }, LATER);
    expect(read.checks.filter((c) => !c.ok)).toEqual([]);
    expect(read.published).toBe(true);
    expect(srv.records.map((r) => [r.body, r.readBy, r.answer.body])).toEqual([["cr", "ML-KEM exchange", "cp"], ["certConf", "ML-KEM exchange", "pkiconf"]]);
  });
});

describe("the ML-KEM exchange's CA, served, answers the page's broken crs", () => {
  it.each(CMP_TAMPERS.filter((t) => t.on === "cr").map((t) => [t.label, t.id] as const))("%s", async (_label, id) => {
    const run = await runCmp(mlDsa, ML_KEM_BY_NAME["ML-KEM-768"], seeded(`kem tamper ${id}`), LATER, id as CmpTamperId);
    const srv = server(mlDsa, `kem tamper ${id}`);
    const answer = await srv.answer(run.messages[0].der);
    expect(srv.records[0].checks.map((c) => [c.name, c.ok])).toEqual(run.checks.filter((c) => c.on === "cr").map((c) => [c.name, c.ok]));
    expect(signedByCa(mlDsa, answer)).toBe(true);
    if (id === "version") {
      // The page's own answer, the error RFC 9810 section 7 asks for, in cmp2021.
      expect([readPkiMessage(answer).pvno, failInfoOf(answer), srv.records[0].serverOwn]).toEqual([PVNO_CMP2021, ["unsupportedVersion"], undefined]);
    } else {
      // The page's CA stops at it without an answer; the server answers as RFC 9483 section 3.6.2 has it.
      expect([failInfoOf(answer), srv.records[0].serverOwn]).toEqual([["badMessageCheck"],
        "the CA stops at a cr it refuses; the server answers with an error message"]);
    }
  });

  it("a cr signed by the end entity for a key that is not ML-KEM is rejected in a cp, badCertTemplate, signed", async () => {
    const ee = mlDsa.tiers[3];
    const set = Object.values(ML_DSA).find((s) => s.name === "ML-DSA-44")!;
    const spki = seq(seq(oid(set.oid)), bitString(set.impl.keygen(seeded("not kem")(32)).publicKey));
    const header = encodeHeader({ sender: ee.party.name, recipient: mlDsa.tiers[2].party.name, messageTime: LATER, protectionAlg: seq(oid(ee.party.alg.oid)),
      senderKID: ee.party.keyId, transactionID: seeded("not kem tid")(16), senderNonce: seeded("not kem nonce")(16) });
    const cr = await protectedMessage(header, crBody(ee.party.name, spki), ee.party, [ee.der!]);
    const srv = server(mlDsa, "not kem");
    const cp = await srv.answer(cr);
    const m = readPkiMessage(cp);
    expect(m.bodyType).toBe(BODY.cp);
    expect(readIp(m.body).failInfo.map((b) => FAIL_INFO[b])).toEqual(["badCertTemplate"]);
    expect(signedByCa(mlDsa, cp)).toBe(true);
    expect(srv.records[0].checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["the template holds a name and a well-formed ML-KEM key"]);
  });

  it("a certConf whose certHash is not the issued certificate's is answered badCertId, and ends the transaction", async () => {
    const run = await runCmp(mlDsa, ML_KEM_BY_NAME["ML-KEM-768"], seeded("kem bad hash"), LATER, "cert-hash");
    const srv = labCmpServer(mlDsa, SECRETS, seeded("unused"), () => LATER);
    // The page's run's certConf answers the page's cp, not the server's: the server answers its cr anew, and the
    // certConf then names the transaction but not the server's nonce or certificate.
    await srv.answer(run.messages[0].der);
    const answer = await srv.answer(run.messages[2].der);
    expect(failInfoOf(answer)).toEqual(expect.arrayContaining(["badRecipientNonce", "badCertId"]));
    expect(srv.records[1].serverOwn).toBe("the CA stops at a certConf it refuses; the server answers with an error message");
    expect(failInfoOf(await srv.answer(run.messages[2].der))).toEqual(["badRequest"]);
  });
});

describe("the server's own answers", () => {
  it("bytes that are no PKIMessage: an error message the CA signs, badDataFormat, to the NULL-DN", async () => {
    const srv = server(mlDsa, "garbage");
    const answer = await srv.answer(new TextEncoder().encode("this dummy input is not a valid PKIMessage"));
    expect(failInfoOf(answer)).toEqual(["badDataFormat"]);
    expect(hex(readPkiMessage(answer).recipient.raw)).toBe("3000");
    expect(signedByCa(mlDsa, answer)).toBe(true);
    expect(srv.records[0].body).toBe("undecodable");
  });

  it("a body neither exchange serves: badRequest", async () => {
    const header = encodeHeader({ sender: referenceName(lab.reference), recipient: mlDsa.tiers[2].party.name, messageTime: LATER,
      protectionAlg: seq(oid(mlDsa.tiers[3].party.alg.oid)), senderKID: seeded("genm kid")(8), transactionID: seeded("genm tid")(16),
      senderNonce: seeded("genm nonce")(16) });
    const srv = server(mlDsa, "genm");
    const answer = await srv.answer(seq(header, context(21, seq())));
    expect(failInfoOf(answer)).toEqual(["badRequest"]);
    expect(readError(readPkiMessage(answer).body).statusString.join(" ")).toMatch(/serves ir, cr and certConf alone, not genm/);
  });

  it("a certConf for no open transaction: badRequest; an ir whose transactionID is open: transactionIdInUse", async () => {
    const run = await runCmpMac(mlDsa, seeded("in use"), LATER);
    const srv = server(mlDsa, "in use");
    expect(failInfoOf(await srv.answer(run.messages[2].der))).toEqual(["badRequest"]);
    expect(readPkiMessage(await srv.answer(run.messages[0].der)).bodyType).toBe(MAC_BODY.ip);
    expect(failInfoOf(await srv.answer(run.messages[0].der))).toEqual(["transactionIdInUse"]);
  });

  it("a sender that is an rfc822Name, which the page's reader does not read: badDataFormat, answering its transaction", async () => {
    const transactionID = seeded("rfc822 tid")(16);
    const fields = decode(encodeHeader({ sender: referenceName(lab.reference), recipient: mlDsa.tiers[2].party.name, messageTime: LATER,
      protectionAlg: seq(oid(mlDsa.tiers[3].party.alg.oid)), senderKID: seeded("rfc822 kid")(8), transactionID,
      senderNonce: seeded("rfc822 nonce")(16) })).children.map((c) => c.raw);
    fields[1] = tlv(0x81, new TextEncoder().encode("tests@example.com")); // GeneralName rfc822Name [1], implicit
    const srv = server(mlDsa, "rfc822");
    const answer = await srv.answer(seq(seq(...fields), context(0, seq())));
    expect(failInfoOf(answer)).toEqual(["badDataFormat"]);
    expect(equalBytes(readPkiMessage(answer).transactionID!, transactionID)).toBe(true);
    expect(srv.records[0].serverOwn).toMatch(/not a directoryName/);
  });
});
