/**
 * /ca's issuing CA as a CMP server, for a client other than the page's own end entity: the CI's run of Siemens' CMP
 * test suite against it over HTTP on the runner's loopback address (cmpSiemens.test.ts, tools/cmp-test-suite/,
 * checklist row 4.4h.108). It serves the two exchanges /ca models, each with its own CA's checks and answers:
 *
 *   ir        a first certificate for an end entity that holds none, every message protected with PBMAC1 from the
 *             shared secret (cmpMac.ts, caAnswersIrMessage);
 *   cr        an ML-KEM certificate by the indirect method, the request signed with a certificate this CA issued
 *             (cmp.ts, caAnswersCrMessage): the one extraCerts begins with, which caReadsCr holds to verifying under
 *             the CA's key and being valid now;
 *   certConf  of either, for a transaction the CA answered with a certificate and that is not yet confirmed.
 *
 * What a server must do that the page's two-party run does not, it adds, and only that:
 *
 *   - transactions: each ir or cr whose CA answer carries a certificate opens one, keyed by its transactionID, which
 *     the certConf must name; a certConf for no such transaction is answered badRequest, as RFC 9483 section 3.5 has
 *     a body not allowed "in the current state of the PKI management operation identified by the given
 *     transactionID", and an ir or a cr naming a transaction that is open is answered transactionIdInUse (section
 *     3.6.4). A transaction ends with its pkiconf or with an error, as section 3.6.4 has a negative answer end it.
 *   - an answer where the page's CA stops and draws none: a cr it refuses for anything but its version, and a certConf
 *     of either exchange it refuses. RFC 9483 section 3.6.2 has a PKI management entity report an error in the body
 *     of a cr in a cp that rejects, and any other in an error message; section 3.5 names the failInfo bits. So a cr
 *     whose template or proof of possession alone the CA refuses is answered with a cp that rejects (badCertTemplate
 *     or badPOP), and anything else with an error message, both signed by the CA, as cmpMac.ts signs its errors
 *     (RFC 9810 section 5.3.21).
 *   - any other body is answered badRequest, and a message that does not decode badDataFormat.
 *
 * Neither exchange grants implicit confirmation: the page's CA publishes a certificate only after its certConf, which
 * the indirect method needs (RFC 9810 section 5.2.8.3.2: the CA "MUST NOT publish the certificate until the certConf
 * message arrives") and the PBMAC1 exchange chooses; RFC 9483 section 4.1.1 leaves granting it to the PKI management
 * entity.
 *
 * The record of each request it answered is kept for the test: its body, which CA read it, that CA's checks, and what
 * was answered, with `serverOwn` saying where the answer is this module's rather than the page's CA's.
 */
import {
  BODY, caAnswersCrMessage, caAnswersKemCertConf, CMP_CHECK, encodeHeader, errorBody, FAIL_INFO, protectedMessage, readCr, readError,
  readPkiMessage, rejection, type CmpCheck, type KemIssued, type KemLedger, type ReadMessage,
} from "./cmp";
import {
  caAnswersIrMessage, caAnswersMacCertConf, caError, CMP_MAC_CHECK, headerFailInfo, MAC_BODY, protectionOf, whyRefused, type CmpMacCheck,
  type MacIssued, type MacLedger, type Secrets,
} from "./cmpMac";
import { context, decode, hex, integer, oid, seq } from "./der";
import type { Hierarchy } from "./hierarchy";
import { ML_KEM_BY_NAME, readMlKemSpki, type MlKemSet } from "./mlkemKeys";
import { readCertificate, type Certificate } from "./x509";

/** PKIBody's choices by number (RFC 9810 section 5.1.2), for the record. */
export const BODY_NAMES = ["ir", "ip", "cr", "cp", "p10cr", "popdecc", "popdecr", "kur", "kup", "krr", "krp", "rr", "rp", "ccr", "ccp", "ckuann",
  "cann", "rann", "crlann", "pkiconf", "nested", "genm", "genp", "error", "certConf", "pollReq", "pollRep"] as const;
const bodyName = (n: number) => BODY_NAMES[n] ?? `[${n}]`;

type FailName = (typeof FAIL_INFO)[number];
const bit = (n: FailName) => FAIL_INFO.indexOf(n);

/** One request the server answered. */
export interface ServedRequest {
  body: string;
  pvno?: bigint;
  transactionID?: string;
  /** Which of /ca's CAs read it: the PBMAC1 exchange's, the ML-KEM exchange's, or neither. */
  readBy: "PBMAC1 exchange" | "ML-KEM exchange" | "none";
  checks: (CmpMacCheck | CmpCheck)[];
  answer: { body: string; status?: bigint; failInfo: string[]; statusString: string[] };
  /** Where the answer is this module's and not the page's CA's: why. */
  serverOwn?: string;
}

/** A transaction the CA answered with a certificate, awaiting its certConf. */
type Open = { kind: "mac"; issued: MacIssued } | { kind: "kem"; issued: KemIssued };

const NULL_DN = seq();

/**
 * What an answer says: its body, and for an error or a response, its status, failInfo by name and statusString.
 */
function describeAnswer(der: Uint8Array): ServedRequest["answer"] {
  const m = readPkiMessage(der);
  const out: ServedRequest["answer"] = { body: bodyName(m.bodyType), failInfo: [], statusString: [] };
  try {
    if (m.bodyType === BODY.error) {
      const e = readError(m.body);
      return { ...out, status: e.status, failInfo: e.failInfo.map((b) => FAIL_INFO[b] ?? `bit ${b}`), statusString: e.statusString };
    }
    if (m.bodyType === MAC_BODY.ip || m.bodyType === BODY.cp) {
      // CertRepMessage: [caPubs] response; the first CertResponse's PKIStatusInfo read as an ErrorMsgContent's.
      const parts = m.body.children;
      const responses = parts.find((c) => c.tag === 0x30)!;
      const status = responses.children[0].children[1];
      const e = readError(decode(seq(status.raw)));
      return { ...out, status: e.status, failInfo: e.failInfo.map((b) => FAIL_INFO[b] ?? `bit ${b}`), statusString: e.statusString };
    }
  } catch {
    return out;
  }
  return out;
}

/** The certificate a cr is signed with, as caReadsCr reads it: the first of its extraCerts, if that is a certificate. */
function signerOf(m: ReadMessage): { der: Uint8Array; cert: Certificate } | undefined {
  try {
    return m.extraCerts[0] ? { der: m.extraCerts[0], cert: readCertificate(m.extraCerts[0]) } : undefined;
  } catch {
    return undefined;
  }
}

/** The ML-KEM set of the key a cr's template holds, which caReadsCr checks the key against; ML-KEM-768 if it holds none. */
function kemSetOf(m: ReadMessage): MlKemSet {
  try {
    return readMlKemSpki(readCr(m.body).spki!).set;
  } catch {
    return ML_KEM_BY_NAME["ML-KEM-768"];
  }
}

/** The failInfo of a cr the ML-KEM exchange's CA refused for anything but its version (RFC 9483 section 3.5). */
const CR_FAIL: Record<string, FailName> = {
  [CMP_CHECK.decodes]: "badDataFormat",
  [CMP_CHECK.body]: "badRequest",
  [CMP_CHECK.version]: "unsupportedVersion",
  [CMP_CHECK.protection]: "badMessageCheck",
  [CMP_CHECK.signer]: "signerNotTrusted",
  [CMP_CHECK.senderIssued]: "signerNotTrusted",
  [CMP_CHECK.transaction]: "badDataFormat",
  [CMP_CHECK.nonce]: "badRecipientNonce",
  [CMP_CHECK.template]: "badCertTemplate",
  [CMP_CHECK.pop]: "badPOP",
  [CMP_CHECK.hashAlg]: "badAlg",
  [CMP_CHECK.certHash]: "badCertId",
};
/** What in a cr is its body's content, which RFC 9483 section 3.6.2 has rejected in a cp rather than an error message. */
const CR_BODY_CHECKS = new Set<string>([CMP_CHECK.template, CMP_CHECK.pop]);

export interface LabCmpServer {
  /** The answer to one request, as DER: what the server sends back with HTTP 200. */
  answer(der: Uint8Array): Promise<Uint8Array>;
  records: ServedRequest[];
}

/**
 * The issuing CA of `h` served to other clients: `secrets` the shared secrets it holds by reference number (the lab's
 * one), `random` the randomness of what it makes, and `now` its clock.
 */
export function labCmpServer(h: Hierarchy, secrets: Secrets, random: (n: number) => Uint8Array, now: () => Date = () => new Date()): LabCmpServer {
  const ca = h.tiers[2];
  const ee = h.tiers[3];
  if (!ca.cert || !ca.der || !ee.cert || !ee.der) throw new Error("CMP needs the issuing CA's and the end entity's certificates");
  const caDer = ca.der;
  const caParty = { party: ca.party, der: caDer };
  const open = new Map<string, Open>();
  const records: ServedRequest[] = [];

  /** An error message the CA signs, for an answer that is this module's own. */
  async function ownError(m: ReadMessage | undefined, bits: FailName[], why: string, at: Date): Promise<Uint8Array> {
    if (m) return caError(caParty, m, [...new Set(bits.map(bit))].sort((a, b) => a - b), why.slice(0, 400), random, at);
    // A message that does not decode names no sender, no transaction and no nonce: answered to the NULL-DN.
    const header = encodeHeader({ sender: ca.party.name, recipient: NULL_DN, messageTime: at, protectionAlg: seq(oid(ca.party.alg.oid)),
      senderKID: ca.party.keyId, transactionID: new Uint8Array(0), senderNonce: random(16) });
    return protectedMessage(header, errorBody(bits.map(bit), why), ca.party, [caDer]);
  }

  function record(r: Omit<ServedRequest, "answer">, answer: Uint8Array): Uint8Array {
    records.push({ ...r, answer: describeAnswer(answer) });
    return answer;
  }

  async function answer(der: Uint8Array): Promise<Uint8Array> {
    const at = now();
    let m: ReadMessage;
    try {
      m = readPkiMessage(der);
    } catch (e) {
      const why = `the message does not decode as a PKIMessage: ${(e as Error).message}`;
      return record({ body: "undecodable", readBy: "none", checks: [], serverOwn: why }, await ownError(undefined, ["badDataFormat"], why, at));
    }
    const tid = m.transactionID?.length ? hex(m.transactionID) : undefined;
    const base = { body: bodyName(m.bodyType), pvno: m.pvno, ...(tid ? { transactionID: tid } : {}) };
    if (!m.sender) {
      // readPkiMessage reads a sender that is a directoryName, the only GeneralName the page's parties send.
      const why = "the sender is not a directoryName, the one GeneralName this CA reads a sender as";
      return record({ ...base, readBy: "none", checks: [], serverOwn: why }, await ownError({ ...m, sender: decode(NULL_DN) }, ["badDataFormat"], why, at));
    }

    if ((m.bodyType === MAC_BODY.ir || m.bodyType === BODY.cr) && tid && open.has(tid)) {
      const why = "the transactionID is in use for another transaction, which awaits its certConf";
      return record({ ...base, readBy: "none", checks: [], serverOwn: why }, await ownError(m, ["transactionIdInUse"], why, at));
    }

    if (m.bodyType === MAC_BODY.ir) {
      const l: MacLedger = { checks: [] };
      const got = await caAnswersIrMessage(l, h, secrets, m, random, at);
      if (got.issued && tid) open.set(tid, { kind: "mac", issued: got.issued });
      return record({ ...base, readBy: "PBMAC1 exchange", checks: l.checks }, got.message.der);
    }

    if (m.bodyType === BODY.cr) {
      const l: KemLedger = { checks: [] };
      const signer = signerOf(m) ?? { der: ee.der!, cert: ee.cert! };
      const got = await caAnswersCrMessage(l, h, kemSetOf(m), m, signer, signer.cert.subject.raw, random, at);
      if (got.message) {
        if (got.issued && tid) open.set(tid, { kind: "kem", issued: got.issued });
        return record({ ...base, readBy: "ML-KEM exchange", checks: l.checks }, got.message.der);
      }
      // The page's CA stopped at the cr without an answer: RFC 9483 section 3.6.2.
      const failed = l.checks.filter((c) => c.by === "issuing CA" && !c.ok);
      const why = failed.map((c) => `${c.name}: ${c.detail}`).join("; ");
      if (failed.every((c) => CR_BODY_CHECKS.has(c.name))) {
        const names = new Set(failed.map((c) => c.name));
        const which: FailName = names.has(CMP_CHECK.pop) && !names.has(CMP_CHECK.template) ? "badPOP" : "badCertTemplate";
        let certReqId = 0n;
        try {
          certReqId = readCr(m.body).certReqId;
        } catch {
          certReqId = 0n;
        }
        const header = encodeHeader({ sender: ca.party.name, recipient: m.sender.raw, messageTime: at, protectionAlg: seq(oid(ca.party.alg.oid)),
          senderKID: ca.party.keyId, transactionID: m.transactionID ?? new Uint8Array(0), senderNonce: random(16),
          ...(m.senderNonce ? { recipNonce: m.senderNonce } : {}) });
        const body = context(BODY.cp, seq(seq(seq(integer(certReqId), rejection([bit(which)], why.slice(0, 400))))));
        return record({ ...base, readBy: "ML-KEM exchange", checks: l.checks,
          serverOwn: "the CA stops at a cr whose template or proof of possession it refuses; the server rejects it in a cp" },
        await protectedMessage(header, body, ca.party, [caDer]));
      }
      return record({ ...base, readBy: "ML-KEM exchange", checks: l.checks,
        serverOwn: "the CA stops at a cr it refuses; the server answers with an error message" },
      await ownError(m, failed.map((c) => CR_FAIL[c.name] ?? "badRequest"), why, at));
    }

    if (m.bodyType === BODY.certConf) {
      const pending = tid ? open.get(tid) : undefined;
      if (!pending) {
        const why = "no transaction of this CA awaits a certConf under this transactionID";
        return record({ ...base, readBy: "none", checks: [], serverOwn: why }, await ownError(m, ["badRequest"], why, at));
      }
      open.delete(tid!);
      if (pending.kind === "mac") {
        const l: MacLedger = { checks: [] };
        const conf = await caAnswersMacCertConf(l, h, secrets, pending.issued, m, random, at);
        if (conf) return record({ ...base, readBy: "PBMAC1 exchange", checks: l.checks }, conf.der);
        const failed = new Set(l.checks.filter((c) => c.by === "issuing CA" && !c.ok).map((c) => c.name));
        const bits = headerFailInfo(l, "certConf", protectionOf(m)?.kind).map((b) => FAIL_INFO[b]);
        if (failed.has(CMP_MAC_CHECK.hashAlg)) bits.push("badAlg");
        if (failed.has(CMP_MAC_CHECK.certHash)) bits.push("badCertId");
        return record({ ...base, readBy: "PBMAC1 exchange", checks: l.checks,
          serverOwn: "the CA stops at a certConf it refuses; the server answers with an error message" },
        await ownError(m, bits.length ? bits : ["badRequest"], whyRefused(l, "certConf"), at));
      }
      const l: KemLedger = { checks: [] };
      const conf = await caAnswersKemCertConf(l, h, pending.issued, m, random, at);
      if (conf) return record({ ...base, readBy: "ML-KEM exchange", checks: l.checks }, conf.der);
      const failed = l.checks.filter((c) => c.by === "issuing CA" && !c.ok);
      return record({ ...base, readBy: "ML-KEM exchange", checks: l.checks,
        serverOwn: "the CA stops at a certConf it refuses; the server answers with an error message" },
      await ownError(m, failed.map((c) => CR_FAIL[c.name] ?? "badRequest"), failed.map((c) => `${c.name}: ${c.detail}`).join("; "), at));
    }

    const why = `this CA serves ir, cr and certConf alone, not ${bodyName(m.bodyType)}`;
    return record({ ...base, readBy: "none", checks: [], serverOwn: why }, await ownError(m, ["badRequest"], why, at));
  }

  return { answer, records };
}
