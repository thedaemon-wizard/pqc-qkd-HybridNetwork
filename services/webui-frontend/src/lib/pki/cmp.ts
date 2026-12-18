/**
 * An ML-KEM certificate by CMP (RFC 9810), by the indirect method: the end entity proves it
 * holds the ML-KEM private key by decrypting the certificate the CA returns encrypted to
 * that key, and sending back its hash (docs/lab-enterprise-pki-design.md section 5).
 *
 * Four messages, each a PKIMessage of protocol version cmp2021(3), protected with the
 * sender's signature over the DER of ProtectedPart { header, body }, the sender's
 * certificate in extraCerts:
 *
 *   cr        the end entity's CertReqMsg (RFC 4211): a template with its name and its new
 *             ML-KEM key, and proof of possession by keyEncipherment, subsequentMessage
 *             encrCert (RFC 9810 sections 4.3.4 and 5.2.8.3.2);
 *   cp        the issuing CA's CertRepMessage, the certificate inside an EnvelopedData whose
 *             one KEMRecipientInfo (RFC 9629, RFC 9936) is for that key (section 5.3.4);
 *   certConf  the end entity's CertStatus: the certificate's hash, computed with the hash
 *             the certificate's signature algorithm names, a composite's pre-hash (RFC 10073),
 *             without hashAlg; ML-DSA names none, so its certificate's hash is SHA-512, named
 *             in hashAlg, as section 5.3.18 asks of a signature algorithm that names no hash;
 *   pkiconf   the CA's acknowledgement (section 5.3.17).
 *
 * The CA publishes the certificate only once the hash in certConf is the hash of the
 * certificate it issued (section 5.2.8.3.2: it "MUST NOT publish the certificate until the
 * certConf message arrives").
 *
 * The CA supports cmp2021 alone: the EnvelopedData of cp and the hashAlg of certConf are
 * cmp2021 syntax (section 7). A request in another version it answers with an error message
 * (section 5.3.21) in cmp2021, its failInfo unsupportedVersion, as section 7 says it MUST;
 * the client MAY then retry in that version, and the end entity here does not.
 *
 * Tagging, as the ASN.1 modules define it: the CMP module uses EXPLICIT TAGS (the PKIBody
 * choices, the header's optional fields, CertOrEncCert, CertStatus's hashAlg); CRMF uses
 * IMPLICIT TAGS (the CertTemplate's publicKey [6], and EncryptedKey's envelopedData [0],
 * which CMP imports from it), except where a CHOICE is tagged (a Name, POPOPrivKey), which
 * is then explicit.
 */
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHM_BY_OID, issue, keyIdentifier, KU, type Party } from "./build";
import {
  bareEnvelopedData, CEK_BYTES, encodeKemRecipientInfo, kemCiphertextOf, kemRecipientInfo, MANDATORY_WRAP, openBareEnvelopedData,
  type KemKeyHolder, type OpenStep,
} from "./cms";
import {
  bitString, context, decode, equalBytes, expect, integer, octetString, oid, readBitStringBytes, readInteger, readOid, seq, TAG, tlv,
  utf8String, type DerNode,
} from "./der";
import type { Hierarchy } from "./hierarchy";
import { checkEncapsulationKey, mlKemSpki, readMlKemSpki, type MlKemSet } from "./mlkemKeys";
import { CMS_OID, TRAD_OID } from "./oids";
import { checkCertificate, checkSignature, keyUsage, readCertificate, type CertCheck, type Certificate } from "./x509";

export const PVNO_CMP2021 = 3n;
/** The version of RFC 4210, which knows no EnvelopedData and no hashAlg (RFC 9810 section 7). */
export const PVNO_CMP2000 = 2n;
/** The PKIBody choices this exchange uses (RFC 9810 section 5.1.2); error only answers a request in a version the CA does not support. */
export const BODY = { cr: 2, cp: 3, pkiconf: 19, certConf: 24, error: 23 } as const;
export type MessageName = keyof typeof BODY;
const ENCR_CERT = 0;
const ACCEPTED = 0n;
const REJECTION = 2n;
/** PKIFailureInfo's named bits (RFC 9810 section 5.2.3), by bit number. */
export const FAIL_INFO = ["badAlg", "badMessageCheck", "badRequest", "badTime", "badCertId", "badDataFormat", "wrongAuthority",
  "incorrectData", "missingTimeStamp", "badPOP", "certRevoked", "certConfirmed", "wrongIntegrity", "badRecipientNonce",
  "timeNotAvailable", "unacceptedPolicy", "unacceptedExtension", "addInfoNotAvailable", "badSenderNonce", "badCertTemplate",
  "signerNotTrusted", "transactionIdInUse", "unsupportedVersion", "notAuthorized", "systemUnavail", "systemFailure",
  "duplicateCertReq"] as const;
export const UNSUPPORTED_VERSION = FAIL_INFO.indexOf("unsupportedVersion");

// --- encoding -----------------------------------------------------------------------------

/** GeneralizedTime, which messageTime is, whatever the year (RFC 9810 section 5.1.1). */
function generalizedTime(d: Date): Uint8Array {
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return tlv(TAG.GeneralizedTime, new TextEncoder().encode(`${p(d.getUTCFullYear(), 4)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}`
    + `${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`));
}

export interface HeaderFields {
  /** Names, as Name DER; each goes in a GeneralName's directoryName. */
  sender: Uint8Array;
  recipient: Uint8Array;
  messageTime: Date;
  /** The AlgorithmIdentifier of the protection's signature. */
  protectionAlg: Uint8Array;
  senderKID: Uint8Array;
  transactionID: Uint8Array;
  senderNonce: Uint8Array;
  recipNonce?: Uint8Array;
  /** cmp2021 unless given: only a request broken on purpose names another. */
  pvno?: bigint;
}

export function encodeHeader(h: HeaderFields): Uint8Array {
  return seq(
    integer(h.pvno ?? PVNO_CMP2021),
    context(4, h.sender), // GeneralName directoryName [4], explicit: Name is a CHOICE
    context(4, h.recipient),
    context(0, generalizedTime(h.messageTime)),
    context(1, h.protectionAlg),
    context(2, octetString(h.senderKID)),
    context(4, octetString(h.transactionID)),
    context(5, octetString(h.senderNonce)),
    ...(h.recipNonce ? [context(6, octetString(h.recipNonce))] : []),
  );
}

/** A PKIMessage: its header and body, protected with `signer`'s signature, `extraCerts` after them. */
export async function protectedMessage(header: Uint8Array, body: Uint8Array, signer: Party, extraCerts: Uint8Array[]): Promise<Uint8Array> {
  const signature = await signer.sign(seq(header, body));
  return seq(header, body, context(0, bitString(signature)), context(1, seq(...extraCerts)));
}

/** cr: one CertReqMsg with certReqId 0, the subject's name and key, and POP by encrCert. */
export function crBody(subject: Uint8Array, spki: Uint8Array): Uint8Array {
  const template = seq(context(5, subject), tlv(0xa6, decode(spki).value)); // subject [5] (explicit), publicKey [6] (implicit)
  const popo = context(2, tlv(0x81, Uint8Array.of(ENCR_CERT))); // keyEncipherment [2] POPOPrivKey { subsequentMessage [1] encrCert }
  return context(BODY.cr, seq(seq(seq(integer(0), template), popo)));
}

/** cp: one CertResponse, accepted, the certificate as an EncryptedKey's envelopedData. */
export function cpBody(certReqId: bigint, envelopedData: Uint8Array): Uint8Array {
  const encryptedKey = tlv(0xa0, decode(envelopedData).value); // envelopedData [0], implicit (CRMF)
  const certifiedKeyPair = seq(context(1, encryptedKey)); // certOrEncCert: encryptedCert [1]
  return context(BODY.cp, seq(seq(seq(integer(certReqId), seq(integer(ACCEPTED)), certifiedKeyPair))));
}

/** certConf: one CertStatus with the certificate's hash, and hashAlg when the hash has to be named. */
export function certConfBody(certHash: Uint8Array, certReqId: bigint, hashAlg?: string): Uint8Array {
  return context(BODY.certConf, seq(seq(octetString(certHash), integer(certReqId), ...(hashAlg ? [context(0, seq(oid(hashAlg)))] : []))));
}

/** A hash certHash can be computed with: its name, its OID and the hash. SHAKE256 gives 64 bytes, as RFC 10073's pre-hash does. */
export interface CertHash { name: "SHA-256" | "SHA-384" | "SHA-512" | "SHAKE256/64"; oid: string; hash: (m: Uint8Array) => Uint8Array }
export const CERT_HASHES: readonly CertHash[] = [
  { name: "SHA-256", oid: TRAD_OID.sha256, hash: sha256 },
  { name: "SHA-384", oid: TRAD_OID.sha384, hash: sha384 },
  { name: "SHA-512", oid: TRAD_OID.sha512, hash: sha512 },
  { name: "SHAKE256/64", oid: TRAD_OID.shake256, hash: (m) => shake256(m, { dkLen: 64 }) },
];
const CERT_HASH_BY_OID: Record<string, CertHash> = Object.fromEntries(CERT_HASHES.map((h) => [h.oid, h]));
const PRE_HASH: Record<string, CertHash["name"]> = { SHA256: "SHA-256", SHA384: "SHA-384", SHA512: "SHA-512", SHAKE256: "SHAKE256/64" };

/**
 * The hash of a certificate signed with `signatureOid`, for certConf (RFC 9810 section 5.3.18): "the same hash algorithm as
 * used to create and verify the certificate signature", which for a composite is the pre-hash its name ends with (RFC 10073),
 * sent without hashAlg. ML-DSA names no hash, the exceptional case for which hashAlg is there: SHA-512, named in hashAlg.
 */
export function certHashFor(signatureOid: string): { hash: CertHash; inHashAlg: boolean } {
  const alg = ALGORITHM_BY_OID[signatureOid];
  if (!alg) throw new Error(`no lab algorithm has OID ${signatureOid}`);
  if (alg.kind === "ml-dsa") return { hash: CERT_HASH_BY_OID[TRAD_OID.sha512], inHashAlg: true };
  const named = PRE_HASH[alg.name.split("-").at(-1)!];
  if (!named) throw new Error(`${alg.name} does not end with the name of its pre-hash`);
  return { hash: CERT_HASHES.find((h) => h.name === named)!, inHashAlg: false };
}

export const pkiconfBody = () => context(BODY.pkiconf, tlv(TAG.NULL, new Uint8Array(0)));

/** A PKIFailureInfo with the named bits `bits` set. It is a named BIT STRING, so DER drops its trailing zero bits. */
export function failInfo(bits: readonly number[]): Uint8Array {
  const top = Math.max(...bits);
  const bytes = new Uint8Array((top >> 3) + 1);
  for (const bit of bits) bytes[bit >> 3] |= 0x80 >> (bit & 7);
  return tlv(TAG.BIT_STRING, Uint8Array.of(7 - (top & 7), ...bytes));
}

/** A PKIStatusInfo that rejects, with `why` as its statusString and the failInfo bits `bits` (RFC 9810 section 5.2.3). */
export function rejection(bits: readonly number[], why: string): Uint8Array {
  return seq(integer(REJECTION), seq(utf8String(why)), failInfo(bits));
}

/**
 * error: ErrorMsgContent, its PKIStatusInfo a rejection whose failInfo has the named bit `bit` set, or each of several,
 * with `why` as its statusString (RFC 9810 section 5.3.21).
 */
export function errorBody(bit: number | readonly number[], why: string): Uint8Array {
  return context(BODY.error, seq(rejection(typeof bit === "number" ? [bit] : bit, why)));
}

// --- reading ------------------------------------------------------------------------------

export interface ReadMessage {
  pvno: bigint;
  sender: DerNode;
  recipient: DerNode;
  protectionAlg?: DerNode;
  senderKID?: Uint8Array;
  transactionID?: Uint8Array;
  senderNonce?: Uint8Array;
  recipNonce?: Uint8Array;
  bodyType: number;
  body: DerNode;
  protection?: Uint8Array;
  extraCerts: Uint8Array[];
  /** The DER of ProtectedPart { header, body }, which the protection signs. */
  protectedPart: Uint8Array;
}

export function readPkiMessage(der: Uint8Array): ReadMessage {
  const [header, body, ...rest] = expect(decode(der), TAG.SEQUENCE, "PKIMessage").children;
  const h = expect(header, TAG.SEQUENCE, "PKIHeader").children;
  const out: ReadMessage = {
    pvno: readInteger(h[0]), sender: h[1].children[0], recipient: h[2].children[0],
    bodyType: body.tag & 0x1f, body: body.children[0], extraCerts: [], protectedPart: seq(header.raw, body.raw),
  };
  for (const f of h.slice(3)) {
    const inner = f.children[0];
    switch (f.tag) {
      case 0xa1: out.protectionAlg = inner; break;
      case 0xa2: out.senderKID = expect(inner, TAG.OCTET_STRING, "senderKID").value; break;
      case 0xa4: out.transactionID = expect(inner, TAG.OCTET_STRING, "transactionID").value; break;
      case 0xa5: out.senderNonce = expect(inner, TAG.OCTET_STRING, "senderNonce").value; break;
      case 0xa6: out.recipNonce = expect(inner, TAG.OCTET_STRING, "recipNonce").value; break;
      default: break;
    }
  }
  for (const r of rest) {
    if (r.tag === 0xa0) out.protection = readBitStringBytes(r.children[0]);
    if (r.tag === 0xa1) out.extraCerts = r.children[0].children.map((c) => c.raw);
  }
  return out;
}

export interface ReadCr { certReqId: bigint; subject?: DerNode; spki?: Uint8Array; pop: "encrCert" | "challengeResp" | "other" }

export function readCr(body: DerNode): ReadCr {
  const msg = expect(body, TAG.SEQUENCE, "CertReqMessages").children[0];
  const [certReq, popo] = expect(msg, TAG.SEQUENCE, "CertReqMsg").children;
  const [id, template] = expect(certReq, TAG.SEQUENCE, "CertRequest").children;
  const out: ReadCr = { certReqId: readInteger(id), pop: "other" };
  for (const f of template.children) {
    if (f.tag === 0xa5) out.subject = f.children[0];
    if (f.tag === 0xa6) out.spki = tlv(TAG.SEQUENCE, f.value);
  }
  const chosen = popo?.tag === 0xa2 ? popo.children[0] : undefined;
  if (chosen?.tag === 0x81) out.pop = chosen.value.length === 1 && chosen.value[0] === ENCR_CERT ? "encrCert" : "challengeResp";
  return out;
}

export function readCp(body: DerNode): { certReqId: bigint; status: bigint; envelopedData?: Uint8Array } {
  const [, response] = body.children.length === 2 ? body.children : [undefined, body.children[0]];
  const [id, status, certifiedKeyPair] = expect(response!.children[0], TAG.SEQUENCE, "CertResponse").children;
  const certOrEncCert = certifiedKeyPair?.children[0];
  const encryptedKey = certOrEncCert?.tag === 0xa1 ? certOrEncCert.children[0] : undefined;
  return { certReqId: readInteger(id), status: readInteger(status.children[0]),
    envelopedData: encryptedKey?.tag === 0xa0 ? tlv(TAG.SEQUENCE, encryptedKey.value) : undefined };
}

/** An ErrorMsgContent: its status, the failInfo bits set, by number, and the statusString's lines. */
export function readError(body: DerNode): { status: bigint; failInfo: number[]; statusString: string[] } {
  const [info] = expect(body, TAG.SEQUENCE, "ErrorMsgContent").children;
  const [status, ...rest] = expect(info, TAG.SEQUENCE, "PKIStatusInfo").children;
  const text = rest.find((r) => r.tag === TAG.SEQUENCE);
  const bits = rest.find((r) => r.tag === TAG.BIT_STRING);
  const failInfo: number[] = [];
  if (bits) {
    const [unused, ...bytes] = bits.value;
    bytes.forEach((b, i) => {
      for (let j = 0; j < 8; j++) if (b & (0x80 >> j) && !(i === bytes.length - 1 && j >= 8 - unused)) failInfo.push(i * 8 + j);
    });
  }
  return { status: readInteger(status), failInfo,
    statusString: text ? text.children.map((c) => new TextDecoder().decode(expect(c, TAG.UTF8String, "PKIFreeText").value)) : [] };
}

export function readCertConf(body: DerNode): { certHash: Uint8Array; certReqId: bigint; hashAlg?: string } {
  const [hash, id, ...rest] = expect(body.children[0], TAG.SEQUENCE, "CertStatus").children;
  const alg = rest.find((r) => r.tag === 0xa0);
  return { certHash: expect(hash, TAG.OCTET_STRING, "certHash").value, certReqId: readInteger(id),
    hashAlg: alg ? readOid(alg.children[0].children[0]) : undefined };
}

// --- the exchange ---------------------------------------------------------------------------

/** Each way the page breaks the exchange, the message it breaks and the party that must stop. */
export const CMP_TAMPERS = [
  { id: "cr-protection", label: "Change one byte of the request's protection", on: "cr", stops: "issuing CA" },
  { id: "cp-protection", label: "Change one byte of the response's protection", on: "cp", stops: "end entity" },
  { id: "kem-ciphertext", label: "Change one byte of the KEM ciphertext", on: "cp", stops: "end entity" },
  { id: "wrapped-key", label: "Change one byte of the wrapped key", on: "cp", stops: "end entity" },
  { id: "other-key", label: "Open the certificate with another ML-KEM key", on: "cp", stops: "end entity" },
  { id: "cert-hash", label: "Change one byte of the certHash", on: "certConf", stops: "issuing CA" },
  { id: "version", label: "Send the request as cmp2000 (pvno 2)", on: "cr", stops: "issuing CA" },
] as const;
export type CmpTamperId = (typeof CMP_TAMPERS)[number]["id"];

export type CmpParty = "end entity" | "issuing CA";

export interface CmpMessage { name: MessageName; from: CmpParty; der: Uint8Array }

export interface CmpCheck extends CertCheck {
  by: CmpParty;
  on: MessageName;
}

export const CMP_CHECK = {
  decodes: "the message, and what it carries, decode",
  body: "the body is the message expected",
  version: "the version is cmp2021",
  protection: "the protection verifies with the sender's certificate",
  signer: "the sender's certificate allows digitalSignature",
  senderIssued: "the sender's certificate is one this CA issued",
  transaction: "the transactionID is the request's",
  nonce: "recipNonce is the nonce this party sent",
  template: "the template holds a name and a well-formed ML-KEM key",
  pop: "proof of possession is by encrCert (the indirect method)",
  accepted: "the request was accepted",
  certificate: "the decrypted certificate passes its checks under the issuing CA's key",
  sameKey: "the certificate holds the end entity's ML-KEM key",
  hashAlg: "the hash is named, by hashAlg or by the signature algorithm",
  certHash: "certHash is the hash of the certificate the CA issued",
  unsupported: "the error is a rejection, unsupportedVersion",
} as const;

export interface CmpRun {
  set: MlKemSet;
  messages: CmpMessage[];
  checks: CmpCheck[];
  /** The end entity's steps opening the encrypted certificate. */
  opened: OpenStep[];
  /** The certificate the end entity recovered, if it did. */
  certificate?: Uint8Array;
  /** Whether the CA may publish the certificate: only after a good certConf. */
  published: boolean;
  /** The end entity's ML-KEM seed (d and z), for the CI export of what /ca makes; the page neither shows nor saves it. */
  keySeed: Uint8Array;
  stop?: { by: CmpParty; on: MessageName; why: string };
  tamper?: CmpTamperId;
}

const EMPTY = new Uint8Array(0);
const flipLast = (b: Uint8Array) => { const o = Uint8Array.from(b); o[o.length - 1] ^= 0x01; return o; };
const flipAt = (b: Uint8Array, i: number) => { const o = Uint8Array.from(b); o[i] ^= 0x01; return o; };

/** The message with one bit of its protection changed. */
function breakProtection(der: Uint8Array): Uint8Array {
  const m = decode(der);
  const [header, body, protection, extra] = m.children;
  const bits = readBitStringBytes(protection.children[0]);
  return seq(header.raw, body.raw, context(0, bitString(flipAt(bits, 10))), extra.raw);
}

// --- what each party checks of the messages it receives ----------------------------------------
//
// runCmp, which makes an exchange, and checkCmpExchange, which reads one another implementation
// made, both go through these: a party checks a message the same way whoever made it.

/** Where a run keeps its checks and where it stopped: a run's record, or one request's at a CA served over HTTP (cmpServer.ts). */
export type KemLedger = Pick<CmpRun, "checks" | "stop">;
type Ledger = KemLedger;

function note(l: Ledger, by: CmpParty, on: MessageName, name: string, ok: boolean, detail: string): boolean {
  l.checks.push({ by, on, name, ok, detail });
  return ok;
}

/** Whether `by` found anything wrong with `on`; if so the exchange stops there, as a party that cannot go on would. */
function stops(l: Ledger, by: CmpParty, on: MessageName): boolean {
  const failed = l.checks.filter((c) => c.by === by && c.on === on && !c.ok);
  if (!failed.length) return false;
  l.stop = { by, on, why: failed.map((c) => c.name).join("; ") };
  return true;
}

/**
 * What every recipient checks: the body, the version, the protection with the key of the sender's certificate, which must
 * allow digitalSignature if it has keyUsage (a CMP protection certificate, RFC 9483 section 3.5; RFC 5280 keeps keyCertSign
 * and cRLSign for certificates and CRLs), the transaction and the nonce it answers.
 */
function received(l: Ledger, by: CmpParty, m: ReadMessage, name: MessageName, sender: Certificate, transactionID: Uint8Array,
  nonce?: Uint8Array) {
  note(l, by, name, CMP_CHECK.body, m.bodyType === BODY[name],
    `PKIBody choice [${m.bodyType}]${m.bodyType === BODY[name] ? `, ${name}` : `; ${name} is [${BODY[name]}]`}`);
  note(l, by, name, CMP_CHECK.version, m.pvno === PVNO_CMP2021, `pvno ${m.pvno}${m.pvno === PVNO_CMP2000 ? ", cmp2000" : ""}`);
  const sig = m.protectionAlg && m.protection
    ? checkSignature({ outerAlgorithm: m.protectionAlg, signature: m.protection, tbs: m.protectedPart }, sender.publicKey, "ProtectedPart")
    : [{ name: "protection", ok: false, detail: "the message carries no protection" }];
  const bad = sig.filter((c) => !c.ok);
  note(l, by, name, CMP_CHECK.protection, !bad.length, bad.length ? bad.map((c) => `${c.name}: ${c.detail}`).join("; ")
    : `${sig.length} signature checks pass over the ${m.protectedPart.length}-byte ProtectedPart`);
  const usage = keyUsage(sender);
  note(l, by, name, CMP_CHECK.signer, !usage || usage.includes("digitalSignature"),
    usage ? `keyUsage ${usage.join(", ")}` : "no keyUsage extension");
  note(l, by, name, CMP_CHECK.transaction, !!m.transactionID && equalBytes(m.transactionID, transactionID), "transactionID");
  if (nonce) note(l, by, name, CMP_CHECK.nonce, !!m.recipNonce && equalBytes(m.recipNonce, nonce), "recipNonce");
}

/** The issuing CA reads cr: as any recipient, then the sender's certificate is one it issued, the template's ML-KEM key, and POP by encrCert. */
function caReadsCr(l: Ledger, cr: ReadMessage, ee: { der: Uint8Array; cert: Certificate }, caKey: Uint8Array, set: MlKemSet,
  transactionID: Uint8Array, at: Date): ReadCr {
  received(l, "issuing CA", cr, "cr", ee.cert, transactionID);
  const issuedByMe = checkCertificate(ee.cert, caKey, at).filter((c) => !c.ok);
  note(l, "issuing CA", "cr", CMP_CHECK.senderIssued, !!cr.extraCerts[0] && equalBytes(cr.extraCerts[0], ee.der) && !issuedByMe.length,
    issuedByMe.length ? issuedByMe.map((c) => c.name).join("; ") : "extraCerts holds the end entity's certificate, which verifies under this CA's key");
  const req = readCr(cr.body);
  let key: Uint8Array | undefined;
  let keyOk = false;
  try {
    const read = readMlKemSpki(req.spki!);
    key = read.publicKey;
    keyOk = read.set === set && checkEncapsulationKey(set, read.publicKey).every((c) => c.ok) && !!req.subject;
  } catch {
    keyOk = false;
  }
  note(l, "issuing CA", "cr", CMP_CHECK.template, keyOk, `${set.name} key of ${key?.length ?? 0} bytes, subject ${req.subject ? "present" : "absent"}`);
  note(l, "issuing CA", "cr", CMP_CHECK.pop, req.pop === "encrCert", `POPOPrivKey ${req.pop}`);
  return req;
}

/**
 * The end entity reads cp: as any recipient, the request accepted, the certificate opened with its ML-KEM key (each step
 * of openEnvelope, the rid not used, as RFC 9810 section 5.2.8.3.2 allows), then the certificate's own checks under the
 * issuing CA's key and its key the one asked for, stopping after the first of these three groups with a failure.
 * `certificate` is there once it opened; `cert` only when every check passed.
 */
function eeReadsCp(l: Ledger, cp: ReadMessage, ca: Certificate, key: Omit<KemKeyHolder, "keyId"> & { publicKey: Uint8Array },
  transactionID: Uint8Array, nonce: Uint8Array, at: Date): { opened: OpenStep[]; certificate?: Uint8Array; cert?: Certificate } {
  received(l, "end entity", cp, "cp", ca, transactionID, nonce);
  const rep = readCp(cp.body);
  note(l, "end entity", "cp", CMP_CHECK.accepted, rep.status === ACCEPTED && !!rep.envelopedData, `status ${rep.status}`);
  if (stops(l, "end entity", "cp")) return { opened: [] };
  const opened = openBareEnvelopedData(rep.envelopedData!, { set: key.set, secretKey: key.secretKey, decapsulate: key.decapsulate,
    keyId: keyIdentifier(key.publicKey) }, { ignoreRid: true });
  for (const s of opened.steps) note(l, "end entity", "cp", s.name, s.ok, s.detail);
  if (stops(l, "end entity", "cp")) return { opened: opened.steps };
  const certificate = opened.content!;
  const cert = readCertificate(certificate);
  const certChecks = checkCertificate(cert, ca.publicKey, at).filter((c) => !c.ok);
  note(l, "end entity", "cp", CMP_CHECK.certificate, !certChecks.length,
    certChecks.length ? certChecks.map((c) => c.name).join("; ") : "signature, validity, an ML-KEM subject key and keyEncipherment alone");
  note(l, "end entity", "cp", CMP_CHECK.sameKey, equalBytes(cert.publicKey, key.publicKey), `${cert.publicKey.length}-byte ${key.set.name} key`);
  if (stops(l, "end entity", "cp")) return { opened: opened.steps, certificate };
  return { opened: opened.steps, certificate, cert };
}

/**
 * The issuing CA reads certConf: as any recipient, then a hash it can name (hashAlg when present, else the hash the
 * certificate's signature algorithm `signatureOid` names; ML-DSA names none), and certHash the hash of `issued`, the
 * certificate it issued.
 */
function caReadsCertConf(l: Ledger, cc: ReadMessage, ee: Certificate, signatureOid: string, issued: Uint8Array,
  transactionID: Uint8Array, nonce: Uint8Array) {
  received(l, "issuing CA", cc, "certConf", ee, transactionID, nonce);
  const status = readCertConf(cc.body);
  const name = ALGORITHM_BY_OID[signatureOid]?.name ?? signatureOid;
  const own = ALGORITHM_BY_OID[signatureOid] ? certHashFor(signatureOid) : undefined;
  const used = status.hashAlg !== undefined ? CERT_HASH_BY_OID[status.hashAlg] : own && !own.inHashAlg ? own.hash : undefined;
  note(l, "issuing CA", "certConf", CMP_CHECK.hashAlg, !!used, status.hashAlg !== undefined
    ? (used ? `hashAlg names ${used.name}` : `hashAlg ${status.hashAlg} is not a hash this CA computes`)
    : used ? `${used.name}, the pre-hash ${name} names; no hashAlg, as RFC 9810 section 5.3.18 asks`
      : `no hashAlg, and ${name} names no hash for the certificate (RFC 9810 section 5.3.18)`);
  const proved = !!used && equalBytes(status.certHash, used.hash(issued));
  note(l, "issuing CA", "certConf", CMP_CHECK.certHash, proved,
    proved ? "the end entity decrypted the certificate: proof of possession of the ML-KEM key"
      : "the end entity did not prove it could decrypt the certificate; RFC 9810 section 5.2.8.3.2: the CA does not publish it");
}

/**
 * The end entity reads the error that answers its request: as any recipient, then a rejection whose failInfo is
 * unsupportedVersion. It records no stop: the CA stopped the exchange, and the end entity, which RFC 9810 section 7
 * lets retry in the version the error names, does not.
 */
function eeReadsError(l: Ledger, m: ReadMessage, ca: Certificate, transactionID: Uint8Array, nonce: Uint8Array) {
  received(l, "end entity", m, "error", ca, transactionID, nonce);
  const e = readError(m.body);
  const named = e.failInfo.map((b) => FAIL_INFO[b] ?? `bit ${b}`).join(", ") || "none";
  note(l, "end entity", "error", CMP_CHECK.unsupported, e.status === REJECTION && e.failInfo.join() === String(UNSUPPORTED_VERSION),
    `status ${e.status} (rejection is 2), failInfo ${named}${e.statusString.length ? `, "${e.statusString.join(" ")}"` : ""}; `
    + "it does not retry in cmp2021, which RFC 9810 section 7 allows");
}

/**
 * The issuing CA's answer to a request in a version it does not support (RFC 9810 section 7): an error message whose
 * failInfo is unsupportedVersion, in cmp2021, the lowest version it supports, answering the request's transaction and
 * senderNonce, protected with its signature, its certificate in extraCerts.
 */
export async function unsupportedVersionError(ca: { party: Party; der: Uint8Array }, request: ReadMessage,
  random: (n: number) => Uint8Array, at: Date): Promise<Uint8Array> {
  const header = encodeHeader({ sender: ca.party.name, recipient: request.sender.raw, messageTime: at,
    protectionAlg: seq(oid(ca.party.alg.oid)), senderKID: ca.party.keyId, transactionID: request.transactionID ?? EMPTY,
    senderNonce: random(16), ...(request.senderNonce ? { recipNonce: request.senderNonce } : {}) });
  const why = `pvno ${request.pvno} is not supported; this CA supports cmp2021 (pvno 3) alone`;
  return protectedMessage(header, errorBody(UNSUPPORTED_VERSION, why), ca.party, [ca.der]);
}

/**
 * The issuing CA of `h` answering a cr another implementation sent, for an ML-KEM key of `set` (the CI's exchange with
 * OpenSSL's cmp client, checklist row 4.4h.34): its checks of the cr, as runCmp's CA makes them, the transaction the
 * request's own, and, for a request in a version it does not support, the error message it answers with. A request that
 * fails nothing else is answered by runCmp's cp; this endpoint does not serve that yet, and says so by answering nothing.
 */
export async function caAnswersCr(h: Hierarchy, set: MlKemSet, der: Uint8Array, random: (n: number) => Uint8Array, at: Date):
  Promise<{ checks: CmpCheck[]; error?: Uint8Array }> {
  const ee = h.tiers[3];
  const ca = h.tiers[2];
  if (!ee.cert || !ee.der || !ca.cert || !ca.der) throw new Error("CMP needs the end entity's and the issuing CA's certificates");
  const l: Ledger = { checks: [] };
  const request = readPkiMessage(der);
  caReadsCr(l, request, { der: ee.der, cert: ee.cert }, ca.cert.publicKey, set, request.transactionID ?? EMPTY, at);
  if (request.pvno === PVNO_CMP2021) return { checks: l.checks };
  return { checks: l.checks, error: await unsupportedVersionError({ party: ca.party, der: ca.der }, request, random, at) };
}

/**
 * What the issuing CA keeps of a cr it answered with a certificate, to read the certConf that follows and to answer it:
 * the certificate, the cp's senderNonce, which certConf's recipNonce must be, the request's certReqId and
 * transactionID, the end entity's certificate, which certConf's protection must verify with, and its name, the CA's
 * recipient.
 */
export interface KemIssued {
  certificate: Uint8Array;
  cpNonce: Uint8Array;
  certReqId: bigint;
  transactionID: Uint8Array;
  ee: { der: Uint8Array; cert: Certificate };
  recipient: Uint8Array;
}

/** The header of a message the issuing CA sends in the operation `issued` opened, protected with its signature. */
function caKemHeader(ca: Party, issued: KemIssued, senderNonce: Uint8Array, recipNonce: Uint8Array, at: Date): Uint8Array {
  return encodeHeader({ sender: ca.name, recipient: issued.recipient, messageTime: at, protectionAlg: seq(oid(ca.alg.oid)),
    senderKID: ca.keyId, transactionID: issued.transactionID, senderNonce, recipNonce });
}

/**
 * The issuing CA of `h` answering the cr `cr` for an ML-KEM key of `set`, signed by `ee`: runCmp's CA, and the CA
 * cmpServer.ts serves over HTTP. Its checks (caReadsCr) go into `l`; where they fail it stops there, and answers a
 * request in another version with the error message RFC 9810 section 7 asks for, and any other with nothing, as
 * runCmp's CA does. Otherwise it issues the certificate to `name` (keyEncipherment alone) and returns it encrypted to
 * the template's key in a cp it signs. The page's tampers of cp ("kem-ciphertext", "wrapped-key", "cp-protection") are
 * made here, where the CA makes cp.
 */
export async function caAnswersCrMessage(l: Ledger, h: Hierarchy, set: MlKemSet, cr: ReadMessage, ee: { der: Uint8Array; cert: Certificate },
  name: Uint8Array, random: (n: number) => Uint8Array, at: Date, tamper?: CmpTamperId): Promise<{ message?: CmpMessage; issued?: KemIssued }> {
  const ca = h.tiers[2];
  if (!ca.cert || !ca.der) throw new Error("CMP needs the issuing CA's certificate");
  const req = caReadsCr(l, cr, ee, ca.cert.publicKey, set, cr.transactionID ?? EMPTY, at);
  if (stops(l, "issuing CA", "cr")) {
    if (cr.pvno !== PVNO_CMP2021) {
      return { message: { name: "error", from: "issuing CA", der: await unsupportedVersionError({ party: ca.party, der: ca.der }, cr, random, at) } };
    }
    return {};
  }

  // --- cp: the CA issues the certificate and returns it encrypted to the new key
  const { publicKey } = readMlKemSpki(req.spki!);
  const subject = { alg: { oid: set.oid }, publicKey, name, keyId: keyIdentifier(publicKey) };
  const notAfter = new Date(Math.min(at.getTime() + 30 * 86_400_000, ca.cert.notAfter.getTime()));
  const certificate = await issue({ subject, issuer: ca.party, notBefore: new Date(at.getTime() - 60_000), notAfter, ca: false,
    usages: [KU.keyEncipherment], random });
  const cipher = set.name === "ML-KEM-512" ? "aes128-cbc" : "aes256-cbc"; // the same key size as the wrap (RFC 9481)
  const cek = random(CEK_BYTES(cipher));
  const made = kemRecipientInfo({ set, publicKey, keyId: subject.keyId }, cek, { message: random(32) });
  const wrap = MANDATORY_WRAP[set.name];
  const recipientInfo = tamper === "kem-ciphertext" || tamper === "wrapped-key"
    ? encodeKemRecipientInfo({ keyId: subject.keyId, set, kekLength: wrap.kekLength, wrapOid: wrap.oid,
      kemct: tamper === "kem-ciphertext" ? flipAt(made.kemct, 100) : made.kemct,
      encryptedKey: tamper === "wrapped-key" ? flipLast(made.encryptedKey) : made.encryptedKey })
    : made.recipientInfo;
  const enveloped = bareEnvelopedData([recipientInfo], CMS_OID.data, certificate, cek, random(16), cipher);
  const cpNonce = random(16);
  const issued: KemIssued = { certificate, cpNonce, certReqId: req.certReqId, transactionID: cr.transactionID!, ee, recipient: cr.sender.raw };
  let cp = await protectedMessage(caKemHeader(ca.party, issued, cpNonce, cr.senderNonce!, at), cpBody(req.certReqId, enveloped), ca.party, [ca.der]);
  if (tamper === "cp-protection") cp = breakProtection(cp);
  return { message: { name: "cp", from: "issuing CA", der: cp }, issued };
}

/**
 * The issuing CA of `h` answering a certConf in the operation `issued` opened: its checks (caReadsCertConf) go into
 * `l`; where they fail it stops, and answers nothing, as runCmp's CA does; otherwise a pkiconf it signs. The certificate
 * is published only then (RFC 9810 section 5.2.8.3.2).
 */
export async function caAnswersKemCertConf(l: Ledger, h: Hierarchy, issued: KemIssued, cc: ReadMessage, random: (n: number) => Uint8Array,
  at: Date): Promise<CmpMessage | undefined> {
  const ca = h.tiers[2];
  if (!ca.der) throw new Error("CMP needs the issuing CA's certificate");
  caReadsCertConf(l, cc, issued.ee.cert, ca.party.alg.oid, issued.certificate, issued.transactionID, issued.cpNonce);
  if (stops(l, "issuing CA", "certConf")) return undefined;
  const pkiconf = await protectedMessage(caKemHeader(ca.party, issued, random(16), cc.senderNonce!, at), pkiconfBody(), ca.party, [ca.der]);
  return { name: "pkiconf", from: "issuing CA", der: pkiconf };
}

// --- the exchange -------------------------------------------------------------------------------

/**
 * The exchange for an ML-KEM key of `set`, between `h`'s end entity, which protects its
 * messages with the signature certificate it already holds, and its issuing CA. Every
 * check is recorded with who made it and on which message; the exchange stops where a
 * check fails, as a party that cannot go on would.
 */
/**
 * An end entity's ML-KEM key held outside the tab's memory, in a token: its encapsulation key, which goes into the
 * request, and ML-KEM.Decaps done there, which gives the end entity the shared secret for the certificate's envelope.
 */
export interface ExternalKemKey {
  publicKey: Uint8Array;
  decapsulate: (kemct: Uint8Array) => Uint8Array | Promise<Uint8Array>;
}

export async function runCmp(h: Hierarchy, set: MlKemSet, random: (n: number) => Uint8Array, at: Date, tamper?: CmpTamperId,
  opts: { kemKey?: ExternalKemKey } = {}): Promise<CmpRun> {
  const ee = h.tiers[3];
  const ca = h.tiers[2];
  if (!ee.cert || !ee.der || !ca.cert || !ca.der) throw new Error("CMP needs the end entity's and the issuing CA's certificates");
  const keySeed = random(64);
  const run: CmpRun = { set, messages: [], checks: [], opened: [], published: false, keySeed, ...(tamper ? { tamper } : {}) };

  // --- cr: the end entity's request
  const keys: { publicKey: Uint8Array; secretKey?: Uint8Array } = opts.kemKey ? { publicKey: opts.kemKey.publicKey } : set.impl.keygen(keySeed);
  const spki = mlKemSpki(set, keys.publicKey);
  const transactionID = random(16);
  const crNonce = random(16);
  const eeHeader = (senderNonce: Uint8Array, recipNonce?: Uint8Array, pvno?: bigint) => encodeHeader({ sender: ee.party.name,
    recipient: ca.party.name, messageTime: at, protectionAlg: seq(oid(ee.party.alg.oid)), senderKID: ee.party.keyId, transactionID,
    senderNonce, recipNonce, ...(pvno ? { pvno } : {}) });
  let cr = await protectedMessage(eeHeader(crNonce, undefined, tamper === "version" ? PVNO_CMP2000 : undefined),
    crBody(ee.party.name, spki), ee.party, [ee.der]);
  if (tamper === "cr-protection") cr = breakProtection(cr);
  run.messages.push({ name: "cr", from: "end entity", der: cr });
  const crRead = readPkiMessage(cr);
  const answer = await caAnswersCrMessage(run, h, set, crRead, { der: ee.der, cert: ee.cert }, ee.party.name, random, at, tamper);
  if (!answer.issued) {
    // Refused: in another version, the error message section 7 asks for, which the end entity reads; else nothing.
    if (answer.message) {
      run.messages.push(answer.message);
      eeReadsError(run, readPkiMessage(answer.message.der), ca.cert, transactionID, crNonce);
    }
    return run;
  }
  const issued = answer.issued;
  run.messages.push(answer.message!);

  // --- the end entity reads cp and opens the certificate
  const cpRead = readPkiMessage(answer.message!.der);
  let holder: Omit<KemKeyHolder, "keyId"> & { publicKey: Uint8Array };
  if (tamper === "other-key") {
    holder = { set, secretKey: set.impl.keygen(random(64)).secretKey, publicKey: keys.publicKey };
  } else if (opts.kemKey) {
    // The token decapsulates before the end entity reads cp, since it may answer later; the envelope's steps then
    // take the shared secret it gave.
    let kemct: Uint8Array | undefined;
    try {
      kemct = kemCiphertextOf(readCp(cpRead.body).envelopedData ?? new Uint8Array(0));
    } catch {
      kemct = undefined;
    }
    const shared = kemct ? await opts.kemKey.decapsulate(kemct) : undefined;
    holder = { set, publicKey: keys.publicKey, decapsulate: () => {
      if (!shared) throw new Error("the token was given no ciphertext to decapsulate");
      return shared;
    } };
  } else {
    holder = { set, secretKey: keys.secretKey, publicKey: keys.publicKey };
  }
  const got = eeReadsCp(run, cpRead, ca.cert, holder, transactionID, crNonce, at);
  run.opened = got.opened;
  if (got.certificate) run.certificate = got.certificate;
  if (run.stop) return run;

  // --- certConf: the certificate's hash proves the end entity could decrypt it
  const mine = certHashFor(readOid(got.cert!.outerAlgorithm.children[0]));
  let certHash = mine.hash.hash(got.certificate!);
  if (tamper === "cert-hash") certHash = flipAt(certHash, 0);
  const ccNonce = random(16);
  const certConf = await protectedMessage(eeHeader(ccNonce, cpRead.senderNonce),
    certConfBody(certHash, issued.certReqId, mine.inHashAlg ? mine.hash.oid : undefined), ee.party, [ee.der]);
  run.messages.push({ name: "certConf", from: "end entity", der: certConf });
  const ccRead = readPkiMessage(certConf);
  const pkiconf = await caAnswersKemCertConf(run, h, issued, ccRead, random, at);
  if (!pkiconf) return run;
  run.published = true;

  // --- pkiconf
  run.messages.push(pkiconf);
  received(run, "end entity", readPkiMessage(pkiconf.der), "pkiconf", ca.cert, transactionID, ccNonce);
  stops(run, "end entity", "pkiconf");
  return run;
}

/** A CMP exchange of an ML-KEM certificate made elsewhere: what /ca's two parties would hold, and the messages sent. */
export interface CmpExchange {
  set: MlKemSet;
  /** The issuing CA's certificate. */
  ca: Uint8Array;
  /** The end entity's signature certificate, which the CA issued and the end entity's messages carry in extraCerts. */
  ee: Uint8Array;
  /** The certificate the CA issued, which it checks certConf's hash against. */
  issued: Uint8Array;
  /** The end entity's ML-KEM key, as its 64-byte seed: d, then z (FIPS 203). */
  keySeed: Uint8Array;
  /** The messages that were sent, in order; an exchange that ended early has fewer. */
  messages: CmpMessage[];
}

/**
 * An exchange another implementation made, read with the checks /ca's own parties make of each other's messages: the
 * issuing CA reads cr and certConf, the end entity cp and pkiconf, and the exchange stops where a check fails. The
 * transaction is cr's, and each recipNonce must be the senderNonce of the message it answers. A message, or what it
 * carries, that does not decode stops it too.
 */
export function checkCmpExchange(ex: CmpExchange, at: Date): CmpRun {
  const run: CmpRun = { set: ex.set, messages: ex.messages, checks: [], opened: [], published: false, keySeed: ex.keySeed };
  const keys = ex.set.impl.keygen(ex.keySeed);
  const ca = readCertificate(ex.ca);
  const ee = readCertificate(ex.ee);
  const read: Partial<Record<MessageName, ReadMessage>> = {};
  /** `by` reads message `name`, if it was sent: whether the exchange goes on. */
  const reads = (name: MessageName, by: CmpParty, check: (m: ReadMessage) => void): boolean => {
    const sent = ex.messages.find((m) => m.name === name);
    if (!sent) return false;
    try {
      read[name] = readPkiMessage(sent.der);
      check(read[name]!);
    } catch (e) {
      note(run, by, name, CMP_CHECK.decodes, false, (e as Error).message);
    }
    return !stops(run, by, name);
  };
  const tid = () => read.cr?.transactionID ?? EMPTY;

  if (!reads("cr", "issuing CA", (m) => caReadsCr(run, m, { der: ex.ee, cert: ee }, ca.publicKey, ex.set, m.transactionID ?? EMPTY, at))) {
    const error = ex.messages.find((m) => m.name === "error");
    if (error) {
      try {
        eeReadsError(run, readPkiMessage(error.der), ca, tid(), read.cr?.senderNonce ?? EMPTY);
      } catch (e) {
        note(run, "end entity", "error", CMP_CHECK.decodes, false, (e as Error).message);
      }
    }
    return run;
  }
  if (!reads("cp", "end entity", (m) => {
    const got = eeReadsCp(run, m, ca, { set: ex.set, secretKey: keys.secretKey, publicKey: keys.publicKey }, tid(),
      read.cr!.senderNonce ?? EMPTY, at);
    run.opened = got.opened;
    if (got.certificate) run.certificate = got.certificate;
  })) return run;
  const signatureOid = readOid(readCertificate(ex.issued).outerAlgorithm.children[0]);
  if (!reads("certConf", "issuing CA", (m) => caReadsCertConf(run, m, ee, signatureOid, ex.issued, tid(),
    read.cp!.senderNonce ?? EMPTY))) return run;
  run.published = true;
  reads("pkiconf", "end entity", (m) => received(run, "end entity", m, "pkiconf", ca, tid(), read.certConf!.senderNonce ?? EMPTY));
  return run;
}
