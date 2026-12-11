/**
 * OCSP (RFC 6960) with ML-DSA signatures (RFC 9881), in the profile RFC 9919 sets out (it obsoletes RFC 5019), with the
 * nonce of RFC 9654 (it obsoletes RFC 8954). A request names one certificate by a CertID hashed with SHA-256 and carries
 * a 32-octet nonce; the issuing CA answers it itself, or through a delegated responder whose certificate the CA issued
 * with id-kp-OCSPSigning and id-pkix-ocsp-nocheck, in a BasicOCSPResponse signed with ML-DSA, its ResponderID byKey,
 * thisUpdate, nextUpdate and producedAt in GeneralizedTime with seconds. The client holds the answer to RFC 6960
 * section 3.2's six requirements and the rule for who may sign it (Authorized Responders, under section 4.2.2).
 *
 * A model, as `/ca`'s CA is: the responder answers at once from the status the page gives it, holds nothing, and is
 * on no network.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { issue, KU, type Party } from "./build";
import { REASON } from "./crl";
import {
  bitString, boolean, concat, context, decode, enumerated, equalBytes, expect, hex, integer, octetString, oid, readBitStringBytes,
  readBoolean, readEnumerated, readInteger, readOid, seq, TAG, tlv, type DerNode,
} from "./der";
import { OID, TRAD_OID } from "./oids";
import { checkCertificate, checkSignature, readCertificate, type CertCheck, type Certificate, type Extension } from "./x509";

/** id-pkix-ocsp ::= { id-ad-ocsp } = 1.3.6.1.5.5.7.48.1 (RFC 6960 Appendix B), and id-kp ::= 1.3.6.1.5.5.7.3. */
export const ID_PKIX_OCSP = "1.3.6.1.5.5.7.48.1";
export const OCSP_OID = {
  basic: `${ID_PKIX_OCSP}.1`,
  nonce: `${ID_PKIX_OCSP}.2`,
  nocheck: `${ID_PKIX_OCSP}.5`,
  ocspSigning: "1.3.6.1.5.5.7.3.9",
  extKeyUsage: OID.extKeyUsage,
  sha1: "1.3.14.3.2.26",
} as const;

/** OCSPResponseStatus (RFC 6960 section 4.2.1); 4 is not used. */
export const RESPONSE_STATUS: Record<number, string> = {
  0: "successful", 1: "malformedRequest", 2: "internalError", 3: "tryLater", 5: "sigRequired", 6: "unauthorized",
};

/** The nonce lengths of RFC 9654: a requester uses at least 32 octets; a responder takes 16 to 32, and refuses 0 or over 128. */
export const NONCE = { requesterMin: 32, responderMin: 16, responderMax: 32, max: 128 } as const;

/** How long the responder's answers hold: thisUpdate to nextUpdate, which RFC 9919 section 3.2.4 makes required. */
export const OCSP_LIFETIME_MS = 86_400_000;

const NULL = Uint8Array.of(0x05, 0x00);

/** GeneralizedTime, in Zulu and with seconds, as RFC 9919 section 3.2.4 asks of thisUpdate, nextUpdate and producedAt. */
export function generalizedTime(d: Date): Uint8Array {
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return tlv(TAG.GeneralizedTime, new TextEncoder().encode(`${p(d.getUTCFullYear(), 4)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}`
    + `${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`));
}

function readGeneralizedTime(node: DerNode): Date {
  expect(node, TAG.GeneralizedTime, "GeneralizedTime");
  const s = new TextDecoder().decode(node.value);
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (!m) throw new Error(`a GeneralizedTime in Zulu with seconds, and no fraction (RFC 9919 section 3.2.4): ${s}`);
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
}

// --- CertID ----------------------------------------------------------------------------------------

export type CertIdHash = "sha256" | "sha1";
const HASH: Record<CertIdHash, { oid: string; fn: (b: Uint8Array) => Uint8Array }> = {
  sha256: { oid: TRAD_OID.sha256, fn: sha256 },
  sha1: { oid: OCSP_OID.sha1, fn: sha1 },
};

export interface CertId {
  hashOid: string;
  issuerNameHash: Uint8Array;
  issuerKeyHash: Uint8Array;
  serial: bigint;
  /** The CertID's DER as a request carried it, which the responder answers in kind. */
  raw?: Uint8Array;
}

/**
 * The CertID of `cert` (RFC 6960 section 4.1.1): the hash of its issuer's name, as the certificate encodes it, and of
 * its issuer's public key (the BIT STRING's value, without its tag, length or unused-bits octet), with its serial.
 */
export function certIdFor(cert: Certificate, issuer: Certificate, hash: CertIdHash = "sha256"): CertId {
  const h = HASH[hash];
  return { hashOid: h.oid, issuerNameHash: h.fn(cert.issuer.raw), issuerKeyHash: h.fn(issuer.publicKey), serial: cert.serial };
}

/**
 * A hash algorithm's AlgorithmIdentifier, its parameters absent: RFC 9919 section 3.1.1 takes SHA-256 from RFC 5754
 * section 2.2, whose section 2 says implementations MUST generate SHA-2 identifiers with absent parameters (and MUST
 * accept NULL ones); RFC 3370 section 2.1 says the same of SHA-1 with SHOULD.
 */
function hashAlgorithm(hashOid: string): Uint8Array {
  return seq(oid(hashOid));
}

/** A CertID's DER: the request's own encoding when it came from one (its parameters NULL or absent), else the page's. */
function encodeCertId(id: CertId): Uint8Array {
  return id.raw ?? seq(hashAlgorithm(id.hashOid), octetString(id.issuerNameHash), octetString(id.issuerKeyHash), integer(id.serial));
}

function readCertId(node: DerNode): CertId {
  const [alg, nameHash, keyHash, serialNode] = expect(node, TAG.SEQUENCE, "CertID").children;
  return { hashOid: readOid(expect(alg, TAG.SEQUENCE, "hashAlgorithm").children[0]),
    issuerNameHash: expect(nameHash, TAG.OCTET_STRING, "issuerNameHash").value,
    issuerKeyHash: expect(keyHash, TAG.OCTET_STRING, "issuerKeyHash").value, serial: readInteger(serialNode), raw: node.raw };
}

export const sameCertId = (a: CertId, b: CertId) => a.hashOid === b.hashOid && equalBytes(a.issuerNameHash, b.issuerNameHash)
  && equalBytes(a.issuerKeyHash, b.issuerKeyHash) && a.serial === b.serial;

// --- the request -----------------------------------------------------------------------------------

/** The nonce extension (RFC 9654 section 2.1): extnValue the DER of Nonce, an OCTET STRING. */
export function nonceExtension(nonce: Uint8Array): Uint8Array {
  return seq(oid(OCSP_OID.nonce), octetString(octetString(nonce)));
}

/** An unsigned OCSPRequest for one certificate (RFC 9919 section 3.1.1), with a nonce in requestExtensions if given. */
export function ocspRequest(id: CertId, nonce?: Uint8Array): Uint8Array {
  const tbs = seq(seq(seq(encodeCertId(id))), ...(nonce ? [context(2, seq(nonceExtension(nonce)))] : []));
  return seq(tbs);
}

function readExtensions(node: DerNode): Extension[] {
  return expect(node, TAG.SEQUENCE, "Extensions").children.map((e) => {
    const parts = expect(e, TAG.SEQUENCE, "Extension").children;
    const critical = parts.length === 3 ? readBoolean(parts[1]) : false;
    return { oid: readOid(parts[0]), critical, value: expect(parts[parts.length - 1], TAG.OCTET_STRING, "extnValue").value };
  });
}

/** The nonce an extension list carries: the OCTET STRING inside extnValue, or undefined when there is none. */
function nonceOf(extensions: Extension[]): Uint8Array | undefined {
  const e = extensions.find((x) => x.oid === OCSP_OID.nonce);
  return e ? expect(decode(e.value), TAG.OCTET_STRING, "Nonce").value : undefined;
}

export interface ReadRequest {
  raw: Uint8Array;
  version: number;
  certIds: CertId[];
  /** Each Request's singleRequestExtensions, which RFC 9919 section 3.1.1 says clients MUST NOT include. */
  singleExtensions: number;
  extensions: Extension[];
  nonce?: Uint8Array;
  signed: boolean;
}

export function readOcspRequest(der: Uint8Array): ReadRequest {
  const top = expect(decode(der), TAG.SEQUENCE, "OCSPRequest");
  const tbs = expect(top.children[0], TAG.SEQUENCE, "TBSRequest").children;
  let i = 0;
  let version = 1;
  if (tbs[i]?.tag === 0xa0) version = Number(readInteger(tbs[i++].children[0])) + 1;
  if (tbs[i]?.tag === 0xa1) i++; // requestorName
  const list = expect(tbs[i++], TAG.SEQUENCE, "requestList").children;
  let singleExtensions = 0;
  const certIds = list.map((r) => {
    const parts = expect(r, TAG.SEQUENCE, "Request").children;
    if (parts[1]) singleExtensions++;
    return readCertId(parts[0]);
  });
  const extensions = tbs[i]?.tag === 0xa2 ? readExtensions(tbs[i].children[0]) : [];
  const nonce = nonceOf(extensions);
  return { raw: top.raw, version, certIds, singleExtensions, extensions, ...(nonce ? { nonce } : {}), signed: top.children.length > 1 };
}

// --- the responder ---------------------------------------------------------------------------------

export type CertStatus = { kind: "good" } | { kind: "revoked"; at: Date; reason?: number } | { kind: "unknown" };

/** Who signs the answers: the CA itself, or its delegate, whose certificate the answers carry. */
export interface OcspSigner {
  party: Party;
  /** The delegate's certificate, issued by the CA; absent when the CA signs. */
  der?: Uint8Array;
}

export interface ResponderOptions {
  /** The CA the responder answers for: its certificate, whose name and key the CertIDs must hash. */
  ca: Certificate;
  signer: OcspSigner;
  /** The status of a certificate the CA issued, by serial; undefined for a serial the CA has no record of. */
  statusOf: (serial: bigint) => CertStatus | undefined;
  at: Date;
  /** ResponderID: byKey, as RFC 9919 section 3.2.2 asks of a newer responder, or byName. */
  byName?: boolean;
}

/** An OCSPResponse that is only a status (RFC 6960 section 4.2.1): no responseBytes, nothing signed. */
export function statusOnly(status: number): Uint8Array {
  return seq(enumerated(status));
}

/** KeyHash (RFC 6960 section 4.2.1): the SHA-1 hash of the responder's public key, the BIT STRING's value. */
export const keyHash = (publicKey: Uint8Array) => sha1(publicKey);

/**
 * The responder's answer to `requestDer`: malformedRequest for a request it cannot read or a nonce of 0 or over 128
 * octets (RFC 9654); unauthorized for a CertID whose hashes are not the CA's, which it holds no records for (RFC 9919
 * section 3.2.3); otherwise a BasicOCSPResponse signed with the signer's ML-DSA key, echoing a nonce of 16 to 32 octets
 * and leaving out any other, as RFC 9654 allows.
 */
export async function respond(requestDer: Uint8Array, o: ResponderOptions): Promise<Uint8Array> {
  let req: ReadRequest;
  try {
    req = readOcspRequest(requestDer);
  } catch {
    return statusOnly(1);
  }
  const nonceExt = req.extensions.find((x) => x.oid === OCSP_OID.nonce);
  if (nonceExt && (!req.nonce || req.nonce.length === 0 || req.nonce.length > NONCE.max)) return statusOnly(1);
  if (req.certIds.length === 0) return statusOnly(1);
  const singles: Uint8Array[] = [];
  for (const id of req.certIds) {
    const hash = Object.values(HASH).find((h) => h.oid === id.hashOid);
    if (!hash || !equalBytes(id.issuerKeyHash, hash.fn(o.ca.publicKey)) || !equalBytes(id.issuerNameHash, hash.fn(o.ca.subject.raw))) {
      return statusOnly(6);
    }
    const status = o.statusOf(id.serial) ?? { kind: "unknown" as const };
    const certStatus = status.kind === "good" ? tlv(0x80, new Uint8Array(0))
      : status.kind === "unknown" ? tlv(0x82, new Uint8Array(0))
        : tlv(0xa1, concat(generalizedTime(status.at), ...(status.reason === undefined ? [] : [context(0, enumerated(status.reason))])));
    singles.push(seq(encodeCertId(id), certStatus, generalizedTime(o.at), context(0, generalizedTime(new Date(o.at.getTime() + OCSP_LIFETIME_MS)))));
  }
  const echo = req.nonce && req.nonce.length >= NONCE.responderMin && req.nonce.length <= NONCE.responderMax ? req.nonce : undefined;
  const signerName = o.signer.der ? readCertificate(o.signer.der).subject.raw : o.ca.subject.raw;
  const responderId = o.byName ? context(1, signerName) : context(2, octetString(keyHash(o.signer.party.publicKey)));
  const tbs = seq(responderId, generalizedTime(o.at), seq(...singles), ...(echo ? [context(1, seq(nonceExtension(echo)))] : []));
  const signature = await o.signer.party.sign(tbs);
  const basic = seq(tbs, seq(oid(o.signer.party.alg.oid)), bitString(signature), ...(o.signer.der ? [context(0, seq(o.signer.der))] : []));
  return seq(enumerated(0), context(0, seq(oid(OCSP_OID.basic), octetString(basic))));
}

/**
 * A delegated responder's certificate (RFC 6960, Authorized Responders, under section 4.2.2): issued by the CA, keyUsage digitalSignature,
 * extendedKeyUsage id-kp-OCSPSigning, and id-pkix-ocsp-nocheck, which RFC 9919 section 3.2.2 recommends; for
 * `ocspSigning` false, the same without the extended key usage, which no relying party may take. With `ekuCritical`,
 * the extended key usage is marked critical, which RFC 5280 section 4.2.1 (extended key usage) leaves to the issuer.
 */
export async function delegateCertificate(delegate: Party, ca: Party, notBefore: Date, notAfter: Date, random: (n: number) => Uint8Array,
  ocspSigning = true, ekuCritical = false): Promise<Uint8Array> {
  const eku = seq(oid(OCSP_OID.extKeyUsage), ...(ekuCritical ? [boolean(true)] : []), octetString(seq(oid(OCSP_OID.ocspSigning))));
  const nocheck = seq(oid(OCSP_OID.nocheck), octetString(NULL));
  return issue({ subject: { alg: { oid: delegate.alg.oid }, publicKey: delegate.publicKey, name: delegate.name, keyId: delegate.keyId },
    issuer: ca, notBefore, notAfter, ca: false, usages: [KU.digitalSignature], random, extensions: [...(ocspSigning ? [eku] : []), nocheck] });
}

// --- reading the response ----------------------------------------------------------------------------

export interface SingleResponse {
  certId: CertId;
  status: CertStatus;
  thisUpdate: Date;
  nextUpdate?: Date;
}

export interface BasicResponse {
  raw: Uint8Array;
  tbs: Uint8Array;
  outerAlgorithm: DerNode;
  signature: Uint8Array;
  version: number;
  responderId: { byName?: DerNode; byKey?: Uint8Array };
  producedAt: Date;
  responses: SingleResponse[];
  extensions: Extension[];
  nonce?: Uint8Array;
  certs: Uint8Array[];
}

export interface ReadResponse {
  status: number;
  basic?: BasicResponse;
}

function readStatus(node: DerNode): CertStatus {
  if (node.tag === 0x80) return { kind: "good" };
  if (node.tag === 0x82) return { kind: "unknown" };
  if (node.tag !== 0xa1) throw new Error(`a CertStatus is [0], [1] or [2], not tag ${node.tag.toString(16)}`);
  const [at, reason] = node.children;
  return { kind: "revoked", at: readGeneralizedTime(at), ...(reason ? { reason: readEnumerated(reason.children[0]) } : {}) };
}

export function readOcspResponse(der: Uint8Array): ReadResponse {
  const top = expect(decode(der), TAG.SEQUENCE, "OCSPResponse").children;
  const status = readEnumerated(top[0]);
  if (!top[1]) return { status };
  const [type, octets] = expect(top[1].children[0], TAG.SEQUENCE, "ResponseBytes").children;
  if (readOid(type) !== OCSP_OID.basic) throw new Error(`responseType ${readOid(type)} is not id-pkix-ocsp-basic`);
  const b = expect(decode(expect(octets, TAG.OCTET_STRING, "response").value), TAG.SEQUENCE, "BasicOCSPResponse");
  const [tbsNode, outerAlgorithm, sig, certsNode] = b.children;
  const data = expect(tbsNode, TAG.SEQUENCE, "ResponseData").children;
  let i = 0;
  let version = 1;
  if (data[i]?.tag === 0xa0) version = Number(readInteger(data[i++].children[0])) + 1;
  const rid = data[i++];
  const responderId = rid.tag === 0xa1 ? { byName: rid.children[0] }
    : rid.tag === 0xa2 ? { byKey: expect(rid.children[0], TAG.OCTET_STRING, "KeyHash").value } : {};
  const producedAt = readGeneralizedTime(data[i++]);
  const responses = expect(data[i++], TAG.SEQUENCE, "responses").children.map((r) => {
    const parts = expect(r, TAG.SEQUENCE, "SingleResponse").children;
    const next = parts.find((p) => p.tag === 0xa0);
    return { certId: readCertId(parts[0]), status: readStatus(parts[1]), thisUpdate: readGeneralizedTime(parts[2]),
      ...(next ? { nextUpdate: readGeneralizedTime(next.children[0]) } : {}) };
  });
  const extensions = data[i]?.tag === 0xa1 ? readExtensions(data[i].children[0]) : [];
  const nonce = nonceOf(extensions);
  const certs = certsNode?.tag === 0xa0 ? expect(certsNode.children[0], TAG.SEQUENCE, "certs").children.map((c) => c.raw) : [];
  return { status, basic: { raw: b.raw, tbs: tbsNode.raw, outerAlgorithm, signature: readBitStringBytes(sig), version, responderId,
    producedAt, responses, extensions, ...(nonce ? { nonce } : {}), certs } };
}

// --- the client's checks -----------------------------------------------------------------------------

export const OCSP_CHECK = {
  successful: "the responseStatus is successful, with a basic response",
  certId: "the certificate identified is the one asked about (RFC 6960 section 3.2, 1)",
  signature: "the signature on the response is valid (3.2, 2)",
  responderId: "the ResponderID names the key that signed it (3.2, 3)",
  authorized: "the signer may answer for the certificate: the CA itself, or a certificate the CA issued with id-kp-OCSPSigning (3.2, 4; Authorized Responders, under 4.2.2)",
  thisUpdate: "thisUpdate is recent enough, and not in the future (3.2, 5)",
  nextUpdate: "nextUpdate is present and later than now (3.2, 6; RFC 9919 section 3.2.4)",
  nonce: "the nonce is the request's (RFC 9654)",
} as const;

export interface CheckOptions {
  certId: CertId;
  nonce?: Uint8Array;
  /** The CA that issued the certificate in question. */
  ca: Certificate;
  at: Date;
  /** How old thisUpdate may be, here the responder's own lifetime. */
  maxAgeMs?: number;
}

const describeStatus = (s: CertStatus) => (s.kind === "revoked"
  ? `revoked ${s.at.toISOString()}${s.reason === undefined ? "" : `, reason ${REASON[s.reason] ?? s.reason}`}` : s.kind);

/**
 * RFC 6960 section 3.2's six requirements, in order, and the nonce: the response's answer for the certificate asked
 * about, its signature, the ResponderID against the key that signed, that signer's authority (the CA, or a certificate
 * the CA issued with id-kp-OCSPSigning, verifying under the CA's key, valid now), thisUpdate and nextUpdate.
 */
export function checkOcspResponse(der: Uint8Array, o: CheckOptions): { checks: CertCheck[]; status?: CertStatus } {
  const checks: CertCheck[] = [];
  const add = (name: string, ok: boolean, detail: string) => { checks.push({ name, ok, detail }); return ok; };
  let r: ReadResponse;
  try {
    r = readOcspResponse(der);
  } catch (e) {
    add(OCSP_CHECK.successful, false, `the response does not parse: ${(e as Error).message}`);
    return { checks };
  }
  if (!add(OCSP_CHECK.successful, r.status === 0 && !!r.basic, `responseStatus ${RESPONSE_STATUS[r.status] ?? r.status} (${r.status})`)) return { checks };
  const b = r.basic!;
  const single = b.responses.find((s) => sameCertId(s.certId, o.certId));
  add(OCSP_CHECK.certId, !!single, single ? `serial ${o.certId.serial.toString(16)}, ${describeStatus(single.status)}`
    : `none of its ${b.responses.length} answers names the CertID asked about`);
  // The signer: the delegate's certificate the response carries, or else the CA.
  const delegate = b.certs.length ? readCertificate(b.certs[0]) : undefined;
  const signerKey = delegate ? delegate.publicKey : o.ca.publicKey;
  const sig = checkSignature({ outerAlgorithm: b.outerAlgorithm, signature: b.signature, tbs: b.tbs }, signerKey, "ResponseData");
  // The signature's own checks (its algorithm, its length, ML-DSA.Verify): the ones that fail, or else all of them.
  const sigFailed = sig.filter((c) => !c.ok);
  add(OCSP_CHECK.signature, !sigFailed.length, (sigFailed.length ? sigFailed : sig).map((c) => c.detail).join("; "));
  const signerName = delegate ? delegate.subject.raw : o.ca.subject.raw;
  const idOk = b.responderId.byKey ? equalBytes(b.responderId.byKey, keyHash(signerKey))
    : !!b.responderId.byName && equalBytes(b.responderId.byName.raw, signerName);
  add(OCSP_CHECK.responderId, idOk, b.responderId.byKey ? `byKey ${hex(b.responderId.byKey)}, the SHA-1 of the ${delegate ? "delegate's" : "CA's"} key${idOk ? "" : ": not that key's"}`
    : `byName${idOk ? ", the signer's subject" : ", not the signer's subject"}`);
  if (!delegate) {
    add(OCSP_CHECK.authorized, true, "the CA that issued the certificate signed it itself");
  } else {
    const eku = delegate.extensions.find((e) => e.oid === OCSP_OID.extKeyUsage);
    const purposes = eku ? decode(eku.value).children.map(readOid) : [];
    const underCa = checkCertificate(delegate, o.ca.publicKey, o.at).filter((c) => !c.ok);
    const issuedByCa = equalBytes(delegate.issuer.raw, o.ca.subject.raw);
    const ok = purposes.includes(OCSP_OID.ocspSigning) && issuedByCa && !underCa.length;
    add(OCSP_CHECK.authorized, ok, !purposes.includes(OCSP_OID.ocspSigning) ? "the delegate's certificate has no id-kp-OCSPSigning"
      : !issuedByCa ? "the delegate's certificate was not issued by the CA that issued the certificate"
        : underCa.length ? `the delegate's certificate fails under the CA's key: ${underCa.map((c) => c.name).join("; ")}`
          : `a delegate: id-kp-OCSPSigning, issued by the CA and verifying under its key${delegate.extensions.some((e) => e.oid === OCSP_OID.nocheck) ? ", id-pkix-ocsp-nocheck" : ""}`);
  }
  const maxAge = o.maxAgeMs ?? OCSP_LIFETIME_MS;
  if (single) {
    const age = o.at.getTime() - single.thisUpdate.getTime();
    add(OCSP_CHECK.thisUpdate, age >= -60_000 && age <= maxAge, `thisUpdate ${single.thisUpdate.toISOString()}; asked ${o.at.toISOString()}`);
    add(OCSP_CHECK.nextUpdate, !!single.nextUpdate && single.nextUpdate > o.at,
      single.nextUpdate ? `nextUpdate ${single.nextUpdate.toISOString()}` : "no nextUpdate, which RFC 9919 section 3.2.4 requires");
  }
  if (o.nonce) {
    add(OCSP_CHECK.nonce, !!b.nonce && equalBytes(b.nonce, o.nonce), b.nonce ? `${b.nonce.length} octets, ${equalBytes(b.nonce, o.nonce) ? "the request's" : "not the request's"}`
      : "the response carries no nonce");
  }
  return { checks, ...(single ? { status: single.status } : {}) };
}
