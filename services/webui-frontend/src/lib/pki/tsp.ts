/**
 * The parts of an RFC 3161 time-stamp token that are not a SignedData: its TSTInfo (section 2.4.2), the certificate
 * identifier the token's signed attributes carry for the TSA (ESSCertID, RFC 2634 section 5.4, or ESSCertIDv2, RFC 5035
 * section 4, which RFC 5816 allows in a token) and the TSA certificate's extended key usage (section 2.3). The token's
 * own SignedData is checked by cmsSigned.ts like any other; this reads and writes the rest.
 */
import { sha1 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { DIGEST_BY_OID } from "./cmsDigests";
import {
  boolean, decode, equalBytes, expect, integer, octetString, oid, readBoolean, readInteger, readOid, seq, TAG, tlv,
  type DerNode,
} from "./der";
import { ID_KP_TIME_STAMPING, OID } from "./oids";
import type { Certificate } from "./x509";

const GENERALIZED_TIME = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$/;

/**
 * A GeneralizedTime as RFC 3161 section 2.4.2 has genTime: seconds always, a fraction only if not zero and with no
 * trailing zeros, "Z" at the end. Its fraction is kept to the millisecond in `date` and in full in `text`.
 */
export function readGeneralizedTime(node: DerNode): { date: Date; text: string } {
  const text = new TextDecoder().decode(expect(node, TAG.GeneralizedTime, "GeneralizedTime").value);
  const m = text.match(GENERALIZED_TIME);
  if (!m) throw new Error(`not a GeneralizedTime RFC 3161 section 2.4.2 allows: ${JSON.stringify(text)}`);
  const ms = m[7] ? Math.floor(Number(`0.${m[7]}`) * 1000) : 0;
  const date = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]), ms));
  return { date, text };
}

/** A GeneralizedTime of whole seconds, "Z" at the end (X.690 section 11.7). */
export function generalizedTime(d: Date): Uint8Array {
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return tlv(TAG.GeneralizedTime, new TextEncoder().encode(
    `${p(d.getUTCFullYear(), 4)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`));
}

export interface TstInfo {
  version: number;
  policy: string;
  imprintAlgorithm: string;
  imprintParamsAbsent: boolean;
  imprint: Uint8Array;
  serial: bigint;
  genTime: Date;
  genTimeText: string;
  nonce?: bigint;
  /** The optional fields present after genTime (accuracy, ordering, nonce, tsa, extensions), by name. */
  optional: string[];
}

/** TSTInfo (RFC 3161 section 2.4.2), the eContent of a time-stamp token. */
export function readTstInfo(der: Uint8Array): TstInfo {
  const t = expect(decode(der), TAG.SEQUENCE, "TSTInfo").children;
  const mi = expect(t[2], TAG.SEQUENCE, "messageImprint").children;
  const alg = expect(mi[0], TAG.SEQUENCE, "messageImprint.hashAlgorithm");
  const time = readGeneralizedTime(t[4]);
  const optional: string[] = [];
  let nonce: bigint | undefined;
  for (const node of t.slice(5)) {
    if (node.tag === TAG.SEQUENCE) optional.push("accuracy");
    else if (node.tag === TAG.BOOLEAN) optional.push(readBoolean(node) ? "ordering TRUE" : "ordering FALSE");
    else if (node.tag === TAG.INTEGER) { nonce = readInteger(node); optional.push("nonce"); }
    else if (node.tag === 0xa0) optional.push("tsa");
    else if (node.tag === 0xa1) optional.push("extensions");
    else optional.push(`tag 0x${node.tag.toString(16)}`);
  }
  return {
    version: Number(readInteger(t[0])), policy: readOid(t[1]),
    imprintAlgorithm: readOid(alg.children[0]), imprintParamsAbsent: alg.children.length === 1,
    imprint: expect(mi[1], TAG.OCTET_STRING, "hashedMessage").value,
    serial: readInteger(t[3]), genTime: time.date, genTimeText: time.text, nonce, optional,
  };
}

export interface TstInfoFields {
  policy: string;
  imprintAlgorithm: string;
  imprint: Uint8Array;
  serial: bigint;
  genTime: Date;
  nonce?: bigint;
}

/** A version 1 TSTInfo in DER: no accuracy, ordering FALSE (left out as its default), a nonce if given. */
export function encodeTstInfo(f: TstInfoFields): Uint8Array {
  return seq(
    integer(1),
    oid(f.policy),
    seq(seq(oid(f.imprintAlgorithm)), octetString(f.imprint)),
    integer(f.serial),
    generalizedTime(f.genTime),
    ...(f.nonce !== undefined ? [integer(f.nonce)] : []),
  );
}

/**
 * A SigningCertificateV2 attribute value (RFC 5035 section 3) naming `cert`: one ESSCertIDv2 whose hash is SHA-256,
 * the DEFAULT, so that its hashAlgorithm is left out as DER requires.
 */
export function signingCertificateV2(certDer: Uint8Array): Uint8Array {
  return seq(seq(seq(octetString(sha256(certDer)))));
}

/** id-sha1 (RFC 3279), ESSCertID's hash, and id-sha256, ESSCertIDv2's DEFAULT (RFC 5035 section 4). */
const OID_SHA1 = "1.3.14.3.2.26";
const DEFAULT_V2 = "2.16.840.1.101.3.4.2.1";

export interface CertIdentifier {
  /** "ESSCertID" (SHA-1, RFC 2634) or "ESSCertIDv2" (RFC 5035). */
  kind: "ESSCertID" | "ESSCertIDv2";
  hashAlgorithm: string;
  certHash: Uint8Array;
}

/** The first certificate identifier of a SigningCertificate or SigningCertificateV2 value: the signer's, by RFC 5035 section 3. */
export function firstCertIdentifier(value: DerNode, kind: CertIdentifier["kind"]): CertIdentifier {
  const certs = expect(expect(value, TAG.SEQUENCE, "SigningCertificate").children[0], TAG.SEQUENCE, "certs").children;
  const id = expect(certs[0], TAG.SEQUENCE, kind).children;
  if (kind === "ESSCertID") return { kind, hashAlgorithm: OID_SHA1, certHash: expect(id[0], TAG.OCTET_STRING, "certHash").value };
  const hasAlg = id[0]?.tag === TAG.SEQUENCE;
  return {
    kind, hashAlgorithm: hasAlg ? readOid(id[0].children[0]) : DEFAULT_V2,
    certHash: expect(id[hasAlg ? 1 : 0], TAG.OCTET_STRING, "certHash").value,
  };
}

/** Whether `id` names `certDer`; undefined when its hash is one the labs do not compute. */
export function namesCertificate(id: CertIdentifier, certDer: Uint8Array): boolean | undefined {
  const h = id.hashAlgorithm === OID_SHA1 ? sha1 : DIGEST_BY_OID[id.hashAlgorithm]?.digest;
  return h ? equalBytes(h(certDer), id.certHash) : undefined;
}

/**
 * RFC 3161 section 2.3: a TSA's certificate MUST contain only one instance of the extended key usage extension, with
 * id-kp-timeStamping, and it MUST be critical. Read here, as Bouncy Castle's TSPUtil reads it, as that purpose alone.
 */
export function timeStampingUsage(cert: Certificate): { ok: boolean; detail: string } {
  const ekus = cert.extensions.filter((e) => e.oid === OID.extKeyUsage);
  if (!ekus.length) return { ok: false, detail: "no extKeyUsage; RFC 3161 section 2.3 asks for id-kp-timeStamping in a critical one" };
  if (ekus.length > 1) return { ok: false, detail: `${ekus.length} extKeyUsage extensions; RFC 3161 section 2.3 allows only one instance` };
  const purposes = expect(decode(ekus[0].value), TAG.SEQUENCE, "ExtKeyUsageSyntax").children.map(readOid);
  if (!ekus[0].critical) return { ok: false, detail: `extKeyUsage is not critical (${purposes.map(purposeName).join(", ")}); RFC 3161 section 2.3 says it MUST be` };
  if (purposes.length !== 1 || purposes[0] !== ID_KP_TIME_STAMPING) {
    return { ok: false, detail: `the critical extKeyUsage holds ${purposes.map(purposeName).join(", ")}, not id-kp-timeStamping alone (RFC 3161 section 2.3)` };
  }
  return { ok: true, detail: "a critical extKeyUsage with id-kp-timeStamping alone (RFC 3161 section 2.3)" };
}

const purposeName = (o: string) => (o === ID_KP_TIME_STAMPING ? "id-kp-timeStamping" : o === "1.3.6.1.5.5.7.3.9" ? "id-kp-OCSPSigning" : o);

/** An extKeyUsage extension of `purposes`, critical or not (RFC 5280 section 4.2.1, extended key usage). */
export function extKeyUsageExt(purposes: readonly string[], critical: boolean): Uint8Array {
  return seq(oid(OID.extKeyUsage), ...(critical ? [boolean(true)] : []), octetString(seq(...purposes.map((p) => oid(p)))));
}
