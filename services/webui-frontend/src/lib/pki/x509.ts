/**
 * X.509 certificates (RFC 5280) and their ML-DSA signatures (RFC 9881).
 *
 * `readCertificate` takes a certificate apart without judging it; `checkCertificate`
 * then runs one named check at a time, so a page can show which one a certificate
 * fails. The signature is verified over the TBSCertificate's bytes exactly as they
 * arrived (`der.ts` keeps them): with ML-DSA alone, its context string left empty as
 * RFC 9881 section 3 requires; with a composite of RFC 10073, over its message
 * representative M', each half reported on its own.
 *
 * This is not RFC 5280 path validation (section 6): names are compared byte for
 * byte, and there is no revocation, no policy and no name constraint processing.
 */
import {
  decode, equalBytes, expect, readBitStringBytes, readBoolean, readInteger, readOid, readTime, TAG, type DerNode,
} from "./der";
import { checkTraditionalKey, COMPOSITE_BY_OID, smallEcdsaScalar, verifyComposite, verifyTraditional, type CompositeAlg, type Trad } from "./composite";
import { ML_DSA, readMlDsaAlgorithm, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { checkEncapsulationKey, ML_KEM, readMlKemAlgorithm, type MlKemSet } from "./mlkemKeys";
import { ANY_EXTENDED_KEY_USAGE, ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH, ID_KP_TIME_STAMPING, OID } from "./oids";
import { isTraditionalSignatureOid, readTraditionalAlgorithm, traditionalName } from "./traditional";

export interface Extension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

export interface Certificate {
  /** The whole certificate, and the TBSCertificate inside it, as received. */
  raw: Uint8Array;
  tbs: Uint8Array;
  version: number;
  serial: bigint;
  /** The AlgorithmIdentifier inside the TBSCertificate and the one after it. */
  innerAlgorithm: DerNode;
  outerAlgorithm: DerNode;
  issuer: DerNode;
  subject: DerNode;
  notBefore: Date;
  notAfter: Date;
  /** The SubjectPublicKeyInfo: its algorithm, as the node and as an OID, and the key's bits. */
  spkiAlgorithm: DerNode;
  spkiOid: string;
  publicKey: Uint8Array;
  extensions: Extension[];
  signature: Uint8Array;
}

/** Extensions ::= SEQUENCE OF Extension (RFC 5280 section 4.1), as a certificate or a request's extensionRequest carries them. */
export function readExtensionList(node: DerNode): Extension[] {
  return expect(node, TAG.SEQUENCE, "extensions").children.map((e) => {
    const parts = expect(e, TAG.SEQUENCE, "Extension").children;
    const critical = parts.length === 3 ? readBoolean(parts[1]) : false;
    return { oid: readOid(parts[0]), critical, value: expect(parts[parts.length - 1], TAG.OCTET_STRING, "extnValue").value };
  });
}

export function readCertificate(der: Uint8Array): Certificate {
  const top = expect(decode(der), TAG.SEQUENCE, "Certificate");
  if (top.children.length !== 3) throw new Error(`a Certificate has 3 parts, this one ${top.children.length}`);
  const [tbsNode, outerAlgorithm, sig] = top.children;
  const tbs = expect(tbsNode, TAG.SEQUENCE, "TBSCertificate").children;
  let i = 0;
  let version = 1;
  if (tbs[0]?.tag === 0xa0) { // [0] EXPLICIT Version DEFAULT v1
    version = Number(readInteger(tbs[0].children[0])) + 1;
    i = 1;
  }
  const serial = readInteger(tbs[i++]);
  const innerAlgorithm = expect(tbs[i++], TAG.SEQUENCE, "TBSCertificate.signature");
  const issuer = expect(tbs[i++], TAG.SEQUENCE, "issuer");
  const validity = expect(tbs[i++], TAG.SEQUENCE, "validity");
  const subject = expect(tbs[i++], TAG.SEQUENCE, "subject");
  const spki = expect(tbs[i++], TAG.SEQUENCE, "subjectPublicKeyInfo");
  const extensions: Extension[] = [];
  for (; i < tbs.length; i++) {
    if (tbs[i].tag !== 0xa3) continue; // [1] and [2] unique identifiers are not used here
    extensions.push(...readExtensionList(tbs[i].children[0]));
  }
  const spkiAlgorithm = expect(spki.children[0], TAG.SEQUENCE, "SubjectPublicKeyInfo.algorithm");
  return {
    raw: top.raw, tbs: tbsNode.raw, version, serial, innerAlgorithm, outerAlgorithm, issuer, subject,
    notBefore: readTime(validity.children[0]), notAfter: readTime(validity.children[1]),
    spkiAlgorithm, spkiOid: readOid(spkiAlgorithm.children[0]),
    publicKey: readBitStringBytes(spki.children[1]),
    extensions, signature: readBitStringBytes(sig),
  };
}

const NAME_KEYS: Record<string, string> = {
  [OID.commonName]: "CN", [OID.countryName]: "C", [OID.localityName]: "L", [OID.stateOrProvinceName]: "ST",
  [OID.organizationName]: "O", [OID.organizationalUnitName]: "OU",
};

/**
 * The text of an attribute value that is a directory string the lab reads (UTF8String,
 * PrintableString, IA5String or BMPString), or undefined for any other value, such as a
 * trust anchor ID's RELATIVE-OID (draft-ietf-tls-trust-anchor-ids section 4.1), whose
 * contents are not text.
 */
function directoryStringText(value: DerNode): string | undefined {
  if (value.tag === TAG.UTF8String || value.tag === TAG.PrintableString || value.tag === TAG.IA5String) {
    return new TextDecoder().decode(value.value);
  }
  if (value.tag === 0x1e) return new TextDecoder("utf-16be").decode(value.value); // BMPString
  return undefined;
}

/** "#" and the hex of an attribute value's DER, as RFC 4514 section 2.4 writes a value it does not write as text. */
const hexValue = (value: DerNode) => `#${Array.from(value.raw, (b) => b.toString(16).padStart(2, "0")).join("")}`;

/**
 * A Name as text, most significant RDN first ("C=FR, O=..., CN=..."). A value that is not a
 * directory string is shown as "#" and the hex of its DER, as RFC 4514 writes it, not
 * decoded as text.
 */
export function nameText(name: DerNode): string {
  return name.children.flatMap((rdn) => rdn.children.map((atv) => {
    const type = readOid(atv.children[0]);
    return `${NAME_KEYS[type] ?? type}=${directoryStringText(atv.children[1]) ?? hexValue(atv.children[1])}`;
  })).join(", ");
}

/**
 * A Name as RFC 4514 writes it: the last RDN first, "," between RDNs and "+" inside
 * one, and in a value the characters of section 2.4 escaped with "\" (", + , ; < > \
 * anywhere, a leading space or "#" and a trailing space). Section 2.4 writes the value
 * of a type in dotted-decimal form, and a value with no string representation, as "#"
 * and the hex of its BER encoding (here its DER): a trust anchor ID's name is
 * "1.3.6.1.5.5.7.25.3=#0d0481fd5901" (draft-ietf-tls-trust-anchor-ids section 4.1).
 */
export function rfc4514Name(name: DerNode): string {
  const escape = (v: string) => v.replace(/["+,;<>\\]/g, (c) => `\\${c}`).replace(/^[ #]/, (c) => `\\${c}`).replace(/ $/, "\\ ");
  return [...name.children].reverse().map((rdn) => rdn.children.map((atv) => {
    const type = readOid(atv.children[0]);
    const short = NAME_KEYS[type];
    const text = short === undefined ? undefined : directoryStringText(atv.children[1]);
    return `${short ?? type}=${text === undefined ? hexValue(atv.children[1]) : escape(text)}`;
  }).join("+")).join(",");
}

/** The commonName of a Name, or undefined if it has none. */
export function commonName(name: DerNode): string | undefined {
  const atv = name.children.flatMap((rdn) => rdn.children).find((a) => readOid(a.children[0]) === OID.commonName);
  return atv ? new TextDecoder().decode(atv.children[1].value) : undefined;
}

/** A named-bit BIT STRING (DER drops trailing zero bits, so unused bits may be non-zero). */
function namedBits(node: DerNode): Set<number> {
  const v = expect(node, TAG.BIT_STRING, "BIT STRING").value;
  const bits = new Set<number>();
  for (let i = 0; i < (v.length - 1) * 8 - v[0]; i++) {
    if (v[1 + (i >> 3)] & (0x80 >> (i & 7))) bits.add(i);
  }
  return bits;
}

export const KEY_USAGE = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
  "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"] as const;

export function keyUsage(cert: Certificate): string[] | undefined {
  const ext = cert.extensions.find((e) => e.oid === OID.keyUsage);
  return ext ? [...namedBits(decode(ext.value))].map((b) => KEY_USAGE[b] ?? `bit ${b}`) : undefined;
}

/**
 * The names of a subjectAltName extension's value (RFC 5280 section 4.2.1, subject alternative name): each dNSName
 * [2] as its text, any other kind of GeneralName as its tag, "[n]".
 */
export function altNamesOf(extnValue: Uint8Array): string[] {
  return expect(decode(extnValue), TAG.SEQUENCE, "GeneralNames").children
    .map((g) => (g.tag === 0x82 ? new TextDecoder().decode(g.value) : `[${g.tag & 0x1f}]`));
}

/** A certificate's subjectAltName names, if it has the extension. */
export function subjectAltNames(cert: Certificate): string[] | undefined {
  const ext = cert.extensions.find((e) => e.oid === OID.subjectAltName);
  return ext ? altNamesOf(ext.value) : undefined;
}

export function basicConstraints(cert: Certificate): { cA: boolean; pathLen?: number } | undefined {
  const ext = cert.extensions.find((e) => e.oid === OID.basicConstraints);
  if (!ext) return undefined;
  const parts = expect(decode(ext.value), TAG.SEQUENCE, "BasicConstraints").children;
  let k = 0;
  const cA = parts[k]?.tag === TAG.BOOLEAN ? readBoolean(parts[k++]) : false;
  return parts[k] ? { cA, pathLen: Number(readInteger(parts[k])) } : { cA };
}

export interface CertCheck {
  name: string;
  ok: boolean;
  detail: string;
}

const PURPOSE_NAMES: Record<string, string> = {
  [ID_KP_SERVER_AUTH]: "id-kp-serverAuth", [ID_KP_CLIENT_AUTH]: "id-kp-clientAuth", [ID_KP_TIME_STAMPING]: "id-kp-timeStamping",
  "1.3.6.1.5.5.7.3.9": "id-kp-OCSPSigning", [ANY_EXTENDED_KEY_USAGE]: "anyExtendedKeyUsage",
};
export const purposeName = (o: string) => PURPOSE_NAMES[o] ?? o;

/** The KeyPurposeIds of a certificate's extKeyUsage, or undefined if it has none. */
export function extendedKeyUsage(cert: Certificate): string[] | undefined {
  const ext = cert.extensions.find((e) => e.oid === OID.extKeyUsage);
  return ext && expect(decode(ext.value), TAG.SEQUENCE, "ExtKeyUsageSyntax").children.map(readOid);
}

/**
 * Whether a certificate may be used for `purpose`, a KeyPurposeId (RFC 5280 section 4.2.1, extended key usage): if the
 * extension is present, the certificate MUST only be used for a purpose it lists; if it is not, it sets no limit. The
 * section lets an application require the extension and the particular purpose, and then refuse anyExtendedKeyUsage
 * alone; this check requires neither, so it takes a certificate without the extension and one with anyExtendedKeyUsage.
 */
export function allowsPurpose(cert: Certificate, purpose: string): { ok: boolean; detail: string } {
  const purposes = extendedKeyUsage(cert);
  if (!purposes) return { ok: true, detail: `no extKeyUsage, so no limit on the purpose (${purposeName(purpose)} asked)` };
  const ok = purposes.includes(purpose) || purposes.includes(ANY_EXTENDED_KEY_USAGE);
  return { ok, detail: `extKeyUsage holds ${purposes.map(purposeName).join(", ") || "no purpose, where it must hold at least one"}`
    + (ok ? "" : `, and not ${purposeName(purpose)}`) };
}

/**
 * The key usages a signing-only subject key may carry: RFC 9881 section 5 for ML-DSA
 * and RFC 10073 section 5.2 for the composites say the same, at least one of these
 * and none of the others.
 */
const SIGNING_USAGES = new Set(["digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"]);

function usageCheck(cert: Certificate, name: string, rfc: string): CertCheck {
  const usages = keyUsage(cert);
  if (usages === undefined) return { name, ok: true, detail: "no keyUsage extension" };
  const extra = usages.filter((u) => !SIGNING_USAGES.has(u));
  if (extra.length) return { name, ok: false, detail: `keyUsage includes ${extra.join(", ")}, which ${rfc} does not allow` };
  if (!usages.length) return { name, ok: false, detail: `keyUsage has no bit set; ${rfc} asks for at least one signing usage` };
  return { name, ok: true, detail: `keyUsage: ${usages.join(", ")}` };
}

function oidOf(algorithm: DerNode): string | undefined {
  try {
    return readOid(algorithm.children[0]);
  } catch {
    return undefined;
  }
}

function sameAlgorithm(cert: Certificate): CertCheck {
  const same = equalBytes(cert.innerAlgorithm.raw, cert.outerAlgorithm.raw);
  return { name: "signature algorithm is the same inside and outside", ok: same,
    detail: same ? "TBSCertificate.signature equals signatureAlgorithm (RFC 5280 section 4.1.1)"
      : "TBSCertificate.signature and signatureAlgorithm differ: RFC 5280 section 4.1.1 says they MUST be the same" };
}

/**
 * Whether a CA may sign certificates as RFC 5280 section 6.1.4 (n) has it: keyCertSign asserted if the keyUsage
 * extension is present. Without the extension there is no bit to check (a conforming CA includes it, section 4.2.1 on key usage,
 * but path validation does not require it). `rule` follows the detail.
 */
export function maySignCertificates(cert: Certificate, rule: string): CertCheck {
  const usages = keyUsage(cert);
  return { name: "may sign certificates", ok: usages === undefined || usages.includes("keyCertSign"),
    detail: usages === undefined ? `no keyUsage extension, so there is no keyCertSign bit to check${rule}`
      : `keyUsage: ${usages.length ? usages.join(", ") : "none"}${rule}` };
}

/**
 * The extensions the lab processes; a critical extension of any other kind is one it cannot (RFC 5280 section 4.2). A
 * subjectAltName it reads (`altNamesOf`), and ACME's client matches its names against the identifier it ordered; it is
 * critical in a certificate whose subject is empty (RFC 5280 section 4.2.1, subject alternative name), as Pebble's
 * are, which the marking check holds every certificate to. An extKeyUsage it reads where it takes a certificate for one
 * purpose: OCSP takes a delegated responder only with id-kp-OCSPSigning (`checkOcspResponse`), and /tls's server a client
 * whose extKeyUsage, if it has one, allows id-kp-clientAuth (`allowsPurpose`). RFC 5280 section
 * 4.2.1 (extended key usage) lets the issuer mark it critical or not, and RFC 3161 section 2.3 requires it critical in a time-stamping
 * authority's certificate.
 */
const PROCESSED_EXTENSIONS: Record<string, string> = {
  [OID.authorityKeyIdentifier]: "authorityKeyIdentifier", [OID.subjectKeyIdentifier]: "subjectKeyIdentifier",
  [OID.keyUsage]: "keyUsage", [OID.basicConstraints]: "basicConstraints", [OID.subjectAltName]: "subjectAltName",
  [OID.extKeyUsage]: "extKeyUsage",
};
const extensionName = (o: string) => PROCESSED_EXTENSIONS[o] ?? o;

/** The checks every certificate gets on its extensions and its serial number, from RFC 5280's profile. */
export const PROFILE_CHECK = {
  extensions: "each extension appears once, and none critical that the lab cannot process",
  marking: "its extensions are marked critical or not as RFC 5280 requires",
  keyCertSign: "keyCertSign is asserted only with cA",
  serial: "serial number is positive and at most 20 octets",
} as const;

/** The octets of a positive INTEGER's DER content, its sign bit included. */
const integerOctets = (n: bigint) => Math.floor(n.toString(2).length / 8) + 1;

function profileChecks(cert: Certificate): CertCheck[] {
  const seen = new Set<string>();
  const twice = new Set<string>();
  for (const e of cert.extensions) (seen.has(e.oid) ? twice : seen).add(e.oid);
  const unprocessed = cert.extensions.filter((e) => e.critical && !PROCESSED_EXTENSIONS[e.oid]).map((e) => e.oid);
  const problems = [
    twice.size ? `${[...twice].map(extensionName).join(", ")} more than once, which RFC 5280 section 4.2 says a certificate MUST NOT include` : "",
    unprocessed.length ? `${unprocessed.join(", ")} critical, which the lab does not process: RFC 5280 section 4.2 says a certificate-using `
      + "system MUST reject a certificate with a critical extension it does not recognize or cannot process" : "",
  ].filter(Boolean);
  const n = cert.extensions.length;
  const checks: CertCheck[] = [{ name: PROFILE_CHECK.extensions, ok: !problems.length, detail: problems.length ? problems.join("; ")
    : `${n} extension${n === 1 ? "" : "s"}, each once, and every critical one is one the lab processes (RFC 5280 section 4.2)` }];

  const find = (o: string) => cert.extensions.find((e) => e.oid === o);
  const bc = basicConstraints(cert);
  const wrong: string[] = [];
  for (const [o, what] of [[OID.authorityKeyIdentifier, "authority key identifier"], [OID.subjectKeyIdentifier, "subject key identifier"]] as const) {
    if (find(o)?.critical) wrong.push(`${extensionName(o)} is critical, and RFC 5280 section 4.2.1 (${what}) says a conforming CA MUST mark it non-critical`);
  }
  if (bc?.cA && !find(OID.basicConstraints)?.critical) {
    wrong.push("basicConstraints is not critical in a CA certificate, and RFC 5280 section 4.2.1 (basic constraints) says a conforming CA MUST mark it critical there");
  }
  const emptySubject = cert.subject.children.length === 0;
  const san = find(OID.subjectAltName);
  if (emptySubject && !san?.critical) {
    wrong.push(san ? "the subject is empty and subjectAltName is not critical, and RFC 5280 section 4.2.1 (subject alternative name) says the issuing CA MUST mark it critical then"
      : "the subject is empty and there is no subjectAltName, and RFC 5280 section 4.2.1 (subject alternative name) says the issuing CA MUST include one, marked critical, then");
  }
  checks.push({ name: PROFILE_CHECK.marking, ok: !wrong.length, detail: wrong.length ? wrong.join("; ")
    : "where present, authorityKeyIdentifier and subjectKeyIdentifier are not critical and a CA certificate's basicConstraints is (RFC 5280 section 4.2.1: the authority and subject key identifiers, basic constraints)"
      + (emptySubject ? "; the subject is empty and subjectAltName is critical (section 4.2.1, subject alternative name)" : "") });

  const certSign = keyUsage(cert)?.includes("keyCertSign") ?? false;
  const consistent = !certSign || bc?.cA === true;
  checks.push({ name: PROFILE_CHECK.keyCertSign, ok: consistent,
    detail: !certSign ? "keyCertSign is not asserted (RFC 5280 section 4.2.1, key usage)"
      : consistent ? "keyCertSign with cA TRUE (RFC 5280 section 4.2.1, key usage)"
        : "keyCertSign is asserted without cA TRUE in basicConstraints, and RFC 5280 section 4.2.1 (key usage) says the cA bit MUST then be asserted" });

  const octets = cert.serial > 0n ? integerOctets(cert.serial) : 0;
  checks.push({ name: PROFILE_CHECK.serial, ok: cert.serial > 0n && octets <= 20,
    detail: cert.serial <= 0n ? `serial number ${cert.serial}, and RFC 5280 section 4.1.2 (serial number) says it MUST be a positive integer`
      : octets > 20 ? `${octets} octets, and RFC 5280 section 4.1.2 (serial number) says a conforming CA MUST NOT use a serial number longer than 20`
        : `a positive integer of ${octets} octet${octets === 1 ? "" : "s"} (RFC 5280 section 4.1.2, serial number)` });
  return checks;
}

/**
 * The validity at `at`, notBefore and notAfter both included (RFC 5280 section 4.1.2, validity). Their encodings name whole
 * seconds (sections 4.1.2.5.1 and 4.1.2.5.2), so `at` is compared to the second: a time within notAfter's second is
 * within the validity.
 */
export function validity(cert: Certificate, at: Date): CertCheck {
  const second = new Date(Math.floor(at.getTime() / 1000) * 1000);
  return { name: "valid at the time asked", ok: cert.notBefore <= second && second <= cert.notAfter,
    detail: `${cert.notBefore.toISOString()} to ${cert.notAfter.toISOString()}; asked ${at.toISOString()}` };
}

/** What a signature is checked over: a certificate's TBSCertificate, or a request's or a list's part. */
export interface Signed {
  outerAlgorithm: DerNode;
  signature: Uint8Array;
  tbs: Uint8Array;
}

/** ML-DSA alone (RFC 9881): the algorithm, the signature's length, and ML-DSA.Verify over the TBSCertificate. */
function mlDsaSignature(cert: Signed, issuerPublicKey: Uint8Array, over = "TBSCertificate"): CertCheck[] {
  const checks: CertCheck[] = [];
  const add = (name: string, ok: boolean, detail: string) => checks.push({ name, ok, detail });
  let set: MlDsaSet | undefined;
  try {
    set = readMlDsaAlgorithm(cert.outerAlgorithm);
    add("signature algorithm is ML-DSA, without parameters", true, `${set.name} (${set.oid}), parameters absent (RFC 9881 section 2)`);
  } catch (e) {
    add("signature algorithm is ML-DSA, without parameters", false, (e as Error).message);
  }
  if (!set) return checks;
  const lengthOk = cert.signature.length === set.sigBytes;
  add("signature has its parameter set's length", lengthOk,
    `${cert.signature.length} bytes; ${set.name} signatures are ${set.sigBytes} (FIPS 204 Table 2)`);
  const verified = lengthOk && verifyMlDsa(set, issuerPublicKey, cert.tbs, cert.signature);
  add(`signature verifies over the ${over}`, verified,
    verified ? `ML-DSA.Verify with the issuer's ${issuerPublicKey.length}-byte key and an empty context`
      : `ML-DSA.Verify fails with the issuer's key over the ${over}'s bytes`);
  return checks;
}

/**
 * A plain RSA, ECDSA or EdDSA signature, as a composite's traditional part would be
 * presented alone: the algorithm (an ECDSA one with its curve from `issuerTrad`) and
 * its verification over the TBSCertificate.
 */
function traditionalSignature(cert: Signed, issuerPublicKey: Uint8Array, issuerTrad?: Trad, over = "TBSCertificate"): CertCheck[] {
  const name = "signature algorithm is a traditional one this page checks";
  let sig;
  try {
    sig = readTraditionalAlgorithm(cert.outerAlgorithm, issuerTrad);
  } catch (e) {
    return [{ name, ok: false, detail: (e as Error).message }];
  }
  const ok = verifyTraditional(sig, issuerPublicKey, cert.tbs, cert.signature);
  return [
    { name, ok: true, detail: `${traditionalName(sig)}, its parameters as its RFC has them` },
    { name: `signature verifies over the ${over}`, ok,
      detail: ok ? `${traditionalName(sig)} with the issuer's ${issuerPublicKey.length}-byte key`
        : `${traditionalName(sig)} fails with the issuer's key over the ${over}'s bytes` },
  ];
}

/** Composite ML-DSA (RFC 10073): the algorithm, the split, and each half over M', reported apart. */
function compositeSignature(cert: Signed, issuerPublicKey: Uint8Array, over = "TBSCertificate"): CertCheck[] {
  const checks: CertCheck[] = [];
  const add = (name: string, ok: boolean, detail: string) => checks.push({ name, ok, detail });
  const o = oidOf(cert.outerAlgorithm);
  const alg = o ? COMPOSITE_BY_OID[o] : undefined;
  if (!alg || cert.outerAlgorithm.children.length !== 1) {
    add("signature algorithm is composite ML-DSA, without parameters", false, alg
      ? `${alg.name}: the AlgorithmIdentifier has parameters, which RFC 10073 section 5.3 defines as absent`
      : `${o ?? "an unreadable identifier"} is not one of the composites of RFC 10073 section 6`);
    return checks;
  }
  add("signature algorithm is composite ML-DSA, without parameters", true, `${alg.name} (${alg.oid}), parameters absent`);
  const v = verifyComposite(alg, issuerPublicKey, cert.tbs, cert.signature);
  add("signature splits into its ML-DSA and traditional parts", v.splits,
    v.splits ? `${alg.mldsa.sigBytes} bytes of ${alg.mldsa.name}, then ${cert.signature.length - alg.mldsa.sigBytes} of ${traditionalName(alg.trad)}`
      : `${cert.signature.length} bytes cannot hold a ${alg.mldsa.name} signature and a traditional one`);
  add("ML-DSA part verifies over M'", v.mldsa,
    v.mldsa ? `${alg.mldsa.name} over M' = Prefix || Label || len(ctx) || ctx || ${alg.ph}(${over}), with ctx = Label`
      : `${alg.mldsa.name} fails over M' with the issuer's key`);
  add("traditional part verifies over M'", v.traditional,
    v.traditional ? `${traditionalName(alg.trad)} over the same M'` : `${traditionalName(alg.trad)} fails over M' with the issuer's key`);
  return checks;
}

/** The subject's ML-DSA key (RFC 9881): its algorithm and size, and the key usages it may carry. */
function mlDsaSubject(cert: Certificate, set: MlDsaSet): CertCheck[] {
  let algOk = true;
  let algDetail = `${set.name} subject key of ${cert.publicKey.length} bytes`;
  try {
    readMlDsaAlgorithm(cert.spkiAlgorithm);
  } catch (e) {
    algOk = false;
    algDetail = (e as Error).message;
  }
  const sizeOk = cert.publicKey.length === set.pkBytes;
  return [
    { name: "subject key is a well-formed ML-DSA key", ok: algOk && sizeOk,
      detail: sizeOk ? algDetail : `${cert.publicKey.length} bytes; ${set.name} public keys are ${set.pkBytes}` },
    usageCheck(cert, "key usage allowed for an ML-DSA key", "RFC 9881 section 5"),
  ];
}

/**
 * The subject's ML-KEM key (RFC 9935): no parameters (section 3), the size of its set and
 * the modulus check of FIPS 203 section 7.2, and, if keyUsage is present, keyEncipherment
 * as its only bit (section 5).
 */
function mlKemSubject(cert: Certificate, set: MlKemSet): CertCheck[] {
  let detail = "";
  try {
    readMlKemAlgorithm(cert.spkiAlgorithm);
  } catch (e) {
    detail = (e as Error).message;
  }
  const keyChecks = checkEncapsulationKey(set, cert.publicKey);
  const failed = keyChecks.find((c) => !c.ok);
  const usages = keyUsage(cert);
  const usageOk = usages === undefined || (usages.length === 1 && usages[0] === "keyEncipherment");
  return [
    { name: "subject key is a well-formed ML-KEM key", ok: !detail && !failed,
      detail: detail || failed?.detail || `${set.name} subject key of ${cert.publicKey.length} bytes; ${keyChecks.map((c) => c.detail).join("; ")}` },
    { name: "key usage allowed for an ML-KEM key", ok: usageOk,
      detail: usages === undefined ? "no keyUsage extension"
        : usageOk ? "keyUsage: keyEncipherment"
          : `keyUsage: ${usages.join(", ") || "no bit set"}; RFC 9935 section 5 says keyEncipherment MUST be the only one` },
  ];
}

/** The subject's composite key (RFC 10073): no parameters, its two parts, and the key usages it may carry. */
function compositeSubject(cert: Certificate, alg: CompositeAlg): CertCheck[] {
  const params = cert.spkiAlgorithm.children.length === 1;
  const splits = cert.publicKey.length > alg.mldsa.pkBytes;
  const trad = splits ? checkTraditionalKey(alg.trad, cert.publicKey.subarray(alg.mldsa.pkBytes)) : undefined;
  return [
    { name: "subject key splits into its ML-DSA and traditional parts", ok: splits && params,
      detail: !params ? `${alg.name}: the AlgorithmIdentifier has parameters, which RFC 10073 section 5.3 defines as absent`
        : splits ? `${alg.mldsa.pkBytes} bytes of ${alg.mldsa.name}, then ${cert.publicKey.length - alg.mldsa.pkBytes} of ${traditionalName(alg.trad)}`
          : `${cert.publicKey.length} bytes cannot hold a ${alg.mldsa.name} key and a traditional one` },
    { name: COMPOSITE_KEY_CHECK.encoding, ok: !!trad?.encoding.ok, detail: trad ? trad.encoding.detail : "there is no traditional part" },
    { name: COMPOSITE_KEY_CHECK.key, ok: !!trad?.key.ok, detail: trad ? trad.key.detail : "there is no traditional part" },
    ...(alg.trad.kind === "ecdsa" && trad?.key.ok ? [smallScalarCheck(alg.trad.curve, cert.publicKey.subarray(alg.mldsa.pkBytes))] : []),
    usageCheck(cert, "key usage allowed for a composite ML-DSA key", "RFC 10073 section 5.2"),
  ];
}

/**
 * The check of an ECDSA part's private scalar, made only once the part is a point on its curve: the CA/B Forum's draft
 * cabforum/servercert#683 (an open pull request, not adopted) would have CAs refuse, from 2027-03-15, any ECDSA key
 * whose private scalar is below 256, Subscriber and CA keys alike. Here it is a check of every composite key with an
 * ECDSA part, in requests and in certificates, labelled as a draft's.
 */
function smallScalarCheck(curve: Parameters<typeof smallEcdsaScalar>[0], point: Uint8Array): CertCheck {
  const k = smallEcdsaScalar(curve, point);
  return { name: COMPOSITE_KEY_CHECK.smallScalar, ok: k === null,
    detail: k === null ? `not k·G for any k from 1 to 255 on ${curve} (cabforum/servercert#683, a draft: CAs MUST check it from 2027-03-15 if it is adopted)`
      : `it is ${k}·G on ${curve}: its private scalar is ${k}, which cabforum/servercert#683 (a draft) would have a CA refuse from 2027-03-15` };
}

/** The checks of a composite key's traditional part (RFC 10073 sections 4 and 6). */
export const COMPOSITE_KEY_CHECK = {
  encoding: "its traditional part is encoded as RFC 10073 section 4 asks",
  key: "its traditional part is a key of the algorithm the composite names",
  smallScalar: "its ECDSA part's private scalar is not below 256 (a CA/B Forum draft)",
} as const;

/**
 * The checks of one certificate, verified with `issuerPublicKey` (its own key for a
 * self-signed certificate), at time `at`. The signature is checked as its
 * signatureAlgorithm names it: ML-DSA alone, a composite, or a plain traditional
 * algorithm, whose ECDSA curve `issuerTrad` gives; the subject key as its
 * SubjectPublicKeyInfo names it. A subject key of any other kind gets no key checks.
 */
/**
 * The signature checks of anything signed the way a certificate is (a PKCS#10 request,
 * a CRL), over its `tbs`, which `over` names in the checks: ML-DSA alone, a composite,
 * or a plain traditional algorithm.
 */
export function checkSignature(signed: Signed, issuerPublicKey: Uint8Array, over: string, issuerTrad?: Trad): CertCheck[] {
  const outer = oidOf(signed.outerAlgorithm);
  return outer && COMPOSITE_BY_OID[outer] ? compositeSignature(signed, issuerPublicKey, over)
    : outer && isTraditionalSignatureOid(outer) ? traditionalSignature(signed, issuerPublicKey, issuerTrad, over)
      : mlDsaSignature(signed, issuerPublicKey, over);
}

/**
 * The checks of a request's subject key, as its algorithm names it: ML-DSA alone (its
 * parameters and size) or a composite (its parameters and its two parts). The key
 * usages are a certificate's, so they are left out.
 */
export function checkSubjectKey(subject: { spkiOid: string; spkiAlgorithm: DerNode; publicKey: Uint8Array }, requested?: Extension[]): CertCheck[] {
  const asCert = { ...subject, extensions: requested ?? [] } as unknown as Certificate;
  // Without requested extensions the key usages are a certificate's, so they are left out; with them, the usage the
  // request asks for is checked as a certificate's would be (RFC 9881 section 5, RFC 9935 section 5, RFC 10073 section 5.2).
  const keyOnly = (checks: CertCheck[]) => checks.flatMap((c) => !c.name.startsWith("key usage") ? [c]
    : requested && keyUsage(asCert) !== undefined ? [{ ...c, name: REQUESTED_USAGE_CHECK }] : []);
  const composite = COMPOSITE_BY_OID[subject.spkiOid];
  if (composite) return keyOnly(compositeSubject(asCert, composite));
  const set = ML_DSA[subject.spkiOid];
  if (set) return keyOnly(mlDsaSubject(asCert, set));
  const kem = ML_KEM[subject.spkiOid];
  if (kem) return keyOnly(mlKemSubject(asCert, kem));
  return [{ name: "subject key is ML-DSA, ML-KEM or a composite", ok: false,
    detail: `${subject.spkiOid} is neither ML-DSA (RFC 9881), ML-KEM (RFC 9935) nor a composite of RFC 10073` }];
}

/** A request's check of the key usage its extensionRequest asks for. */
export const REQUESTED_USAGE_CHECK = "the key usage it asks for is one its key may have";

export function checkCertificate(cert: Certificate, issuerPublicKey: Uint8Array, at: Date, issuerTrad?: Trad): CertCheck[] {
  const outer = oidOf(cert.outerAlgorithm);
  const subjectComposite = COMPOSITE_BY_OID[cert.spkiOid];
  const subjectMlDsa = ML_DSA[cert.spkiOid];
  const subjectMlKem = ML_KEM[cert.spkiOid];
  const signature = outer && COMPOSITE_BY_OID[outer] ? compositeSignature(cert, issuerPublicKey)
    : outer && isTraditionalSignatureOid(outer) ? traditionalSignature(cert, issuerPublicKey, issuerTrad)
      : mlDsaSignature(cert, issuerPublicKey);
  return [
    sameAlgorithm(cert),
    ...signature,
    validity(cert, at),
    ...profileChecks(cert),
    ...(subjectComposite ? compositeSubject(cert, subjectComposite) : subjectMlDsa ? mlDsaSubject(cert, subjectMlDsa)
      : subjectMlKem ? mlKemSubject(cert, subjectMlKem) : []),
  ];
}
