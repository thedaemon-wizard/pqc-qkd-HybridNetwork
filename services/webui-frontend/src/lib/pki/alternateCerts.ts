/**
 * One certificate for clients that take a post-quantum CA and clients that do not, as an individual draft (call for
 * adoption open since 14 December 2026) describes it: ALTERNATES_DRAFT in drafts.ts, "Fitting Other Witnesses in
 * Legacy Certificates". A CA of today, ECDSA here, signs the outer certificate, and what differs in the certificate
 * another CA signed for the same key, ML-DSA here, travels in it as one more entry of the embedded SCT list
 * (RFC 6962 section 3.3), a kind older clients skip. A client that knows the draft rebuilds the other certificate, the
 * alternate, and validates that one; the alternate names the outer certificate in its last extension.
 *
 * `alternatesOf` rebuilds and `issueWithAlternate` issues. Neither says whether a certificate is valid: the caller
 * runs the path checks (hierarchy.ts) on the outer certificate or on an alternate. Section 6.1's advice, not to use
 * alternates once the end entity's own key is post-quantum, is the caller's too. Section numbers are the draft's
 * unless an RFC is named.
 */
import { p256, p384 } from "@noble/curves/nist.js";
import { keyIdentifier, KU, keyUsageExt, name, serial, subjectAltNameExt, type Issuer, type SubjectKey } from "./build";
import {
  bitString, boolean, concat, context, decode, equalBytes, expect, integer, octetString, oid, readInteger, seq, TAG, time,
} from "./der";
import { CT_OID, EC_OID, ID_CE, ID_KP_SERVER_AUTH, OID, TRAD_OID } from "./oids";
import { Reader, u16vector } from "./tai";
import { extKeyUsageExt } from "./tsp";
import { readCertificate, readExtensionList, type Certificate, type Extension } from "./x509";

/** VersionedTransType alternate_issuer_info (section 4.2.1), as the two bytes an SCT list entry starts with. */
const ALTERNATE_ISSUER_INFO = 0x3ea8;

/** Section 5 says a relying party SHOULD limit how many it processes, and leaves the number open. */
export const MAX_ALTERNATES = 8;

/** The extensions section 4.1 forbids as issuer-specific: they would change what a certificate says of its subject. */
const FORBIDDEN: Record<string, string> = {
  [OID.subjectKeyIdentifier]: "subjectKeyIdentifier", [OID.keyUsage]: "keyUsage", [OID.subjectAltName]: "subjectAltName",
  [`${ID_CE}.9`]: "subjectDirectoryAttributes", [OID.basicConstraints]: "basicConstraints",
  [`${ID_CE}.30`]: "nameConstraints", [OID.extKeyUsage]: "extKeyUsage",
  "1.3.6.1.5.5.7.1.11": "subjectInfoAccess", "2.23.140.3.1": "CABFOrganizationIdentifier",
};

/** What one of the two CAs puts in its certificate, every field in DER. */
interface IssuerPart {
  serial: Uint8Array;
  algorithm: Uint8Array;
  issuer: Uint8Array;
  /** Its issuer-specific extensions. */
  extensions: Uint8Array[];
}

/** The TBSCertificate of `by`: `shared` is the validity, the subject and the SubjectPublicKeyInfo. */
function tbsCertificate(by: IssuerPart, shared: Uint8Array, common: Uint8Array[], final: Uint8Array): Uint8Array {
  return seq(context(0, integer(2)), by.serial, by.algorithm, by.issuer, shared,
    context(3, seq(...common, ...by.extensions, final)));
}

/** The outer certificate binding of section 4.3, not critical, that ends the alternate certificate. */
function bindingExt(outer: IssuerPart, commonCount: Uint8Array): Uint8Array {
  return seq(oid(CT_OID.outerCertificateBinding),
    octetString(seq(outer.serial, outer.algorithm, outer.issuer, commonCount, seq(...outer.extensions))));
}

// --- Rebuilding ------------------------------------------------------------------------------------------------------

export interface Alternates {
  /** The alternate certificates, in the order the outer certificate carries them. */
  certificates: Certificate[];
  /** Why any other was not rebuilt. None of these is a reason to refuse the outer certificate itself. */
  refused: string[];
}

/** A TLS vector<1..2^16-1>, never empty. */
function filled(r: Reader, what: string): Uint8Array {
  const v = r.vector(2);
  if (!v.length) throw new Error(`${what} is empty`);
  return v;
}

/** The contents of each alternate_issuer_info entry of the embedded SCT list, other kinds of SCT skipped (section 4.2.1). */
function alternateInfos(outer: Certificate): Uint8Array[] {
  const lists = outer.extensions.filter((e) => e.oid === CT_OID.sctList);
  if (!lists.length) return [];
  if (lists.length > 1) throw new Error("two embedded SCT extensions: RFC 5280 section 4.2 says a certificate MUST NOT include one twice");
  if (outer.extensions.at(-1) !== lists[0]) throw new Error("the embedded SCT extension is not the final one (section 5.1, step 1)");
  const wire = new Reader(expect(decode(lists[0].value), TAG.OCTET_STRING, "the embedded SCT extension").value);
  const list = new Reader(filled(wire, "SignedCertificateTimestampList"));
  wire.end("SignedCertificateTimestampList");
  const infos: Uint8Array[] = [];
  while (!list.done()) {
    const sct = filled(list, "a SerializedSCT");
    const item = new Reader(sct);
    if (sct.length < 2 || item.u16() !== ALTERNATE_ISSUER_INFO) continue;
    infos.push(filled(item, "an alternate_issuer_info"));
    item.end("alternate_issuer_info");
  }
  return infos;
}

/** Section 5.2: the forbidden ones refused, any other taken, known or not. */
function checkIssuerSpecific(extensions: readonly Extension[], whose: string) {
  const bad = extensions.find((e) => FORBIDDEN[e.oid]);
  if (bad) throw new Error(`${FORBIDDEN[bad.oid]} among the ${whose} certificate's issuer-specific extensions (section 5.2)`);
}

/** Section 5.1, steps 2 to 11, for one AlternateIssuerInfo. `fields` are the outer TBSCertificate's eight. */
function rebuild(outer: Certificate, fields: Uint8Array[], extensions: Uint8Array[], contents: Uint8Array): Certificate {
  const info = expect(decode(contents), TAG.SEQUENCE, "AlternateIssuerInfo").children;
  if (info.length !== 6) throw new Error(`an AlternateIssuerInfo has 6 fields, this one ${info.length}`);
  const [serialNumber, algorithm, issuer, count, own, signature] = info;
  const n = Number(readInteger(count));
  if (n < 0 || n >= extensions.length) {
    throw new Error(`commonExtensionCount is ${n}, the outer certificate has ${extensions.length} extensions, the final one not common (section 5.1, step 1)`);
  }
  const added = readExtensionList(own);
  checkIssuerSpecific(outer.extensions.slice(n, -1), "outer");
  checkIssuerSpecific(added, "alternate");
  if ([...outer.extensions, ...added].some((e) => e.oid === CT_OID.outerCertificateBinding)) {
    throw new Error("an outer certificate binding before the final extension of the alternate certificate (section 4.3)");
  }
  const outerPart: IssuerPart = { serial: fields[1], algorithm: fields[2], issuer: fields[3], extensions: extensions.slice(n, -1) };
  const alternate: IssuerPart = { serial: serialNumber.raw, algorithm: algorithm.raw, issuer: issuer.raw,
    extensions: own.children.map((e) => e.raw) };
  const tbs = tbsCertificate(alternate, concat(...fields.slice(4, 7)), extensions.slice(0, n), bindingExt(outerPart, count.raw));
  return readCertificate(seq(tbs, algorithm.raw, signature.raw)); // which refuses a field that is not what it should be
}

/**
 * The alternate certificates `outer` carries, rebuilt as sections 5 and 5.1 say. Each entry stands alone: one that is
 * refused does not keep the others from being rebuilt (section 5, "for each successfully-decoded AlternateIssuerInfo").
 */
export function alternatesOf(outer: Certificate): Alternates {
  const found: Alternates = { certificates: [], refused: [] };
  const attempt = (step: () => void) => {
    try {
      step();
    } catch (e) {
      found.refused.push((e as Error).message);
    }
  };
  attempt(() => {
    const infos = alternateInfos(outer);
    if (!infos.length) return;
    if (outer.version !== 3) throw new Error(`the outer certificate is v${outer.version}, not v3 (section 5.1, step 1)`);
    if (!equalBytes(outer.innerAlgorithm.raw, outer.outerAlgorithm.raw)) {
      throw new Error("the outer certificate's signatureAlgorithm is not its TBSCertificate's signature field (section 5.1, step 1)");
    }
    const fields = decode(outer.tbs).children;
    // version, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, extensions, and nothing between.
    if (fields.length !== 8) throw new Error("the outer certificate has an issuerUniqueID or a subjectUniqueID (section 5.1, step 1)");
    const extensions = fields[7].children[0].children.map((e) => e.raw);
    for (const info of infos.slice(0, MAX_ALTERNATES)) {
      attempt(() => found.certificates.push(rebuild(outer, fields.map((f) => f.raw), extensions, info)));
    }
    if (infos.length > MAX_ALTERNATES) throw new Error(`${infos.length} alternates, of which the first ${MAX_ALTERNATES} are processed (section 5)`);
  });
  return found;
}

// --- Issuing ---------------------------------------------------------------------------------------------------------

/** A holder of an ECDSA key named `commonName`: the outer CA, or the end entity both CAs certify. */
export function ecdsaParty(curveName: "P-256" | "P-384", commonName: string, random: (n: number) => Uint8Array): Issuer {
  const curve = curveName === "P-256" ? p256 : p384;
  const secret = curve.utils.randomSecretKey(random(curve.lengths.seed ?? 48));
  const publicKey = curve.getPublicKey(secret, false);
  return {
    alg: { oid: curveName === "P-256" ? TRAD_OID.ecdsaWithSHA256 : TRAD_OID.ecdsaWithSHA384 }, publicKey, name: name(commonName),
    keyId: keyIdentifier(publicKey), spkiAlgorithm: seq(oid(EC_OID.ecPublicKey), oid(EC_OID[curveName])),
    sign: async (m) => curve.sign(m, secret, { prehash: true, format: "der" }),
  };
}

export interface AlternateIssueOptions {
  subject: SubjectKey;
  /** The CA older clients trust, and the one the alternate certificate is from. */
  outerIssuer: Issuer;
  alternateIssuer: Issuer;
  dnsNames: readonly string[];
  notBefore: Date;
  notAfter: Date;
  random: (n: number) => Uint8Array;
}

/**
 * A TLS server certificate of `outerIssuer` that carries one of `alternateIssuer` for the same key (section 3.1, no CT
 * log asked), and that alternate as its CA signed it. subjectAltName and extKeyUsage are common to both and not
 * critical, as in Web certificates; each CA's authorityKeyIdentifier is its own.
 */
export async function issueWithAlternate(o: AlternateIssueOptions): Promise<{ outer: Certificate; alternate: Certificate }> {
  const shared = concat(seq(time(o.notBefore), time(o.notAfter)), o.subject.name,
    seq(o.subject.spkiAlgorithm ?? seq(oid(o.subject.alg.oid)), bitString(o.subject.publicKey)));
  const common = [
    seq(oid(OID.basicConstraints), boolean(true), octetString(seq())),
    keyUsageExt([KU.digitalSignature]),
    seq(oid(OID.subjectKeyIdentifier), octetString(octetString(o.subject.keyId))),
    extKeyUsageExt([ID_KP_SERVER_AUTH], false),
    subjectAltNameExt(o.dnsNames),
  ];
  const count = integer(common.length);
  const partOf = (ca: Issuer): IssuerPart => ({ serial: integer(serial(o.random)), algorithm: seq(oid(ca.alg.oid)), issuer: ca.name,
    extensions: [seq(oid(OID.authorityKeyIdentifier), octetString(seq(context(0, ca.keyId, false))))] });
  const outer = partOf(o.outerIssuer);
  const alternate = partOf(o.alternateIssuer);

  const alternateTbs = tbsCertificate(alternate, shared, common, bindingExt(outer, count));
  const alternateSignature = bitString(await o.alternateIssuer.sign(alternateTbs));
  const info = seq(alternate.serial, alternate.algorithm, alternate.issuer, count, seq(...alternate.extensions), alternateSignature);
  const sct = concat(Uint8Array.of(ALTERNATE_ISSUER_INFO >> 8, ALTERNATE_ISSUER_INFO & 0xff), u16vector(info));
  const sctList = seq(oid(CT_OID.sctList), octetString(octetString(u16vector(u16vector(sct)))));
  const outerTbs = tbsCertificate(outer, shared, common, sctList);
  return {
    outer: readCertificate(seq(outerTbs, outer.algorithm, bitString(await o.outerIssuer.sign(outerTbs)))),
    alternate: readCertificate(seq(alternateTbs, alternate.algorithm, alternateSignature)),
  };
}
