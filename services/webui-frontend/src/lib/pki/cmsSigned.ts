/**
 * A CMS SignedData (RFC 5652 section 5), made and checked one SignerInfo at a time.
 *
 * Each SignerInfo is checked on its own, as RFC 5752 section 5.1 evaluates one: it verifies, it fails, or it cannot be
 * checked here ("unsupported": an algorithm outside what the labs check, or an input that is missing, such as the
 * signer's certificate or the content of a detached signature). The verdict lists each signer's result; it is
 * "verified" only when every SignerInfo is. The content is the eContent, or, for a detached signature (an "external
 * signature", RFC 5652 section 5.2), the content given beside the SignedData. The signature covers DER(SignedAttrs) as
 * an explicit SET OF, or the content itself without signed attributes (section 5.4).
 *
 * The signature algorithms, each held to its RFC's rules for the digest and the signed attributes:
 * - Composite ML-DSA (RFC 10082, over RFC 10073): the CMS digest is the composite's own pre-hash (Table 1), its
 *   parameters absent (section 3.4), and SignedData.digestAlgorithms SHOULD list it (section 3.2); the signed
 *   attributes MUST include content-type and message-digest (section 3.3) and SHOULD include CMSAlgorithmProtection
 *   (section 5); the context string is empty.
 * - ML-DSA alone (RFC 9882): pure mode, the empty context; with signed attributes a digest RFC 9882 Table 1 lists is
 *   suitable (a verifier MAY refuse another), SHA-512 and SHAKE256 with their parameters omitted (section 3.3);
 *   without them the digestAlgorithm is ignored, as section 3.3 says a verifier MUST.
 * - SLH-DSA (RFC 9814, the twelve sets): pure mode; with signed attributes the digest is at least twice the tree's
 *   hash and SignedData.digestAlgorithms MUST include it (section 4); the signatureAlgorithm MUST match the key's set.
 * - ECDSA with SHA-256, SHA-384 or SHA-512 (RFC 5753 section 2.1.1, RFC 5758 section 3.2) on the curve the signer's
 *   certificate names: the digestAlgorithm MUST be the hash the signature algorithm names.
 * With signed attributes a CMSAlgorithmProtection attribute, when present, MUST name the SignerInfo's two algorithms
 * (RFC 6211 section 3.1), and a signing-certificate attribute (RFC 5035 section 3) MUST name the signer's certificate.
 *
 * Two attributes tie a SignerInfo to more than itself. RFC 5752's multiple-signatures attribute must account for every
 * other SignerInfo of the same signer (section 4.6), so one stripped or altered after signing fails it; the signer is
 * the certificates' subject, or an rfc822Name they share, as section 5.2 lets an application decide. An RFC 3161
 * time-stamp token in the unsigned attribute id-aa-timeStampToken must be a SignedData of one SignerInfo over a TSTInfo
 * whose messageImprint is the hash of this SignerInfo's signature value (Appendix A), signed by a TSA whose certificate
 * the token names and which carries id-kp-timeStamping alone in a critical extKeyUsage (section 2.3).
 *
 * Checklist rows 4.4f.21 to 4.4f.26.
 */
import { brainpoolP256r1, brainpoolP384r1 } from "@noble/curves/misc.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { setOf } from "./cms";
import { DIGEST_BY_NAME, DIGEST_BY_OID, digestName, type CmsDigest } from "./cmsDigests";
import {
  COMPOSITE_BY_OID, signComposite, verifyComposite, type CompositeAlg, type CompositePrivate, type CompositeVerdict, type EcCurve,
} from "./composite";
import {
  concat, context, decode, equalBytes, expect, integer, octetString, oid, readInteger, readOid, readTime, seq, TAG, time, tlv,
  type DerNode,
} from "./der";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { attribute, encodeMultipleSignatures, readMultipleSignatures, signedAttrsWithEmptiedHashes } from "./multipleSignatures";
import { CMS_ATTR_OID, CMS_OID, ID_CT_TSTINFO, OID, TRAD_OID } from "./oids";
import { SLH_DSA, verifySlhDsa, type SlhDsaSet } from "./slhDsa";
import { ecdsaKey } from "./traditional";
import { encodeTstInfo, firstCertIdentifier, namesCertificate, readTstInfo, signingCertificateV2, timeStampingUsage } from "./tsp";
import { commonName, readCertificate, type CertCheck, type Certificate } from "./x509";

export { type CmsDigest } from "./cmsDigests";

// --- Algorithms ------------------------------------------------------------------------------

/** The CMS digest of a composite: RFC 10082 Table 1, read from the composite's own pre-hash. */
export function cmsDigestOf(alg: CompositeAlg): CmsDigest {
  return DIGEST_BY_NAME[alg.ph === "SHA256" ? "SHA-256" : alg.ph === "SHA512" ? "SHA-512" : "SHAKE256"];
}

const ECDSA_CURVES = { "P-256": p256, "P-384": p384, "P-521": p521, brainpoolP256r1, brainpoolP384r1 } as const;

/** ecdsa-with-SHA256, -SHA384 and -SHA512 (RFC 5758 section 3.2), each with the hash its name says. */
const ECDSA_DIGEST: Record<string, CmsDigest> = {
  [TRAD_OID.ecdsaWithSHA256]: DIGEST_BY_NAME["SHA-256"],
  [TRAD_OID.ecdsaWithSHA384]: DIGEST_BY_NAME["SHA-384"],
  [TRAD_OID.ecdsaWithSHA512]: DIGEST_BY_NAME["SHA-512"],
};
const ECDSA_BY_DIGEST: Record<string, string> = Object.fromEntries(Object.entries(ECDSA_DIGEST).map(([o, d]) => [d.name, o]));
const ECDSA_NAME: Record<string, string> = {
  [TRAD_OID.ecdsaWithSHA256]: "ecdsa-with-SHA256", [TRAD_OID.ecdsaWithSHA384]: "ecdsa-with-SHA384",
  [TRAD_OID.ecdsaWithSHA512]: "ecdsa-with-SHA512",
};

/** Signature algorithms the CMS uses that the labs do not check, named for the report. */
const OTHER_NAMES: Record<string, string> = {
  [TRAD_OID.ed25519]: "Ed25519", [TRAD_OID.ed448]: "Ed448",
  "1.2.840.10045.4.3.1": "ecdsa-with-SHA224", "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  [TRAD_OID.rsaEncryption]: "rsaEncryption", [TRAD_OID.rsassaPss]: "RSASSA-PSS",
  [TRAD_OID.sha256WithRSAEncryption]: "sha256WithRSAEncryption", [TRAD_OID.sha384WithRSAEncryption]: "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
};

export type SignerFamily = "composite" | "ml-dsa" | "slh-dsa" | "ecdsa" | "other";

/** A signature algorithm's name, and the family the labs check it as (or "other"). */
export function signatureAlgorithmName(o: string): { name: string; family: SignerFamily } {
  const c = COMPOSITE_BY_OID[o];
  if (c) return { name: c.name.replace(/^id-/, ""), family: "composite" };
  if (ML_DSA[o]) return { name: ML_DSA[o].name, family: "ml-dsa" };
  if (SLH_DSA[o]) return { name: SLH_DSA[o].name, family: "slh-dsa" };
  if (ECDSA_NAME[o]) return { name: ECDSA_NAME[o], family: "ecdsa" };
  return { name: OTHER_NAMES[o] ?? o, family: "other" };
}

// --- Signers: what writes a SignerInfo ---------------------------------------------------------

/** Who signs: a composite and Composite-ML-DSA.Sign with its private key (the context string is the signer's). */
export interface CompositeSigner {
  alg: CompositeAlg;
  sign: (m: Uint8Array) => Promise<Uint8Array>;
}

/** A signer over a private key; RFC 10082 section 3.3 sets the context string to the empty string, the default here. */
export const signerOf = (priv: CompositePrivate, ctx: Uint8Array = new Uint8Array()): CompositeSigner =>
  ({ alg: priv.alg, sign: (m) => signComposite(priv, m, ctx) });

/** One SignerInfo's signer: its certificate, its algorithm, the digest it uses unless told another, and its signing. */
export interface CmsSigner {
  family: SignerFamily;
  /** For labels: "MLDSA65-ECDSA-P256-SHA512", "ML-DSA-65", "SLH-DSA-SHA2-128f", "ECDSA P-256". */
  name: string;
  cert: Certificate;
  digest: CmsDigest;
  /** Its signatureAlgorithm with `digest` (ECDSA's names the digest; the others do not). */
  signatureOid: (digest: CmsDigest) => string;
  /** Signs what RFC 5652 section 5.4 has it sign: DER(SignedAttrs), or the content without signed attributes. */
  sign: (message: Uint8Array, digest: CmsDigest) => Promise<Uint8Array>;
}

export function compositeCmsSigner(signer: CompositeSigner, cert: Certificate): CmsSigner {
  return { family: "composite", name: signer.alg.name.replace(/^id-/, ""), cert, digest: cmsDigestOf(signer.alg),
    signatureOid: () => signer.alg.oid, sign: (m) => signer.sign(m) };
}

/** ML-DSA alone (RFC 9882): SHA-512 by default, which section 3.3 says MUST be supported; pure mode, the empty context. */
export function mlDsaCmsSigner(set: MlDsaSet, secretKey: Uint8Array, cert: Certificate): CmsSigner {
  return { family: "ml-dsa", name: set.name, cert, digest: DIGEST_BY_NAME["SHA-512"], signatureOid: () => set.oid,
    sign: async (m) => set.impl.sign(m, secretKey) };
}

/** SLH-DSA (RFC 9814): by default the digest section 4 lists for the set; pure mode, the empty context. */
export function slhDsaCmsSigner(set: SlhDsaSet, secretKey: Uint8Array, cert: Certificate): CmsSigner {
  return { family: "slh-dsa", name: set.name, cert, digest: DIGEST_BY_OID[set.digestOid], signatureOid: () => set.oid,
    sign: async (m) => set.impl.sign(m, secretKey) };
}

/** ECDSA (RFC 5753 section 2.1): the hash of the signature algorithm is the digest, SHA-256 by default. */
export function ecdsaCmsSigner(curve: EcCurve, secretKey: Uint8Array, cert: Certificate, digest = DIGEST_BY_NAME["SHA-256"]): CmsSigner {
  return { family: "ecdsa", name: `ECDSA ${curve}`, cert, digest,
    signatureOid: (d) => {
      const o = ECDSA_BY_DIGEST[d.name];
      if (!o) throw new Error(`ECDSA in the CMS takes SHA-256, SHA-384 or SHA-512 here, not ${d.name}`);
      return o;
    },
    sign: async (m, d) => ECDSA_CURVES[curve].sign(d.digest(m), secretKey, { prehash: false, format: "der" }) };
}

/** A signer of an algorithm the labs do not check (Ed25519, say), to show what the report says of one. */
export function otherCmsSigner(name: string, signatureOid: string, digest: CmsDigest, cert: Certificate,
  sign: (m: Uint8Array) => Uint8Array): CmsSigner {
  return { family: "other", name, cert, digest, signatureOid: () => signatureOid, sign: async (m) => sign(m) };
}

// --- Making a SignedData -----------------------------------------------------------------------

/** How one SignerInfo is made; each option but the time stamp makes it differently from its RFC, for the tests and the page. */
export interface SignerInfoOptions {
  /** Another digest than the signer's (for a composite, RFC 10082 section 3.4 says MUST NOT). */
  digest?: CmsDigest;
  /** Signed attributes (every RFC here prefers them): content-type, message-digest, and signing-time if given. */
  signedAttributes?: { signingTime?: Date } | false;
  /** Name the signer by its certificate's subjectKeyIdentifier instead of issuerAndSerialNumber (RFC 5652 section 5.3). */
  sid?: "issuerAndSerialNumber" | "subjectKeyIdentifier";
  /** Give the AlgorithmIdentifiers NULL parameters. */
  nullParameters?: boolean;
  /** Leave the message-digest attribute out (RFC 5652 section 5.3 says it MUST be there). */
  omitMessageDigest?: boolean;
  /** Leave the CMSAlgorithmProtection attribute out (RFC 10082 section 5, RFC 9882 section 4, RFC 9814 section 5: SHOULD). */
  omitAlgorithmProtection?: boolean;
  /** Name another signature algorithm in CMSAlgorithmProtection than the SignerInfo's: the substitution it exists to catch. */
  protectionSignatureAlgorithm?: string;
  /** More signed attributes, as DER Attributes. */
  extraSignedAttributes?: Uint8Array[];
  /** A time-stamp token over the signature value, carried as the unsigned attribute id-aa-timeStampToken (RFC 3161 Appendix A). */
  timeStamp?: (signatureValue: Uint8Array) => Promise<Uint8Array>;
}

export interface SignedDataSpec {
  content: Uint8Array;
  /** The eContentType, id-data unless given (id-ct-TSTInfo for a time-stamp token). */
  contentType?: string;
  /** Leave the content out: a detached signature, RFC 5652 section 5.2's external signature. */
  detached?: boolean;
  /** Carry every signer's certificate in SignedData.certificates. */
  includeCertificates?: boolean;
  /** More certificates to carry, in DER. */
  extraCertificates?: readonly Uint8Array[];
  /** Leave the digests out of SignedData.digestAlgorithms (RFC 10082 section 3.2: SHOULD; RFC 9814 section 4: MUST). */
  omitFromDigestAlgorithms?: boolean;
  /** Bind the SignerInfos with RFC 5752's multiple-signatures attribute, as its section 4.4.1 builds it. */
  multipleSignatures?: boolean;
  /** With `multipleSignatures`: one bit of one hash in this signer's attribute changed before it signs (an altered companion). */
  alterMultipleSignatures?: number;
  signers: readonly { signer: CmsSigner; options?: SignerInfoOptions }[];
}

const algorithmId = (dotted: string, nullParameters = false) =>
  nullParameters ? seq(oid(dotted), tlv(TAG.NULL, new Uint8Array())) : seq(oid(dotted));

/** The number of identifier and length octets in front of a DER element's contents. */
function headerLength(der: Uint8Array): number {
  const first = der[1];
  return first < 0x80 ? 2 : 2 + (first & 0x7f);
}

/** An IMPLICIT [n] SET OF, its elements in DER order. */
function implicitSetOf(tag: number, elements: Uint8Array[]): Uint8Array {
  const s = setOf(elements);
  return tlv(tag, s.subarray(headerLength(s)));
}

const unique = (items: Uint8Array[]) => items.filter((x, i) => items.findIndex((y) => equalBytes(x, y)) === i);

/** The signer's certificate as issuerAndSerialNumber (RFC 5652 section 10.2.4). */
const issuerAndSerialNumber = (cert: Certificate) => seq(cert.issuer.raw, integer(cert.serial));

/** The certificate's subjectKeyIdentifier extension (RFC 5280 section 4.2.1, its subject key identifier), if it has one. */
function subjectKeyIdOf(cert: Certificate): Uint8Array | undefined {
  const e = cert.extensions.find((x) => x.oid === OID.subjectKeyIdentifier);
  return e ? expect(decode(e.value), TAG.OCTET_STRING, "SubjectKeyIdentifier").value : undefined;
}

/** A ContentInfo holding a SignedData over `spec.content`, one SignerInfo for each of `spec.signers`. */
export async function makeSignedData(spec: SignedDataSpec): Promise<Uint8Array> {
  const contentType = spec.contentType ?? CMS_OID.data;
  const prepared = spec.signers.map(({ signer, options: o = {} }) => {
    const digest = o.digest ?? signer.digest;
    const nullParams = o.nullParameters ?? false;
    const sigOid = signer.signatureOid(digest);
    const digestAlgId = algorithmId(digest.oid, nullParams);
    const sigAlgId = algorithmId(sigOid, nullParams);
    const signed = o.signedAttributes === false ? null : (o.signedAttributes ?? {});
    const attrs: Uint8Array[] = [];
    if (signed) {
      attrs.push(attribute(CMS_ATTR_OID.contentType, [oid(contentType)]));
      if (signed.signingTime) attrs.push(attribute(CMS_ATTR_OID.signingTime, [time(signed.signingTime)]));
      if (!o.omitMessageDigest) attrs.push(attribute(CMS_ATTR_OID.messageDigest, [octetString(digest.digest(spec.content))]));
      if (!o.omitAlgorithmProtection) {
        // CMSAlgorithmProtection ::= SEQUENCE { digestAlgorithm, signatureAlgorithm [1] IMPLICIT, ... } (RFC 6211 section 2)
        const sigId = algorithmId(o.protectionSignatureAlgorithm ?? sigOid, nullParams);
        attrs.push(attribute(CMS_ATTR_OID.cmsAlgorithmProtection, [seq(digestAlgId, tlv(0xa1, sigId.subarray(headerLength(sigId))))]));
      }
      attrs.push(...(o.extraSignedAttributes ?? []));
    }
    return { signer, o, digest, digestAlgId, sigAlgId, signed: !!signed, attrs };
  });

  if (spec.multipleSignatures) {
    if (prepared.some((p) => !p.signed)) throw new Error("the multiple-signatures attribute is a signed attribute (RFC 5752 section 3)");
    // RFC 5752 section 4.4.1: each SignerInfo gets one value for each other, its hash first a zero-length OCTET STRING
    // (step 2); each hash is then computed over the other's signed attributes as they stand (step 3) and filled in (step 4).
    const values = (i: number, hashes?: Uint8Array[]) => prepared.flatMap((p, j) => j === i ? [] : [encodeMultipleSignatures({
      bodyHashAlg: p.digestAlgId, signAlg: p.sigAlgId, algId: prepared[i].digestAlgId, hash: hashes?.[j] ?? new Uint8Array() })]);
    const step2 = prepared.map((p, i) => setOf([...p.attrs, attribute(CMS_ATTR_OID.multipleSignatures, values(i))]));
    prepared.forEach((p, i) => {
      const hashes = step2.map((attrs, j) => (j === i ? new Uint8Array() : p.digest.digest(attrs)));
      if (spec.alterMultipleSignatures === i) {
        const j = i === 0 ? 1 : 0;
        hashes[j] = hashes[j].slice();
        hashes[j][0] ^= 0x01;
      }
      p.attrs.push(attribute(CMS_ATTR_OID.multipleSignatures, values(i, hashes)));
    });
  }

  const signerInfos: Uint8Array[] = [];
  for (const p of prepared) {
    const signedAttrsSet = p.signed ? setOf(p.attrs) : null;
    const signature = await p.signer.sign(signedAttrsSet ?? spec.content, p.digest);
    const bySki = p.o.sid === "subjectKeyIdentifier";
    const ski = bySki ? subjectKeyIdOf(p.signer.cert) : undefined;
    if (bySki && !ski) throw new Error("the certificate has no subjectKeyIdentifier to name the signer by");
    const unsigned = p.o.timeStamp ? [attribute(CMS_ATTR_OID.timeStampToken, [await p.o.timeStamp(signature)])] : [];
    signerInfos.push(seq(
      integer(bySki ? 3 : 1),
      ski ? tlv(0x80, ski) : issuerAndSerialNumber(p.signer.cert),
      p.digestAlgId,
      ...(signedAttrsSet ? [tlv(0xa0, signedAttrsSet.subarray(headerLength(signedAttrsSet)))] : []),
      p.sigAlgId,
      octetString(signature),
      ...(unsigned.length ? [implicitSetOf(0xa1, unsigned)] : []),
    ));
  }
  // RFC 5652 section 5.1: version 3 if any SignerInfo is version 3 or the content is not id-data, else 1 (no attribute
  // certificates or other formats here).
  const version = prepared.some((p) => p.o.sid === "subjectKeyIdentifier") || contentType !== CMS_OID.data ? 3 : 1;
  const certs = unique([...(spec.includeCertificates ? prepared.map((p) => p.signer.cert.raw) : []), ...(spec.extraCertificates ?? [])]);
  const signedData = seq(
    integer(version),
    setOf(spec.omitFromDigestAlgorithms ? [] : unique(prepared.map((p) => p.digestAlgId))),
    seq(oid(contentType), ...(spec.detached ? [] : [context(0, octetString(spec.content))])),
    ...(certs.length ? [implicitSetOf(0xa0, certs)] : []),
    setOf(signerInfos),
  );
  return seq(oid(CMS_OID.signedData), context(0, signedData));
}

/** What can be made differently from RFC 10082, for the page's break buttons and the tests. */
export interface SignedDataOptions {
  signedAttributes?: { signingTime?: Date } | false;
  /** Carry the signer's certificate in SignedData.certificates. */
  includeCertificate?: boolean;
  /** Leave the digest out of SignedData.digestAlgorithms (section 3.2 says it SHOULD be there). */
  omitFromDigestAlgorithms?: boolean;
  /** Name another digest in SignerInfo.digestAlgorithm, and compute the message digest with it (section 3.4 says MUST NOT). */
  digestAlgorithm?: CmsDigest;
  /** Give the AlgorithmIdentifiers NULL parameters (sections 2 and 3.4 say they MUST be absent). */
  nullParameters?: boolean;
  /** Leave the message-digest attribute out (section 3.3 says it MUST be there). */
  omitMessageDigest?: boolean;
  sid?: "issuerAndSerialNumber" | "subjectKeyIdentifier";
  /** Leave the CMSAlgorithmProtection attribute out (RFC 10082 section 5 says it SHOULD be there). */
  omitAlgorithmProtection?: boolean;
  protectionSignatureAlgorithm?: string;
  /** Leave the content out (a detached signature). */
  detached?: boolean;
}

/** A ContentInfo holding a SignedData over `content` (id-data), signed by one composite signer whose certificate is `cert`. */
export function compositeSignedData(signer: CompositeSigner, cert: Certificate, content: Uint8Array,
  opts: SignedDataOptions = {}): Promise<Uint8Array> {
  return makeSignedData({
    content, detached: opts.detached, includeCertificates: opts.includeCertificate, omitFromDigestAlgorithms: opts.omitFromDigestAlgorithms,
    signers: [{ signer: compositeCmsSigner(signer, cert), options: {
      digest: opts.digestAlgorithm, signedAttributes: opts.signedAttributes, sid: opts.sid, nullParameters: opts.nullParameters,
      omitMessageDigest: opts.omitMessageDigest, omitAlgorithmProtection: opts.omitAlgorithmProtection,
      protectionSignatureAlgorithm: opts.protectionSignatureAlgorithm,
    } }],
  });
}

/** The example arc of ITU-T X.660 (joint-iso-itu-t example(999)): no real TSA policy applies to the labs' TSA. */
export const LAB_TSA_POLICY = "2.999.3161";

export interface TimeStampOptions {
  genTime?: Date;
  serial?: bigint;
  /** The messageImprint's hash, SHA-512 unless given. */
  imprintDigest?: CmsDigest;
  /** Time-stamp another value than the signature: the wrong imprint, for the tests and the page. */
  imprintOf?: Uint8Array;
  /** Carry the TSA's certificate in the token, as a request with certReq asks (RFC 3161 section 2.4.1). */
  includeCertificate?: boolean;
  /** Leave the signing-certificate attribute out, which RFC 3161 section 2.4.2 says MUST be there. */
  omitSigningCertificate?: boolean;
}

/**
 * An RFC 3161 time-stamp token over a SignerInfo's signature value (Appendix A), signed by `tsa`: a SignedData, version
 * 3, over a TSTInfo, with the signed attributes content-type, message-digest, a SigningCertificateV2 naming the TSA's
 * certificate (RFC 5816), and CMSAlgorithmProtection.
 */
export function timeStampToken(tsa: CmsSigner, signatureValue: Uint8Array, o: TimeStampOptions = {}): Promise<Uint8Array> {
  const d = o.imprintDigest ?? DIGEST_BY_NAME["SHA-512"];
  const genTime = o.genTime ?? new Date(Math.floor(Date.now() / 1000) * 1000);
  const tstInfo = encodeTstInfo({ policy: LAB_TSA_POLICY, imprintAlgorithm: d.oid, imprint: d.digest(o.imprintOf ?? signatureValue),
    serial: o.serial ?? BigInt(genTime.getTime()), genTime });
  return makeSignedData({
    content: tstInfo, contentType: ID_CT_TSTINFO, extraCertificates: o.includeCertificate ? [tsa.cert.raw] : [],
    signers: [{ signer: tsa, options: { signedAttributes: {},
      extraSignedAttributes: o.omitSigningCertificate ? [] : [attribute(CMS_ATTR_OID.signingCertificateV2, [signingCertificateV2(tsa.cert.raw)])] } }],
  });
}

// --- Checking a SignedData ---------------------------------------------------------------------

export type SignerStatus = "verified" | "fails" | "unsupported";

export interface TimeStampReport {
  status: SignerStatus;
  /** Why it could not be checked, when its status is "unsupported". */
  unsupported?: string;
  checks: CertCheck[];
  tsa?: Certificate;
  genTime?: Date;
  genTimeText?: string;
  /** The token's own SignedData, checked as any other. */
  token?: SignedDataVerdict;
}

export interface MultipleSignaturesReport {
  /** The attribute's values, the other SignerInfos of the same signer, and the values that match one of them. */
  values: number;
  others: number;
  matches: number;
  present: boolean;
}

/** One SignerInfo's result. */
export interface SignerReport {
  /** Its place in the SignedData's signerInfos, from 0. */
  index: number;
  /** How it names its signer. */
  sid: string;
  certificate?: Certificate;
  /** Given beside the SignedData, or carried in its certificates. */
  certificateSource?: "given" | "carried";
  signatureAlgorithm: string;
  digestAlgorithm: string;
  family: SignerFamily;
  status: SignerStatus;
  /** Why it could not be checked, when its status is "unsupported" (RFC 5752 section 5.1's third result). */
  unsupported?: string;
  checks: CertCheck[];
  /** SHOULD-level findings, which do not fail it. */
  notes: string[];
  signingTime?: Date;
  /** Whether a signing-certificate attribute (RFC 5035 section 3) names its certificate, if it carries one. */
  signingCertificate?: "names it" | "names another" | "not compared";
  /** For a composite: its algorithm and each half's result. */
  alg?: CompositeAlg;
  verdict?: CompositeVerdict;
  multipleSignatures?: MultipleSignaturesReport;
  timeStamps: TimeStampReport[];
}

export interface SignedDataVerdict {
  /** The checks of the SignedData itself, before any SignerInfo. */
  checks: CertCheck[];
  notes: string[];
  signers: SignerReport[];
  content?: Uint8Array;
  /** Where the content came from: the eContent, the content given beside a detached signature, or neither. */
  contentSource: "eContent" | "given" | "none";
  contentType?: string;
  /**
   * "verified" when the SignedData parses and every SignerInfo verifies; "fails" when anything fails; "unsupported" when
   * nothing fails but a SignerInfo cannot be checked here; "unsigned" when it has no SignerInfo at all.
   */
  status: SignerStatus | "unsigned";
  ok: boolean;
  /** Each signer's result in a line, for a log. */
  summary: string;
}

export interface VerifyInputs {
  /** The content of a detached signature (RFC 5652 section 5.2): the SignedData carries no eContent. */
  content?: Uint8Array;
  /** Certificates to find each signer's and each TSA's in, besides those the SignedData carries. */
  certificates?: readonly Certificate[];
  /** Checking a time-stamp token's own SignedData: its unsigned attributes are not looked into. */
  nested?: boolean;
}

const check = (name: string, ok: boolean, detail: string): CertCheck => ({ name, ok, detail });

interface Algorithm { node: DerNode; oid: string; absent: boolean; nullParams: boolean }

/** An AlgorithmIdentifier's OID, and whether its parameters are absent or NULL. */
function readAlgorithm(node: DerNode, what: string): Algorithm {
  const parts = expect(node, TAG.SEQUENCE, what).children;
  return { node, oid: readOid(parts[0]), absent: parts.length === 1, nullParams: parts.length === 2 && parts[1].tag === TAG.NULL && !parts[1].value.length };
}

interface Attr { type: string; values: DerNode[] }

const readAttributes = (node: DerNode): Attr[] => node.children.map((a) => {
  const [t, values] = expect(a, TAG.SEQUENCE, "Attribute").children;
  return { type: readOid(t), values: expect(values, TAG.SET, "attrValues").children };
});

interface ParsedSignerInfo {
  index: number;
  version: number;
  sid: DerNode;
  sidKind: "issuerAndSerialNumber" | "subjectKeyIdentifier" | "an unknown form";
  sidDetail: string;
  digest: Algorithm;
  signedAttrs?: DerNode;
  attrs: Attr[];
  sigAlg: Algorithm;
  signature: Uint8Array;
  unsignedAttrs: Attr[];
}

function readSignerInfo(node: DerNode, index: number): ParsedSignerInfo {
  const si = expect(node, TAG.SEQUENCE, "SignerInfo").children;
  let i = 0;
  const version = Number(readInteger(si[i++]));
  const sid = si[i++];
  const sidKind = sid?.tag === TAG.SEQUENCE ? "issuerAndSerialNumber" : sid?.tag === 0x80 ? "subjectKeyIdentifier" : "an unknown form";
  const sidDetail = sidKind === "issuerAndSerialNumber" ? `issuerAndSerialNumber, serial ${readInteger(expect(sid.children[1], TAG.INTEGER, "serialNumber")).toString(16)}`
    : sidKind === "subjectKeyIdentifier" ? `subjectKeyIdentifier ${Array.from(sid.value.subarray(0, 8), (b) => b.toString(16).padStart(2, "0")).join("")}` : sidKind;
  const digest = readAlgorithm(si[i++], "SignerInfo.digestAlgorithm");
  const signedAttrs = si[i]?.tag === 0xa0 ? si[i++] : undefined;
  const sigAlg = readAlgorithm(si[i++], "SignerInfo.signatureAlgorithm");
  const signature = expect(si[i++], TAG.OCTET_STRING, "signature").value;
  const unsigned = si[i]?.tag === 0xa1 ? si[i++] : undefined;
  return { index, version, sid, sidKind, sidDetail, digest, signedAttrs, attrs: signedAttrs ? readAttributes(signedAttrs) : [], sigAlg, signature,
    unsignedAttrs: unsigned ? readAttributes(unsigned) : [] };
}

interface Pool { given: readonly Certificate[]; carried: Certificate[] }

/** The certificate the SignerInfo's sid names, among those given and those carried (RFC 5652 section 5.3). */
function certificateOf(si: { sid: DerNode; sidKind: string }, pool: Pool): { cert: Certificate; source: "given" | "carried" } | undefined {
  const names = (c: Certificate) => si.sidKind === "issuerAndSerialNumber"
    ? equalBytes(si.sid.children[0].raw, c.issuer.raw) && readInteger(si.sid.children[1]) === c.serial
    : si.sidKind === "subjectKeyIdentifier" && !!subjectKeyIdOf(c) && equalBytes(si.sid.value, subjectKeyIdOf(c)!);
  const given = pool.given.find(names);
  if (given) return { cert: given, source: "given" };
  const carried = pool.carried.find(names);
  return carried ? { cert: carried, source: "carried" } : undefined;
}

const cn = (c: Certificate) => commonName(c.subject) ?? "a certificate without a commonName";

/** The rfc822Names of a certificate's subjectAltName ([1] IA5String, RFC 5280 section 4.2.1, subject alternative name). */
function rfc822Names(c: Certificate): string[] {
  const ext = c.extensions.find((e) => e.oid === OID.subjectAltName);
  if (!ext) return [];
  try {
    return decode(ext.value).children.filter((g) => g.tag === 0x81).map((g) => new TextDecoder().decode(g.value).toLowerCase());
  } catch {
    return [];
  }
}

/** Whether two certificates belong to one signer: the same subject, or an rfc822Name they share (RFC 5752 section 5.2). */
function sameSigner(a: Certificate, b: Certificate): boolean {
  if (equalBytes(a.subject.raw, b.subject.raw)) return true;
  const mine = rfc822Names(a);
  return rfc822Names(b).some((n) => mine.includes(n));
}

interface SignerCtx {
  si: ParsedSignerInfo;
  cert: Certificate;
  content: Uint8Array;
  contentWord: string;
  eContentType: string;
  digestAlgorithms: string[];
  checks: CertCheck[];
  notes: string[];
  signingTime?: Date;
  signingCertificate?: SignerReport["signingCertificate"];
  unsupported?: string;
}

const KNOWN_SIGNED = new Set<string>([CMS_ATTR_OID.contentType, CMS_ATTR_OID.messageDigest, CMS_ATTR_OID.signingTime,
  CMS_ATTR_OID.cmsAlgorithmProtection, CMS_ATTR_OID.multipleSignatures, CMS_ATTR_OID.signingCertificate, CMS_ATTR_OID.signingCertificateV2]);

/**
 * The checks of the signed attributes every RFC here shares (RFC 5652 sections 5.3 and 11): one content-type naming the
 * eContentType, one message-digest equal to the content's digest with `used`, and, when present, CMSAlgorithmProtection
 * and a signing-certificate attribute. Returns what the signature covers: DER(SignedAttrs) as an explicit SET OF.
 */
function signedAttributeChecks(x: SignerCtx, used: CmsDigest, rule: string, protection: string | null): Uint8Array {
  const { si } = x;
  const of = (type: string) => si.attrs.filter((a) => a.type === type);
  const [ct, ...ctMore] = of(CMS_ATTR_OID.contentType);
  const [md, ...mdMore] = of(CMS_ATTR_OID.messageDigest);
  const st = of(CMS_ATTR_OID.signingTime)[0];
  if (st?.values[0]) {
    try {
      x.signingTime = readTime(st.values[0]);
    } catch {
      x.notes.push("its signing-time attribute is not a time this page reads");
    }
  }
  const ctOk = !!ct && !ctMore.length && ct.values.length === 1 && readOid(ct.values[0]) === x.eContentType;
  x.checks.push(check("the content-type attribute names the content", ctOk,
    !ct ? `no content-type attribute (${rule}: MUST)` : ctMore.length ? `${ctMore.length + 1} content-type attributes; RFC 5652 section 11.1 allows one`
      : ctOk ? "equals eContentType (RFC 5652 section 5.3)" : "differs from eContentType"));
  const expected = used.digest(x.content);
  const mdOk = !!md && !mdMore.length && md.values.length === 1 && md.values[0].tag === TAG.OCTET_STRING && equalBytes(md.values[0].value, expected);
  x.checks.push(check("the message-digest attribute is the content's digest", mdOk,
    !md ? `no message-digest attribute (${rule}: MUST)` : mdMore.length ? `${mdMore.length + 1} message-digest attributes; RFC 5652 section 11.2 allows one`
      : mdOk ? `${used.name} of ${x.contentWord}, recomputed` : `not the ${used.name} of ${x.contentWord}`));
  const aps = of(CMS_ATTR_OID.cmsAlgorithmProtection);
  if (!aps.length) {
    if (protection) x.notes.push(`no CMSAlgorithmProtection attribute: ${protection} says it SHOULD be included, against algorithm substitution (RFC 6211)`);
  } else {
    // RFC 6211 section 2: one instance, one value; section 3.1: its digestAlgorithm and signatureAlgorithm the SignerInfo's,
    // or the signature fails. These algorithms have no parameters and no defaults, so the encodings are compared.
    let detail = "it must appear once, with one value (RFC 6211 section 2)";
    let ok = aps.length === 1 && aps[0].values.length === 1;
    if (ok) {
      const parts = expect(aps[0].values[0], TAG.SEQUENCE, "CMSAlgorithmProtection").children;
      const sigTagged = parts.find((p) => p.tag === 0xa1);
      const digestSame = equalBytes(parts[0].raw, si.digest.node.raw);
      const sigSame = !!sigTagged && equalBytes(sigTagged.value, si.sigAlg.node.value);
      const mac = parts.some((p) => p.tag === 0xa2);
      ok = digestSame && sigSame && !mac;
      detail = ok ? "names the SignerInfo's digest and signature algorithms (RFC 6211 section 3.1)"
        : !digestSame ? "names another digest algorithm than the SignerInfo's: the signature fails (RFC 6211 section 3.1)"
          : !sigSame ? "names another signature algorithm than the SignerInfo's: the signature fails (RFC 6211 section 3.1)"
            : "carries a macAlgorithm, which a SignedData's must not";
    }
    x.checks.push(check("the CMSAlgorithmProtection attribute names the SignerInfo's algorithms", ok, detail));
  }
  const sc = of(CMS_ATTR_OID.signingCertificateV2)[0] ?? of(CMS_ATTR_OID.signingCertificate)[0];
  if (sc) {
    const kind = sc.type === CMS_ATTR_OID.signingCertificateV2 ? "ESSCertIDv2" : "ESSCertID";
    let named: boolean | undefined;
    try {
      named = namesCertificate(firstCertIdentifier(sc.values[0], kind), x.cert.raw);
    } catch {
      named = false;
    }
    x.signingCertificate = named === undefined ? "not compared" : named ? "names it" : "names another";
    if (named === undefined) x.notes.push(`its ${kind} uses a hash this page does not compute, so it is not compared with the certificate`);
    else x.checks.push(check("the signing-certificate attribute names its certificate", named,
      named ? `the first ${kind} is the hash of the certificate that verifies it (RFC 5035 section 3)` : `the first ${kind} names another certificate (RFC 5035 section 3)`));
  }
  const unknown = si.attrs.map((a) => a.type).filter((t) => !KNOWN_SIGNED.has(t));
  if (unknown.length) x.notes.push(`signed attributes this page does not read: ${unknown.join(", ")}`);
  // The signature covers the attributes as an explicit SET OF, not the [0] IMPLICIT that carries them (RFC 5652 section 5.4).
  return concat(Uint8Array.of(TAG.SET), si.signedAttrs!.raw.subarray(1));
}

const listed = (x: SignerCtx) => x.digestAlgorithms.includes(x.si.digest.oid);

function compositeChecks(x: SignerCtx, alg: CompositeAlg): { verdict: CompositeVerdict } {
  const { si, cert } = x;
  x.checks.push(check("the signature algorithm is a Composite ML-DSA, parameters absent", si.sigAlg.absent,
    si.sigAlg.absent ? `${alg.name} (RFC 10082 section 2: parameters MUST be absent)` : `${alg.name} with parameters, which MUST be absent`));
  x.checks.push(check("the certificate's key is the same composite", cert.spkiOid === alg.oid,
    cert.spkiOid === alg.oid ? `the certificate's key is ${alg.name}` : `the certificate's key is ${cert.spkiOid}, the signature ${alg.name}`));
  const own = cmsDigestOf(alg);
  const digestOk = si.digest.oid === own.oid && si.digest.absent;
  x.checks.push(check("SignerInfo.digestAlgorithm is the composite's pre-hash, parameters absent", digestOk,
    si.digest.oid !== own.oid
      ? `${digestName(si.digest.oid)}; RFC 10082 Table 1 has ${own.name} for ${alg.name} (section 3.4: MUST)`
      : si.digest.absent ? `${own.name} (RFC 10082 Table 1)` : `${own.name} with parameters, which MUST be omitted (section 3.4)`));
  if (!x.digestAlgorithms.includes(own.oid)) {
    x.notes.push(`SignedData.digestAlgorithms does not list ${own.name}; RFC 10082 section 3.2 says it SHOULD, for one-pass verifiers`);
  }
  const used = DIGEST_BY_OID[si.digest.oid] ?? own;
  let toVerify = x.content;
  if (si.signedAttrs) toVerify = signedAttributeChecks(x, used, "RFC 10082 section 3.3", "RFC 10082 section 5");
  else x.notes.push("no signed attributes: the signature is over the content itself (RFC 10082 section 3.3 prefers signed attributes)");
  const verdict = verifyComposite(alg, cert.publicKey, toVerify, si.signature);
  x.checks.push(check("the composite signature verifies, both halves", verdict.ok,
    !verdict.splits ? "the key or the signature does not split into its ML-DSA and traditional parts"
      : `ML-DSA half ${verdict.mldsa ? "verifies" : "fails"}, ${alg.trad.kind} half ${verdict.traditional ? "verifies" : "fails"}` +
        " (RFC 10073 section 3.3, context the empty string)"));
  return { verdict };
}

/** RFC 9882 Table 1: the digests suitable for each ML-DSA set. */
const RFC9882_TABLE_1: Record<string, readonly string[]> = {
  "ML-DSA-44": ["SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"],
  "ML-DSA-65": ["SHA-384", "SHA-512", "SHA3-384", "SHA3-512", "SHAKE256"],
  "ML-DSA-87": ["SHA-512", "SHA3-512", "SHAKE256"],
};
const SHA2 = new Set(["SHA-256", "SHA-384", "SHA-512"]);

/**
 * A digest AlgorithmIdentifier's parameters: absent passes; NULL on a SHA-2 passes with a note (RFC 5754 section 2: a
 * verifier MUST accept it, a signer MUST NOT write it); anything else fails.
 */
function digestParameters(x: SignerCtx, d: CmsDigest, rule: string): boolean {
  if (x.si.digest.absent) return true;
  if (x.si.digest.nullParams && SHA2.has(d.name)) {
    x.notes.push(`its digestAlgorithm ${d.name} has NULL parameters, which ${rule} says to omit; RFC 5754 section 2 has a verifier accept them`);
    return true;
  }
  return false;
}

function mlDsaChecks(x: SignerCtx, set: MlDsaSet): void {
  const { si, cert } = x;
  x.checks.push(check("the signature algorithm is ML-DSA, parameters absent", si.sigAlg.absent,
    si.sigAlg.absent ? `${set.name} (RFC 9882 section 3.3: parameters MUST be absent)` : `${set.name} with parameters, which RFC 9882 section 3.3 says MUST be absent`));
  x.checks.push(check("the certificate's key is the same ML-DSA set", cert.spkiOid === set.oid,
    cert.spkiOid === set.oid ? `the certificate's key is ${set.name}` : `the certificate's key is ${signatureAlgorithmName(cert.spkiOid).name}, the signature ${set.name}`));
  let toVerify = x.content;
  if (si.signedAttrs) {
    const d = DIGEST_BY_OID[si.digest.oid];
    if (!d) {
      x.unsupported = `its digestAlgorithm ${si.digest.oid} is not one this page computes`;
      return;
    }
    const paramsOk = digestParameters(x, d, "RFC 9882 section 3.3");
    x.checks.push(check("SignerInfo.digestAlgorithm is a digest, parameters omitted", paramsOk,
      paramsOk ? `${d.name} (RFC 9882 section 3.3)` : `${d.name} with parameters, which RFC 9882 section 3.3 and RFC 8702 section 3.1 say MUST be omitted`));
    if (!RFC9882_TABLE_1[set.name].includes(d.name)) {
      x.notes.push(`${d.name} is not among RFC 9882 Table 1's digests for ${set.name}; section 3.3 lets a verifier refuse it (MAY)`);
    }
    if (!listed(x)) x.notes.push(`SignedData.digestAlgorithms does not list ${d.name}; RFC 5652 section 5.1 lists every signer's digest there for one-pass verifiers`);
    toVerify = signedAttributeChecks(x, d, "RFC 9882 section 3.2", "RFC 9882 section 4");
  } else {
    x.notes.push("no signed attributes: the signature is over the content itself, and RFC 9882 section 3.3 has a verifier ignore digestAlgorithm (section 3.2 prefers signed attributes)");
  }
  const ok = verifyMlDsa(set, cert.publicKey, toVerify, si.signature);
  x.checks.push(check("the ML-DSA signature verifies", ok,
    ok ? `${set.name}.Verify over ${si.signedAttrs ? "DER(SignedAttrs)" : "the content"}, the empty context (RFC 9882 section 3.2)`
      : `${set.name}.Verify fails with the certificate's key over ${si.signedAttrs ? "DER(SignedAttrs)" : "the content"}`));
}

function slhDsaChecks(x: SignerCtx, set: SlhDsaSet): void {
  const { si, cert } = x;
  x.checks.push(check("the signature algorithm is SLH-DSA, parameters absent", si.sigAlg.absent,
    si.sigAlg.absent ? `${set.name} (RFC 9814 section 4: parameters MUST be absent)` : `${set.name} with parameters, which RFC 9814 section 4 says MUST be absent`));
  x.checks.push(check("the certificate's key is the same SLH-DSA set", cert.spkiOid === set.oid,
    cert.spkiOid === set.oid ? `the certificate's key is ${set.name}, as RFC 9814 section 4 has a verifier check`
      : `the certificate's key is ${signatureAlgorithmName(cert.spkiOid).name}, the signature ${set.name}: RFC 9814 section 4 says verification MUST check they agree`));
  let toVerify = x.content;
  if (si.signedAttrs) {
    const d = DIGEST_BY_OID[si.digest.oid];
    if (!d) {
      x.unsupported = `its digestAlgorithm ${si.digest.oid} is not one this page computes`;
      return;
    }
    const long = d.bytes >= 2 * set.n;
    x.checks.push(check("SignerInfo.digestAlgorithm is at least twice the tree's hash", long,
      `${d.name}, ${d.bytes * 8} bits; ${set.name} hashes ${set.n * 8} bits in its tree, so RFC 9814 section 4 asks for at least ${set.n * 16}`));
    if (!si.digest.absent) x.notes.push(`its digestAlgorithm ${d.name} has parameters, which RFC 9814 section 4 says SHOULD NOT be there`);
    x.checks.push(check("SignedData.digestAlgorithms lists its digest", listed(x),
      listed(x) ? `${d.name} is listed (RFC 9814 section 4: MUST, with signed attributes)` : `${d.name} is not listed, which RFC 9814 section 4 says MUST be`));
    toVerify = signedAttributeChecks(x, d, "RFC 9814 section 4", "RFC 9814 section 5");
  } else {
    if (si.digest.oid !== set.digestOid && si.digest.oid !== TRAD_OID.sha256) {
      x.notes.push(`without signed attributes RFC 9814 section 4 has the digestAlgorithm name ${digestName(set.digestOid)} (SHOULD) or SHA-256 (MAY), not ${digestName(si.digest.oid)}`);
    }
    x.notes.push("no signed attributes: the signature is over the content itself (RFC 9814 section 6 says signers SHOULD include them)");
  }
  const ok = verifySlhDsa(set, cert.publicKey, toVerify, si.signature);
  x.checks.push(check("the SLH-DSA signature verifies", ok,
    ok ? `${set.name} slh_verify over ${si.signedAttrs ? "DER(SignedAttrs)" : "the content"}, the empty context (RFC 9814 section 4)`
      : `${set.name} slh_verify fails with the certificate's key over ${si.signedAttrs ? "DER(SignedAttrs)" : "the content"}`));
}

function verifyEcdsa(curve: EcCurve, publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ECDSA_CURVES[curve].verify(signature, digest, publicKey, { prehash: false, lowS: false, format: "der" });
  } catch {
    return false;
  }
}

function ecdsaChecks(x: SignerCtx, hash: CmsDigest): void {
  const { si, cert } = x;
  const name = ECDSA_NAME[si.sigAlg.oid];
  x.checks.push(check("the signature algorithm is ECDSA with SHA-2, parameters absent", si.sigAlg.absent,
    si.sigAlg.absent ? `${name} (RFC 5758 section 3.2: the parameters MUST be omitted)` : `${name} with parameters, which RFC 5758 section 3.2 says MUST be omitted`));
  const key = ecdsaKey(cert.spkiAlgorithm);
  const curve = key?.kind === "ecdsa" ? key.curve : undefined;
  x.checks.push(check("the certificate's key is an ECDSA key on a curve this page knows", !!curve,
    curve ? `id-ecPublicKey on ${curve}` : `the certificate's key is ${signatureAlgorithmName(cert.spkiOid).name}: ECDSA here takes P-256, P-384, P-521, brainpoolP256r1 and brainpoolP384r1 (RFC 5480)`));
  const sameHash = si.digest.oid === hash.oid;
  const paramsOk = sameHash && digestParameters(x, hash, "RFC 5754 section 2");
  x.checks.push(check("SignerInfo.digestAlgorithm is the hash the signature algorithm names", sameHash && paramsOk,
    !sameHash ? `${digestName(si.digest.oid)} with ${name}: RFC 5753 section 2.1.1 says the hash in the signature algorithm's name MUST be the digestAlgorithm`
      : paramsOk ? `${hash.name}, as ${name} names it (RFC 5753 section 2.1.1)` : `${hash.name} with parameters other than NULL`));
  if (!listed(x)) x.notes.push(`SignedData.digestAlgorithms does not list ${digestName(si.digest.oid)}; RFC 5652 section 5.1 lists every signer's digest there for one-pass verifiers`);
  let toVerify = x.content;
  if (si.signedAttrs) toVerify = signedAttributeChecks(x, DIGEST_BY_OID[si.digest.oid] ?? hash, "RFC 5652 section 5.3", null);
  const ok = !!curve && verifyEcdsa(curve, cert.publicKey, hash.digest(toVerify), si.signature);
  x.checks.push(check("the ECDSA signature verifies", ok,
    ok ? `ECDSA ${curve} over ${hash.name}(${si.signedAttrs ? "DER(SignedAttrs)" : "the content"}) (RFC 5753 section 2.1.3)`
      : `ECDSA${curve ? ` ${curve}` : ""} fails with the certificate's key over ${hash.name}(${si.signedAttrs ? "DER(SignedAttrs)" : "the content"})`));
}

const statusOf = (checks: CertCheck[], unsupported: string | undefined): SignerStatus =>
  checks.some((c) => !c.ok) ? "fails" : unsupported ? "unsupported" : "verified";

const SUPPORTED = "the 18 composites of RFC 10082, ML-DSA (RFC 9882), SLH-DSA (RFC 9814) and ECDSA with SHA-256, SHA-384 or SHA-512 (RFC 5753)";

/** One SignerInfo, on its own (RFC 5752 section 5.1); the attributes that tie it to others come after. */
function checkSignerInfo(si: ParsedSignerInfo, ctx: { pool: Pool; content?: Uint8Array; contentSource: SignedDataVerdict["contentSource"];
  eContentType: string; digestAlgorithms: string[]; sdVersion: number; wantSd: number }): SignerReport {
  const checks: CertCheck[] = [];
  const notes: string[] = [];
  const { name, family } = signatureAlgorithmName(si.sigAlg.oid);
  const at = certificateOf(si, ctx.pool);
  const report: SignerReport = {
    index: si.index, sid: si.sidDetail,
    certificate: at?.cert, certificateSource: at?.source, signatureAlgorithm: name, digestAlgorithm: digestName(si.digest.oid), family,
    status: "unsupported", checks, notes, timeStamps: [],
  };
  // RFC 5652 section 5.3: SignerInfo version 1 with issuerAndSerialNumber, 3 with subjectKeyIdentifier; section 5.1:
  // SignedData version 3 if any SignerInfo is version 3 or the content is not id-data, else 1.
  const wantSi = si.sidKind === "subjectKeyIdentifier" ? 3 : 1;
  checks.push(check("the versions are the ones RFC 5652 sets", si.sidKind !== "an unknown form" && ctx.sdVersion === ctx.wantSd && si.version === wantSi,
    `SignedData version ${ctx.sdVersion}, SignerInfo version ${si.version}, sid ${si.sidKind}` +
    ` (RFC 5652 sections 5.1 and 5.3: ${ctx.wantSd} and ${wantSi} for this sid and content type)`));
  const done = (unsupported?: string) => {
    report.unsupported = unsupported;
    report.status = statusOf(checks, unsupported);
    return report;
  };
  if (family === "other") return done(`${name} is not a signature algorithm this page checks in the CMS; it checks ${SUPPORTED}`);
  if (!at) return done(`no certificate given or carried matches its ${si.sidKind}, so its key is not at hand`);
  checks.push(check("its certificate is at hand", true,
    `its ${si.sidKind} names ${cn(at.cert)}, ${at.source === "given" ? "given beside the SignedData" : "carried in the SignedData"}`));
  if (!ctx.content) return done("the SignedData carries no eContent and no content was given beside it (a detached signature, RFC 5652 section 5.2)");
  const x: SignerCtx = { si, cert: at.cert, content: ctx.content, contentWord: ctx.contentSource === "given" ? "the content given beside it" : "the eContent's octets",
    eContentType: ctx.eContentType, digestAlgorithms: ctx.digestAlgorithms, checks, notes };
  if (family === "composite") {
    const alg = COMPOSITE_BY_OID[si.sigAlg.oid];
    report.alg = alg;
    report.verdict = compositeChecks(x, alg).verdict;
  } else if (family === "ml-dsa") mlDsaChecks(x, ML_DSA[si.sigAlg.oid]);
  else if (family === "slh-dsa") slhDsaChecks(x, SLH_DSA[si.sigAlg.oid]);
  else ecdsaChecks(x, ECDSA_DIGEST[si.sigAlg.oid]);
  report.signingTime = x.signingTime;
  report.signingCertificate = x.signingCertificate;
  return done(x.unsupported);
}

/**
 * RFC 5752 section 4.6: for a SignerInfo to be considered present, its multiple-signatures attribute must have one value
 * for each other SignerInfo of its signer, each matching one of them (its bodyHashAlg and signAlg the other's
 * algorithms, its algID this SignerInfo's digest, its hash that digest of the other's signed attributes with the hashes
 * emptied, section 4.4.1).
 */
function multipleSignaturesCheck(parsed: ParsedSignerInfo[], reports: SignerReport[]): void {
  parsed.forEach((si, i) => {
    const attr = si.attrs.find((a) => a.type === CMS_ATTR_OID.multipleSignatures);
    const r = reports[i];
    if (!attr) return;
    if (!r.certificate) {
      r.notes.push("its multiple-signatures attribute is not checked: its certificate is not at hand to tell who its signer is");
      return;
    }
    const others = parsed.filter((o, j) => j !== i && reports[j].certificate && sameSigner(r.certificate!, reports[j].certificate!));
    let values;
    try {
      values = attr.values.map(readMultipleSignatures);
    } catch (e) {
      r.checks.push(check("the multiple-signatures attribute accounts for the signer's other SignerInfos", false,
        `a value does not parse: ${(e as Error).message} (RFC 5752 section 3)`));
      return;
    }
    const matched = new Set<number>();
    let wrongAlgId = 0;
    let unknownHash: string | undefined;
    for (const v of values) {
      const algId = readOid(v.algId.children[0]);
      if (algId !== si.digest.oid) {
        wrongAlgId++;
        continue;
      }
      const h = DIGEST_BY_OID[algId];
      if (!h) {
        unknownHash = algId;
        continue;
      }
      const hit = others.find((o) => !matched.has(o.index) && o.signedAttrs
        && readOid(v.bodyHashAlg.children[0]) === o.digest.oid && readOid(v.signAlg.children[0]) === o.sigAlg.oid
        && equalBytes(h.digest(signedAttrsWithEmptiedHashes(o.signedAttrs.children)), v.hash));
      if (hit) matched.add(hit.index);
    }
    const present = values.length === others.length && matched.size === values.length;
    r.multipleSignatures = { values: values.length, others: others.length, matches: matched.size, present };
    if (unknownHash && !present) {
      r.unsupported ??= `its multiple-signatures attribute hashes with ${unknownHash}, which this page does not compute`;
      return;
    }
    const counts = `${values.length} value${values.length === 1 ? "" : "s"} for ${others.length} other SignerInfo${others.length === 1 ? "" : "s"} of its signer, ${matched.size} matching`;
    r.checks.push(check("the multiple-signatures attribute accounts for the signer's other SignerInfos", present,
      present ? `${counts} (RFC 5752 section 4.6)`
        : values.length > others.length ? `${counts}: it names a SignerInfo that is not here, so by RFC 5752 section 4.6 this one is not to be considered present`
          : values.length < others.length ? `${counts}: a SignerInfo of its signer is not named, so by RFC 5752 section 4.6 this one is not to be considered present`
            : `${counts}${wrongAlgId ? `, ${wrongAlgId} with an algID other than its own digest` : ""}: a SignerInfo it names was altered or replaced, so by RFC 5752 section 4.6 this one is not to be considered present`));
  });
}

/** An RFC 3161 time-stamp token over this SignerInfo's signature (Appendix A), in its unsigned attribute id-aa-timeStampToken. */
function checkTimeStamp(value: DerNode, signature: Uint8Array, pool: Pool): TimeStampReport {
  const checks: CertCheck[] = [];
  const out: TimeStampReport = { status: "unsupported", checks };
  const done = (unsupported?: string) => {
    out.unsupported = unsupported;
    out.status = statusOf(checks, unsupported);
    return out;
  };
  const token = verifySignedData(new Uint8Array(value.raw), { certificates: [...pool.given, ...pool.carried], nested: true });
  out.token = token;
  const one = token.signers.length === 1 && token.contentType === ID_CT_TSTINFO && token.contentSource === "eContent";
  checks.push(check("a time-stamp token: one SignerInfo over a TSTInfo", one && token.checks.every((c) => c.ok),
    !token.checks.every((c) => c.ok) ? token.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`).join("; ")
      : `${token.signers.length} SignerInfo, eContentType ${token.contentType === ID_CT_TSTINFO ? "id-ct-TSTInfo" : token.contentType}` +
        `${token.contentSource === "eContent" ? "" : ", no eContent"} (RFC 3161 section 2.4.2: one, the TSA's, over a TSTInfo)`));
  if (!one) return done();
  const tsa = token.signers[0];
  out.tsa = tsa.certificate;
  try {
    const t = readTstInfo(token.content!);
    out.genTime = t.genTime;
    out.genTimeText = t.genTimeText;
    checks.push(check("the TSTInfo is version 1", t.version === 1, `version ${t.version}, policy ${t.policy}, genTime ${t.genTimeText} (RFC 3161 section 2.4.2)`));
    const h = DIGEST_BY_OID[t.imprintAlgorithm];
    if (!h) return done(`its messageImprint is a ${t.imprintAlgorithm} hash, which this page does not compute`);
    const imprintOk = equalBytes(h.digest(signature), t.imprint);
    checks.push(check("the messageImprint is the hash of this SignerInfo's signature value", imprintOk,
      imprintOk ? `${h.name} of the signature value (RFC 3161 Appendix A)` : `not the ${h.name} of this SignerInfo's signature value (RFC 3161 Appendix A)`));
  } catch (e) {
    checks.push(check("the TSTInfo is version 1", false, `the TSTInfo does not parse: ${(e as Error).message}`));
    return done();
  }
  if (tsa.certificate) {
    const usage = timeStampingUsage(tsa.certificate);
    checks.push(check("the TSA's certificate is for time-stamping alone", usage.ok, usage.detail));
    if (!tsa.signingCertificate) checks.push(check("the token names the TSA's certificate", false,
      "no SigningCertificate or SigningCertificateV2 attribute (RFC 3161 section 2.4.2, RFC 5816: MUST)"));
  }
  checks.push(check("the TSA's signature verifies", tsa.status !== "fails",
    tsa.status === "fails" ? tsa.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`).join("; ")
      : tsa.status === "verified" ? `${tsa.signatureAlgorithm} by ${tsa.certificate ? cn(tsa.certificate) : "its TSA"}` : `not checked: ${tsa.unsupported}`));
  return done(tsa.status === "unsupported" ? `the TSA's signature cannot be checked here: ${tsa.unsupported}` : undefined);
}

/** Checks a ContentInfo holding a SignedData. Whatever does not parse, wherever it is, is a check that fails: the file is a reader's. */
export function verifySignedData(der: Uint8Array, inputs: VerifyInputs = {}): SignedDataVerdict {
  try {
    return checkSignedData(der, inputs);
  } catch (e) {
    const c = check("the SignedData's fields parse", false, (e as Error).message);
    return { checks: [c], notes: [], signers: [], contentSource: "none", status: "fails", ok: false, summary: `${c.name}: ${c.detail}` };
  }
}

/** The checks: each SignerInfo on its own and then what ties it to the others. */
function checkSignedData(der: Uint8Array, inputs: VerifyInputs): SignedDataVerdict {
  const checks: CertCheck[] = [];
  const notes: string[] = [];
  const verdict: SignedDataVerdict = { checks, notes, signers: [], contentSource: "none", status: "fails", ok: false, summary: "" };
  const finish = (): SignedDataVerdict => {
    const s = verdict.signers;
    verdict.status = checks.some((c) => !c.ok) ? "fails" : !s.length ? "unsigned" : s.some((r) => r.status === "fails") ? "fails"
      : s.some((r) => r.status === "unsupported") ? "unsupported" : "verified";
    verdict.ok = verdict.status === "verified";
    const head = checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`);
    verdict.summary = [...head, !s.length && !head.length ? "no SignerInfo: nothing is signed" : "",
      ...s.map((r) => `SignerInfo ${r.index + 1} (${r.signatureAlgorithm}${r.certificate ? `, ${cn(r.certificate)}` : ""}): ${r.status}` +
        `${r.status === "unsupported" ? `, ${r.unsupported}` : r.status === "fails" ? `, ${r.checks.filter((c) => !c.ok).map((c) => c.name).join("; ")}` : ""}`)]
      .filter(Boolean).join("\n");
    return verdict;
  };
  let sd: DerNode[];
  try {
    const ci = expect(decode(der), TAG.SEQUENCE, "ContentInfo").children;
    const type = readOid(ci[0]);
    checks.push(check("a ContentInfo holding a SignedData", type === CMS_OID.signedData,
      type === CMS_OID.signedData ? "contentType id-signedData (RFC 5652 section 5.1)" : `contentType ${type}, not id-signedData`));
    if (type !== CMS_OID.signedData) return finish();
    sd = expect(expect(ci[1], 0xa0, "content").children[0], TAG.SEQUENCE, "SignedData").children;
  } catch (e) {
    checks.push(check("a ContentInfo holding a SignedData", false, `does not parse: ${(e as Error).message}`));
    return finish();
  }
  let infos: DerNode[];
  let pool: Pool;
  let sdVersion: number;
  let eContentType: string;
  let eContent: Uint8Array | undefined;
  let digestAlgorithms: string[];
  try {
    let k = 0;
    sdVersion = Number(readInteger(sd[k++]));
    digestAlgorithms = expect(sd[k++], TAG.SET, "digestAlgorithms").children.map((a) => readAlgorithm(a, "digestAlgorithms").oid);
    const encap = expect(sd[k++], TAG.SEQUENCE, "encapContentInfo").children;
    eContentType = readOid(encap[0]);
    eContent = encap[1] ? expect(expect(encap[1], 0xa0, "eContent").children[0], TAG.OCTET_STRING, "eContent").value : undefined;
    const carried: Certificate[] = [];
    if (sd[k]?.tag === 0xa0) {
      for (const c of sd[k++].children) {
        try {
          carried.push(readCertificate(c.raw));
        } catch {
          notes.push("SignedData.certificates holds an entry that is not an X.509 certificate this page reads");
        }
      }
    }
    if (sd[k]?.tag === 0xa1) {
      k++;
      notes.push("SignedData.crls is present; this page does not read revocation information here");
    }
    infos = expect(sd[k], TAG.SET, "signerInfos").children;
    pool = { given: inputs.certificates ?? [], carried };
  } catch (e) {
    checks.push(check("the SignedData's fields parse", false, `${(e as Error).message} (RFC 5652 section 5.1)`));
    return finish();
  }
  verdict.contentType = eContentType;
  if (eContent && inputs.content) {
    const same = equalBytes(eContent, inputs.content);
    checks.push(check("the content given is the one it carries", same,
      same ? "the content given beside it equals the eContent" : "the SignedData carries an eContent other than the content given beside it"));
  }
  const content = eContent ?? inputs.content;
  verdict.content = content;
  verdict.contentSource = eContent ? "eContent" : inputs.content ? "given" : "none";
  if (!infos.length && !eContent) notes.push("no eContent, and no SignerInfo to sign one: a SignedData that carries certificates only");
  // Each SignerInfo is read on its own: one that does not parse fails alone, and the others are still checked.
  const read = infos.map((n, i) => {
    try {
      return readSignerInfo(n, i);
    } catch (e) {
      return { index: i, error: (e as Error).message };
    }
  });
  const parsed = read.filter((r): r is ParsedSignerInfo => !("error" in r));
  const wantSd = parsed.some((s) => s.sidKind === "subjectKeyIdentifier") || eContentType !== CMS_OID.data ? 3 : 1;
  const ctx = { pool, content, contentSource: verdict.contentSource, eContentType, digestAlgorithms, sdVersion, wantSd };
  const unread = (index: number, why: string): SignerReport => ({
    index, sid: "unread", signatureAlgorithm: "unread", digestAlgorithm: "unread", family: "other", status: "fails",
    checks: [check("the SignerInfo parses", false, `${why} (RFC 5652 section 5.3)`)], notes: [], timeStamps: [],
  });
  verdict.signers = read.map((r) => {
    if ("error" in r) return unread(r.index, r.error);
    // Its attributes and certificate are read as they are checked: one that does not parse fails this SignerInfo alone.
    try {
      return checkSignerInfo(r, ctx);
    } catch (e) {
      return unread(r.index, (e as Error).message);
    }
  });
  multipleSignaturesCheck(parsed, parsed.map((p) => verdict.signers[p.index]));
  if (!inputs.nested) {
    parsed.forEach((si) => {
      const r = verdict.signers[si.index];
      for (const a of si.unsignedAttrs) {
        if (a.type !== CMS_ATTR_OID.timeStampToken) {
          r.notes.push(`an unsigned attribute this page does not read: ${a.type}`);
          continue;
        }
        for (const v of a.values) {
          const ts = checkTimeStamp(v, si.signature, pool);
          r.timeStamps.push(ts);
          const n = r.timeStamps.length;
          r.checks.push(check(`time-stamp token ${n} verifies`, ts.status !== "fails",
            ts.status === "fails" ? ts.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`).join("; ")
              : `${ts.tsa ? `by ${cn(ts.tsa)}` : "its TSA"}${ts.genTimeText ? ` at ${ts.genTimeText}` : ""}${ts.status === "unsupported" ? `, not checked: ${ts.unsupported}` : ""} (RFC 3161)`));
          if (ts.status === "unsupported") r.unsupported ??= `its time-stamp token ${n} cannot be checked here: ${ts.unsupported}`;
        }
      }
    });
  }
  for (const r of verdict.signers) r.status = statusOf(r.checks, r.unsupported);
  return finish();
}

// --- Breaking a made SignedData one byte at a time (the page's buttons and the tests) ---------

interface Located { signedData: DerNode; content?: DerNode; signerInfos: DerNode; signatures: DerNode[] }

function locate(der: Uint8Array): Located {
  const sd = decode(der).children[1].children[0];
  const infos = sd.children[sd.children.length - 1];
  const signatures = infos.children.map((si) => si.children.find((c, i) => i > 2 && c.tag === TAG.OCTET_STRING)!);
  return { signedData: sd, content: sd.children[2].children[1]?.children[0], signerInfos: infos, signatures };
}

const flipAt = (der: Uint8Array, at: number) => { const c = der.slice(); c[at] ^= 0x01; return c; };

/** The SignedData with one bit of its content's first byte changed. */
export function withContentChanged(der: Uint8Array): Uint8Array {
  const { content } = locate(der);
  if (!content) throw new Error("a detached signature carries no content to change");
  return flipAt(der, content.value.byteOffset - der.byteOffset);
}

/**
 * The SignedData with one bit changed inside one half of a composite signature (of the SignerInfo at `signer`): the
 * ML-DSA half comes first (RFC 10073 section 4), the traditional half after it.
 */
export function withSignatureHalfChanged(der: Uint8Array, alg: CompositeAlg, half: "mldsa" | "traditional", signer = 0): Uint8Array {
  const sig = locate(der).signatures[signer].value;
  const at = half === "mldsa" ? 10 : alg.mldsa.sigBytes + Math.floor((sig.length - alg.mldsa.sigBytes) / 2);
  return flipAt(der, sig.byteOffset - der.byteOffset + at);
}

/** The SignedData with one bit of a SignerInfo's signature value changed. */
export function withSignatureChanged(der: Uint8Array, signer = 0): Uint8Array {
  const sig = locate(der).signatures[signer].value;
  return flipAt(der, sig.byteOffset - der.byteOffset + Math.floor(sig.length / 2));
}

/** The SignedData with one SignerInfo taken out after signing, its certificate left in: the downgrade of RFC 5752. */
export function withSignerRemoved(der: Uint8Array, signer: number): Uint8Array {
  const { signedData, signerInfos } = locate(der);
  const kept = signerInfos.children.filter((_, i) => i !== signer).map((n) => n.raw);
  const fields = signedData.children.slice(0, -1).map((n) => n.raw);
  return seq(oid(CMS_OID.signedData), context(0, seq(...fields, setOf(kept))));
}
