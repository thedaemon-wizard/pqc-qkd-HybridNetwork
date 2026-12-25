/**
 * PKCS#10 certification requests (RFC 2986), signed with ML-DSA or with composite
 * ML-DSA: how a subject asks a CA for a certificate and shows it holds the key, by
 * signing the request with the key it asks a certificate for.
 *
 *   CertificationRequestInfo ::= SEQUENCE {
 *     version INTEGER { v1(0) }, subject Name, subjectPKInfo SubjectPublicKeyInfo,
 *     attributes [0] Attributes }
 *   CertificationRequest ::= SEQUENCE {
 *     certificationRequestInfo, signatureAlgorithm AlgorithmIdentifier, signature BIT STRING }
 *
 * The signature is made over the DER of the CertificationRequestInfo the way the lab
 * signs a TBSCertificate: ML-DSA with an empty context and its AlgorithmIdentifier
 * without parameters (RFC 9881 sections 2 and 3), or Composite-ML-DSA.Sign over M'
 * (RFC 10073 section 3.2). The request carries no attributes: the issuer decides the
 * extensions.
 */
import { type MlDsaParty, type Party } from "./build";
import { bitString, context, decode, expect, integer, oid, readBitStringBytes, readInteger, readOid, seq, set, TAG, type DerNode } from "./der";
import { checkSignature, checkSubjectKey, readExtensionList, type CertCheck, type Extension } from "./x509";

export interface Request {
  /** The whole request, and its CertificationRequestInfo, as received. */
  raw: Uint8Array;
  tbs: Uint8Array;
  version: number;
  subject: DerNode;
  spkiAlgorithm: DerNode;
  spkiOid: string;
  publicKey: Uint8Array;
  attributes: DerNode;
  outerAlgorithm: DerNode;
  signature: Uint8Array;
}

/**
 * The CertificationRequestInfo of `subject`: version 1, its name, its key (parameters absent), and as attributes either
 * none or one extensionRequest (RFC 2985 section 5.4.2) holding `extensions`.
 */
export function requestInfo(subject: Party, extensions: readonly Uint8Array[] = []): Uint8Array {
  return seq(
    integer(0),
    subject.name,
    seq(subject.spkiAlgorithm ?? seq(oid(subject.alg.oid)), bitString(subject.publicKey)),
    context(0, extensions.length ? seq(oid(EXTENSION_REQUEST), set(seq(...extensions))) : new Uint8Array()),
  );
}

function signedRequest(info: Uint8Array, subject: Party, signature: Uint8Array): Uint8Array {
  return seq(info, seq(oid(subject.alg.oid)), bitString(signature));
}

/** The request of `subject`, signed with its own key (RSA halves of a composite wait on WebCrypto), asking for `extensions`. */
export async function makeRequest(subject: Party, extensions: readonly Uint8Array[] = []): Promise<Uint8Array> {
  const info = requestInfo(subject, extensions);
  return signedRequest(info, subject, await subject.sign(info));
}

/** The same at once, for ML-DSA alone. */
export function makeRequestNow(subject: MlDsaParty, extensions: readonly Uint8Array[] = []): Uint8Array {
  const info = requestInfo(subject, extensions);
  return signedRequest(info, subject, subject.signNow(info));
}

/** A request taken apart without judging it. */
export function readRequest(der: Uint8Array): Request {
  const top = expect(decode(der), TAG.SEQUENCE, "CertificationRequest");
  if (top.children.length !== 3) throw new Error(`a CertificationRequest has 3 parts, this one ${top.children.length}`);
  const [infoNode, outerAlgorithm, sig] = top.children;
  const info = expect(infoNode, TAG.SEQUENCE, "CertificationRequestInfo").children;
  if (info.length !== 4) throw new Error(`a CertificationRequestInfo has 4 parts, this one ${info.length}`);
  const [version, subject, spki, attributes] = info;
  const spkiParts = expect(spki, TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
  if (attributes.tag !== 0xa0) throw new Error("the attributes are not the [0] element RFC 2986 section 4.1 defines");
  return {
    raw: der, tbs: infoNode.raw, version: Number(readInteger(version)),
    subject: expect(subject, TAG.SEQUENCE, "Name"),
    spkiAlgorithm: spkiParts[0], spkiOid: readOid(spkiParts[0].children[0]), publicKey: readBitStringBytes(spkiParts[1]),
    attributes, outerAlgorithm: expect(outerAlgorithm, TAG.SEQUENCE, "AlgorithmIdentifier"), signature: readBitStringBytes(sig),
  };
}

/**
 * The checks an issuer makes of a request before it signs anything: its version, that
 * it is signed with the algorithm of the key it carries, that the signature verifies
 * with that key (proof of possession), that its attributes are well formed, and that
 * the key is well formed, with any key usage an extensionRequest asks for allowed for it.
 */
/** PKCS #9 extensionRequest (RFC 2985 section 5.4.2): the extensions a subject asks its issuer for. */
export const EXTENSION_REQUEST = "1.2.840.113549.1.9.14";

/** The check of a request's attributes. */
export const ATTRIBUTES_CHECK = "its attributes are well formed";

/**
 * A request's attributes as an issuer reads them: each an Attribute with a type and at least one value (RFC 2986
 * section 4.1, values SIZE(1..MAX)); extensionRequest single-valued (RFC 2985 section 5.4.2) and there once, since
 * with two an issuer cannot tell which extensions are asked for (no RFC forbids that in so many words). Returns the
 * extensions an extensionRequest asks for, for the key-usage check.
 */
function readAttributes(req: Request): { check: CertCheck; requested?: Extension[] } {
  const problems: string[] = [];
  const count = new Map<string, number>();
  let requested: Extension[] | undefined;
  const named = (type: string) => (type === EXTENSION_REQUEST ? "extensionRequest" : type);
  try {
    for (const a of req.attributes.children) {
      const parts = expect(a, TAG.SEQUENCE, "Attribute").children;
      if (parts.length !== 2) {
        problems.push(`an Attribute of ${parts.length} parts, not a type and its values`);
        continue;
      }
      const type = readOid(parts[0]);
      const values = expect(parts[1], TAG.SET, "the Attribute's values").children;
      count.set(type, (count.get(type) ?? 0) + 1);
      if (!values.length) problems.push(`${named(type)} has no value; RFC 2986 section 4.1 gives values SIZE(1..MAX)`);
      if (type === EXTENSION_REQUEST && values.length > 1) problems.push(`extensionRequest has ${values.length} values; RFC 2985 section 5.4.2 makes it SINGLE VALUE`);
      if (type === EXTENSION_REQUEST && values.length && !requested) requested = readExtensionList(values[0]);
    }
  } catch (e) {
    problems.push((e as Error).message);
  }
  for (const [type, n] of count) {
    if (n > 1) problems.push(`${named(type)} appears ${n} times, and an issuer cannot tell which to read`);
  }
  const n = req.attributes.children.length;
  return {
    check: { name: ATTRIBUTES_CHECK, ok: !problems.length, detail: problems.length ? problems.join("; ")
      : n ? `${n} attribute${n === 1 ? "" : "s"}: ${[...count.keys()].map(named).join(", ")}` : "no attributes (the issuer decides the extensions)" },
    ...(requested ? { requested } : {}),
  };
}

/** The extensions `req`'s extensionRequest asks for, when its attributes are well formed; none otherwise. */
export function requestedExtensions(req: Request): Extension[] {
  const { check, requested } = readAttributes(req);
  return check.ok ? requested ?? [] : [];
}

export function checkRequest(req: Request): CertCheck[] {
  const attributes = readAttributes(req);
  let signedWith = "";
  try {
    signedWith = readOid(req.outerAlgorithm.children[0]);
  } catch {
    signedWith = "";
  }
  const sameAlg = signedWith === req.spkiOid;
  return [
    { name: "version is v1", ok: req.version === 0, detail: `version ${req.version} (RFC 2986 section 4.1 has only v1, 0)` },
    { name: "signed with the algorithm of its own key", ok: sameAlg,
      detail: sameAlg ? `${signedWith}, the algorithm of the subject key it carries`
        : `signed with ${signedWith || "an unreadable algorithm"}, but its key is ${req.spkiOid}: it shows nothing about holding that key` },
    ...checkSignature(req, req.publicKey, "CertificationRequestInfo"),
    attributes.check,
    ...checkSubjectKey(req, attributes.requested),
  ];
}
