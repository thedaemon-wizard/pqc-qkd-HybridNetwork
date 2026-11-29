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
import { bitString, context, decode, expect, integer, oid, readBitStringBytes, readInteger, readOid, seq, TAG, type DerNode } from "./der";
import { checkSignature, checkSubjectKey, type CertCheck } from "./x509";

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

/** The CertificationRequestInfo of `subject`: version 1, its name, its key (parameters absent), and no attributes. */
export function requestInfo(subject: Party): Uint8Array {
  return seq(
    integer(0),
    subject.name,
    seq(seq(oid(subject.alg.oid)), bitString(subject.publicKey)),
    context(0, new Uint8Array()),
  );
}

function signedRequest(info: Uint8Array, subject: Party, signature: Uint8Array): Uint8Array {
  return seq(info, seq(oid(subject.alg.oid)), bitString(signature));
}

/** The request of `subject`, signed with its own key (RSA halves of a composite wait on WebCrypto). */
export async function makeRequest(subject: Party): Promise<Uint8Array> {
  const info = requestInfo(subject);
  return signedRequest(info, subject, await subject.sign(info));
}

/** The same at once, for ML-DSA alone. */
export function makeRequestNow(subject: MlDsaParty): Uint8Array {
  const info = requestInfo(subject);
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
 * with that key (proof of possession), and that the key is well formed.
 */
export function checkRequest(req: Request): CertCheck[] {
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
    ...checkSubjectKey(req),
  ];
}
