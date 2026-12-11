/**
 * RFC 5752's multiple-signatures attribute, which lets each SignerInfo of one signer point at the signer's others, so
 * that a SignerInfo taken out after signing (the downgrade the RFC is about) leaves its companions short of one.
 *
 *   MultipleSignatures ::= SEQUENCE {
 *     bodyHashAlg     DigestAlgorithmIdentifier,     -- the other SignerInfo's digestAlgorithm
 *     signAlg         SignatureAlgorithmIdentifier,  -- the other SignerInfo's signatureAlgorithm
 *     signAttrsHash   SignAttrsHash,                 -- algID: this SignerInfo's digest; hash: of the other's signedAttrs
 *     cert            ESSCertIDv2 OPTIONAL }
 *
 * The hash is computed as section 4.4.1 builds it: over each SignerInfo's signed attributes with every value's hash a
 * zero-length OCTET STRING (step 2), before the hashes are filled in (step 4); as everywhere a SignedData's signed
 * attributes are hashed, their DER is an explicit SET OF (RFC 5652 section 5.4), its elements in DER order. The
 * attribute's identifier is the one errata 4444 gives (oids.ts).
 */
import { setOf } from "./cms";
import { expect, octetString, readOid, seq, TAG, oid, type DerNode } from "./der";
import { CMS_ATTR_OID } from "./oids";

export interface MultipleSignaturesValue {
  bodyHashAlg: DerNode;
  signAlg: DerNode;
  algId: DerNode;
  hash: Uint8Array;
  cert?: DerNode;
}

export function readMultipleSignatures(value: DerNode): MultipleSignaturesValue {
  const f = expect(value, TAG.SEQUENCE, "MultipleSignatures").children;
  const h = expect(f[2], TAG.SEQUENCE, "SignAttrsHash").children;
  return {
    bodyHashAlg: expect(f[0], TAG.SEQUENCE, "bodyHashAlg"),
    signAlg: expect(f[1], TAG.SEQUENCE, "signAlg"),
    algId: expect(h[0], TAG.SEQUENCE, "SignAttrsHash.algID"),
    hash: expect(h[1], TAG.OCTET_STRING, "SignAttrsHash.hash").value,
    cert: f[3],
  };
}

export interface MultipleSignaturesFields {
  /** The other SignerInfo's digestAlgorithm and signatureAlgorithm, as DER AlgorithmIdentifiers. */
  bodyHashAlg: Uint8Array;
  signAlg: Uint8Array;
  /** This SignerInfo's digestAlgorithm, as a DER AlgorithmIdentifier. */
  algId: Uint8Array;
  hash: Uint8Array;
}

export function encodeMultipleSignatures(f: MultipleSignaturesFields): Uint8Array {
  return seq(f.bodyHashAlg, f.signAlg, seq(f.algId, octetString(f.hash)));
}

/** An Attribute of type `type` with `values`, its SET OF in DER order. */
export const attribute = (type: string, values: Uint8Array[]): Uint8Array => seq(oid(type), setOf(values));

/**
 * The DER SET OF a SignerInfo's signed attributes with the hash of each multiple-signatures value emptied: what
 * RFC 5752 section 4.4.1 step 3 hashes, and what section 4.6 has a verifier hash again.
 */
export function signedAttrsWithEmptiedHashes(attributes: readonly DerNode[]): Uint8Array {
  return setOf(attributes.map((a) => {
    const [t, values] = expect(a, TAG.SEQUENCE, "Attribute").children;
    if (readOid(t) !== CMS_ATTR_OID.multipleSignatures) return a.raw;
    return attribute(CMS_ATTR_OID.multipleSignatures, expect(values, TAG.SET, "attrValues").children.map((v) => {
      const m = readMultipleSignatures(v);
      return seq(m.bodyHashAlg.raw, m.signAlg.raw, seq(m.algId.raw, octetString(new Uint8Array())), ...(m.cert ? [m.cert.raw] : []));
    }));
  }));
}
