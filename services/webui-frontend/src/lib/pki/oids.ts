/**
 * Object identifiers the PKI lab reads, built from their arcs the way RFC 5280's
 * ASN.1 module defines them: id-at ::= { joint-iso-ccitt(2) ds(5) 4 } for attribute
 * types and id-ce ::= { joint-iso-ccitt(2) ds(5) 29 } for certificate extensions.
 */
export const ID_AT = "2.5.4";
export const ID_CE = "2.5.29";

export const OID = {
  commonName: `${ID_AT}.3`,
  countryName: `${ID_AT}.6`,
  localityName: `${ID_AT}.7`,
  stateOrProvinceName: `${ID_AT}.8`,
  organizationName: `${ID_AT}.10`,
  organizationalUnitName: `${ID_AT}.11`,
  subjectKeyIdentifier: `${ID_CE}.14`,
  keyUsage: `${ID_CE}.15`,
  basicConstraints: `${ID_CE}.19`,
  cRLNumber: `${ID_CE}.20`,
  reasonCode: `${ID_CE}.21`,
  authorityKeyIdentifier: `${ID_CE}.35`,
} as const;

/**
 * The plain signature algorithms of the composites' traditional halves (RFC 10073
 * Appendix B), built from their arcs as their RFCs define them:
 * pkcs-1 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 1 } (RFC 8017 Appendix C),
 * ecdsa-with-SHA2 ::= { iso(1) member-body(2) us(840) ansi-X9-62(10045) signatures(4) 3 } (RFC 5758 section 3.2),
 * id-edwards ::= { iso(1) identified-organization(3) thawte(101) } (RFC 8410 section 3), and
 * hashAlgs ::= { joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3) nistAlgorithm(4) 2 }.
 */
export const PKCS1 = "1.2.840.113549.1.1";
export const ECDSA_WITH_SHA2 = "1.2.840.10045.4.3";
export const ID_EDWARDS = "1.3.101";
export const HASH_ALGS = "2.16.840.1.101.3.4.2";

export const TRAD_OID = {
  rsaEncryption: `${PKCS1}.1`,
  mgf1: `${PKCS1}.8`,
  rsassaPss: `${PKCS1}.10`,
  sha256WithRSAEncryption: `${PKCS1}.11`,
  sha384WithRSAEncryption: `${PKCS1}.12`,
  ecdsaWithSHA256: `${ECDSA_WITH_SHA2}.2`,
  ecdsaWithSHA384: `${ECDSA_WITH_SHA2}.3`,
  ecdsaWithSHA512: `${ECDSA_WITH_SHA2}.4`,
  ed25519: `${ID_EDWARDS}.112`,
  ed448: `${ID_EDWARDS}.113`,
  sha256: `${HASH_ALGS}.1`,
  sha384: `${HASH_ALGS}.2`,
  sha512: `${HASH_ALGS}.3`,
  /** id-shake256 (RFC 8702), whose output is 64 bytes when it hashes a certificate. */
  shake256: `${HASH_ALGS}.12`,
} as const;

/**
 * The ML-KEM, AES and CMS identifiers of the ML-KEM certificate and its CMP delivery,
 * built from their arcs as their RFCs define them:
 * nistAlgorithms ::= { joint-iso-ccitt(2) country(16) us(840) organization(1) gov(101) csor(3) nistAlgorithm(4) },
 * with aes 1 (RFC 3565, RFC 5084) and kems 4 (RFC 9935 section 3);
 * pkcs-7 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 7 } (RFC 5652 section 14); and
 * id-smime ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9) 16 }, with
 * ct 1, alg 3 and ori 13 (RFC 5083, RFC 8619, RFC 9629).
 */
export const NIST_AES = "2.16.840.1.101.3.4.1";
export const NIST_KEMS = "2.16.840.1.101.3.4.4";
export const PKCS7 = "1.2.840.113549.1.7";
export const ID_SMIME = "1.2.840.113549.1.9.16";

export const CMS_OID = {
  data: `${PKCS7}.1`,
  envelopedData: `${PKCS7}.3`,
  authEnvelopedData: `${ID_SMIME}.1.23`,
  hkdfWithSha256: `${ID_SMIME}.3.28`,
  oriKem: `${ID_SMIME}.13.3`,
  aes128Cbc: `${NIST_AES}.2`,
  aes128Wrap: `${NIST_AES}.5`,
  aes128Gcm: `${NIST_AES}.6`,
  aes256Cbc: `${NIST_AES}.42`,
  aes256Wrap: `${NIST_AES}.45`,
  aes256Gcm: `${NIST_AES}.46`,
} as const;
