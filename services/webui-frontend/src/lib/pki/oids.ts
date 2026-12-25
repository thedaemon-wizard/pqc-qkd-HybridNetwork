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
  subjectAltName: `${ID_CE}.17`,
  basicConstraints: `${ID_CE}.19`,
  cRLNumber: `${ID_CE}.20`,
  reasonCode: `${ID_CE}.21`,
  authorityKeyIdentifier: `${ID_CE}.35`,
  extKeyUsage: `${ID_CE}.37`,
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
  sha3_256: `${HASH_ALGS}.8`,
  sha3_384: `${HASH_ALGS}.9`,
  sha3_512: `${HASH_ALGS}.10`,
  /** id-shake128 (RFC 8702), whose output is 32 bytes as a CMS message digest. */
  shake128: `${HASH_ALGS}.11`,
  /** id-shake256 (RFC 8702), whose output is 64 bytes when it hashes a certificate. */
  shake256: `${HASH_ALGS}.12`,
} as const;

/**
 * A plain ECDSA subject key (RFC 5480 section 2.1.1) on one of the composites' curves, built from their arcs:
 * ansi-X9-62 ::= { iso(1) member-body(2) us(840) 10045 }, with id-ecPublicKey { keyType(2) 1 } and
 * secp256r1 { curves(3) prime(1) 7 }; secp384r1 and secp521r1 ::= { iso(1) identified-organization(3) certicom(132)
 * curve(0) 34 and 35 } (RFC 5480 section 2.1.1, its named curves); and versionOne ::= { iso(1) identified-organization(3)
 * teletrust(36) algorithm(3) signatureAlgorithm(3) ecSign(2) 8 ellipticCurve(1) 1 }, with brainpoolP256r1 7 and
 * brainpoolP384r1 11 (RFC 5639 section 4.1).
 */
export const ANSI_X962 = "1.2.840.10045";
export const CERTICOM = "1.3.132";
export const BRAINPOOL_V1 = "1.3.36.3.3.2.8.1.1";

export const EC_OID = {
  ecPublicKey: `${ANSI_X962}.2.1`,
  "P-256": `${ANSI_X962}.3.1.7`,
  "P-384": `${CERTICOM}.0.34`,
  "P-521": `${CERTICOM}.0.35`,
  brainpoolP256r1: `${BRAINPOOL_V1}.7`,
  brainpoolP384r1: `${BRAINPOOL_V1}.11`,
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

/**
 * The signed attributes a SignedData carries (RFC 5652 section 11), under
 * pkcs-9 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 9 }.
 */
export const PKCS9 = "1.2.840.113549.1.9";

export const CMS_ATTR_OID = {
  contentType: `${PKCS9}.3`,
  messageDigest: `${PKCS9}.4`,
  signingTime: `${PKCS9}.5`,
  /** id-aa-CMSAlgorithmProtection (RFC 6211 section 2). */
  cmsAlgorithmProtection: `${PKCS9}.52`,
  /** id-aa-signingCertificate, { id-aa 12 } (RFC 2634 section 5.4): an ESSCertID, a SHA-1 of the signer's certificate. */
  signingCertificate: `${ID_SMIME}.2.12`,
  /** id-aa-timeStampToken, { id-aa 14 }: an RFC 3161 token over the SignerInfo's signature, unsigned (RFC 3161 Appendix A). */
  timeStampToken: `${ID_SMIME}.2.14`,
  /** id-aa-signingCertificateV2, { id-aa 47 } (RFC 5035 section 3): an ESSCertIDv2, SHA-256 by default. */
  signingCertificateV2: `${ID_SMIME}.2.47`,
  /**
   * id-aa-multipleSignatures, { id-smime 2 51 } (RFC 5752 section 3). The RFC prints two other arcs, in section 3 and
   * in its ASN.1 module, which differ from each other; errata 4444 (verified 2015-08-14) gives this one, the one in the
   * IANA registry of S/MIME attributes.
   */
  multipleSignatures: `${ID_SMIME}.2.51`,
} as const;

/** id-ct-TSTInfo, { id-smime ct(1) 4 }: the eContentType of an RFC 3161 time-stamp token (section 2.4.2). */
export const ID_CT_TSTINFO = `${ID_SMIME}.1.4`;

/**
 * certificateTransparency ::= { iso(1) identified-organization(3) dod(6) internet(1) private(4) enterprise(1)
 * google(11129) googleSecurity(2) 4 }: the embedded SCT list (RFC 6962 section 3.3) and the outer certificate binding
 * of draft-davidben-lamps-turducken-certs (its section 4.3).
 */
const CERTIFICATE_TRANSPARENCY = "1.3.6.1.4.1.11129.2.4";
export const CT_OID = { sctList: `${CERTIFICATE_TRANSPARENCY}.2`, outerCertificateBinding: `${CERTIFICATE_TRANSPARENCY}.8` } as const;

/** id-kp-timeStamping, { id-kp 8 } (RFC 5280 section 4.2.1, extended key usage; RFC 3161 section 2.3). */
export const ID_KP_TIME_STAMPING = "1.3.6.1.5.5.7.3.8";
/** id-kp-serverAuth and id-kp-clientAuth, { id-kp 1 } and { id-kp 2 }, and anyExtendedKeyUsage, { id-ce-extKeyUsage 0 } (the same section). */
export const ID_KP_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
export const ID_KP_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
export const ANY_EXTENDED_KEY_USAGE = `${OID.extKeyUsage}.0`;

export const CMS_OID = {
  data: `${PKCS7}.1`,
  signedData: `${PKCS7}.2`,
  envelopedData: `${PKCS7}.3`,
  authEnvelopedData: `${ID_SMIME}.1.23`,
  hkdfWithSha256: `${ID_SMIME}.3.28`,
  hkdfWithSha384: `${ID_SMIME}.3.29`,
  hkdfWithSha512: `${ID_SMIME}.3.30`,
  oriKem: `${ID_SMIME}.13.3`,
  aes128Cbc: `${NIST_AES}.2`,
  aes128Wrap: `${NIST_AES}.5`,
  aes128WrapPad: `${NIST_AES}.8`,
  aes128Gcm: `${NIST_AES}.6`,
  aes256Cbc: `${NIST_AES}.42`,
  aes256Wrap: `${NIST_AES}.45`,
  aes256WrapPad: `${NIST_AES}.48`,
  aes256Gcm: `${NIST_AES}.46`,
} as const;

/**
 * The password-based MACs that protect a CMP message (RFC 9481 section 6.1), built from their arcs:
 * pkcs-5 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 5 }, with id-PBKDF2 12 and id-PBMAC1 14
 * (RFC 8018 Appendices A.2 and A.5); digestAlgorithm ::= { iso(1) member-body(2) us(840) rsadsi(113549) 2 }, with
 * id-hmacWithSHA1 7 and id-hmacWithSHA256, 384 and 512 at 9, 10 and 11 (RFC 8018 Appendix B.1); and the older
 * id-PasswordBasedMac ::= { iso(1) member-body(2) us(840) nt(113533) nsn(7) algorithms(66) 13 } (RFC 4211 section 4.4),
 * whose MAC RFC 4210 Appendix D.2 named as HMAC-SHA1 { 1 3 6 1 5 5 8 1 2 }, the identifier OpenSSL's cmp still sends
 * by default.
 */
export const PKCS5 = "1.2.840.113549.1.5";
export const RSADSI_DIGEST = "1.2.840.113549.2";
export const ENTRUST_ALGORITHMS = "1.2.840.113533.7.66";

export const MAC_OID = {
  pbkdf2: `${PKCS5}.12`,
  pbmac1: `${PKCS5}.14`,
  hmacWithSha1: `${RSADSI_DIGEST}.7`,
  hmacWithSha256: `${RSADSI_DIGEST}.9`,
  hmacWithSha384: `${RSADSI_DIGEST}.10`,
  hmacWithSha512: `${RSADSI_DIGEST}.11`,
  passwordBasedMac: `${ENTRUST_ALGORITHMS}.13`,
  hmacSha1: "1.3.6.1.5.5.8.1.2",
} as const;
