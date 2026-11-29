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
  authorityKeyIdentifier: `${ID_CE}.35`,
} as const;
