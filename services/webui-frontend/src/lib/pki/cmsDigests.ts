/**
 * The message digests the labs' CMS code computes, by their identifiers: SHA-2 (RFC 5754 section 2), SHA-3 and the
 * two SHAKEs with the output lengths the CMS gives them (RFC 8702 section 3.1: SHAKE128 256 bits, SHAKE256 512 bits).
 * A SignedData's digestAlgorithm, CMSAlgorithmProtection, multiple-signatures attribute and time-stamp imprint all
 * name one of these, or one the labs do not compute, which the checks report as such.
 */
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256, sha3_384, sha3_512, shake128, shake256 } from "@noble/hashes/sha3.js";
import { TRAD_OID } from "./oids";

export type CmsDigestName = "SHA-256" | "SHA-384" | "SHA-512" | "SHA3-256" | "SHA3-384" | "SHA3-512" | "SHAKE128" | "SHAKE256";

export interface CmsDigest {
  oid: string;
  name: CmsDigestName;
  /** Output length in bytes. */
  bytes: number;
  digest: (m: Uint8Array) => Uint8Array;
}

export const CMS_DIGESTS: readonly CmsDigest[] = [
  { oid: TRAD_OID.sha256, name: "SHA-256", bytes: 32, digest: (m) => sha256(m) },
  { oid: TRAD_OID.sha384, name: "SHA-384", bytes: 48, digest: (m) => sha384(m) },
  { oid: TRAD_OID.sha512, name: "SHA-512", bytes: 64, digest: (m) => sha512(m) },
  { oid: TRAD_OID.sha3_256, name: "SHA3-256", bytes: 32, digest: (m) => sha3_256(m) },
  { oid: TRAD_OID.sha3_384, name: "SHA3-384", bytes: 48, digest: (m) => sha3_384(m) },
  { oid: TRAD_OID.sha3_512, name: "SHA3-512", bytes: 64, digest: (m) => sha3_512(m) },
  { oid: TRAD_OID.shake128, name: "SHAKE128", bytes: 32, digest: (m) => shake128(m, { dkLen: 32 }) },
  { oid: TRAD_OID.shake256, name: "SHAKE256", bytes: 64, digest: (m) => shake256(m, { dkLen: 64 }) },
];

export const DIGEST_BY_OID: Record<string, CmsDigest> = Object.fromEntries(CMS_DIGESTS.map((d) => [d.oid, d]));
export const DIGEST_BY_NAME: Record<CmsDigestName, CmsDigest> = Object.fromEntries(CMS_DIGESTS.map((d) => [d.name, d])) as
  Record<CmsDigestName, CmsDigest>;

/** A digest's name, or its OID when the labs do not compute it. */
export const digestName = (oid: string): string => DIGEST_BY_OID[oid]?.name ?? oid;
