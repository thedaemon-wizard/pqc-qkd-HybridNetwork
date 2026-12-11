/**
 * SLH-DSA (FIPS 205) as the PKI labs verify it: its twelve parameter sets, their identifiers (RFC 9909 section 3, the
 * same in the CMS, RFC 9814 section 3), and the pure-mode verification RFC 9814 section 4 uses in the CMS, with the
 * empty context string. The arithmetic is @noble/post-quantum's, as for ML-DSA (mldsaKeys.ts).
 *
 * `n` is the security parameter in bytes (FIPS 205 Table 2): the output of the hash used in the SLH-DSA tree. RFC 9814
 * section 4 asks, when signed attributes are present, for a message digest at least twice that long, and lists the
 * digest each set MUST support: SHA-256 for the SHA2 128-bit sets, SHA-512 for the other SHA2 sets, SHAKE128 (256-bit
 * output) for the SHAKE 128-bit sets and SHAKE256 (512-bit output) for the others.
 */
import {
  slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s, slh_dsa_sha2_256f, slh_dsa_sha2_256s,
  slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
} from "@noble/post-quantum/slh-dsa.js";
import { TRAD_OID } from "./oids";

/** sigAlgs ::= { nistAlgorithms 3 } (RFC 9814 section 3). */
export const NIST_SIG_ALGS = "2.16.840.1.101.3.4.3";

export interface SlhDsaSet {
  name: string;
  oid: string;
  impl: typeof slh_dsa_sha2_128s;
  /** The security parameter in bytes, the tree's hash output (FIPS 205 Table 2). */
  n: 16 | 24 | 32;
  pkBytes: number;
  sigBytes: number;
  /** The digest RFC 9814 section 4 says MUST be supported with this set. */
  digestOid: string;
}

const row = (arc: number, name: string, impl: typeof slh_dsa_sha2_128s, n: 16 | 24 | 32, sigBytes: number): SlhDsaSet => {
  const shake = name.includes("SHAKE");
  const digestOid = n === 16 ? (shake ? TRAD_OID.shake128 : TRAD_OID.sha256) : (shake ? TRAD_OID.shake256 : TRAD_OID.sha512);
  return { name, oid: `${NIST_SIG_ALGS}.${arc}`, impl, n, pkBytes: 2 * n, sigBytes, digestOid };
};

/** The twelve sets of RFC 9814 section 3, in its order; the signature sizes are FIPS 205 Table 2's. */
export const SLH_DSA_SETS: readonly SlhDsaSet[] = [
  row(20, "SLH-DSA-SHA2-128s", slh_dsa_sha2_128s, 16, 7856),
  row(21, "SLH-DSA-SHA2-128f", slh_dsa_sha2_128f, 16, 17088),
  row(22, "SLH-DSA-SHA2-192s", slh_dsa_sha2_192s, 24, 16224),
  row(23, "SLH-DSA-SHA2-192f", slh_dsa_sha2_192f, 24, 35664),
  row(24, "SLH-DSA-SHA2-256s", slh_dsa_sha2_256s, 32, 29792),
  row(25, "SLH-DSA-SHA2-256f", slh_dsa_sha2_256f, 32, 49856),
  row(26, "SLH-DSA-SHAKE-128s", slh_dsa_shake_128s, 16, 7856),
  row(27, "SLH-DSA-SHAKE-128f", slh_dsa_shake_128f, 16, 17088),
  row(28, "SLH-DSA-SHAKE-192s", slh_dsa_shake_192s, 24, 16224),
  row(29, "SLH-DSA-SHAKE-192f", slh_dsa_shake_192f, 24, 35664),
  row(30, "SLH-DSA-SHAKE-256s", slh_dsa_shake_256s, 32, 29792),
  row(31, "SLH-DSA-SHAKE-256f", slh_dsa_shake_256f, 32, 49856),
];

export const SLH_DSA: Record<string, SlhDsaSet> = Object.fromEntries(SLH_DSA_SETS.map((s) => [s.oid, s]));
export const SLH_DSA_BY_NAME: Record<string, SlhDsaSet> = Object.fromEntries(SLH_DSA_SETS.map((s) => [s.name, s]));

/**
 * slh_verify (FIPS 205 Algorithm 24) in pure mode with the empty context, as RFC 9814 uses it: the key's and the
 * signature's lengths first, and anything the library throws on is a "no". It never throws.
 */
export function verifySlhDsa(set: SlhDsaSet, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== set.pkBytes || signature.length !== set.sigBytes) return false;
  try {
    return set.impl.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
