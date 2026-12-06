/**
 * /ca's Merkle Tree certificates set beside Chrome's Quantum-resistant Root Program Policy, Version 1.0.0 (4 December
 * 2026; GoogleChrome/chromerootprogram, content/cqrp/policy.md): what its section 2.4.3 asks of an MTC CA trusted in
 * Chrome by default, of the cosigner certificate's key and key usage and of a Subscriber TLS server certificate's key
 * and extensions, item by item, with what this run's certificates hold. /ca's CA is a model in no root program: a row
 * that differs says how, and nothing here reads as conformance. Checklist row 4.4h.85.
 */
import { decode, hex, readOid, TAG, expect as expectNode } from "./der";
import { ID_CE } from "./oids";
import { keyUsage, readCertificate, type Certificate } from "./x509";

/** The AlgorithmIdentifier bytes the policy gives, byte for byte, for each ML-DSA key (parameters absent). */
export const CQRP_ML_DSA_ALG_ID = {
  "ML-DSA-44": "300b0609608648016503040311",
  "ML-DSA-65": "300b0609608648016503040312",
  "ML-DSA-87": "300b0609608648016503040313",
} as const;

/** HashML-DSA's OIDs (FIPS 204, the NIST registry): the policy forbids them. */
const HASH_ML_DSA = ["2.16.840.1.101.3.4.3.32", "2.16.840.1.101.3.4.3.33", "2.16.840.1.101.3.4.3.34"];
const CERTIFICATE_POLICIES = `${ID_CE}.32`;
const ID_KP_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
/** The Signed Certificate Timestamp List extension (RFC 6962 section 3.3), which the policy forbids here. */
const SCT_LIST = "1.3.6.1.4.1.11129.2.4.2";

export interface CqrpRow {
  /** Which certificate the row is about. */
  of: "cosigner certificate" | "Subscriber certificate";
  rule: string;
  ok: boolean;
  detail: string;
}

const extension = (c: Certificate, oid: string) => c.extensions.find((e) => e.oid === oid);
const algId = (c: Certificate) => hex(c.spkiAlgorithm.raw);

function readEku(value: Uint8Array): string[] {
  return expectNode(decode(value), TAG.SEQUENCE, "ExtKeyUsageSyntax").children.map(readOid);
}

/**
 * The rows for this run: `caCertificate` is the MTC CA's certificate (its key is the CA cosigner's), and
 * `siteCertificate` the site's standalone certificate, whose key and extensions are those of its log entry.
 */
export function cqrpProfile(caCertificate: Uint8Array, siteCertificate: Uint8Array): CqrpRow[] {
  const ca = readCertificate(caCertificate);
  const site = readCertificate(siteCertificate);
  const caAlg = algId(ca);
  const siteAlg = algId(site);
  const named = (bytes: string) => Object.entries(CQRP_ML_DSA_ALG_ID).find(([, b]) => b === bytes)?.[0];
  const caKu = extension(ca, `${ID_CE}.15`);
  const caUsages = keyUsage(ca) ?? [];
  const siteKu = extension(site, `${ID_CE}.15`);
  const siteUsages = keyUsage(site) ?? [];
  const eku = extension(site, `${ID_CE}.37`);
  let ekuOids: string[] | undefined;
  try {
    ekuOids = eku ? readEku(eku.value) : undefined;
  } catch {
    ekuOids = undefined;
  }
  const policies = extension(site, CERTIFICATE_POLICIES);
  return [
    { of: "cosigner certificate", rule: "an ML-DSA-44 key, its AlgorithmIdentifier exactly 300b0609608648016503040311",
      ok: caAlg === CQRP_ML_DSA_ALG_ID["ML-DSA-44"],
      detail: caAlg === CQRP_ML_DSA_ALG_ID["ML-DSA-44"] ? "ML-DSA-44, those bytes"
        : named(caAlg) ? `${named(caAlg)} (${caAlg}): the policy allows only ML-DSA-44 for a cosigner` : `${caAlg}: not an ML-DSA key the policy names` },
    { of: "cosigner certificate", rule: "keyUsage critical, as the MTC draft defines it, with cRLSign as well",
      ok: !!caKu?.critical && caUsages.includes("cRLSign"),
      detail: !caKu ? "no keyUsage" : `${caKu.critical ? "critical" : "not critical"}, asserting ${caUsages.join(" and ") || "nothing"}`
        + (caUsages.includes("cRLSign") ? "" : ": MTC -09 section 5.5 asks for keyCertSign, and the policy adds cRLSign") },
    { of: "Subscriber certificate", rule: "an ML-DSA-44, -65 or -87 key with the policy's exact AlgorithmIdentifier (or an algorithm of the Baseline Requirements)",
      ok: !!named(siteAlg),
      detail: named(siteAlg) ? `${named(siteAlg)}, the bytes the policy gives`
        : `${site.spkiOid}: not one the policy allows; a composite of RFC 10073 is in neither the policy nor the Baseline Requirements` },
    { of: "Subscriber certificate", rule: "not HashML-DSA",
      ok: !HASH_ML_DSA.includes(site.spkiOid) && !HASH_ML_DSA.includes(ca.spkiOid),
      detail: HASH_ML_DSA.includes(site.spkiOid) || HASH_ML_DSA.includes(ca.spkiOid) ? "a HashML-DSA key" : "pure ML-DSA or another algorithm, not HashML-DSA" },
    { of: "Subscriber certificate", rule: "keyUsage critical, asserting digitalSignature alone",
      ok: !!siteKu?.critical && siteUsages.length === 1 && siteUsages[0] === "digitalSignature",
      detail: !siteKu ? "no keyUsage" : `${siteKu.critical ? "critical" : "not critical"}, asserting ${siteUsages.join(" and ") || "nothing"}` },
    { of: "Subscriber certificate", rule: "extKeyUsage with id-kp-serverAuth alone",
      ok: !!ekuOids && ekuOids.length === 1 && ekuOids[0] === ID_KP_SERVER_AUTH,
      detail: !eku ? "no extKeyUsage: /ca's log entries carry keyUsage alone" : ekuOids ? `holds ${ekuOids.join(", ")}` : "an extKeyUsage that does not decode" },
    { of: "Subscriber certificate", rule: "certificatePolicies with a policyIdentifier (the Baseline Requirements' DV identifier, the only one it should assert)",
      ok: !!policies,
      detail: policies ? "present" : "no certificatePolicies: /ca's log entries carry keyUsage alone" },
    { of: "Subscriber certificate", rule: "no Signed Certificate Timestamp List",
      ok: !extension(site, SCT_LIST),
      detail: extension(site, SCT_LIST) ? "an SCT List is present" : "none" },
  ];
}
