/**
 * X.509 certificates (RFC 5280) and their ML-DSA signatures (RFC 9881).
 *
 * `readCertificate` takes a certificate apart without judging it; `checkMlDsaCertificate`
 * then runs one named check at a time, so a page can show which one a certificate
 * fails. The signature is verified over the TBSCertificate's bytes exactly as they
 * arrived (`der.ts` keeps them), with ML-DSA's context string left empty, as RFC 9881
 * section 3 requires.
 *
 * This is not RFC 5280 path validation (section 6): names are compared byte for
 * byte, and there is no revocation, no policy and no name constraint processing.
 */
import {
  decode, equalBytes, expect, readBitStringBytes, readBoolean, readInteger, readOid, readTime, TAG, type DerNode,
} from "./der";
import { ML_DSA, readMlDsaAlgorithm, type MlDsaSet } from "./mldsaKeys";
import { OID } from "./oids";

export interface Extension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

export interface Certificate {
  /** The whole certificate, and the TBSCertificate inside it, as received. */
  raw: Uint8Array;
  tbs: Uint8Array;
  version: number;
  serial: bigint;
  /** The AlgorithmIdentifier inside the TBSCertificate and the one after it. */
  innerAlgorithm: DerNode;
  outerAlgorithm: DerNode;
  issuer: DerNode;
  subject: DerNode;
  notBefore: Date;
  notAfter: Date;
  /** The SubjectPublicKeyInfo: its algorithm, as the node and as an OID, and the key's bits. */
  spkiAlgorithm: DerNode;
  spkiOid: string;
  publicKey: Uint8Array;
  extensions: Extension[];
  signature: Uint8Array;
}

export function readCertificate(der: Uint8Array): Certificate {
  const top = expect(decode(der), TAG.SEQUENCE, "Certificate");
  if (top.children.length !== 3) throw new Error(`a Certificate has 3 parts, this one ${top.children.length}`);
  const [tbsNode, outerAlgorithm, sig] = top.children;
  const tbs = expect(tbsNode, TAG.SEQUENCE, "TBSCertificate").children;
  let i = 0;
  let version = 1;
  if (tbs[0]?.tag === 0xa0) { // [0] EXPLICIT Version DEFAULT v1
    version = Number(readInteger(tbs[0].children[0])) + 1;
    i = 1;
  }
  const serial = readInteger(tbs[i++]);
  const innerAlgorithm = expect(tbs[i++], TAG.SEQUENCE, "TBSCertificate.signature");
  const issuer = expect(tbs[i++], TAG.SEQUENCE, "issuer");
  const validity = expect(tbs[i++], TAG.SEQUENCE, "validity");
  const subject = expect(tbs[i++], TAG.SEQUENCE, "subject");
  const spki = expect(tbs[i++], TAG.SEQUENCE, "subjectPublicKeyInfo");
  const extensions: Extension[] = [];
  for (; i < tbs.length; i++) {
    if (tbs[i].tag !== 0xa3) continue; // [1] and [2] unique identifiers are not used here
    for (const e of expect(tbs[i].children[0], TAG.SEQUENCE, "extensions").children) {
      const parts = expect(e, TAG.SEQUENCE, "Extension").children;
      const critical = parts.length === 3 ? readBoolean(parts[1]) : false;
      extensions.push({ oid: readOid(parts[0]), critical,
        value: expect(parts[parts.length - 1], TAG.OCTET_STRING, "extnValue").value });
    }
  }
  const spkiAlgorithm = expect(spki.children[0], TAG.SEQUENCE, "SubjectPublicKeyInfo.algorithm");
  return {
    raw: top.raw, tbs: tbsNode.raw, version, serial, innerAlgorithm, outerAlgorithm, issuer, subject,
    notBefore: readTime(validity.children[0]), notAfter: readTime(validity.children[1]),
    spkiAlgorithm, spkiOid: readOid(spkiAlgorithm.children[0]),
    publicKey: readBitStringBytes(spki.children[1]),
    extensions, signature: readBitStringBytes(sig),
  };
}

const NAME_KEYS: Record<string, string> = {
  [OID.commonName]: "CN", [OID.countryName]: "C", [OID.localityName]: "L", [OID.stateOrProvinceName]: "ST",
  [OID.organizationName]: "O", [OID.organizationalUnitName]: "OU",
};

/** A Name as text, most significant RDN first ("C=FR, O=..., CN=..."). */
export function nameText(name: DerNode): string {
  return name.children.flatMap((rdn) => rdn.children.map((atv) => {
    const type = readOid(atv.children[0]);
    return `${NAME_KEYS[type] ?? type}=${new TextDecoder().decode(atv.children[1].value)}`;
  })).join(", ");
}

/** A named-bit BIT STRING (DER drops trailing zero bits, so unused bits may be non-zero). */
function namedBits(node: DerNode): Set<number> {
  const v = expect(node, TAG.BIT_STRING, "BIT STRING").value;
  const bits = new Set<number>();
  for (let i = 0; i < (v.length - 1) * 8 - v[0]; i++) {
    if (v[1 + (i >> 3)] & (0x80 >> (i & 7))) bits.add(i);
  }
  return bits;
}

export const KEY_USAGE = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
  "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"] as const;

export function keyUsage(cert: Certificate): string[] | undefined {
  const ext = cert.extensions.find((e) => e.oid === OID.keyUsage);
  return ext ? [...namedBits(decode(ext.value))].map((b) => KEY_USAGE[b] ?? `bit ${b}`) : undefined;
}

export function basicConstraints(cert: Certificate): { cA: boolean; pathLen?: number } | undefined {
  const ext = cert.extensions.find((e) => e.oid === OID.basicConstraints);
  if (!ext) return undefined;
  const parts = expect(decode(ext.value), TAG.SEQUENCE, "BasicConstraints").children;
  let k = 0;
  const cA = parts[k]?.tag === TAG.BOOLEAN ? readBoolean(parts[k++]) : false;
  return parts[k] ? { cA, pathLen: Number(readInteger(parts[k])) } : { cA };
}

export interface CertCheck {
  name: string;
  ok: boolean;
  detail: string;
}

/** RFC 9881 section 5: the only key usages an ML-DSA subject key may carry. */
const ML_DSA_USAGES = new Set(["digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"]);

/**
 * The checks of one certificate signed with ML-DSA, verified with `issuerPublicKey`
 * (its own key for a self-signed certificate), at time `at`.
 */
export function checkMlDsaCertificate(cert: Certificate, issuerPublicKey: Uint8Array, at: Date): CertCheck[] {
  const checks: CertCheck[] = [];
  const add = (name: string, ok: boolean, detail: string) => checks.push({ name, ok, detail });
  const same = equalBytes(cert.innerAlgorithm.raw, cert.outerAlgorithm.raw);
  add("signature algorithm is the same inside and outside", same,
    same ? "TBSCertificate.signature equals signatureAlgorithm (RFC 5280 section 4.1.1)"
      : "TBSCertificate.signature and signatureAlgorithm differ: RFC 5280 section 4.1.1 says they MUST be the same");
  let set: MlDsaSet | undefined;
  try {
    set = readMlDsaAlgorithm(cert.outerAlgorithm);
    add("signature algorithm is ML-DSA, without parameters", true, `${set.name} (${set.oid}), parameters absent (RFC 9881 section 2)`);
  } catch (e) {
    add("signature algorithm is ML-DSA, without parameters", false, (e as Error).message);
  }
  if (set) {
    const lengthOk = cert.signature.length === set.sigBytes;
    add("signature has its parameter set's length", lengthOk,
      `${cert.signature.length} bytes; ${set.name} signatures are ${set.sigBytes} (FIPS 204 Table 2)`);
    let verified = false;
    try {
      verified = lengthOk && set.impl.verify(cert.signature, cert.tbs, issuerPublicKey);
    } catch {
      verified = false;
    }
    add("signature verifies over the TBSCertificate", verified,
      verified ? `ML-DSA.Verify with the issuer's ${issuerPublicKey.length}-byte key and an empty context`
        : "ML-DSA.Verify fails with the issuer's key over the TBSCertificate's bytes");
  }
  const inDate = cert.notBefore <= at && at <= cert.notAfter;
  add("valid at the time asked", inDate,
    `${cert.notBefore.toISOString()} to ${cert.notAfter.toISOString()}; asked ${at.toISOString()}`);
  const subjectSet = ML_DSA[cert.spkiOid];
  if (subjectSet) {
    let algOk = true;
    let algDetail = `${subjectSet.name} subject key of ${cert.publicKey.length} bytes`;
    try {
      readMlDsaAlgorithm(cert.spkiAlgorithm);
    } catch (e) {
      algOk = false;
      algDetail = (e as Error).message;
    }
    const sizeOk = cert.publicKey.length === subjectSet.pkBytes;
    add("subject key is a well-formed ML-DSA key", algOk && sizeOk,
      sizeOk ? algDetail : `${cert.publicKey.length} bytes; ${subjectSet.name} public keys are ${subjectSet.pkBytes}`);
    const usages = keyUsage(cert);
    const extra = (usages ?? []).filter((u) => !ML_DSA_USAGES.has(u));
    add("key usage allowed for an ML-DSA key", extra.length === 0,
      usages === undefined ? "no keyUsage extension"
        : extra.length === 0 ? `keyUsage: ${usages.join(", ")}`
          : `keyUsage includes ${extra.join(", ")}, which RFC 9881 section 5 does not allow for ML-DSA`);
  }
  return checks;
}
