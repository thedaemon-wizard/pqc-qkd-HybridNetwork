/**
 * Certificate revocation lists (RFC 5280 section 5) as /ca's issuing CA publishes them:
 * a v2 CRL signed with the CA's key (ML-DSA or a composite), carrying thisUpdate and
 * nextUpdate, the revoked serial numbers with their dates and reason codes, and the
 * authorityKeyIdentifier and cRLNumber extensions, both of which section 5.2 says a
 * conforming CRL issuer MUST include.
 *
 * The checks are those RFC 5280 section 6.3.3 makes before a complete CRL is used for
 * a certificate (no delta CRLs, no distribution points, no indirect CRLs): the CRL's
 * issuer is the certificate's issuer, the CA may sign CRLs, the signature verifies with
 * the CA's key, the list is current; then whether the certificate's serial is on it.
 * A relying party that remembers the last CRL number it saw can also tell when a CRL
 * does not increase it (section 5.2.3 makes CRL numbers monotonically increasing): that
 * check is the page's, as OpenSSL and Bouncy Castle keep no such memory.
 */
import { bitString, context, decode, enumerated, equalBytes, expect, integer, octetString, oid, readBitStringBytes,
  readBoolean, readEnumerated, readInteger, readOid, readTime, seq, TAG, time, type DerNode } from "./der";
import { OID } from "./oids";
import { ecdsaKey } from "./traditional";
import { checkSignature, keyUsage, type CertCheck, type Certificate, type Extension, type Signed } from "./x509";

/** CRLReason, RFC 5280 section 5.3.1 (7 is not used). */
export const REASON: Record<number, string> = {
  0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged", 4: "superseded",
  5: "cessationOfOperation", 6: "certificateHold", 8: "removeFromCRL", 9: "privilegeWithdrawn", 10: "aACompromise",
};
export const KEY_COMPROMISE = 1;
export const SUPERSEDED = 4;

export interface RevokedEntry {
  serial: bigint;
  revocationDate: Date;
  /** The reasonCode entry extension; absent rather than unspecified, as section 5.3.1 asks. */
  reason?: number;
  /** The identifiers of the entry's extensions marked critical, when it has any (read, never written here). */
  criticalExtensions?: string[];
}

/** What the issuing CA puts in a CRL. */
export interface CrlContent {
  algOid: string;
  issuerName: Uint8Array;
  issuerKeyId: Uint8Array;
  thisUpdate: Date;
  nextUpdate: Date;
  number: bigint;
  revoked: RevokedEntry[];
}

export const CRL_LIFETIME_MS = 7 * 86_400_000;

/** TBSCertList (section 5.1): version v2, and the revoked list absent when it is empty (section 5.1.2, revokedCertificates). */
export function tbsCertList(c: CrlContent): Uint8Array {
  const entries = c.revoked.map((r) => seq(integer(r.serial), time(r.revocationDate),
    ...(r.reason === undefined ? [] : [seq(seq(oid(OID.reasonCode), octetString(enumerated(r.reason))))])));
  const extensions = seq(
    seq(oid(OID.authorityKeyIdentifier), octetString(seq(context(0, c.issuerKeyId, false)))),
    seq(oid(OID.cRLNumber), octetString(integer(c.number))),
  );
  return seq(integer(1), seq(oid(c.algOid)), c.issuerName, time(c.thisUpdate), time(c.nextUpdate),
    ...(entries.length ? [seq(...entries)] : []), context(0, extensions));
}

export function signedCrl(tbs: Uint8Array, algOid: string, signature: Uint8Array): Uint8Array {
  return seq(tbs, seq(oid(algOid)), bitString(signature));
}

export interface CertList extends Signed {
  raw: Uint8Array;
  /** 2 for v2; 1 when the version field is absent. */
  version: number;
  innerAlgorithm: DerNode;
  issuer: DerNode;
  thisUpdate: Date;
  nextUpdate?: Date;
  revoked: RevokedEntry[];
  extensions: Extension[];
  number?: bigint;
  authorityKeyId?: Uint8Array;
}

function readExtensions(node: DerNode): Extension[] {
  return expect(node, TAG.SEQUENCE, "Extensions").children.map((e) => {
    const parts = expect(e, TAG.SEQUENCE, "Extension").children;
    const critical = parts.length === 3 ? readBoolean(parts[1]) : false;
    return { oid: readOid(parts[0]), critical, value: expect(parts[parts.length - 1], TAG.OCTET_STRING, "extnValue").value };
  });
}

const isTime = (n: DerNode | undefined) => n?.tag === TAG.UTCTime || n?.tag === TAG.GeneralizedTime;

export function readCrl(der: Uint8Array): CertList {
  const top = expect(decode(der), TAG.SEQUENCE, "CertificateList");
  if (top.children.length !== 3) throw new Error(`a CertificateList has 3 parts, this one ${top.children.length}`);
  const [tbsNode, outerAlgorithm, sig] = top.children;
  const tbs = expect(tbsNode, TAG.SEQUENCE, "TBSCertList").children;
  let i = 0;
  let version = 1;
  if (tbs[0]?.tag === TAG.INTEGER) version = Number(readInteger(tbs[i++])) + 1; // Version OPTIONAL, not tagged
  const innerAlgorithm = expect(tbs[i++], TAG.SEQUENCE, "TBSCertList.signature");
  const issuer = expect(tbs[i++], TAG.SEQUENCE, "issuer");
  const thisUpdate = readTime(tbs[i++]);
  const nextUpdate = isTime(tbs[i]) ? readTime(tbs[i++]) : undefined;
  const revoked: RevokedEntry[] = [];
  if (tbs[i]?.tag === TAG.SEQUENCE) {
    for (const entry of tbs[i++].children) {
      const parts = expect(entry, TAG.SEQUENCE, "revokedCertificates entry").children;
      const exts = parts[2] ? readExtensions(parts[2]) : [];
      const reasonExt = exts.find((e) => e.oid === OID.reasonCode);
      const critical = exts.filter((e) => e.critical).map((e) => e.oid);
      revoked.push({ serial: readInteger(parts[0]), revocationDate: readTime(parts[1]),
        ...(reasonExt ? { reason: readEnumerated(decode(reasonExt.value)) } : {}),
        ...(critical.length ? { criticalExtensions: critical } : {}) });
    }
  }
  const extensions = tbs[i]?.tag === 0xa0 ? readExtensions(tbs[i].children[0]) : [];
  const numberExt = extensions.find((e) => e.oid === OID.cRLNumber);
  const akiExt = extensions.find((e) => e.oid === OID.authorityKeyIdentifier);
  const keyId = akiExt ? decode(akiExt.value).children.find((c) => c.tag === 0x80)?.value : undefined;
  return {
    raw: top.raw, tbs: tbsNode.raw, version, innerAlgorithm, outerAlgorithm, issuer, thisUpdate,
    ...(nextUpdate ? { nextUpdate } : {}), revoked, extensions,
    ...(numberExt ? { number: readInteger(decode(numberExt.value)) } : {}),
    ...(keyId ? { authorityKeyId: keyId } : {}),
    signature: readBitStringBytes(sig),
  };
}

/** The checks' names, all under "CRL: " so that they stand apart from the certificate's own. */
export const CRL_CHECK = {
  form: "CRL: is v2, with a CRL number and its issuer's key identifier",
  nonCritical: "CRL: its CRL number and key identifier are not marked critical",
  processable: "CRL: no critical extension it cannot process, in the list or an entry",
  sameAlgorithm: "CRL: signature algorithm is the same inside and outside",
  issuer: "CRL: issued by the certificate's issuer",
  mayCrlSign: "CRL: its issuer may sign CRLs",
  current: "CRL: current at the time asked",
  increases: "CRL: its number increases on the one last seen",
  notRevoked: "not revoked",
} as const;

/** The name a signature check of the CRL carries, as `checkSignature` names it. */
export const crlCheckName = (name: string) => `CRL: ${name}`;

/**
 * The checks of `crl` for `cert`, issued by `issuer`, at `at`, with `lastNumber` the
 * CRL number the relying party saw before (if any).
 */
export function checkRevocation(crl: CertList, cert: Certificate, issuer: Certificate, at: Date, lastNumber?: bigint): CertCheck[] {
  const checks: CertCheck[] = [];
  const add = (name: string, ok: boolean, detail: string) => checks.push({ name, ok, detail });
  const formOk = crl.version === 2 && crl.number !== undefined && crl.authorityKeyId !== undefined;
  add(CRL_CHECK.form, formOk, `version ${crl.version === 2 ? "v2" : `v${crl.version}`}, `
    + `${crl.number !== undefined ? `cRLNumber ${crl.number}` : "no cRLNumber"}, `
    + `${crl.authorityKeyId ? "authorityKeyIdentifier present" : "no authorityKeyIdentifier"} (RFC 5280 section 5.1.2 on the version, sections 5.2.1 and 5.2.3)`);
  const critical = crl.extensions.filter((e) => e.critical && (e.oid === OID.cRLNumber || e.oid === OID.authorityKeyIdentifier))
    .map((e) => (e.oid === OID.cRLNumber ? "cRLNumber" : "authorityKeyIdentifier"));
  add(CRL_CHECK.nonCritical, !critical.length, critical.length
    ? `${critical.join(" and ")} marked critical; RFC 5280 section 5.2.3 says a CRL issuer MUST mark the CRL number non-critical, and the key identifier's own definition, to which section 5.2.1 refers, says a CA MUST mark that extension non-critical`
    : "neither cRLNumber nor authorityKeyIdentifier is marked critical (RFC 5280 sections 5.2.3 and 5.2.1)");
  const unprocessed = [
    ...crl.extensions.filter((e) => e.critical && e.oid !== OID.cRLNumber && e.oid !== OID.authorityKeyIdentifier).map((e) => e.oid),
    ...crl.revoked.flatMap((r) => (r.criticalExtensions ?? []).filter((o) => o !== OID.reasonCode).map((o) => `${o} on serial ${r.serial.toString(16)}`)),
  ];
  add(CRL_CHECK.processable, !unprocessed.length, unprocessed.length
    ? `critical, and not processed here: ${unprocessed.join(", ")}. RFC 5280 sections 5.2 and 5.3 say a CRL with a critical extension, or a critical entry extension, that the application cannot process MUST NOT be used to determine the status of certificates`
    : "every critical extension, of the list and of its entries, is one the lab processes: cRLNumber, authorityKeyIdentifier, reasonCode (RFC 5280 sections 5.2 and 5.3)");
  const same = equalBytes(crl.innerAlgorithm.raw, crl.outerAlgorithm.raw);
  add(CRL_CHECK.sameAlgorithm, same, same ? "TBSCertList.signature equals signatureAlgorithm (RFC 5280 section 5.1.1, signatureAlgorithm)"
    : "TBSCertList.signature and signatureAlgorithm differ: RFC 5280 section 5.1.1 says they MUST be the same");
  for (const c of checkSignature(crl, issuer.publicKey, "TBSCertList", ecdsaKey(issuer.spkiAlgorithm))) checks.push({ ...c, name: crlCheckName(c.name) });
  const ski = issuer.extensions.find((e) => e.oid === OID.subjectKeyIdentifier);
  const skiBytes = ski ? decode(ski.value).value : undefined;
  const named = equalBytes(crl.issuer.raw, cert.issuer.raw);
  const keyed = !!crl.authorityKeyId && !!skiBytes && equalBytes(crl.authorityKeyId, skiBytes);
  add(CRL_CHECK.issuer, named && keyed, `${named ? "the CRL's issuer is the certificate's issuer, byte for byte" : "the CRL's issuer is not the certificate's issuer"}; `
    + `${keyed ? "its authorityKeyIdentifier is the issuing CA's subjectKeyIdentifier" : "its authorityKeyIdentifier is not the issuing CA's subjectKeyIdentifier"} (RFC 5280 section 6.3.3 (b))`);
  const usages = keyUsage(issuer);
  const mayCrlSign = usages === undefined || usages.includes("cRLSign");
  add(CRL_CHECK.mayCrlSign, mayCrlSign, `the issuing CA's keyUsage: ${usages ? usages.join(", ") || "none" : "absent"} (RFC 5280 section 6.3.3 (f))`);
  const current = crl.thisUpdate <= at && !!crl.nextUpdate && at < crl.nextUpdate;
  add(CRL_CHECK.current, current, `thisUpdate ${crl.thisUpdate.toISOString()}, nextUpdate ${crl.nextUpdate?.toISOString() ?? "absent"}; `
    + `asked ${at.toISOString()} (RFC 5280 section 5.1.2, thisUpdate and nextUpdate)`);
  const increases = lastNumber === undefined || (crl.number !== undefined && crl.number > lastNumber);
  add(CRL_CHECK.increases, increases, lastNumber === undefined ? "no CRL seen before"
    : `cRLNumber ${crl.number ?? "absent"}, the last one seen ${lastNumber}; RFC 5280 section 5.2.3 makes them monotonically increasing`);
  const entry = crl.revoked.find((r) => r.serial === cert.serial);
  add(CRL_CHECK.notRevoked, !entry, entry
    ? `serial ${cert.serial.toString(16)} revoked ${entry.revocationDate.toISOString()}`
      + `${entry.reason !== undefined ? `, reason ${REASON[entry.reason] ?? entry.reason}` : ""} (RFC 5280 section 6.3.3 (j))`
    : `serial ${cert.serial.toString(16)} is not on the issuing CA's CRL (${crl.revoked.length} entr${crl.revoked.length === 1 ? "y" : "ies"})`);
  return checks;
}

/** A CRL's lines for the page: number, dates and entries. */
export function describeCrl(crl: CertList): [string, string][] {
  return [
    ["CRL number", crl.number?.toString() ?? "none"],
    ["thisUpdate", crl.thisUpdate.toISOString()],
    ["nextUpdate", crl.nextUpdate?.toISOString() ?? "none"],
    ...crl.revoked.map((r, i): [string, string] => [`revoked ${i + 1}`,
      `serial ${r.serial.toString(16)}, ${r.revocationDate.toISOString()}${r.reason !== undefined ? `, ${REASON[r.reason] ?? r.reason}` : ""}`]),
  ];
}

