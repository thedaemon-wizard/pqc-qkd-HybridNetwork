/**
 * A two-certificate ML-DSA chain made in the browser, its checks, the ways /pki
 * breaks it, and the ASN.1 rows it draws.
 *
 * The chain is a self-signed root and an end-entity certificate the root signs,
 * each with its own ML-DSA parameter set (RFC 9881). The keys are made from fresh
 * random seeds in the tab and are never kept or sent. The key identifiers use
 * RFC 7093 method 1: the leftmost 160 bits of the SHA-256 of the subjectPublicKey.
 *
 * Every check is one of `x509.ts`'s, or a chain check named here (the issuer's
 * name, the key identifiers, basicConstraints and keyUsage). It is not RFC 5280
 * path validation; see `x509.ts`.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import {
  bitString, boolean, context, decode, equalBytes, expect, integer, octetString, oid, readBoolean, readInteger,
  readOid, readTime, seq, set, time, utf8String, hex, tlv, TAG, type DerNode,
} from "./der";
import { ML_DSA, type MlDsaSet } from "./mldsaKeys";
import { OID } from "./oids";
import { basicConstraints, checkMlDsaCertificate, keyUsage, readCertificate, type Certificate, type CertCheck } from "./x509";

export const SET_NAMES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
export type SetName = (typeof SET_NAMES)[number];

export function setByName(name: SetName): MlDsaSet {
  return Object.values(ML_DSA).find((s) => s.name === name)!;
}

/** keyUsage named bits (the keyUsage extension of RFC 5280 section 4.2.1). */
const KU = { digitalSignature: 0, keyEncipherment: 2, keyCertSign: 5, cRLSign: 6 } as const;
const DAY_MS = 86_400_000;

export interface Party {
  set: MlDsaSet;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  name: Uint8Array;
  keyId: Uint8Array;
}

export interface Chain {
  root: Party & { der: Uint8Array; cert: Certificate };
  leaf: Party & { der: Uint8Array; cert: Certificate };
  madeAt: Date;
}

function name(commonName: string): Uint8Array {
  return seq(
    set(seq(oid(OID.organizationName), utf8String("PQC-QKD Hybrid PoC lab"))),
    set(seq(oid(OID.commonName), utf8String(commonName))),
  );
}

/** RFC 7093 section 2, method 1. */
export function keyIdentifier(publicKey: Uint8Array): Uint8Array {
  return sha256(publicKey).subarray(0, 20);
}

function party(setName: SetName, commonName: string, random: (n: number) => Uint8Array): Party {
  const set = setByName(setName);
  const { publicKey, secretKey } = set.impl.keygen(random(32));
  return { set, publicKey, secretKey, name: name(commonName), keyId: keyIdentifier(publicKey) };
}

function keyUsageExt(bits: number[]): Uint8Array {
  const last = Math.max(...bits);
  const v = new Uint8Array(2 + (last >> 3));
  v[0] = 7 - (last & 7);
  for (const b of bits) v[1 + (b >> 3)] |= 0x80 >> (b & 7);
  return seq(oid(OID.keyUsage), boolean(true), octetString(tlv(TAG.BIT_STRING, v)));
}

function serial(random: (n: number) => Uint8Array): bigint {
  const b = random(16);
  b[0] = (b[0] & 0x7f) | 0x01; // positive and non-zero, as RFC 5280 section 4.1.2 asks of serialNumber
  return BigInt(`0x${hex(b)}`);
}

export interface IssueOptions {
  subject: Party;
  issuer: Party;
  notBefore: Date;
  notAfter: Date;
  ca: boolean;
  usages: number[];
  random: (n: number) => Uint8Array;
}

/** One v3 certificate for `subject`, signed by `issuer` with ML-DSA and an empty context. */
export function issue(o: IssueOptions): Uint8Array {
  const alg = seq(oid(o.issuer.set.oid));
  const extensions = [
    seq(oid(OID.basicConstraints), boolean(true), octetString(o.ca ? seq(boolean(true)) : seq())),
    keyUsageExt(o.usages),
    seq(oid(OID.subjectKeyIdentifier), octetString(octetString(o.subject.keyId))),
  ];
  if (o.issuer !== o.subject) {
    extensions.push(seq(oid(OID.authorityKeyIdentifier), octetString(seq(context(0, o.issuer.keyId, false)))));
  }
  const tbs = seq(
    context(0, integer(2)),
    integer(serial(o.random)),
    alg,
    o.issuer.name,
    seq(time(o.notBefore), time(o.notAfter)),
    o.subject.name,
    seq(seq(oid(o.subject.set.oid)), bitString(o.subject.publicKey)),
    context(3, seq(...extensions)),
  );
  return seq(tbs, alg, bitString(o.issuer.set.impl.sign(tbs, o.issuer.secretKey)));
}

const browserRandom = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** A root of `rootSet` and an end-entity certificate of `leafSet` it signs, valid from a minute ago. */
export function makeChain(rootSet: SetName, leafSet: SetName, at = new Date(), random = browserRandom): Chain {
  const madeAt = new Date(Math.floor(at.getTime() / 1000) * 1000);
  const notBefore = new Date(madeAt.getTime() - 60_000);
  const root = party(rootSet, "Lab root (simulated)", random);
  const leaf = party(leafSet, "Lab end entity (simulated)", random);
  const rootDer = issue({ subject: root, issuer: root, notBefore, notAfter: new Date(madeAt.getTime() + 365 * DAY_MS),
    ca: true, usages: [KU.keyCertSign, KU.cRLSign], random });
  const leafDer = issue({ subject: leaf, issuer: root, notBefore, notAfter: new Date(madeAt.getTime() + 30 * DAY_MS),
    ca: false, usages: [KU.digitalSignature], random });
  return {
    root: { ...root, der: rootDer, cert: readCertificate(rootDer) },
    leaf: { ...leaf, der: leafDer, cert: readCertificate(leafDer) },
    madeAt,
  };
}

function extension(cert: Certificate, id: string): Uint8Array | undefined {
  return cert.extensions.find((e) => e.oid === id)?.value;
}

/** The keyIdentifier of an AuthorityKeyIdentifier, or of a SubjectKeyIdentifier. */
export function authorityKeyId(cert: Certificate): Uint8Array | undefined {
  const v = extension(cert, OID.authorityKeyIdentifier);
  return v ? decode(v).children.find((c) => c.tag === 0x80)?.value : undefined;
}

export function subjectKeyId(cert: Certificate): Uint8Array | undefined {
  const v = extension(cert, OID.subjectKeyIdentifier);
  return v ? expect(decode(v), TAG.OCTET_STRING, "SubjectKeyIdentifier").value : undefined;
}

export interface CertReport {
  which: "root" | "end entity";
  checks: CertCheck[];
}

/**
 * The root, checked with its own key, and `leaf`, checked with `issuerKey` (the
 * root's, unless a page swaps it), both at `at`.
 */
export function checkChain(root: Certificate, leaf: Certificate, at: Date, issuerKey = root.publicKey): CertReport[] {
  const add = (checks: CertCheck[], n: string, ok: boolean, detail: string) => checks.push({ name: n, ok, detail });
  const rootChecks = checkMlDsaCertificate(root, root.publicKey, at);
  const selfIssued = equalBytes(root.issuer.raw, root.subject.raw);
  add(rootChecks, "issuer is its own subject", selfIssued, selfIssued ? "self-issued: issuer and subject are the same bytes"
    : "the issuer name is not its own subject name");
  const bc = basicConstraints(root);
  add(rootChecks, "is a CA", bc?.cA === true, bc ? `basicConstraints cA ${bc.cA ? "TRUE" : "FALSE"}` : "no basicConstraints");
  const rootUsage = keyUsage(root) ?? [];
  add(rootChecks, "may sign certificates", rootUsage.includes("keyCertSign"),
    `keyUsage: ${rootUsage.length ? rootUsage.join(", ") : "none"}`);

  const leafChecks = checkMlDsaCertificate(leaf, issuerKey, at);
  const named = equalBytes(leaf.issuer.raw, root.subject.raw);
  add(leafChecks, "issuer is the root's subject", named, named ? "the issuer name equals the root's subject, byte for byte"
    : "the issuer name is not the root's subject");
  const aki = authorityKeyId(leaf);
  const want = keyIdentifier(issuerKey);
  const linked = !!aki && equalBytes(aki, want);
  add(leafChecks, "authority key identifier is the issuer key's", linked,
    aki ? (linked ? "authorityKeyIdentifier = SHA-256(issuer key)[0..20] (RFC 7093 method 1)"
      : "authorityKeyIdentifier is not the identifier of the key it was checked with") : "no authorityKeyIdentifier");
  const leafBc = basicConstraints(leaf);
  add(leafChecks, "is not a CA", leafBc?.cA !== true, leafBc ? `basicConstraints cA ${leafBc.cA ? "TRUE" : "FALSE"}` : "no basicConstraints");
  return [{ which: "root", checks: rootChecks }, { which: "end entity", checks: leafChecks }];
}

// --- Breaking it -------------------------------------------------------------------------

export const TAMPERS = [
  { id: "tbs", label: "Change one byte of the end entity's TBSCertificate",
    expect: ["signature verifies over the TBSCertificate"] },
  { id: "signature", label: "Change one byte of its signature",
    expect: ["signature verifies over the TBSCertificate"] },
  { id: "other-key", label: "Check it with another root's key",
    expect: ["signature verifies over the TBSCertificate", "authority key identifier is the issuer key's"] },
  { id: "expired", label: "Check it a day after it expires",
    expect: ["valid at the time asked"] },
  { id: "algorithm", label: "Swap its outer signature algorithm",
    expect: ["signature algorithm is the same inside and outside", "signature has its parameter set's length",
      "signature verifies over the TBSCertificate"] },
  { id: "usage", label: "Reissue it with keyEncipherment",
    expect: ["key usage allowed for an ML-DSA key"] },
] as const;
export type TamperId = (typeof TAMPERS)[number]["id"];

export interface Tampered {
  leaf: Certificate;
  issuerKey: Uint8Array;
  at: Date;
  what: string;
}

/** The end-entity certificate, or the inputs it is checked with, changed one way. */
export function tamper(chain: Chain, id: TamperId, random = browserRandom): Tampered {
  const at = new Date(chain.madeAt.getTime() + DAY_MS);
  const leafDer = chain.leaf.der.slice();
  const cert = chain.leaf.cert;
  switch (id) {
    case "tbs": {
      // The end entity's commonName appears once, in its subject (its issuer is the root's name).
      leafDer[indexOf(leafDer, new TextEncoder().encode("Lab end entity"))] ^= 0x01;
      return { leaf: readCertificate(leafDer), issuerKey: chain.root.publicKey, at, what: "one bit of the subject's commonName" };
    }
    case "signature":
      leafDer[leafDer.length - 32] ^= 0x01;
      return { leaf: readCertificate(leafDer), issuerKey: chain.root.publicKey, at, what: "one bit of the signature value" };
    case "other-key": {
      const other = setByName(chain.root.set.name).impl.keygen(random(32));
      return { leaf: cert, issuerKey: other.publicKey, at, what: `a fresh ${chain.root.set.name} key in place of the root's` };
    }
    case "expired":
      return { leaf: cert, issuerKey: chain.root.publicKey, at: new Date(cert.notAfter.getTime() + DAY_MS),
        what: `the time ${new Date(cert.notAfter.getTime() + DAY_MS).toISOString()}` };
    case "algorithm": {
      const other = Object.values(ML_DSA).find((s) => s.oid !== chain.root.set.oid && s.sigBytes !== chain.root.set.sigBytes)!;
      const swapped = seq(cert.tbs, seq(oid(other.oid)), bitString(cert.signature));
      return { leaf: readCertificate(swapped), issuerKey: chain.root.publicKey, at,
        what: `signatureAlgorithm ${other.name} while the TBSCertificate still says ${chain.root.set.name}` };
    }
    case "usage": {
      const notBefore = cert.notBefore;
      const reissued = issue({ subject: chain.leaf, issuer: chain.root, notBefore, notAfter: cert.notAfter, ca: false,
        usages: [KU.digitalSignature, KU.keyEncipherment], random });
      return { leaf: readCertificate(reissued), issuerKey: chain.root.publicKey, at,
        what: "keyUsage digitalSignature and keyEncipherment, signed by the root" };
    }
  }
}

function indexOf(hay: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  throw new Error("not found");
}

// --- The ASN.1 tree ----------------------------------------------------------------------

const UNIVERSAL: Record<number, string> = {
  [TAG.BOOLEAN]: "BOOLEAN", [TAG.INTEGER]: "INTEGER", [TAG.BIT_STRING]: "BIT STRING", [TAG.OCTET_STRING]: "OCTET STRING",
  [TAG.NULL]: "NULL", [TAG.OID]: "OBJECT IDENTIFIER", [TAG.UTF8String]: "UTF8String",
  [TAG.PrintableString]: "PrintableString", [TAG.IA5String]: "IA5String", [TAG.UTCTime]: "UTCTime",
  [TAG.GeneralizedTime]: "GeneralizedTime", [TAG.SEQUENCE]: "SEQUENCE", [TAG.SET]: "SET",
};

export const OID_NAMES: Record<string, string> = {
  ...Object.fromEntries(Object.values(ML_DSA).map((s) => [s.oid, `id-ml-dsa-${s.name.slice(-2)}`])),
  ...Object.fromEntries(Object.entries(OID).map(([k, v]) => [v, k])),
};

export interface Asn1Row {
  depth: number;
  /** Where the element starts, in bytes from the start of the certificate. */
  offset: number;
  /** Its identifier and length octets, and its contents. */
  header: number;
  length: number;
  tag: string;
  value: string;
}

function preview(b: Uint8Array): string {
  return `${b.length} bytes: ${hex(b.subarray(0, 12))}${b.length > 12 ? "…" : ""}`;
}

function describe(n: DerNode): string {
  switch (n.tag) {
    case TAG.OID: {
      const o = readOid(n);
      return OID_NAMES[o] ? `${o} (${OID_NAMES[o]})` : o;
    }
    case TAG.INTEGER:
      return n.value.length <= 8 ? readInteger(n).toString() : `0x${hex(n.value)}`;
    case TAG.BOOLEAN:
      return readBoolean(n) ? "TRUE" : "FALSE";
    case TAG.UTCTime: case TAG.GeneralizedTime:
      return readTime(n).toISOString();
    case TAG.UTF8String: case TAG.PrintableString: case TAG.IA5String:
      return JSON.stringify(new TextDecoder().decode(n.value));
    case TAG.BIT_STRING:
      return n.value.length ? `${n.value[0]} unused bits, ${preview(n.value.subarray(1))}` : "empty";
    case TAG.NULL:
      return "";
    default:
      return n.constructed ? `${n.children.length} element${n.children.length === 1 ? "" : "s"}` : preview(n.value);
  }
}

/** One row per element, depth first, as a certificate's tree is read. */
export function asn1Rows(der: Uint8Array): Asn1Row[] {
  const top = decode(der);
  const rows: Asn1Row[] = [];
  const walk = (n: DerNode, depth: number) => {
    const tag = n.cls === 2 ? `[${n.number}]` : UNIVERSAL[n.tag] ?? `tag 0x${n.tag.toString(16)}`;
    rows.push({ depth, offset: n.raw.byteOffset - top.raw.byteOffset, header: n.raw.length - n.value.length,
      length: n.value.length, tag, value: describe(n) });
    n.children.forEach((c) => walk(c, depth + 1));
  };
  walk(top, 0);
  return rows;
}
