/**
 * The encodings of Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-09 sections 5 and 6 (an
 * Internet-Draft of 2 December 2026, work in progress), with trust anchor IDs from tai.ts and the tree from
 * mtcTree.ts:
 * - the IDs a CA ID reserves: its logs, landmarks and landmark groups (sections 5.1 and 5.2);
 * - the CosignedSubtree a cosigner signs, and its cosignature, ML-DSA-44, -65 or -87 (sections 5.3.1 and 5.3.3);
 * - a log entry: the TBSCertificateLogEntry, which hashes the subject's key instead of carrying it, inside an
 *   MTCLogEntry (section 5.2.1), its textual encoding under the label section 5.2.2 defines (new in -09), and the
 *   entry hash a relying party rebuilds from a certificate, both as section 7.2 builds it and in its single pass;
 * - the MTCProof a certificate carries as its signature (section 6.2), read strictly;
 * - the serial number (log_number << 48) | index, and the certificate around it (section 6.2);
 * - the CA's own certificate (section 5.5), unsigned as RFC 9925 defines one.
 *
 * Nothing here signs a TBSCertificate: a Merkle Tree CA certifies by signing subtrees of its log. The draft has no
 * known answers for these encodings; mtcCert.test.ts holds them to the draft's text and to each other (checklist
 * row 4.4h.22).
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { keyUsageExt, KU, setByName, type SetName } from "./build";
import { bitString, boolean, concat, context, decode, expect, integer, octetString, oid, readInteger, readOid, seq, set, TAG, time, toPem, utf8String, type DerNode } from "./der";
import { verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { HASH_SIZE, isValidSubtree, leafHash } from "./mtcTree";
import { OID } from "./oids";
import { basicConstraints, keyUsage, readCertificate } from "./x509";
import { ID_RDNA_TRUST_ANCHOR_ID, MAX_TAI_BYTES, PEN_PREFIX, Reader, readRelativeOid, RELATIVE_OID_TAG, taiChild, taiName, taiToDotted } from "./tai";

/** id-alg-mtcProof, { id-pkix algorithms(6) 67 } (section 6.2). */
export const ID_ALG_MTC_PROOF = "1.3.6.1.5.5.7.6.67";
/** id-pe-mtcCertificationAuthority-SHA256, { id-pkix pe(1) 38 } (section 5.5). */
export const ID_PE_MTC_CA_SHA256 = "1.3.6.1.5.5.7.1.38";
/** RFC 9925 section 3.1: id-alg-unsigned. */
export const ID_ALG_UNSIGNED = "1.3.6.1.5.5.7.6.36";
/** RFC 9925 section 3.2: id-rdna-unsigned, the attribute of its placeholder issuer. */
export const ID_RDNA_UNSIGNED = "1.3.6.1.5.5.7.25.1";
/**
 * id-ml-dsa-44 (RFC 9881): the cosigners' algorithm unless another is chosen, and the keys of the log's other subjects
 * (on /ca the site's key is the end entity's, of any of the 21 algorithms; in CI's fixed worlds it is ML-DSA-44 too).
 */
export const ID_ML_DSA_44 = "2.16.840.1.101.3.4.3.17";
/** The cosigners' algorithms this model offers: ML-DSA, pure, with the empty context, each of FIPS 204's three sets. */
export const COSIGNER_SETS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const satisfies readonly SetName[];
export type CosignerSetName = (typeof COSIGNER_SETS)[number];

/** mtcMinSerial and mtcMaxSerial (section 5.5). */
export const MTC_MIN_SERIAL = 2n ** 48n;
export const MTC_MAX_SERIAL = 2n ** 64n - 1n;
/** A log holds at most 2^48 - 1 entries, and log numbers run from 1 to 65535 (section 5.2). */
export const MAX_LOG_ENTRIES = 2n ** 48n - 1n;
export const MAX_LOG_NUMBER = 65535;
/** MTCLogEntryType (section 5.2.1). */
export const ENTRY_TYPE = { nullEntry: 0, tbsCertEntry: 1 } as const;
/** An MTCLogEntry's size MUST NOT exceed 65535 bytes (section 5.2.1). */
export const MAX_ENTRY_BYTES = 65535;

// --- IDs (sections 5.1 and 5.2) --------------------------------------------------------------------------------------

/** {caID logs(0) N}: the ID of log N. */
export function logId(caId: Uint8Array, logNumber: number): Uint8Array {
  if (!(Number.isInteger(logNumber) && logNumber >= 1 && logNumber <= MAX_LOG_NUMBER)) throw new RangeError(`a log number is 1 to ${MAX_LOG_NUMBER}, not ${logNumber}`);
  return taiChild(caId, 0, logNumber);
}

/** {caID landmarks(1) N L}: landmark L of log N. */
export function landmarkId(caId: Uint8Array, logNumber: number, landmark: bigint | number): Uint8Array {
  return taiChild(caId, 1, logNumber, landmark);
}

/** {caID landmarkGroups(2) N L}: the group of landmark L of log N and the earlier ones. */
export function landmarkGroupId(caId: Uint8Array, logNumber: number, landmark: bigint | number): Uint8Array {
  return taiChild(caId, 2, logNumber, landmark);
}

/** Section 5.3.1: cosigner_name and log_origin, "oid/1.3.6.1.4.1." and the ID in dotted decimal. */
export function oidName(id: Uint8Array): string {
  return `oid/${PEN_PREFIX}.${taiToDotted(id)}`;
}

// --- Byte helpers for the TLS presentation language ------------------------------------------------------------------

const u16 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
function uint(v: bigint, bytes: number): Uint8Array {
  if (v < 0n || v >= 1n << BigInt(8 * bytes)) throw new RangeError(`${v} does not fit ${bytes} bytes`);
  const out = new Uint8Array(bytes);
  for (let i = bytes - 1, x = v; i >= 0; i--, x >>= 8n) out[i] = Number(x & 0xffn);
  return out;
}
function vector(b: Uint8Array, lengthBytes: number): Uint8Array {
  return concat(uint(BigInt(b.length), lengthBytes), b);
}
const ascii = (s: string) => new TextEncoder().encode(s);

// --- CosignedSubtree (section 5.3.1) ---------------------------------------------------------------------------------

/** "subtree/v1", a newline and a zero byte: 12 bytes. */
export const COSIGNED_SUBTREE_LABEL = ascii("subtree/v1\n\0");

export interface SubtreeSignatureInput {
  cosignerId: Uint8Array;
  logId: Uint8Array;
  start: bigint | number;
  end: bigint | number;
  subtreeHash: Uint8Array;
  /** Zero, as every signature an MTCProof carries uses (section 6.2), unless it is a checkpoint's. */
  timestamp?: bigint;
}

/** The CosignedSubtree a cosigner signs. */
export function encodeCosignedSubtree(s: SubtreeSignatureInput): Uint8Array {
  const start = BigInt(s.start);
  const end = BigInt(s.end);
  const timestamp = s.timestamp ?? 0n;
  if (!isValidSubtree(start, end)) throw new RangeError(`[${start}, ${end}) is not a valid subtree`);
  if (timestamp !== 0n && start !== 0n) throw new RangeError("a signature with a timestamp is over a checkpoint, [0, tree size)");
  if (s.subtreeHash.length !== HASH_SIZE) throw new RangeError(`a subtree hash is ${HASH_SIZE} bytes`);
  return concat(
    COSIGNED_SUBTREE_LABEL,
    vector(ascii(oidName(s.cosignerId)), 1),
    uint(timestamp, 8),
    vector(ascii(oidName(s.logId)), 1),
    uint(start, 8),
    uint(end, 8),
    s.subtreeHash,
  );
}

/**
 * What verifying a cosigner's signatures takes: its ID, its public key and its signature algorithm. Section 5.3.3: the
 * key specifies the algorithm, and a relying party that accepts a cosigner is configured with all of it.
 */
export interface CosignerKey {
  id: Uint8Array;
  publicKey: Uint8Array;
  set: MlDsaSet;
}

/** An ML-DSA cosigner: its ID, its keys, and its signature over a CosignedSubtree (pure ML-DSA, empty context). */
export interface Cosigner extends CosignerKey {
  sign(message: Uint8Array): Uint8Array;
}

/**
 * A cosigner of the ML-DSA set given. Section 5.3.3: to change its key or its algorithm, a cosigner operator deploys a
 * new cosigner with a new ID, so a cosigner keeps one set for its life.
 */
export function mlDsaCosigner(set: MlDsaSet, id: Uint8Array, seed: Uint8Array): Cosigner {
  const { publicKey, secretKey } = set.impl.keygen(seed);
  return { id, publicKey, set, sign: (message) => set.impl.sign(message, secretKey) };
}

export function mlDsa44Cosigner(id: Uint8Array, seed: Uint8Array): Cosigner {
  return mlDsaCosigner(setByName("ML-DSA-44"), id, seed);
}

/** A cosignature over a CosignedSubtree, verified with the cosigner's key and set; a signature of another set's length fails. */
export function verifyCosignature(key: Omit<CosignerKey, "id">, s: SubtreeSignatureInput, signature: Uint8Array): boolean {
  return verifyMlDsa(key.set, key.publicKey, encodeCosignedSubtree(s), signature);
}

// --- Log entries (section 5.2.1) and the entry hash (section 7.2) ----------------------------------------------------

export interface LogEntryExtension {
  type: number;
  data: Uint8Array;
}

/** The extensions field: a vector of type and data, in ascending type with no type twice. */
export function encodeLogEntryExtensions(extensions: readonly LogEntryExtension[]): Uint8Array {
  extensions.forEach((e, k) => {
    if (k > 0 && e.type <= extensions[k - 1].type) throw new RangeError(`log entry extension ${e.type} after ${extensions[k - 1].type}: ascending, no type twice`);
  });
  return vector(concat(...extensions.map((e) => concat(u16(e.type), vector(e.data, 2)))), 2);
}

function readLogEntryExtensions(wire: Uint8Array): LogEntryExtension[] {
  const r = new Reader(wire);
  const list = new Reader(r.vector(2));
  r.end("extensions");
  const out: LogEntryExtension[] = [];
  while (!list.done()) {
    const type = list.u16();
    if (out.length > 0 && type <= out[out.length - 1].type) throw new RangeError(`log entry extension ${type} after ${out[out.length - 1].type}: ascending, no type twice`);
    out.push({ type, data: list.vector(2) });
  }
  return out;
}

/** The fields of a TBSCertificate that a log entry keeps, each as its DER (the subject's whole SubjectPublicKeyInfo). */
export interface EntryFields {
  /** The [0] EXPLICIT version element, absent for v1. */
  version?: Uint8Array;
  issuer: Uint8Array;
  validity: Uint8Array;
  subject: Uint8Array;
  spki: Uint8Array;
  issuerUniqueId?: Uint8Array;
  subjectUniqueId?: Uint8Array;
  /** The [3] EXPLICIT extensions element. */
  extensions?: Uint8Array;
}

const none = new Uint8Array(0);

/**
 * The contents octets of a TBSCertificateLogEntry's DER: its fields' DER in order, the subject's key replaced by its
 * algorithm and the SHA-256 of its SubjectPublicKeyInfo. This is what tbs_cert_entry_data holds.
 */
export function tbsLogEntryContents(f: EntryFields): Uint8Array {
  const spki = expect(decode(f.spki), TAG.SEQUENCE, "SubjectPublicKeyInfo");
  return concat(f.version ?? none, f.issuer, f.validity, f.subject, spki.children[0].raw, octetString(sha256(f.spki)),
    f.issuerUniqueId ?? none, f.subjectUniqueId ?? none, f.extensions ?? none);
}

/** Section 5.2.2: the label of a TBSCertificateLogEntry in the textual encoding of RFC 7468. */
export const TBS_LOG_ENTRY_PEM_LABEL = "TBS CERTIFICATE LOG ENTRY";

/**
 * Section 5.2.2: a TBSCertificateLogEntry's DER with its identifier and length octets, which tbs_cert_entry_data
 * leaves out, and the same under its PEM label.
 */
export function tbsLogEntryDer(f: EntryFields): Uint8Array {
  return seq(tbsLogEntryContents(f));
}

export function tbsLogEntryPem(f: EntryFields): string {
  return toPem(TBS_LOG_ENTRY_PEM_LABEL, tbsLogEntryDer(f));
}

/** An MTCLogEntry of type tbs_cert_entry, or null_entry when no fields are given. */
export function encodeLogEntry(extensions: readonly LogEntryExtension[], fields?: EntryFields): Uint8Array {
  const entry = fields
    ? concat(encodeLogEntryExtensions(extensions), u16(ENTRY_TYPE.tbsCertEntry), tbsLogEntryContents(fields))
    : concat(encodeLogEntryExtensions(extensions), u16(ENTRY_TYPE.nullEntry));
  if (entry.length > MAX_ENTRY_BYTES) throw new RangeError(`a log entry is at most ${MAX_ENTRY_BYTES} bytes, this is ${entry.length}`);
  return entry;
}

/** The fields of a TBSCertificate, as a log entry keeps them, and the serial and algorithm it adds. */
export interface ReadTbs {
  fields: EntryFields;
  serial: bigint;
  signature: DerNode;
  nodes: DerNode[];
  spkiIndex: number;
}

export function readTbsCertificate(tbsCertificate: Uint8Array): ReadTbs {
  const nodes = expect(decode(tbsCertificate), TAG.SEQUENCE, "TBSCertificate").children;
  let i = 0;
  const version = nodes[0]?.tag === 0xa0 ? nodes[i++].raw : undefined;
  const serial = readInteger(nodes[i++]);
  const signature = expect(nodes[i++], TAG.SEQUENCE, "TBSCertificate.signature");
  const [issuer, validity, subject, spki] = [nodes[i++], nodes[i++], nodes[i++], nodes[i++]];
  if (!spki) throw new RangeError("the TBSCertificate ends before its subjectPublicKeyInfo");
  const rest = nodes.slice(i);
  const pick = (tag: number) => rest.find((n) => n.tag === tag)?.raw;
  return {
    fields: { version, issuer: issuer.raw, validity: validity.raw, subject: subject.raw, spki: spki.raw,
      issuerUniqueId: pick(0x81), subjectUniqueId: pick(0x82), extensions: pick(0xa3) },
    serial, signature, nodes, spkiIndex: i - 1,
  };
}

/** Section 7.2 steps 7 to 9: the entry hash of the log entry a certificate stands for, built in full. */
export function entryHash(tbsCertificate: Uint8Array, proofExtensionsWire: Uint8Array): Uint8Array {
  const { fields } = readTbsCertificate(tbsCertificate);
  const entry = concat(proofExtensionsWire, u16(ENTRY_TYPE.tbsCertEntry), tbsLogEntryContents(fields));
  return leafHash(entry);
}

/** Section 7.2's single pass: the same hash, written field by field from the TBSCertificate. */
export function entryHashSinglePass(tbsCertificate: Uint8Array, proofExtensionsWire: Uint8Array): Uint8Array {
  const { nodes, spkiIndex } = readTbsCertificate(tbsCertificate);
  const h = sha256.create();
  h.update(Uint8Array.of(0x00));
  h.update(proofExtensionsWire);
  h.update(u16(ENTRY_TYPE.tbsCertEntry));
  const first = nodes[0].tag === 0xa0 ? 1 : 0;
  if (first) h.update(nodes[0].raw);
  // Past serialNumber and signature: issuer, validity and subject.
  for (let k = first + 2; k < spkiIndex; k++) h.update(nodes[k].raw);
  const spki = nodes[spkiIndex];
  h.update(spki.children[0].raw);
  h.update(Uint8Array.of(0x04, HASH_SIZE));
  h.update(sha256(spki.raw));
  for (let k = spkiIndex + 1; k < nodes.length; k++) h.update(nodes[k].raw);
  return h.digest();
}

// --- MTCProof (section 6.2) ------------------------------------------------------------------------------------------

export interface Cosignature {
  cosignerId: Uint8Array;
  signature: Uint8Array;
}

export interface MtcProof {
  extensions: LogEntryExtension[];
  /** The extensions field as it was on the wire, length included: what the entry hash takes. */
  extensionsWire: Uint8Array;
  start: bigint;
  end: bigint;
  /** The inclusion proof's hashes, concatenated. */
  inclusionProof: Uint8Array;
  signatures: Cosignature[];
}

/** Section 6.2's order of cosigner IDs: shorter first, then lexicographic. */
export function compareCosignerIds(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

/** Encodes an MTCProof, its cosignatures put in section 6.2's order; a cosigner ID twice is refused. */
export function encodeMtcProof(p: Omit<MtcProof, "extensionsWire">, options: { keepOrder?: boolean } = {}): Uint8Array {
  const signatures = options.keepOrder ? p.signatures : [...p.signatures].sort((a, b) => compareCosignerIds(a.cosignerId, b.cosignerId));
  if (!options.keepOrder) {
    signatures.forEach((s, k) => {
      if (k > 0 && compareCosignerIds(signatures[k - 1].cosignerId, s.cosignerId) === 0) throw new RangeError("a cosigner ID appears twice");
    });
  }
  return concat(
    encodeLogEntryExtensions(p.extensions),
    uint(p.start, 6),
    uint(p.end, 6),
    vector(p.inclusionProof, 2),
    vector(concat(...signatures.map((s) => concat(vector(s.cosignerId, 1), vector(s.signature, 2)))), 3),
  );
}

/** Reads an MTCProof, refusing what section 6.2 says a parser MUST reject, and anything after it. */
export function decodeMtcProof(bytes: Uint8Array): MtcProof {
  const r = new Reader(bytes);
  const extensionsLength = Number(new Reader(bytes).uint(2));
  const extensionsWire = r.take(2 + extensionsLength);
  const extensions = readLogEntryExtensions(extensionsWire);
  const start = r.uint(6);
  const end = r.uint(6);
  const inclusionProof = r.vector(2);
  const list = new Reader(r.vector(3));
  r.end("MTCProof");
  const signatures: Cosignature[] = [];
  while (!list.done()) {
    const cosignerId = list.vector(1);
    if (cosignerId.length === 0) throw new RangeError("a cosigner_id is not empty");
    const previous = signatures[signatures.length - 1];
    if (previous) {
      const order = compareCosignerIds(previous.cosignerId, cosignerId);
      if (order === 0) throw new RangeError("a cosigner_id appears twice");
      if (order > 0) throw new RangeError("the cosigner_ids are not in order: shorter first, then lexicographic");
    }
    signatures.push({ cosignerId, signature: list.vector(2) });
  }
  return { extensions, extensionsWire, start, end, inclusionProof, signatures };
}

// --- Serial numbers and certificates (section 6.2) -------------------------------------------------------------------

/** (log_number << 48) | index. */
export function mtcSerial(logNumber: number, index: bigint | number): bigint {
  const i = BigInt(index);
  if (!(Number.isInteger(logNumber) && logNumber >= 1 && logNumber <= MAX_LOG_NUMBER)) throw new RangeError(`a log number is 1 to ${MAX_LOG_NUMBER}, not ${logNumber}`);
  if (i < 0n || i >= MAX_LOG_ENTRIES) throw new RangeError(`an index is below 2^48 - 1, not ${i}`);
  return (BigInt(logNumber) << 48n) | i;
}

/** Section 7.2 step 5: the log number and index of a serial, without judging them. */
export function splitSerial(serial: bigint): { logNumber: bigint; index: bigint } {
  return { logNumber: serial >> 48n, index: serial & (2n ** 48n - 1n) };
}

const mtcProofAlgorithm = () => seq(oid(ID_ALG_MTC_PROOF));

/** The TBSCertificate of a Merkle Tree certificate: the entry's fields, its serial, and id-alg-mtcProof. */
export function mtcTbsCertificate(fields: EntryFields, serial: bigint): Uint8Array {
  return seq(fields.version ?? none, integer(serial), mtcProofAlgorithm(), fields.issuer, fields.validity, fields.subject, fields.spki,
    fields.issuerUniqueId ?? none, fields.subjectUniqueId ?? none, fields.extensions ?? none);
}

/** A Merkle Tree certificate: the TBSCertificate, id-alg-mtcProof again, and the MTCProof as the signature value. */
export function mtcCertificate(fields: EntryFields, serial: bigint, proof: Uint8Array): Uint8Array {
  return seq(mtcTbsCertificate(fields, serial), mtcProofAlgorithm(), bitString(proof));
}

// --- The CA certificate (section 5.5, RFC 9925) ----------------------------------------------------------------------

/** RFC 9925 section 3.2's placeholder issuer: one RDN of id-rdna-unsigned with an empty UTF8String. */
export function unsignedPlaceholderName(): Uint8Array {
  return seq(set(seq(oid(ID_RDNA_UNSIGNED), utf8String(""))));
}

export interface CaCertificateInput {
  caId: Uint8Array;
  /** The CA cosigner's public key. */
  cosignerPublicKey: Uint8Array;
  /** The CA cosigner's ML-DSA set: its key's algorithm, and the extension's sigAlg. */
  cosignerSet: MlDsaSet;
  minSerial: bigint;
  maxSerial: bigint;
  notBefore: Date;
  notAfter: Date;
  serial?: bigint;
}

/** The MTCCertificationAuthority extension's value: the CA cosigner's signature algorithm (sigAlg) and the serial range. */
export function mtcCaExtensionValue(sigAlg: MlDsaSet, minSerial: bigint, maxSerial: bigint): Uint8Array {
  for (const s of [minSerial, maxSerial]) if (s < MTC_MIN_SERIAL || s > MTC_MAX_SERIAL) throw new RangeError(`a serial bound is 2^48 to 2^64 - 1, not ${s}`);
  return seq(seq(oid(sigAlg.oid)), integer(minSerial), integer(maxSerial));
}

/**
 * Section 5.5: the CA's certificate, its subject the CA ID's name and its key the CA cosigner's, with the critical
 * Merkle Tree CA extension, keyCertSign and cA, and the CA ID as its key identifier. Unsigned (RFC 9925): id-alg-unsigned
 * inside and out, a BIT STRING of length zero, the placeholder issuer, and no authority key identifier.
 */
export function mtcCaCertificate(c: CaCertificateInput): Uint8Array {
  if (c.caId.length > MAX_TAI_BYTES) throw new RangeError("a CA ID is a trust anchor ID");
  const unsigned = seq(oid(ID_ALG_UNSIGNED));
  if (c.cosignerPublicKey.length !== c.cosignerSet.pkBytes) throw new RangeError(`an ${c.cosignerSet.name} public key is ${c.cosignerSet.pkBytes} bytes`);
  const extensions = [
    seq(oid(ID_PE_MTC_CA_SHA256), boolean(true), octetString(mtcCaExtensionValue(c.cosignerSet, c.minSerial, c.maxSerial))),
    keyUsageExt([KU.keyCertSign]),
    seq(oid(OID.basicConstraints), boolean(true), octetString(seq(boolean(true)))),
    seq(oid(OID.subjectKeyIdentifier), octetString(octetString(c.caId))),
  ];
  const tbs = seq(
    context(0, integer(2)),
    integer(c.serial ?? 1n),
    unsigned,
    unsignedPlaceholderName(),
    seq(time(c.notBefore), time(c.notAfter)),
    taiName(c.caId),
    seq(seq(oid(c.cosignerSet.oid)), bitString(c.cosignerPublicKey)),
    context(3, seq(...extensions)),
  );
  return seq(tbs, unsigned, bitString(new Uint8Array(0)));
}

/**
 * What a relying party takes from a CA certificate (section 7.1): the CA ID, the cosigner's key and the serial range,
 * and the cosigner's algorithm: section 7.1 determines the CA cosigner from the subject public key and the Merkle Tree CA
 * extension, whose sigAlg names it (section 5.5). The OID is the extension's.
 */
export interface MtcCa {
  caId: Uint8Array;
  cosignerPublicKey: Uint8Array;
  cosignerAlgorithm: string;
  minSerial: bigint;
  maxSerial: bigint;
}

/** Reads a CA certificate as section 5.5 defines one, refusing one without the critical extension. */
export function readMtcCaCertificate(der: Uint8Array): MtcCa {
  const top = expect(decode(der), TAG.SEQUENCE, "Certificate").children;
  const { fields, nodes } = readTbsCertificate(top[0].raw);
  const subject = decode(fields.subject);
  const atv = subject.children.length === 1 && subject.children[0].children.length === 1 ? subject.children[0].children[0] : undefined;
  if (!atv || readOid(atv.children[0]) !== ID_RDNA_TRUST_ANCHOR_ID || atv.children[1].tag !== RELATIVE_OID_TAG) {
    throw new RangeError("the subject is not a CA ID's name: one RDN of one id-rdna-trustAnchorID, a RELATIVE-OID");
  }
  // Section 7.1: a RELATIVE-OID may be any length, but a CA ID is a trust anchor ID, at most 32 bytes.
  const caId = readRelativeOid(atv.children[1]);
  const spki = decode(fields.spki);
  const extList = nodes.find((n) => n.tag === 0xa3)?.children[0].children ?? [];
  const ext = extList.find((e) => readOid(e.children[0]) === ID_PE_MTC_CA_SHA256);
  if (!ext) throw new RangeError("no Merkle Tree CA extension");
  if (!(ext.children.length === 3 && ext.children[1].tag === TAG.BOOLEAN && ext.children[1].value[0] === 0xff)) {
    throw new RangeError("the Merkle Tree CA extension is not marked critical");
  }
  const value = expect(decode(ext.children[ext.children.length - 1].value), TAG.SEQUENCE, "MTCCertificationAuthority").children;
  const minSerial = readInteger(value[1]);
  const maxSerial = readInteger(value[2]);
  // Section 5.5: minSerial and maxSerial are INTEGER (mtcMinSerial..mtcMaxSerial), 2^48 to 2^64 - 1.
  for (const [name, s] of [["minSerial", minSerial], ["maxSerial", maxSerial]] as const) {
    if (s < MTC_MIN_SERIAL || s > MTC_MAX_SERIAL) throw new RangeError(`section 5.5: ${name} is 2^48 to 2^64 - 1, not ${s}`);
  }
  // Section 5.5: the key usage extension MUST be present and assert keyCertSign, and the basic constraints extension
  // MUST be present with cA TRUE. (BoringSSL checks a trust anchor's keyUsage only if it is present, so it takes a CA
  // certificate without one; mtcFromBoringssl.test.ts pins that difference.)
  const cert = readCertificate(der);
  const bc = basicConstraints(cert);
  if (!bc) throw new RangeError("section 5.5: the basic constraints extension is missing");
  if (!bc.cA) throw new RangeError("section 5.5: the basic constraints extension does not set cA");
  const usages = keyUsage(cert);
  if (!usages) throw new RangeError("section 5.5: the key usage extension is missing");
  if (!usages.includes("keyCertSign")) throw new RangeError("section 5.5: the key usage extension does not assert keyCertSign");
  return {
    caId,
    cosignerPublicKey: spki.children[1].value.subarray(1),
    cosignerAlgorithm: readOid(expect(value[0], TAG.SEQUENCE, "sigAlg").children[0]),
    minSerial,
    maxSerial,
  };
}
