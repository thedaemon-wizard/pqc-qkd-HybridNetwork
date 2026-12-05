/**
 * The encodings of Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-09 sections 5 and 6, with RFC 9925
 * for the CA certificate (checklist row 4.4h.22). The draft publishes no known answers for these structures, so they
 * are held to its text: its examples of IDs and names, the layout each structure is defined with, and the two ways
 * section 7.2 gives of computing an entry hash, which must agree.
 */
import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { keyUsageExt, KU, name, setByName } from "./build";
import { OID } from "./oids";
import { bitString, context, decode, hex, integer, oid, pemBlocks, readOid, seq, time } from "./der";
import {
  compareCosignerIds,
  COSIGNED_SUBTREE_LABEL,
  decodeMtcProof,
  encodeCosignedSubtree,
  encodeLogEntry,
  encodeMtcProof,
  entryHash,
  entryHashSinglePass,
  ID_ALG_MTC_PROOF,
  ID_ALG_UNSIGNED,
  ID_ML_DSA_44,
  ID_PE_MTC_CA_SHA256,
  ID_RDNA_UNSIGNED,
  landmarkGroupId,
  landmarkId,
  logId,
  mlDsa44Cosigner,
  mlDsaCosigner,
  TBS_LOG_ENTRY_PEM_LABEL,
  tbsLogEntryDer,
  tbsLogEntryPem,
  MTC_MAX_SERIAL,
  MTC_MIN_SERIAL,
  mtcCaCertificate,
  mtcCertificate,
  mtcSerial,
  oidName,
  readMtcCaCertificate,
  splitSerial,
  tbsLogEntryContents,
  unsignedPlaceholderName,
  verifyCosignature,
  type EntryFields,
} from "./mtcCert";
import { leafHash, MerkleTree, joinHashes } from "./mtcTree";
import { encodePattern, matchCandidate, patternFromText, taiFromDotted, taiName, taiToDotted } from "./tai";
import { readCertificate } from "./x509";

const caId = taiFromDotted("32473.1");
const seed = (n: number) => new Uint8Array(32).fill(n);
const spkiOf = (algorithm: string, key: Uint8Array) => seq(seq(oid(algorithm)), bitString(key));
const subjectKey = ml_dsa44.keygen(seed(7)).publicKey;
const fields: EntryFields = {
  version: context(0, integer(2)),
  issuer: taiName(caId),
  validity: seq(time(new Date("2026-12-01T00:00:00Z")), time(new Date("2026-12-08T00:00:00Z"))),
  subject: name("mtc.example (simulated)"),
  spki: spkiOf(ID_ML_DSA_44, subjectKey),
  extensions: context(3, seq(keyUsageExt([KU.digitalSignature]))),
};
const ascii = (s: string) => new TextEncoder().encode(s);

describe("IDs, draft-09 sections 5.1, 5.2, 5.3.1 and 8.2", () => {
  it("names a log, a landmark and a landmark group under the CA ID, as section 8.2's examples do", () => {
    const ca = taiFromDotted("32473.100");
    expect(taiToDotted(logId(ca, 1))).toBe("32473.100.0.1");
    expect(taiToDotted(landmarkId(ca, 8, 42))).toBe("32473.100.1.8.42");
    expect(taiToDotted(landmarkGroupId(ca, 8, 42))).toBe("32473.100.2.8.42");
    expect(() => logId(ca, 0)).toThrow(/1 to 65535/);
    expect(() => logId(ca, 65536)).toThrow(/1 to 65535/);
  });

  it("section 5.3.1: the trust anchor ID 32473.1 is the name oid/1.3.6.1.4.1.32473.1", () => {
    expect(oidName(caId)).toBe("oid/1.3.6.1.4.1.32473.1");
  });

  it("section 8.2.1: a relying party at landmark 42 of log 8 matches standalone certificates and landmark-relative ones up to 42", () => {
    const ca = taiFromDotted("32473.100");
    const requested = [landmarkGroupId(ca, 8, 42)];
    const standalone = { id: ca, groups: [encodePattern(patternFromText("32473.100.2.{0-}.{0-}"))] };
    const relative = (l: number) => ({ id: landmarkId(ca, 8, l), groups: [encodePattern(patternFromText(`32473.100.2.8.{${l}-}`))] });
    expect(matchCandidate(standalone, requested)?.by).toBe("group");
    expect(matchCandidate(relative(42), requested)?.by).toBe("group");
    expect(matchCandidate(relative(23), requested)?.by).toBe("group");
    expect(matchCandidate(relative(43), requested)).toBeNull();
    // Too stale, it sends the CA ID alone, which only the standalone certificate's own ID matches.
    expect(matchCandidate(standalone, [ca])?.by).toBe("id");
    expect(matchCandidate(relative(42), [ca])).toBeNull();
  });
});

describe("CosignedSubtree and its ML-DSA cosignature, sections 5.3.1 and 5.3.3", () => {
  const tree = new MerkleTree(Array.from({ length: 13 }, (_, i) => ascii(`entry ${i}`)));
  const input = { cosignerId: caId, logId: logId(caId, 1), start: 8, end: 13, subtreeHash: tree.hash(8, 13) };

  it("is the label, the cosigner's name, a zero timestamp, the log's origin, start, end and the subtree hash", () => {
    const b = encodeCosignedSubtree(input);
    const name = ascii("oid/1.3.6.1.4.1.32473.1");
    const origin = ascii("oid/1.3.6.1.4.1.32473.1.0.1");
    expect(hex(b.subarray(0, 12))).toBe(hex(ascii("subtree/v1\n\0")));
    expect(hex(COSIGNED_SUBTREE_LABEL)).toBe("737562747265652f76310a00");
    let at = 12;
    expect(b[at]).toBe(name.length);
    expect(hex(b.subarray(at + 1, at + 1 + name.length))).toBe(hex(name));
    at += 1 + name.length;
    expect(hex(b.subarray(at, at + 8))).toBe("0000000000000000");
    at += 8;
    expect(b[at]).toBe(origin.length);
    at += 1 + origin.length;
    expect(hex(b.subarray(at, at + 16))).toBe("0000000000000008" + "000000000000000d");
    expect(hex(b.subarray(at + 16))).toBe(hex(tree.hash(8, 13)));
    expect(b.length).toBe(12 + 1 + name.length + 8 + 1 + origin.length + 16 + 32);
  });

  it("refuses an interval that is not a subtree, and a timestamp on anything but a checkpoint", () => {
    expect(() => encodeCosignedSubtree({ ...input, start: 5 })).toThrow(/not a valid subtree/);
    expect(() => encodeCosignedSubtree({ ...input, timestamp: 1n })).toThrow(/checkpoint/);
    expect(encodeCosignedSubtree({ ...input, start: 0, subtreeHash: tree.hash(0, 13), timestamp: 1_764_547_200n }).length).toBeGreaterThan(0);
  });

  it("an ML-DSA-44 cosignature is 2420 bytes, verifies, and fails for another subtree hash or another log", () => {
    const cosigner = mlDsa44Cosigner(caId, seed(1));
    const signature = cosigner.sign(encodeCosignedSubtree(input));
    expect(signature.length).toBe(2420);
    expect(verifyCosignature(cosigner, input, signature)).toBe(true);
    expect(verifyCosignature(cosigner, { ...input, subtreeHash: tree.hash(0, 8) }, signature)).toBe(false);
    expect(verifyCosignature(cosigner, { ...input, logId: logId(caId, 2) }, signature)).toBe(false);
  });

  it.each([["ML-DSA-65", 3309], ["ML-DSA-87", 4627]] as const)("an %s cosignature is %i bytes (FIPS 204), verifies with its set and not with another's", (set, bytes) => {
    const cosigner = mlDsaCosigner(setByName(set), caId, seed(1));
    const signature = cosigner.sign(encodeCosignedSubtree(input));
    expect([cosigner.publicKey.length, signature.length]).toEqual([setByName(set).pkBytes, bytes]);
    expect(verifyCosignature(cosigner, input, signature)).toBe(true);
    expect(verifyCosignature({ ...cosigner, set: setByName("ML-DSA-44") }, input, signature)).toBe(false);
    expect(verifyCosignature(cosigner, { ...input, subtreeHash: tree.hash(0, 8) }, signature)).toBe(false);
  });
});

describe("log entries and the entry hash, sections 5.2.1 and 7.2", () => {
  const proofExtensions = [{ type: 7, data: ascii("an extension") }];

  it("a log entry keeps the subject key's algorithm and the SHA-256 of its SubjectPublicKeyInfo, not the key", () => {
    const contents = tbsLogEntryContents(fields);
    const algorithm = seq(oid(ID_ML_DSA_44));
    expect(hex(contents)).toContain(hex(algorithm) + "0420" + hex(sha256(fields.spki)));
    expect(hex(contents)).not.toContain(hex(subjectKey.subarray(0, 64)));
    // An ML-DSA-87 key is 2592 bytes; the entry stays small (section 5.2.1).
    const big = encodeLogEntry([], { ...fields, spki: spkiOf("2.16.840.1.101.3.4.3.19", ml_dsa87.keygen(seed(9)).publicKey) });
    expect(big.length).toBeLessThan(400);
  });

  it("section 5.2.2: a TBSCertificateLogEntry under the PEM label TBS CERTIFICATE LOG ENTRY is its DER with the identifier and length octets that tbs_cert_entry_data leaves out", () => {
    const contents = tbsLogEntryContents(fields);
    const pem = tbsLogEntryPem(fields);
    expect(TBS_LOG_ENTRY_PEM_LABEL).toBe("TBS CERTIFICATE LOG ENTRY");
    expect(pem.startsWith("-----BEGIN TBS CERTIFICATE LOG ENTRY-----\n")).toBe(true);
    expect(pem.trimEnd().endsWith("-----END TBS CERTIFICATE LOG ENTRY-----")).toBe(true);
    const der = pemBlocks(pem, TBS_LOG_ENTRY_PEM_LABEL)[0];
    expect(hex(der)).toBe(hex(tbsLogEntryDer(fields)));
    const node = decode(der);
    expect(node.tag).toBe(0x30);
    expect(hex(node.raw.subarray(node.raw.length - contents.length))).toBe(hex(contents));
    expect(der.length - contents.length).toBe(contents.length < 128 ? 2 : contents.length < 256 ? 3 : 4);
    // The log entry the CA hashes carries the contents only, after its extensions and type.
    expect(hex(encodeLogEntry([], fields))).toBe("0000" + "0001" + hex(contents));
  });

  it("a null entry is the extensions and type 0; extensions are in ascending type, none twice", () => {
    expect(hex(encodeLogEntry([]))).toBe("0000" + "0000");
    expect(() => encodeLogEntry([{ type: 2, data: new Uint8Array(0) }, { type: 1, data: new Uint8Array(0) }])).toThrow(/ascending/);
    expect(() => encodeLogEntry([{ type: 1, data: new Uint8Array(0) }, { type: 1, data: new Uint8Array(0) }])).toThrow(/ascending/);
  });

  it.each([
    ["a v3 certificate with extensions", fields, proofExtensions],
    ["no log entry extensions", fields, []],
    ["a v1 certificate, no extensions", { ...fields, version: undefined, extensions: undefined }, proofExtensions],
    ["a subject unique ID", { ...fields, subjectUniqueId: context(2, Uint8Array.of(0, 0xab), false) }, proofExtensions],
  ] as const)("section 7.2's entry hash, built in full and in one pass, is the leaf hash of the log entry: %s", (_, f, ext) => {
    const proof = decodeMtcProof(encodeMtcProof({ extensions: [...ext], start: 0n, end: 1n, inclusionProof: new Uint8Array(0), signatures: [] }));
    const tbs = decode(mtcCertificate(f as EntryFields, mtcSerial(1, 0), new Uint8Array(0))).children[0].raw;
    const expected = leafHash(encodeLogEntry(ext, f as EntryFields));
    expect(hex(entryHash(tbs, proof.extensionsWire))).toBe(hex(expected));
    expect(hex(entryHashSinglePass(tbs, proof.extensionsWire))).toBe(hex(expected));
  });
});

describe("MTCProof, section 6.2", () => {
  const ids = ["32473.1", "32473.2", "2187.5", "1.2.3"].map(taiFromDotted);
  const signatures = ids.map((cosignerId, k) => ({ cosignerId, signature: Uint8Array.of(k) }));
  const tree = new MerkleTree(Array.from({ length: 13 }, (_, i) => ascii(`entry ${i}`)));
  const proof = { extensions: [{ type: 1, data: Uint8Array.of(1, 2) }], start: 8n, end: 13n, inclusionProof: joinHashes(tree.inclusionProof(8, 13, 10)), signatures };

  it("round-trips, its cosignatures put shorter ID first, then lexicographic", () => {
    const decoded = decodeMtcProof(encodeMtcProof(proof));
    expect(decoded.start).toBe(8n);
    expect(decoded.end).toBe(13n);
    expect(hex(decoded.inclusionProof)).toBe(hex(proof.inclusionProof));
    expect(decoded.signatures.map((s) => taiToDotted(s.cosignerId))).toEqual(["1.2.3", "2187.5", "32473.1", "32473.2"]);
    expect(hex(decoded.extensionsWire)).toBe("0006" + "0001" + "0002" + "0102");
    for (let k = 1; k < decoded.signatures.length; k++) expect(compareCosignerIds(decoded.signatures[k - 1].cosignerId, decoded.signatures[k].cosignerId)).toBeLessThan(0);
  });

  it("is refused out of order, with a cosigner twice, with an empty cosigner ID, with bytes left over or cut short", () => {
    const unsorted = encodeMtcProof(proof, { keepOrder: true });
    expect(() => decodeMtcProof(unsorted)).toThrow(/not in order/);
    const twice = encodeMtcProof({ ...proof, signatures: [signatures[0], signatures[0]] }, { keepOrder: true });
    expect(() => decodeMtcProof(twice)).toThrow(/twice/);
    expect(() => encodeMtcProof({ ...proof, signatures: [signatures[0], signatures[0]] })).toThrow(/twice/);
    const emptyId = encodeMtcProof({ ...proof, signatures: [{ cosignerId: new Uint8Array(0), signature: Uint8Array.of(1) }] }, { keepOrder: true });
    expect(() => decodeMtcProof(emptyId)).toThrow(/not empty/);
    const ok = encodeMtcProof(proof);
    expect(() => decodeMtcProof(Uint8Array.from([...ok, 0]))).toThrow(/left after/);
    expect(() => decodeMtcProof(ok.subarray(0, ok.length - 1))).toThrow();
    expect(() => encodeMtcProof({ ...proof, end: 2n ** 48n })).toThrow(/6 bytes/);
  });
});

describe("serial numbers and the certificate, section 6.2", () => {
  it("the serial is (log_number << 48) | index, from 2^48 to at most 2^64 - 1", () => {
    expect(mtcSerial(1, 0)).toBe(MTC_MIN_SERIAL);
    expect(mtcSerial(65535, 2n ** 48n - 2n)).toBeLessThanOrEqual(MTC_MAX_SERIAL);
    expect(splitSerial(mtcSerial(3, 12345))).toEqual({ logNumber: 3n, index: 12345n });
    // From log 32768 the top bit is set, so the DER INTEGER takes a leading zero: 9 contents octets.
    expect(hex(integer(mtcSerial(32768, 0)))).toBe("0209" + "00" + "8000000000000000");
    expect(() => mtcSerial(0, 0)).toThrow();
    expect(() => mtcSerial(1, 2n ** 48n - 1n)).toThrow();
  });

  it("names id-alg-mtcProof without parameters inside and out, carries the MTCProof as its signature, and reads as X.509", () => {
    const proofBytes = encodeMtcProof({ extensions: [], start: 0n, end: 1n, inclusionProof: new Uint8Array(0), signatures: [] });
    const der = mtcCertificate(fields, mtcSerial(1, 0), proofBytes);
    const cert = readCertificate(der);
    expect(cert.innerAlgorithm.children.map((n) => readOid(n))).toEqual([ID_ALG_MTC_PROOF]);
    expect(hex(cert.outerAlgorithm.raw)).toBe(hex(cert.innerAlgorithm.raw));
    expect(hex(cert.signature)).toBe(hex(proofBytes));
    expect(cert.serial).toBe(MTC_MIN_SERIAL);
    expect(hex(cert.issuer.raw)).toBe(hex(taiName(caId)));
    expect(hex(cert.publicKey)).toBe(hex(subjectKey));
  });
});

describe("the CA certificate, section 5.5 and RFC 9925", () => {
  const cosigner = mlDsa44Cosigner(caId, seed(1));
  const input = { caId, cosignerPublicKey: cosigner.publicKey, cosignerSet: cosigner.set, minSerial: MTC_MIN_SERIAL, maxSerial: MTC_MAX_SERIAL, notBefore: new Date("2026-12-01T00:00:00Z"), notAfter: new Date("2027-12-01T00:00:00Z") };

  it("is unsigned as RFC 9925 says: id-alg-unsigned inside and out, a BIT STRING of length zero, the placeholder issuer", () => {
    const der = mtcCaCertificate(input);
    const top = decode(der).children;
    expect(top[1].children.map((n) => readOid(n))).toEqual([ID_ALG_UNSIGNED]);
    expect(hex(top[2].raw)).toBe("030100");
    const cert = readCertificate(der);
    expect(hex(cert.innerAlgorithm.raw)).toBe(hex(top[1].raw));
    // RFC 9925 section 3.2: 1.3.6.1.5.5.7.25.1=#0C00.
    expect(hex(cert.issuer.raw)).toBe(hex(unsignedPlaceholderName()));
    const atv = cert.issuer.children[0].children[0].children;
    expect([readOid(atv[0]), hex(atv[1].raw)]).toEqual([ID_RDNA_UNSIGNED, "0c00"]);
  });

  it("has the CA ID's name, the cosigner's key, the critical Merkle Tree CA extension, keyCertSign, cA and the CA ID as key identifier, and no authority key identifier", () => {
    const cert = readCertificate(mtcCaCertificate(input));
    expect(hex(cert.subject.raw)).toBe(hex(taiName(caId)));
    expect(hex(cert.publicKey)).toBe(hex(cosigner.publicKey));
    const byOid = Object.fromEntries(cert.extensions.map((e) => [e.oid, e]));
    expect(byOid[ID_PE_MTC_CA_SHA256].critical).toBe(true);
    const value = decode(byOid[ID_PE_MTC_CA_SHA256].value).children;
    expect(readOid(value[0].children[0])).toBe(ID_ML_DSA_44);
    // keyCertSign alone: a BIT STRING with 2 unused bits and 0x04 (RFC 5280's key usage extension).
    expect(hex(byOid[OID.keyUsage].value)).toBe("03020204");
    expect(hex(byOid[OID.basicConstraints].value)).toBe("30030101ff");
    expect(hex(byOid[OID.subjectKeyIdentifier].value)).toBe("04" + "04" + hex(caId));
    expect(byOid[OID.authorityKeyIdentifier]).toBeUndefined();
  });

  it("reads back as a relying party's configuration, and is refused without the critical extension", () => {
    const ca = readMtcCaCertificate(mtcCaCertificate({ ...input, minSerial: mtcSerial(1, 0), maxSerial: mtcSerial(1, 2n ** 48n - 2n) }));
    expect(taiToDotted(ca.caId)).toBe("32473.1");
    expect(ca.cosignerAlgorithm).toBe(ID_ML_DSA_44);
    expect(hex(ca.cosignerPublicKey)).toBe(hex(cosigner.publicKey));
    expect([ca.minSerial, ca.maxSerial]).toEqual([2n ** 48n, 2n ** 49n - 2n]);
    const der = mtcCaCertificate(input);
    const flipped = der.slice();
    const at = hex(der).indexOf(hex(oid(ID_PE_MTC_CA_SHA256)) + "0101ff") / 2 + oid(ID_PE_MTC_CA_SHA256).length + 2;
    flipped[at] = 0x00;
    expect(() => readMtcCaCertificate(flipped)).toThrow(/not marked critical/);
    expect(() => mtcCaCertificate({ ...input, minSerial: 1n })).toThrow(/2\^48/);
    // The subject's RELATIVE-OID must be a trust anchor ID (section 7.1): a component with a redundant leading byte is not.
    expect(() => readMtcCaCertificate(mtcCaCertificate({ ...input, caId: Uint8Array.of(0x80, 0x01) }))).toThrow(/not minimally encoded/);
    expect(() => mtcCaCertificate({ ...input, caId: new Uint8Array(33).fill(1) })).toThrow(/trust anchor ID/);
  });

  it("is refused when it fails what section 5.5 asks of a CA certificate: the serial range, basic constraints with cA, key usage with keyCertSign", () => {
    const der = mtcCaCertificate(input);
    const swap = (from: string, to: string) => {
      const h = hex(der);
      expect(h.split(from).length - 1, from).toBe(1);
      return Uint8Array.from(h.replace(from, to).match(/../g)!.map((b) => parseInt(b, 16)));
    };
    expect(readMtcCaCertificate(der).minSerial).toBe(MTC_MIN_SERIAL);
    // minSerial 2^48 is INTEGER 01 00 .. 00; 81 00 .. 00 is negative, below the range.
    expect(() => readMtcCaCertificate(swap("020701000000000000", "020781000000000000"))).toThrow(/section 5\.5: minSerial/);
    // maxSerial 2^64 - 1 is INTEGER 00 FF .. FF; 01 FF .. FF is past it.
    expect(() => readMtcCaCertificate(swap("020900ffffffffffffffff", "020901ffffffffffffffff"))).toThrow(/section 5\.5: maxSerial/);
    // basicConstraints (id-ce 19) renamed cRLNumber (id-ce 20): none is left.
    expect(() => readMtcCaCertificate(swap("0603551d130101ff", "0603551d140101ff"))).toThrow(/basic constraints extension is missing/);
    // cA FALSE.
    expect(() => readMtcCaCertificate(swap("040530030101ff", "04053003010100"))).toThrow(/does not set cA/);
    // keyUsage (id-ce 15) renamed privateKeyUsagePeriod (id-ce 16): none is left.
    expect(() => readMtcCaCertificate(swap("0603551d0f0101ff", "0603551d100101ff"))).toThrow(/key usage extension is missing/);
    // digitalSignature instead of keyCertSign.
    expect(() => readMtcCaCertificate(swap("040403020204", "040403020780"))).toThrow(/does not assert keyCertSign/);
  });

  it.each(["ML-DSA-65", "ML-DSA-87"] as const)("with an %s cosigner, names that set in its key and in the extension's sigAlg, and reads back with it", (setName) => {
    const set = setByName(setName);
    const other = mlDsaCosigner(set, caId, seed(2));
    const der = mtcCaCertificate({ ...input, cosignerPublicKey: other.publicKey, cosignerSet: set });
    const cert = readCertificate(der);
    expect(cert.spkiOid).toBe(set.oid);
    const ext = cert.extensions.find((e) => e.oid === ID_PE_MTC_CA_SHA256)!;
    expect(readOid(decode(ext.value).children[0].children[0])).toBe(set.oid);
    const ca = readMtcCaCertificate(der);
    expect([ca.cosignerAlgorithm, hex(ca.cosignerPublicKey)]).toEqual([set.oid, hex(other.publicKey)]);
    // A key of another set's length is refused rather than written under this set's name.
    expect(() => mtcCaCertificate({ ...input, cosignerSet: set })).toThrow(new RegExp(`${setName} public key is ${set.pkBytes} bytes`));
  });
});
