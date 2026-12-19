/**
 * BoringSSL's Merkle Tree certificate test data through /ca's relying party (checklist row 4.4h.68).
 *
 * With BORINGSSL_MTC_DIR naming a directory that holds crypto/x509/test/mtc of google/boringssl (Apache-2.0) at the
 * commit BORINGSSL_COMMIT names, which the CI job frontend fetches file by file and checks against
 * tools/boringssl-mtc/files.sha256 (the demo configurations, which carry test-only private keys, are not fetched and
 * not needed), this reads each CA certificate as /ca's relying party is configured from one (section 7.1, the CA's own
 * cosignature required), verifies each certificate by section 7.2, and compares the verdict with the one BoringSSL's
 * own tests give at that commit: crypto/x509/x509_test.cc (X509VerifyMTCTest), and pki's parsed_certificate_unittest.cc,
 * verify_certificate_chain_unittest.cc and path_builder_unittest.cc. BoringSSL made the data with the PLANTS working
 * group's demo, configured "plants-07" (draft-07, which fixed the OIDs); /ca follows draft-09, whose encodings of these
 * are the same. It also runs the two large-tree proof files BoringSSL transcribed from the demo through /ca's tree code,
 * and compares /ca's CA certificate encoder with the demo's field by field. Without BORINGSSL_MTC_DIR it is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { setByName } from "./build";
import { decode, fromBase64, hex, pemBlocks, readOid } from "./der";
import { ID_PE_MTC_CA_SHA256, mtcCaCertificate, readMtcCaCertificate } from "./mtcCert";
import { evaluateInclusionProof, verifyConsistencyProof } from "./mtcTree";
import { relyingPartyFromCa, STEPS, verifyMtcCertificate } from "./mtcVerify";
import { OID } from "./oids";
import { taiToDotted } from "./tai";
import { readCertificate } from "./x509";

/**
 * google/boringssl's main on 2026-12-17 (23:08 UTC), the data and the tests the verdicts below are read from. It moved
 * from 28b35f3b (2026-12-04) to take df4897da95 (2026-12-11), which puts ML-DSA-44, -65 and -87 first among the
 * signature algorithms BoringSSL accepts by default in TLS 1.3, and so in its ClientHello's signature_algorithms
 * (checklist row 4.4g.47); between the two, crypto/x509/test/mtc did not change (each file's SHA-256 in
 * tools/boringssl-mtc/files.sha256 is the same), and no changed line of x509_test.cc or of the three pki unit tests
 * below is about a Merkle Tree certificate.
 */
export const BORINGSSL_COMMIT = "206085077de9c59ee63cfa957e20ccd5d630299c";

const DIR = process.env.BORINGSSL_MTC_DIR;
const HERE = new URL(".", import.meta.url).pathname;
/** The files fetched, each with its SHA-256 (sha256sum's format, paths under crypto/x509/test/mtc). */
const MANIFEST = join(HERE, "../../../../../tools/boringssl-mtc/files.sha256");

const pem = (path: string) => pemBlocks(readFileSync(join(DIR!, path), "utf8"), "CERTIFICATE")[0];

/** /ca's verdict: accepted, refused at a step of section 7.2, or refused reading the CA certificate. */
type Ours = { ok: true } | { step: string } | { ca: RegExp };

function verdict(caPath: string, certPath: string): { ok: boolean; at: string } {
  let ca;
  try {
    ca = readMtcCaCertificate(pem(caPath));
    relyingPartyFromCa(ca);
  } catch (e) {
    return { ok: false, at: `CA: ${(e as Error).message}` };
  }
  let v;
  try {
    v = verifyMtcCertificate(pem(certPath), relyingPartyFromCa(ca));
  } catch (e) {
    return { ok: false, at: `DER: ${(e as Error).message}` };
  }
  return v.ok ? { ok: true, at: v.by! } : { ok: false, at: v.steps.at(-1)!.step };
}

interface Case {
  cert: string;
  ca?: string;
  /** BoringSSL's verdict, and the test that gives it. */
  boringssl: "accepts" | "refuses";
  where: string;
  ours: Ours;
  /** Why /ca's verdict differs from BoringSSL's, where it does. */
  differs?: string;
}

const X = "x509_test.cc";
const CHAIN = "verify_certificate_chain_unittest.cc";
const CASES: Case[] = [
  // The seven certificates BoringSSL verifies in X509VerifyMTCTest.VerifyMTC, standalone, each by the CA's cosignature.
  ...["cert_10_0.pem", "cert_10_1.pem", "cert_32_0.pem", "cert_33_0.pem", "cert_33_1.pem", "cert_2034_0.pem", "cert_2035_0.pem"].map(
    (cert): Case => ({ cert, boringssl: "accepts", where: `${X} VerifyMTC`, ours: { ok: true } })),
  { cert: "cert_33_11.pem", boringssl: "accepts", where: `${X} EmptyUnrecognizedCosignature`, ours: { ok: true } },
  { cert: "cert_34_0.pem", boringssl: "accepts", where: `${X} UnrecognizedEntryExtensions`, ours: { ok: true } },
  { cert: "cert_33_2.pem", boringssl: "refuses", where: `${X} InvalidBitFlipProof`, ours: { step: STEPS.cosigned } },
  // A signatureValue that is not a whole number of bytes: section 7.2 step 2 says so in as many words.
  { cert: "cert_33_3.pem", boringssl: "refuses", where: `${X} InvalidUnusedBit`, ours: { step: STEPS.proof } },
  { cert: "cert_33_4.pem", boringssl: "refuses", where: `${X} InvalidCosignaturesArray`, ours: { step: STEPS.cosigned } },
  { cert: "cert_33_5.pem", boringssl: "refuses", where: `${X} InvalidCosignaturesArray`, ours: { step: STEPS.proof } },
  { cert: "cert_33_6.pem", boringssl: "refuses", where: `${X} InvalidCosignaturesArray`, ours: { step: STEPS.proof } },
  { cert: "cert_33_7.pem", boringssl: "refuses", where: `${X} InvalidCosignaturesArray`, ours: { step: STEPS.proof } },
  { cert: "cert_35_0.pem", boringssl: "refuses", where: `${X} InvalidEntryExtensions`, ours: { step: STEPS.proof } },
  { cert: "cert_36_0.pem", boringssl: "refuses", where: `${X} InvalidEntryExtensions`, ours: { step: STEPS.proof } },
  { cert: "cert_37_0.pem", boringssl: "refuses", where: `${X} InvalidEntryExtensions`, ours: { step: STEPS.proof } },
  { cert: "cert_2_0.pem", boringssl: "refuses", where: `${X} InvalidSerial (below minSerial)`, ours: { step: STEPS.revoked } },
  { cert: "cert_5036_0.pem", boringssl: "refuses", where: `${X} InvalidSerial (above maxSerial)`, ours: { step: STEPS.revoked } },
  // RFC 5280 section 4.1.1: the outer signatureAlgorithm is not the TBSCertificate's. /ca took this certificate
  // until this comparison (row 4.4h.68); its step 1 now compares the two.
  { cert: "cert_33_8.pem", boringssl: "refuses", where: `${X} MismatchedSignatureAlgorithm (outer)`, ours: { step: STEPS.algorithm } },
  { cert: "cert_33_9.pem", boringssl: "refuses", where: `${X} MismatchedSignatureAlgorithm (inner)`, ours: { step: STEPS.algorithm } },
  { cert: "cert_33_10.pem", boringssl: "refuses", where: `${X} ExperimentSignatureAlgorithm`, ours: { step: STEPS.algorithm } },
  // CA certificates that are not section 5.5's.
  { ca: "old_draft_version", cert: "cert_1_0.pem", boringssl: "refuses", where: `${X} InvalidMTCCADeprecatedDraftVersion`, ours: { ca: /not a CA ID's name/ } },
  { ca: "ca_ext_oid_wrong", cert: "cert_1_0.pem", boringssl: "refuses", where: `${X} InvalidMTCCAWrongExtensionOID`, ours: { ca: /no Merkle Tree CA extension/ } },
  { ca: "ca_ext_trailing_data", cert: "cert_1_0.pem", boringssl: "refuses", where: `${X} InvalidMTCCAExtensionTrailingData`, ours: { ca: /bytes left after the element/ } },
  { ca: "ca_id_too_long", cert: "cert_1_0.pem", boringssl: "refuses", where: `${X} InvalidMTCCATrustAnchorIDTooLong`, ours: { ca: /at most 32 bytes/ } },
  { ca: "ca_min_serial_too_low", cert: "cert_1_0.pem", boringssl: "refuses", where: "parsed_certificate_unittest.cc MtcCaExtensionMinSerialTooLow", ours: { ca: /section 5\.5: minSerial/ } },
  // BoringSSL's pki refuses these three when a trust anchor's constraints are enforced (and takes them when they are
  // not); /ca refuses them always, as section 5.5's MUSTs read.
  { ca: "ca_no_basic_constraints", cert: "cert_1_0.pem", boringssl: "refuses", where: `${CHAIN} MtcCaCertificateEnforceAnchorConstraints (enforced)`, ours: { ca: /basic constraints extension is missing/ } },
  { ca: "ca_not_ca", cert: "cert_1_0.pem", boringssl: "refuses", where: `${CHAIN} MtcCaCertificateEnforceAnchorConstraints (enforced)`, ours: { ca: /does not set cA/ } },
  { ca: "ca_no_key_cert_sign", cert: "cert_1_0.pem", boringssl: "refuses", where: `${CHAIN} MtcCaCertificateEnforceAnchorConstraints (enforced)`, ours: { ca: /does not assert keyCertSign/ } },
  {
    ca: "ca_no_key_usage", cert: "cert_1_0.pem", boringssl: "accepts", where: `${CHAIN} MtcCaCertificateEnforceAnchorConstraints`, ours: { ca: /key usage extension is missing/ },
    differs: "BoringSSL checks a trust anchor's keyUsage only if it is present, as with other trust anchors; section 5.5 says the key usage extension MUST be present",
  },
  {
    ca: "ca_sha1_cosigner", cert: "cert_1_0.pem", boringssl: "accepts", where: `${X} SHA1CACosigner (X509_V_FLAG_ALLOW_SHA1, on by default; refused without it, and by pki's strong digest policy)`,
    ours: { ca: /not one of the ML-DSA identifiers/ },
    differs: "/ca's cosigners are ML-DSA only (RFC 9881's identifiers): an ECDSA-with-SHA1 CA cosigner is refused before SHA-1 is weighed",
  },
  { ca: "ca_unknown_sigalg", cert: "cert_1_0.pem", boringssl: "refuses", where: "path_builder_unittest.cc UnsupportedCaSignatureAlgorithm (Ed25519)", ours: { ca: /not one of the ML-DSA identifiers/ } },
  { ca: "serial_at_min_and_max", cert: "cert_1_0.pem", boringssl: "accepts", where: `${CHAIN} MtcSerialNumberRange`, ours: { ok: true } },
  { ca: "serial_below_min", cert: "cert_1_0.pem", boringssl: "refuses", where: `${CHAIN} MtcSerialNumberRange`, ours: { step: STEPS.revoked } },
  { ca: "serial_above_max", cert: "cert_1_0.pem", boringssl: "refuses", where: `${CHAIN} MtcSerialNumberRange`, ours: { step: STEPS.revoked } },
];

/** BoringSSL's FileTest format: blocks of "Key = Value" lines, a bare word a flag, blank lines between blocks. */
function fileTestBlocks(text: string): Map<string, string>[] {
  const blocks: Map<string, string>[] = [];
  let cur = new Map<string, string>();
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("#")) continue;
    if (!line) {
      if (cur.size) blocks.push(cur);
      cur = new Map();
      continue;
    }
    const at = line.indexOf(" = ");
    if (at < 0) cur.set(line, "");
    else cur.set(line.slice(0, at), line.slice(at + 3));
  }
  if (cur.size) blocks.push(cur);
  return blocks;
}

describe.skipIf(!DIR)(`BoringSSL's Merkle Tree certificate test data (google/boringssl ${BORINGSSL_COMMIT.slice(0, 8)}) through /ca's relying party`, () => {
  it.each(CASES.map((c) => [`${c.ca ? `${c.ca}/` : ""}${c.cert}`, c] as const))("%s", (_, c) => {
    const caPath = c.ca ? `${c.ca}/ca_cert.pem` : "ca_cert.pem";
    const certPath = c.ca ? `${c.ca}/${c.cert}` : c.cert;
    const v = verdict(caPath, certPath);
    if ("ok" in c.ours) expect(v.ok, v.at).toBe(true);
    else if ("step" in c.ours) expect(v.at).toBe(c.ours.step);
    else expect(v.at).toMatch(new RegExp(`^CA: .*${c.ours.ca.source}`));
    // Where /ca's verdict is not BoringSSL's, the reason is named.
    expect(v.ok === (c.boringssl === "accepts") || Boolean(c.differs), `${c.cert}: ${c.where}`).toBe(true);
  });

  it("differs from BoringSSL's verdict in exactly the two named cases, and agrees in every other", () => {
    const differing = CASES.filter((c) => verdict(c.ca ? `${c.ca}/ca_cert.pem` : "ca_cert.pem", c.ca ? `${c.ca}/${c.cert}` : c.cert).ok !== (c.boringssl === "accepts"));
    expect(differing.map((c) => c.ca ?? c.cert)).toEqual(["ca_no_key_usage", "ca_sha1_cosigner"]);
    expect(CASES.filter((c) => c.differs).map((c) => c.ca)).toEqual(["ca_no_key_usage", "ca_sha1_cosigner"]);
    expect(CASES).toHaveLength(37);
  });

  it("covers every certificate the fetched data holds: each one a case, a CA certificate, or the encoder's", () => {
    const files = readFileSync(MANIFEST, "utf8").trim().split("\n").map((l) => l.split(/\s+/)[1]);
    expect(files).toHaveLength(56);
    const covered = new Set(CASES.flatMap((c) => (c.ca ? [`${c.ca}/ca_cert.pem`, `${c.ca}/${c.cert}`] : [c.cert])));
    covered.add("ca_cert.pem");
    covered.add("ca_widest_validity/ca_cert.pem");
    const pems = files.filter((f) => f.endsWith(".pem"));
    expect(pems.filter((f) => !covered.has(f))).toEqual([]);
    expect(files.filter((f) => !f.endsWith(".pem"))).toEqual(["README.txt", "large_merkle_tree_consistency_proof_tests.txt", "large_merkle_tree_inclusion_proof_tests.txt"]);
  });

  it("reads the CA certificate as BoringSSL's ParsedCertificateTest.MtcCaExtension does", () => {
    const ca = readMtcCaCertificate(pem("ca_cert.pem"));
    expect(taiToDotted(ca.caId)).toBe("32473.1");
    expect(hex(ca.caId)).toBe("81fd5901");
    expect([ca.minSerial, ca.maxSerial]).toEqual([2n ** 48n + 8n, 2n ** 48n + 4096n]);
    expect(ca.cosignerAlgorithm).toBe(setByName("ML-DSA-44").oid);
  });

  it.each(["ca_cert.pem", "ca_widest_validity/ca_cert.pem"])(
    "%s: /ca's CA certificate encoder gives the demo's fields, and differs only where section 5.5 leaves a choice",
    (path) => {
      const theirs = pem(path);
      const ca = readMtcCaCertificate(theirs);
      const read = readCertificate(theirs);
      const ours = mtcCaCertificate({ caId: ca.caId, cosignerPublicKey: ca.cosignerPublicKey, cosignerSet: setByName("ML-DSA-44"),
        minSerial: ca.minSerial, maxSerial: ca.maxSerial, notBefore: read.notBefore, notAfter: read.notAfter, serial: read.serial });
      const tbs = (der: Uint8Array) => decode(der).children[0].children;
      const [a, b] = [tbs(ours), tbs(theirs)];
      // version, serial, signature (id-alg-unsigned), issuer (RFC 9925's placeholder), validity, subject, the cosigner's key.
      for (let i = 0; i < 7; i++) expect(hex(a[i].raw), `TBSCertificate field ${i}`).toBe(hex(b[i].raw));
      const exts = (n: (typeof a)[number]) => new Map(n.children[0].children.map((e) => [readOid(e.children[0]), hex(e.raw)]));
      const [ea, eb] = [exts(a[7]), exts(b[7])];
      expect(ea.get(ID_PE_MTC_CA_SHA256)).toBe(eb.get(ID_PE_MTC_CA_SHA256));
      expect(ea.get(OID.basicConstraints)).toBe(eb.get(OID.basicConstraints));
      // Section 5.5 asks for at least keyCertSign. /ca asserts it alone, as the demo's main CA certificate does; the
      // widest-validity one, made to match BoringSSL's own encoder, also asserts cRLSign.
      expect(readCertificate(ours).extensions.find((e) => e.oid === OID.keyUsage)!.value).toEqual(Uint8Array.of(0x03, 0x02, 0x02, 0x04));
      expect(read.extensions.find((e) => e.oid === OID.keyUsage)!.value).toEqual(
        path.startsWith("ca_widest") ? Uint8Array.of(0x03, 0x02, 0x01, 0x06) : Uint8Array.of(0x03, 0x02, 0x02, 0x04));
      // The subject key identifier is a SHOULD "if present": /ca writes it, the demo does not; and the order differs.
      expect([...ea.keys()]).toEqual([ID_PE_MTC_CA_SHA256, OID.keyUsage, OID.basicConstraints, OID.subjectKeyIdentifier]);
      expect([...eb.keys()]).toEqual([OID.keyUsage, OID.basicConstraints, ID_PE_MTC_CA_SHA256]);
      // The widest validity reads as years 0 and 9999 and is written back the same (the DER time reader's fix).
      if (path.startsWith("ca_widest")) expect([read.notBefore.getUTCFullYear(), read.notAfter.getUTCFullYear()]).toEqual([0, 9999]);
    },
  );

  it("evaluates every inclusion proof of the large-tree file to its subtree hash, and refuses a shortened or lengthened proof", () => {
    const blocks = fileTestBlocks(readFileSync(join(DIR!, "large_merkle_tree_inclusion_proof_tests.txt"), "utf8"));
    expect(blocks.length).toBeGreaterThan(20);
    for (const t of blocks) {
      const [start, end, index] = ["Start", "End", "Index"].map((k) => BigInt(t.get(k)!));
      const entry = fromBase64(t.get("EntryHash")!);
      const want = hex(fromBase64(t.get("SubtreeHash")!));
      const proof = t.has("ProofEmpty") ? new Uint8Array(0) : fromBase64(t.get("Proof")!);
      const e = evaluateInclusionProof(start, end, index, entry, proof);
      expect(e.ok && hex(e.hash), `index ${index} in [${start}, ${end})`).toBe(want);
      if (proof.length) {
        expect(evaluateInclusionProof(start, end, index, entry, proof.subarray(1)).ok).toBe(false);
        expect(evaluateInclusionProof(start, end, index, entry, proof.subarray(32)).ok).toBe(false);
        const flipped = proof.slice();
        flipped[0] ^= 1;
        const f = evaluateInclusionProof(start, end, index, entry, flipped);
        expect(f.ok && hex(f.hash) !== want).toBe(true);
      }
      const longer = new Uint8Array(proof.length + 32);
      longer.set(proof);
      expect(evaluateInclusionProof(start, end, index, entry, longer).ok).toBe(false);
    }
  });

  it("verifies every consistency proof of the large-tree file, and refuses each non-empty one with the tree hash changed", () => {
    const blocks = fileTestBlocks(readFileSync(join(DIR!, "large_merkle_tree_consistency_proof_tests.txt"), "utf8"));
    expect(blocks.length).toBeGreaterThan(15);
    for (const t of blocks) {
      const [start, end, size] = ["Start", "End", "TreeSize"].map((k) => BigInt(t.get(k)!));
      const subtree = fromBase64(t.get("SubtreeHash")!);
      const root = fromBase64(t.get("TreeHash")!);
      const proof = t.has("ProofEmpty") ? new Uint8Array(0) : fromBase64(t.get("Proof")!);
      expect(verifyConsistencyProof(size, start, end, proof, subtree, root), `[${start}, ${end}) of ${size}`).toEqual({ ok: true });
      // An empty subtree is consistent with any tree (section 4.4.3 step 2): no root to change.
      if (start === end) continue;
      const otherRoot = root.slice();
      otherRoot[0] ^= 1;
      expect(verifyConsistencyProof(size, start, end, proof, subtree, otherRoot).ok).toBe(false);
    }
  });
});
