/**
 * The negative corpus of services/webui-frontend/src/lib/pki/fixtures/negative-corpus-20261201/ (its README.md):
 * good certificates, CRLs and certification requests made with the PKI lab's own builders, and negatives that
 * each change ONE field of a good artifact and are re-signed with the same key, so that only that field differs
 * (the signature value aside). The test that ran it called it T3, and the subject names it gives say so.
 *
 * Output: <outdir>/{cert,crl,csr}/<id>.{der,pem}, <outdir>/manifest.json (each artifact, its baseline, the field
 * changed and the rule it breaks), <outdir>/appendix_e/*.der (RFC 10073 Appendix E's certificates, for running
 * tools over them too) and <outdir>/lab_checks.json (the lab's own verdicts when it was made).
 *
 * Bundled with the frontend's esbuild and run with Node 22, from services/webui-frontend:
 *   npx esbuild ../../tools/negative-corpus/gen.ts --bundle --platform=node --format=esm --outfile=<dir>/gen.mjs
 *   node <dir>/gen.mjs <outdir>
 * A new run makes new keys and dates, so its bytes differ from the published corpus; the manifest is the same.
 */
import { createHash, createPublicKey } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  issue, keyIdentifier, keyUsageExt, KU, mlDsaParty, name as labName, party, type Party, type SubjectKey,
} from "../../services/webui-frontend/src/lib/pki/build.ts";
import { COMPOSITE_BY_NAME, generateComposite } from "../../services/webui-frontend/src/lib/pki/composite.ts";
import { checkRevocation, readCrl, signedCrl, SUPERSEDED, tbsCertList, type CrlContent } from "../../services/webui-frontend/src/lib/pki/crl.ts";
import { checkRequest, makeRequest, readRequest } from "../../services/webui-frontend/src/lib/pki/csr.ts";
import {
  bitString, boolean, concat, context, decode, fromBase64, integer, octetString, oid, readBitStringBytes, readOid, seq, set, tlv,
  toPem, TAG,
} from "../../services/webui-frontend/src/lib/pki/der.ts";
import { ML_DSA } from "../../services/webui-frontend/src/lib/pki/mldsaKeys.ts";
import { ML_KEM_BY_NAME } from "../../services/webui-frontend/src/lib/pki/mlkemKeys.ts";
import { OID, TRAD_OID } from "../../services/webui-frontend/src/lib/pki/oids.ts";
import { checkCertificate, readCertificate } from "../../services/webui-frontend/src/lib/pki/x509.ts";
import { APPENDIX_E } from "../../services/webui-frontend/src/lib/pki/vectors/rfc10073Appendices.ts";

const OUT = process.argv[2];
if (!OUT) throw new Error("usage: node gen.bundle.mjs <outdir>");
for (const d of ["cert", "crl", "csr", "appendix_e"]) mkdirSync(join(OUT, d), { recursive: true });

/** Deterministic randomness for the ML-DSA, ML-KEM, ECDSA and EdDSA keys (RSA keys come from WebCrypto). */
function seeded(label: string) {
  let n = 0;
  return (len: number) => new Uint8Array(createHash("shake256", { outputLength: len }).update(`t3-20261201/${label}/${n++}`).digest());
}

const NULL = tlv(TAG.NULL, new Uint8Array());
const DAY = 86_400_000;
const NOW = new Date(Math.floor(Date.now() / 1000) * 1000);
const NB = new Date(NOW.getTime() - 60_000);

interface Entry {
  id: string; kind: "cert" | "crl" | "csr"; role: "good" | "neg"; baseline?: string; issuer?: string; selfSigned?: boolean;
  category: string; field: string; change: string; rule: string;
}
const manifest: Entry[] = [];
const ders: Record<string, Uint8Array> = {};
const LABEL = { cert: "CERTIFICATE", crl: "X509 CRL", csr: "CERTIFICATE REQUEST" } as const;

function save(e: Entry, der: Uint8Array) {
  if (ders[e.id]) throw new Error(`duplicate id ${e.id}`);
  ders[e.id] = der;
  writeFileSync(join(OUT, e.kind, `${e.id}.der`), der);
  writeFileSync(join(OUT, e.kind, `${e.id}.pem`), toPem(LABEL[e.kind], der));
  manifest.push(e);
}

// --- Rebuilding a signed artifact with one field changed --------------------------------

type Parts = Uint8Array[];
/**
 * The artifact `good` (Certificate, CertificateList or CertificationRequest) with its
 * to-be-signed part's children changed by `mut`, re-signed by `signer`. `sigAlg`, when
 * given, replaces the AlgorithmIdentifier inside (at index `sigIndex`) and outside.
 */
async function remake(good: Uint8Array, signer: Party, mut: (p: Parts) => Parts, sigAlg?: Uint8Array, sigIndex = -1): Promise<Uint8Array> {
  const top = decode(good);
  let parts = top.children[0].children.map((c) => c.raw.slice());
  parts = mut(parts);
  if (sigAlg && sigIndex >= 0) parts[sigIndex] = sigAlg;
  const tbs = seq(...parts);
  const outer = sigAlg ?? top.children[1].raw.slice();
  return seq(tbs, outer, bitString(await signer.sign(tbs)));
}

/** Certificate TBS indices: [0]version, serial, signature, issuer, validity, subject, spki, [3]extensions. */
const SPKI = 6;
const EXTS = 7;
function withExtension(parts: Parts, extOid: string, ext: Uint8Array | null): Parts {
  const node = decode(parts[EXTS]);
  const list = node.children[0].children.map((e) => ({ oid: readOid(e.children[0]), raw: e.raw.slice() }));
  if (!list.some((e) => e.oid === extOid)) throw new Error(`no ${extOid} extension`);
  const out = list.map((e) => (e.oid === extOid ? ext : e.raw)).filter((x): x is Uint8Array => !!x);
  parts[EXTS] = context(3, seq(...out));
  return parts;
}
const withKu = (bits: number[]) => (p: Parts) => withExtension(p, OID.keyUsage, keyUsageExt(bits));
const withSpki = (algId: Uint8Array, pk: Uint8Array, index = SPKI) => (p: Parts) => {
  p[index] = seq(algId, bitString(pk));
  return p;
};

/** The subject key of a certificate (its SubjectPublicKeyInfo's bits). */
function subjectKeyOf(der: Uint8Array): Uint8Array {
  return readBitStringBytes(decode(der).children[0].children[SPKI].children[1]);
}

/** The RSAPublicKey inside an RSA SubjectPublicKeyInfo. */
function rsaPublicKeyOf(spki: Uint8Array): Uint8Array {
  const parts = decode(spki).children;
  if (readOid(parts[0].children[0]) !== TRAD_OID.rsaEncryption) throw new Error("not RSA");
  return readBitStringBytes(parts[1]);
}

/** Whether Node (OpenSSL underneath) accepts `point` as a public key on `curve`. */
function ecPointAccepted(curveOid: string, point: Uint8Array): boolean {
  const spki = seq(seq(oid("1.2.840.10045.2.1"), oid(curveOid)), bitString(point));
  try {
    createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
    return true;
  } catch {
    return false;
  }
}

// --- Keys ------------------------------------------------------------------------------

const KU_BITS = { ds: 0, nr: 1, ke: 2, de: 3, ka: 4, kcs: 5, crl: 6, eo: 7, dO: 8 } as const;
const EE_SIGN = [KU.digitalSignature];
const CA = [KU.keyCertSign, KU.cRLSign];

async function main() {
  const t0 = Date.now();
  const root = mlDsaParty("ML-DSA-65", "T3 test root (ML-DSA-65)", seeded("root"));
  const mldsa44 = mlDsaParty("ML-DSA-44", "T3 end entity (ML-DSA-44)", seeded("mldsa44"));
  const mldsa65other = mlDsaParty("ML-DSA-65", "unused", seeded("mldsa65other"));
  const compEc = await party("id-MLDSA65-ECDSA-P256-SHA512", "T3 end entity (MLDSA65-ECDSA-P256)", seeded("compEc"));
  const compEd = await party("id-MLDSA44-Ed25519-SHA512", "T3 end entity (MLDSA44-Ed25519)", seeded("compEd"));
  const compRsa2048 = await party("id-MLDSA44-RSA2048-PSS-SHA256", "T3 end entity (MLDSA44-RSA2048-PSS)", seeded("compRsa2048"));
  const compRsa3072 = await party("id-MLDSA65-RSA3072-PKCS15-SHA512", "T3 end entity (MLDSA65-RSA3072-PKCS15)", seeded("compRsa3072"));
  const compRoot = await party("id-MLDSA65-ECDSA-P256-SHA512", "T3 test root (MLDSA65-ECDSA-P256)", seeded("compRoot"));
  const p384 = await generateComposite(COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P384-SHA512"], seeded("p384"));
  const kem768 = ML_KEM_BY_NAME["ML-KEM-768"];
  const kem512 = ML_KEM_BY_NAME["ML-KEM-512"];
  const kemKeys = kem768.impl.keygen(seeded("kem768")(64));
  const kem512Keys = kem512.impl.keygen(seeded("kem512")(64));
  const kemSubject: SubjectKey = { alg: { oid: kem768.oid }, publicKey: kemKeys.publicKey, name: labName("T3 end entity (ML-KEM-768)"),
    keyId: keyIdentifier(kemKeys.publicKey) };
  const rsa1024 = await crypto.subtle.generateKey({ name: "RSA-PSS", hash: "SHA-256", modulusLength: 1024,
    publicExponent: Uint8Array.of(1, 0, 1) }, true, ["sign", "verify"]) as CryptoKeyPair;
  const rsa1024Pk = rsaPublicKeyOf(new Uint8Array(await crypto.subtle.exportKey("spki", rsa1024.publicKey)));

  const rnd = seeded("serials");
  const rootValidity = { notBefore: NB, notAfter: new Date(NOW.getTime() + 365 * DAY) };
  const eeValidity = { notBefore: NB, notAfter: new Date(NOW.getTime() + 30 * DAY) };
  const ee = (subject: SubjectKey, issuer: Party, usages = EE_SIGN) =>
    issue({ subject, issuer, ...eeValidity, ca: false, usages, random: rnd });

  // --- Good certificates -----------------------------------------------------------------
  const G = {
    root: await issue({ subject: root, issuer: root, ...rootValidity, ca: true, usages: CA, random: rnd }),
    mldsa44: await ee(mldsa44, root),
    compEc: await ee(compEc, root),
    compEd: await ee(compEd, root),
    compRsa2048: await ee(compRsa2048, root),
    compRsa3072: await ee(compRsa3072, root),
    mlkem: await ee(kemSubject, root, [KU.keyEncipherment]),
    compRoot: await issue({ subject: compRoot, issuer: compRoot, ...rootValidity, ca: true, usages: CA, random: rnd }),
    mldsa44ByComp: await ee(mldsa44, compRoot),
  };
  const good = (id: string, der: Uint8Array, desc: string, issuer?: string) =>
    save({ id, kind: "cert", role: "good", ...(issuer ? { issuer } : { selfSigned: true }), category: "baseline", field: "-",
      change: desc, rule: "-" }, der);
  good("g-root-mldsa65", G.root, "ML-DSA-65 self-signed root CA (keyCertSign, cRLSign)");
  good("g-ee-mldsa44", G.mldsa44, "ML-DSA-44 end entity (digitalSignature) issued by g-root-mldsa65", "g-root-mldsa65");
  good("g-ee-comp-ec", G.compEc, "id-MLDSA65-ECDSA-P256-SHA512 end entity (digitalSignature) issued by g-root-mldsa65", "g-root-mldsa65");
  good("g-ee-comp-ed25519", G.compEd, "id-MLDSA44-Ed25519-SHA512 end entity (digitalSignature) issued by g-root-mldsa65", "g-root-mldsa65");
  good("g-ee-comp-rsa2048", G.compRsa2048, "id-MLDSA44-RSA2048-PSS-SHA256 end entity (digitalSignature) issued by g-root-mldsa65", "g-root-mldsa65");
  good("g-ee-comp-rsa3072", G.compRsa3072, "id-MLDSA65-RSA3072-PKCS15-SHA512 end entity (digitalSignature) issued by g-root-mldsa65", "g-root-mldsa65");
  good("g-ee-mlkem768", G.mlkem, "ML-KEM-768 end entity (keyEncipherment) issued by g-root-mldsa65", "g-root-mldsa65");
  good("g-root-comp-ec", G.compRoot, "id-MLDSA65-ECDSA-P256-SHA512 self-signed root CA (keyCertSign, cRLSign)");
  good("g-ee-mldsa44-by-comp", G.mldsa44ByComp, "ML-DSA-44 end entity issued by g-root-comp-ec (composite signature)", "g-root-comp-ec");

  const neg = async (id: string, baseline: string, signer: Party, category: string, field: string, change: string, rule: string,
    mut: (p: Parts) => Parts, sigAlg?: Uint8Array) => {
    const base = manifest.find((m) => m.id === baseline)!;
    const der = await remake(ders[baseline], signer, mut, sigAlg, sigAlg ? 2 : -1);
    save({ id, kind: "cert", role: "neg", baseline, ...(base.issuer ? { issuer: base.issuer } : { selfSigned: true }),
      category, field, change, rule }, der);
  };
  const negRaw = (id: string, baseline: string, category: string, field: string, change: string, rule: string, der: Uint8Array) => {
    const base = manifest.find((m) => m.id === baseline)!;
    save({ id, kind: "cert", role: "neg", baseline, ...(base.issuer ? { issuer: base.issuer } : { selfSigned: true }),
      category, field, change, rule }, der);
  };

  // --- Composite ML-DSA subject keys (RFC 10073) ------------------------------------------
  const COMP_EC_OID = COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P256-SHA512"].oid;
  const ecPk = compEc.publicKey;
  const ecMl = ecPk.subarray(0, 1952);
  const ecPoint = ecPk.subarray(1952);
  if (ecPoint.length !== 65 || ecPoint[0] !== 0x04) throw new Error("unexpected EC point");
  const compressed = concat(Uint8Array.of(0x02 | (ecPoint[64] & 1)), ecPoint.subarray(1, 33));
  const offCurve = ecPoint.slice();
  offCurve[64] ^= 0x01;
  const P256 = "1.2.840.10045.3.1.7";
  if (!ecPointAccepted(P256, ecPoint)) throw new Error("the good point should be accepted");
  if (!ecPointAccepted(P256, compressed)) throw new Error("the compressed form of a good point should be a valid encoding");
  if (ecPointAccepted(P256, offCurve)) throw new Error("the flipped point happens to be on the curve; pick another byte");
  const p384Point = p384.publicKey.subarray(1952);
  const compAlg = (o: string) => seq(oid(o));
  const R = "RFC 10073 s4 (component encodings) / s4.1";
  await neg("c01-comp-ec-trad-short", "g-ee-comp-ec", root, "composite key", "subjectPublicKey", "EC point 1 byte short (64 of 65 bytes): composite key 2016 instead of 2017 bytes", R,
    withSpki(compAlg(COMP_EC_OID), ecPk.subarray(0, ecPk.length - 1)));
  await neg("c02-comp-ec-extra-byte", "g-ee-comp-ec", root, "composite key", "subjectPublicKey", "one 0x00 byte appended after the EC point (2018 bytes)", R,
    withSpki(compAlg(COMP_EC_OID), concat(ecPk, Uint8Array.of(0))));
  await neg("c03-comp-ec-mldsa44-part", "g-ee-comp-ec", root, "composite key", "subjectPublicKey", "ML-DSA part is a 1312-byte ML-DSA-44 key under an MLDSA65 OID (split at 1952 lands inside the EC point area)", "RFC 10073 s4.1 (DeserializePublicKey split), FIPS 204 Table 2",
    withSpki(compAlg(COMP_EC_OID), concat(mldsa44.publicKey, ecPoint)));
  await neg("c04-comp-ec-no-trad", "g-ee-comp-ec", root, "composite key", "subjectPublicKey", "traditional part missing: the 1952-byte ML-DSA-65 key alone", "RFC 10073 s4.1",
    withSpki(compAlg(COMP_EC_OID), ecMl));
  await neg("c05-comp-ec-compressed", "g-ee-comp-ec", root, "composite key", "subjectPublicKey", "EC point in compressed form (0x02/0x03 || X, 33 bytes)", "RFC 10073 s4: ECDSA public key MUST be uncompressed X9.62 with leading 0x04",
    withSpki(compAlg(COMP_EC_OID), concat(ecMl, compressed)));
  await neg("c06-comp-ec-off-curve", "g-ee-comp-ec", root, "composite key", "subjectPublicKey", "uncompressed EC point with the last byte of Y flipped (not on P-256; Node/OpenSSL refuses it)", "RFC 10073 s4 / SEC 1 point validity",
    withSpki(compAlg(COMP_EC_OID), concat(ecMl, offCurve)));
  await neg("c07-comp-ec-p384-point", "g-ee-comp-ec", root, "composite key", "subjectPublicKey", "a valid P-384 point (97 bytes) under the P-256 composite OID", "RFC 10073 s6 (curve secp256r1 for id-MLDSA65-ECDSA-P256-SHA512)",
    withSpki(compAlg(COMP_EC_OID), concat(ecMl, p384Point)));
  const COMP_ED_OID = COMPOSITE_BY_NAME["id-MLDSA44-Ed25519-SHA512"].oid;
  await neg("c08-comp-ed25519-31", "g-ee-comp-ed25519", root, "composite key", "subjectPublicKey", "Ed25519 part 31 of 32 bytes", "RFC 10073 s4 (RFC 8032 s3 encoding)",
    withSpki(compAlg(COMP_ED_OID), compEd.publicKey.subarray(0, compEd.publicKey.length - 1)));
  const RSA2048_OID = COMPOSITE_BY_NAME["id-MLDSA44-RSA2048-PSS-SHA256"].oid;
  const RSA3072_OID = COMPOSITE_BY_NAME["id-MLDSA65-RSA3072-PKCS15-SHA512"].oid;
  const ml44Part = compRsa2048.publicKey.subarray(0, 1312);
  const rsa2048Part = compRsa2048.publicKey.subarray(1312);
  const ml65Part3072 = compRsa3072.publicKey.subarray(0, 1952);
  const rsa3072Part = compRsa3072.publicKey.subarray(1952);
  await neg("c09-comp-rsa2048-oid-3072-key", "g-ee-comp-rsa2048", root, "composite key", "subjectPublicKey", "3072-bit RSA modulus under id-MLDSA44-RSA2048-PSS-SHA256", "RFC 10073 s6 (RSA size: 2048), Appendix A sizes",
    withSpki(compAlg(RSA2048_OID), concat(ml44Part, rsa3072Part)));
  await neg("c10-comp-rsa3072-oid-2048-key", "g-ee-comp-rsa3072", root, "composite key", "subjectPublicKey", "2048-bit RSA modulus under id-MLDSA65-RSA3072-PKCS15-SHA512", "RFC 10073 s6 (RSA size: 3072)",
    withSpki(compAlg(RSA3072_OID), concat(ml65Part3072, rsa2048Part)));
  await neg("c11-comp-rsa2048-oid-1024-key", "g-ee-comp-rsa2048", root, "composite key", "subjectPublicKey", "1024-bit RSA modulus under id-MLDSA44-RSA2048-PSS-SHA256", "RFC 10073 s6 (RSA size: 2048)",
    withSpki(compAlg(RSA2048_OID), concat(ml44Part, rsa1024Pk)));
  const rsaSpkiWrapped = seq(seq(oid(TRAD_OID.rsaEncryption), NULL), bitString(rsa2048Part));
  await neg("c12-comp-rsa-as-spki", "g-ee-comp-rsa2048", root, "composite key", "subjectPublicKey", "RSA part wrapped as a SubjectPublicKeyInfo instead of a bare RSAPublicKey", "RFC 10073 s4: RSA public key MUST be RSAPublicKey (RFC 8017 A.1.1)",
    withSpki(compAlg(RSA2048_OID), concat(ml44Part, rsaSpkiWrapped)));
  await neg("c13-comp-spki-params-null", "g-ee-comp-ec", root, "AlgorithmIdentifier parameters", "subjectPublicKeyInfo.algorithm.parameters", "NULL parameters in the composite SPKI AlgorithmIdentifier", "RFC 10073 s5.3 (PARAMS ARE absent)",
    withSpki(seq(oid(COMP_EC_OID), NULL), ecPk));
  const KUR = "RFC 10073 s5.2";
  const kuNeg = (id: string, baseline: string, bits: number[], what: string, rule = KUR) =>
    neg(id, baseline, root, "keyUsage", "extensions.keyUsage", what, rule, withKu(bits));
  await kuNeg("c14-comp-ku-keyEncipherment", "g-ee-comp-ec", [KU_BITS.ds, KU_BITS.ke], "keyUsage digitalSignature + keyEncipherment (composite EC)");
  await kuNeg("c15-comp-ku-dataEncipherment", "g-ee-comp-ec", [KU_BITS.ds, KU_BITS.de], "keyUsage digitalSignature + dataEncipherment (composite EC)");
  await kuNeg("c16-comp-ku-keyAgreement", "g-ee-comp-ec", [KU_BITS.ds, KU_BITS.ka], "keyUsage digitalSignature + keyAgreement (composite EC)");
  await kuNeg("c17-comp-ku-encipherOnly", "g-ee-comp-ec", [KU_BITS.ds, KU_BITS.eo], "keyUsage digitalSignature + encipherOnly (composite EC)");
  await kuNeg("c18-comp-ku-decipherOnly", "g-ee-comp-ec", [KU_BITS.ds, KU_BITS.dO], "keyUsage digitalSignature + decipherOnly (composite EC)");
  await kuNeg("c19-comp-ku-keyAgreement-only", "g-ee-comp-ec", [KU_BITS.ka], "keyUsage keyAgreement only: no signing bit (composite EC)");
  await kuNeg("c20-comp-ed25519-ku-keyEncipherment", "g-ee-comp-ed25519", [KU_BITS.ds, KU_BITS.ke], "keyUsage digitalSignature + keyEncipherment (composite Ed25519)");
  await kuNeg("c21-comp-rsa-ku-keyEncipherment", "g-ee-comp-rsa2048", [KU_BITS.ds, KU_BITS.ke], "keyUsage digitalSignature + keyEncipherment (composite RSA: the dual-usage case)");
  await neg("c22-comp-root-ku-keyEncipherment", "g-root-comp-ec", compRoot, "keyUsage", "extensions.keyUsage", "self-signed composite root with keyCertSign, cRLSign + keyEncipherment", KUR,
    withKu([KU_BITS.ke, KU_BITS.kcs, KU_BITS.crl]));
  await neg("c23-comp-sigalg-params-null", "g-ee-mldsa44-by-comp", compRoot, "AlgorithmIdentifier parameters", "signature / signatureAlgorithm .parameters", "NULL parameters in the composite signature AlgorithmIdentifier (inside and outside, the same)", "RFC 10073 s5.3 (PARAMS ARE absent)",
    (p) => p, seq(oid(compRoot.alg.oid), NULL));
  {
    const top = decode(G.mldsa44ByComp);
    const sig = readBitStringBytes(top.children[2]);
    negRaw("c24-comp-sig-mldsa-part-only", "g-ee-mldsa44-by-comp", "composite signature", "signatureValue",
      "composite signature cut to its 3309-byte ML-DSA-65 part (traditional part missing)", "RFC 10073 s4.3 (signature split) / s3.3",
      seq(top.children[0].raw, top.children[1].raw, bitString(sig.subarray(0, 3309))));
  }

  // --- ML-DSA (RFC 9881) ------------------------------------------------------------------
  const ML44 = ML_DSA["2.16.840.1.101.3.4.3.17"].oid;
  const ML65 = ML_DSA["2.16.840.1.101.3.4.3.18"].oid;
  const pk44 = mldsa44.publicKey;
  await neg("d01-mldsa-spki-params-null", "g-ee-mldsa44", root, "AlgorithmIdentifier parameters", "subjectPublicKeyInfo.algorithm.parameters", "NULL parameters in the ML-DSA-44 SPKI AlgorithmIdentifier", "RFC 9881 s2 (parameters MUST be absent)",
    withSpki(seq(oid(ML44), NULL), pk44));
  await neg("d02-mldsa-sigalg-params-null", "g-ee-mldsa44", root, "AlgorithmIdentifier parameters", "signature / signatureAlgorithm .parameters", "NULL parameters in the ML-DSA-65 signature AlgorithmIdentifier (inside and outside, the same)", "RFC 9881 s2/s3 (parameters MUST be absent)",
    (p) => p, seq(oid(ML65), NULL));
  await neg("d03-mldsa-pk-short", "g-ee-mldsa44", root, "ML-DSA key", "subjectPublicKey", "ML-DSA-44 key 1311 of 1312 bytes", "RFC 9881 s4 / FIPS 204 Table 2",
    withSpki(seq(oid(ML44)), pk44.subarray(0, 1311)));
  await neg("d04-mldsa-pk-long", "g-ee-mldsa44", root, "ML-DSA key", "subjectPublicKey", "ML-DSA-44 key with one 0x00 byte appended (1313 bytes)", "RFC 9881 s4 / FIPS 204 Table 2",
    withSpki(seq(oid(ML44)), concat(pk44, Uint8Array.of(0))));
  await neg("d05-mldsa44-oid-65-key", "g-ee-mldsa44", root, "ML-DSA key", "subjectPublicKey", "a 1952-byte ML-DSA-65 key under id-ml-dsa-44", "RFC 9881 s2/s4",
    withSpki(seq(oid(ML44)), mldsa65other.publicKey));
  const MLR = "RFC 9881 s5";
  await neg("d06-mldsa-ku-keyEncipherment", "g-ee-mldsa44", root, "keyUsage", "extensions.keyUsage", "keyUsage digitalSignature + keyEncipherment", MLR, withKu([KU_BITS.ds, KU_BITS.ke]));
  await neg("d07-mldsa-ku-dataEncipherment", "g-ee-mldsa44", root, "keyUsage", "extensions.keyUsage", "keyUsage digitalSignature + dataEncipherment", MLR, withKu([KU_BITS.ds, KU_BITS.de]));
  await neg("d08-mldsa-ku-keyAgreement", "g-ee-mldsa44", root, "keyUsage", "extensions.keyUsage", "keyUsage digitalSignature + keyAgreement", MLR, withKu([KU_BITS.ds, KU_BITS.ka]));
  await neg("d09-mldsa-ku-encipherOnly", "g-ee-mldsa44", root, "keyUsage", "extensions.keyUsage", "keyUsage digitalSignature + encipherOnly", MLR, withKu([KU_BITS.ds, KU_BITS.eo]));
  await neg("d10-mldsa-ku-decipherOnly", "g-ee-mldsa44", root, "keyUsage", "extensions.keyUsage", "keyUsage digitalSignature + decipherOnly", MLR, withKu([KU_BITS.ds, KU_BITS.dO]));
  await neg("d11-mldsa-ku-keyAgreement-only", "g-ee-mldsa44", root, "keyUsage", "extensions.keyUsage", "keyUsage keyAgreement only: no signing bit", MLR, withKu([KU_BITS.ka]));
  await neg("d12-mldsa-root-ku-keyEncipherment", "g-root-mldsa65", root, "keyUsage", "extensions.keyUsage", "self-signed ML-DSA-65 root with keyCertSign, cRLSign + keyEncipherment", MLR,
    withKu([KU_BITS.ke, KU_BITS.kcs, KU_BITS.crl]));
  {
    const top = decode(G.mldsa44);
    const sig = readBitStringBytes(top.children[2]);
    negRaw("d13-mldsa-sig-short", "g-ee-mldsa44", "control: signature", "signatureValue", "ML-DSA-65 signature 3308 of 3309 bytes (control)", "FIPS 204 Table 2 / RFC 9881 s3",
      seq(top.children[0].raw, top.children[1].raw, bitString(sig.subarray(0, sig.length - 1))));
  }

  // --- ML-KEM (RFC 9935) ------------------------------------------------------------------
  const KEM = kem768.oid;
  const ek = kemKeys.publicKey;
  const badEk = ek.slice();
  badEk[0] = 0xff;
  badEk[1] = (badEk[1] & 0xf0) | 0x0f; // the first 12-bit coefficient becomes 4095 >= q = 3329
  await neg("k01-mlkem-spki-params-null", "g-ee-mlkem768", root, "AlgorithmIdentifier parameters", "subjectPublicKeyInfo.algorithm.parameters", "NULL parameters in the ML-KEM-768 SPKI AlgorithmIdentifier", "RFC 9935 s3 (parameters MUST be absent)",
    withSpki(seq(oid(KEM), NULL), ek));
  await neg("k02-mlkem-ek-short", "g-ee-mlkem768", root, "ML-KEM key", "subjectPublicKey", "ML-KEM-768 key 1183 of 1184 bytes", "RFC 9935 s4 (1184 octets) / FIPS 203 s7.2 type check",
    withSpki(seq(oid(KEM)), ek.subarray(0, 1183)));
  await neg("k03-mlkem-ek-long", "g-ee-mlkem768", root, "ML-KEM key", "subjectPublicKey", "ML-KEM-768 key with one 0x00 byte appended (1185 bytes)", "RFC 9935 s4 / FIPS 203 s7.2",
    withSpki(seq(oid(KEM)), concat(ek, Uint8Array.of(0))));
  await neg("k04-mlkem768-oid-512-key", "g-ee-mlkem768", root, "ML-KEM key", "subjectPublicKey", "an 800-byte ML-KEM-512 key under id-alg-ml-kem-768", "RFC 9935 s3/s4",
    withSpki(seq(oid(KEM)), kem512Keys.publicKey));
  await neg("k05-mlkem-ek-modulus", "g-ee-mlkem768", root, "ML-KEM key", "subjectPublicKey", "right length, but the first coefficient of ek is 4095 (>= q): fails the FIPS 203 modulus check", "FIPS 203 s7.2 (modulus check; RFC 9935 does not restate it)",
    withSpki(seq(oid(KEM)), badEk));
  const KR = "RFC 9935 s5 (keyEncipherment MUST be the only key usage)";
  const kemKu = (id: string, bits: number[], what: string) =>
    neg(id, "g-ee-mlkem768", root, "keyUsage", "extensions.keyUsage", what, KR, withKu(bits));
  await kemKu("k06-mlkem-ku-digitalSignature", [KU_BITS.ds], "keyUsage digitalSignature instead of keyEncipherment");
  await kemKu("k07-mlkem-ku-plus-dataEncipherment", [KU_BITS.ke, KU_BITS.de], "keyUsage keyEncipherment + dataEncipherment");
  await kemKu("k08-mlkem-ku-keyAgreement", [KU_BITS.ka], "keyUsage keyAgreement instead of keyEncipherment");
  await kemKu("k09-mlkem-ku-plus-digitalSignature", [KU_BITS.ds, KU_BITS.ke], "keyUsage keyEncipherment + digitalSignature");

  // --- CRLs (RFC 5280 s5), issued by the ML-DSA-65 root ---------------------------------
  const eeSerial = readCertificate(G.mldsa44).serial;
  const crlContent: CrlContent = { algOid: root.alg.oid, issuerName: root.name, issuerKeyId: root.keyId, thisUpdate: NOW,
    nextUpdate: new Date(NOW.getTime() + 7 * DAY), number: 2n, revoked: [{ serial: eeSerial, revocationDate: NB, reason: SUPERSEDED }] };
  const crlTbs = tbsCertList(crlContent);
  const goodCrl = signedCrl(crlTbs, crlContent.algOid, await root.sign(crlTbs));
  save({ id: "g-crl", kind: "crl", role: "good", issuer: "g-root-mldsa65", category: "baseline", field: "-",
    change: "v2 CRL with authorityKeyIdentifier and cRLNumber 2, one entry (superseded), signed by g-root-mldsa65", rule: "-" }, goodCrl);
  // TBSCertList children: version, signature, issuer, thisUpdate, nextUpdate, revokedCertificates, [0] crlExtensions
  const crlNeg = async (id: string, field: string, change: string, rule: string, mut: (p: Parts) => Parts, sigAlg?: Uint8Array) =>
    save({ id, kind: "crl", role: "neg", baseline: "g-crl", issuer: "g-root-mldsa65", category: "CRL", field, change, rule },
      await remake(goodCrl, root, mut, sigAlg, sigAlg ? 1 : -1));
  const crlExts = (p: Parts, keepNumber: boolean, criticalNumber = false) => {
    const aki = seq(oid(OID.authorityKeyIdentifier), octetString(seq(context(0, root.keyId, false))));
    const num = criticalNumber ? seq(oid(OID.cRLNumber), boolean(true), octetString(integer(2)))
      : seq(oid(OID.cRLNumber), octetString(integer(2)));
    p[p.length - 1] = context(0, seq(aki, ...(keepNumber ? [num] : [])));
    return p;
  };
  await crlNeg("r01-crl-v1-with-extensions", "version", "version field absent (v1) while crlExtensions are present", "RFC 5280 s5.1.2.1 (MUST be present and v2 when extensions are used)",
    (p) => p.slice(1));
  await crlNeg("r02-crl-version-v1-explicit", "version", "version present with the value 0 (v1)", "RFC 5280 s5.1.2.1 / s5.1 (Version OPTIONAL -- if present, MUST be v2)",
    (p) => { p[0] = integer(0); return p; });
  await crlNeg("r03-crl-version-3", "version", "version 2 (would mean v3, which CRLs do not have)", "RFC 5280 s5.1 (Version, MUST be v2 if present)",
    (p) => { p[0] = integer(2); return p; });
  await crlNeg("r04-crl-no-crlnumber", "crlExtensions.cRLNumber", "cRLNumber removed (authorityKeyIdentifier kept)", "RFC 5280 s5.2.3 (conforming CRL issuers MUST include it)",
    (p) => crlExts(p, false));
  await crlNeg("r05-crl-crlnumber-critical", "crlExtensions.cRLNumber.critical", "cRLNumber marked critical", "RFC 5280 s5.2.3 (a non-critical CRL extension)",
    (p) => crlExts(p, true, true));
  await crlNeg("r06-crl-sigalg-params-null", "signature / signatureAlgorithm .parameters", "NULL parameters in the ML-DSA-65 AlgorithmIdentifier (inside and outside)", "RFC 9881 s2 (parameters MUST be absent)",
    (p) => p, seq(oid(ML65), NULL));
  await crlNeg("r07-crl-no-nextupdate", "nextUpdate", "nextUpdate removed", "RFC 5280 s5.1.2.5 (conforming CRL issuers MUST include nextUpdate)",
    (p) => { p.splice(4, 1); return p; });

  // --- CSRs (RFC 2986), self-signed by the subject's key ------------------------------
  const goodCsr = await makeRequest(mldsa44);
  save({ id: "g-csr-mldsa44", kind: "csr", role: "good", category: "baseline", field: "-",
    change: "ML-DSA-44 PKCS#10 request, version 0, attributes [0] empty (csr.ts)", rule: "-" }, goodCsr);
  const goodCompCsr = await makeRequest(compEc);
  save({ id: "g-csr-comp-ec", kind: "csr", role: "good", category: "baseline", field: "-",
    change: "id-MLDSA65-ECDSA-P256-SHA512 PKCS#10 request (csr.ts)", rule: "-" }, goodCompCsr);
  // CertificationRequestInfo children: version, subject, subjectPKInfo, [0] attributes
  const EXT_REQ = "1.2.840.113549.1.9.14";
  const extReq = (...exts: Uint8Array[]) => seq(oid(EXT_REQ), set(seq(...exts)));
  const csrNeg = async (id: string, baseline: string, signer: Party, field: string, change: string, rule: string, mut: (p: Parts) => Parts) =>
    save({ id, kind: "csr", role: "neg", baseline, category: "CSR", field, change, rule }, await remake(ders[baseline], signer, mut));
  await csrNeg("s01-csr-version-1", "g-csr-mldsa44", mldsa44, "version", "version 1 instead of 0 (v1)", "RFC 2986 s4.1 (version INTEGER { v1(0) })",
    (p) => { p[0] = integer(1); return p; });
  await csrNeg("s02-csr-no-attributes", "g-csr-mldsa44", mldsa44, "attributes", "the [0] attributes element omitted entirely", "RFC 2986 s4.1 (attributes [0] is not OPTIONAL)",
    (p) => p.slice(0, 3));
  await csrNeg("s03-csr-attr-empty-values", "g-csr-mldsa44", mldsa44, "attributes", "an extensionRequest attribute whose values SET is empty", "RFC 2986 s4.1 / s5 (values SET SIZE(1..MAX))",
    (p) => { p[3] = context(0, seq(oid(EXT_REQ), set())); return p; });
  await csrNeg("s04-csr-attr-duplicate-extreq", "g-csr-mldsa44", mldsa44, "attributes", "two extensionRequest attributes (each digitalSignature)", "RFC 2985 s5.4.2 (extensionRequest SINGLE VALUE) / X.501 attribute-type uniqueness",
    (p) => { const a = extReq(keyUsageExt([KU_BITS.ds])); p[3] = context(0, concat(a, a)); return p; });
  await csrNeg("s05-csr-extreq-ku-keyEncipherment", "g-csr-mldsa44", mldsa44, "attributes.extensionRequest.keyUsage", "extensionRequest asks keyUsage digitalSignature + keyEncipherment for an ML-DSA key", "RFC 9881 s5 (applied to the requested extension)",
    (p) => { p[3] = context(0, extReq(keyUsageExt([KU_BITS.ds, KU_BITS.ke]))); return p; });
  await csrNeg("s06-csr-spki-params-null", "g-csr-mldsa44", mldsa44, "subjectPKInfo.algorithm.parameters", "NULL parameters in the ML-DSA-44 SPKI AlgorithmIdentifier", "RFC 9881 s2",
    withSpki(seq(oid(ML44), NULL), pk44, 2));
  await csrNeg("s07-csr-comp-ec-compressed", "g-csr-comp-ec", compEc, "subjectPKInfo.subjectPublicKey", "composite request whose EC point is compressed", "RFC 10073 s4 (uncompressed X9.62)",
    withSpki(seq(oid(COMP_EC_OID)), concat(ecMl, compressed), 2));

  // --- RFC 10073 Appendix E certificates, for T6 ------------------------------------------
  const appE: { tcId: string; file: string }[] = [];
  APPENDIX_E.tests.forEach((t, i) => {
    const file = `${String(i + 1).padStart(2, "0")}-${t.tcId}.der`;
    writeFileSync(join(OUT, "appendix_e", file), fromBase64(t.x5c));
    appE.push({ tcId: t.tcId, file });
  });
  writeFileSync(join(OUT, "appendix_e", "index.json"), JSON.stringify(appE, null, 1));

  // --- The lab's own checks, for reference ---------------------------------------------
  const lab: Record<string, { failed: string[]; error?: string }> = {};
  const rootCert = readCertificate(G.root);
  const compRootCert = readCertificate(G.compRoot);
  const issuerKey: Record<string, Uint8Array> = { "g-root-mldsa65": rootCert.publicKey, "g-root-comp-ec": compRootCert.publicKey };
  const at = new Date(NOW.getTime() + 1000);
  for (const e of manifest) {
    try {
      if (e.kind === "cert") {
        const c = readCertificate(ders[e.id]);
        const key = e.selfSigned ? c.publicKey : issuerKey[e.issuer!];
        lab[e.id] = { failed: checkCertificate(c, key, at).filter((x) => !x.ok).map((x) => `${x.name}: ${x.detail}`) };
      } else if (e.kind === "crl") {
        const list = readCrl(ders[e.id]);
        lab[e.id] = { failed: checkRevocation(list, readCertificate(G.compEc), rootCert, at).filter((x) => !x.ok).map((x) => `${x.name}: ${x.detail}`) };
      } else {
        lab[e.id] = { failed: checkRequest(readRequest(ders[e.id])).filter((x) => !x.ok).map((x) => `${x.name}: ${x.detail}`) };
      }
    } catch (err) {
      lab[e.id] = { failed: [], error: (err as Error).message };
    }
  }
  writeFileSync(join(OUT, "lab_checks.json"), JSON.stringify(lab, null, 1));
  writeFileSync(join(OUT, "manifest.json"), JSON.stringify({ madeAt: NOW.toISOString(), entries: manifest }, null, 1));
  const counts = manifest.reduce((m, e) => ({ ...m, [`${e.kind}/${e.role}`]: (m[`${e.kind}/${e.role}`] ?? 0) + 1 }), {} as Record<string, number>);
  console.log(JSON.stringify({ counts, appendixE: appE.length, ms: Date.now() - t0 }));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
