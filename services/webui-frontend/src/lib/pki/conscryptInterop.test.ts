/**
 * /pki's ML-DSA (FIPS 204, RFC 9881) and Composite ML-DSA (RFC 10073) and Conscrypt 2.10.0 (Apache-2.0; Google's Java
 * security provider over BoringSSL, from the jar Maven Central publishes, run as the CI-only checker
 * tools/conscrypt/ConscryptChecker.java on the JDK of the CI job conscrypt) check each other's keys, signatures and
 * certificates: checklist row 4.4f.29. With RFC 10073 Appendix E's message and the empty context:
 *   - Conscrypt's provider has ML-DSA-44, -65 and -87 and fifteen of RFC 10073's eighteen composites, each a Signature,
 *     a KeyFactory and a KeyPairGenerator under its name and its OID, and none of the other three;
 *   - for the three ML-DSA sets and those fifteen, Conscrypt makes a key and signs and the page's verifiers
 *     (verifyMlDsa, verifyComposite) take the signature, and the page makes a key and signs and Conscrypt's Signature
 *     takes it, under the SubjectPublicKeyInfo the page writes and under the raw key; Conscrypt's keys are RFC 9881's
 *     and RFC 10073's encodings, which the page reads: an ML-DSA private key in RFC 9881's seed form, whose seed makes
 *     the public key in the page, and a composite one, PKCS #8 around section 4.2's ML-DSA seed and traditional key,
 *     with which the page signs what Conscrypt verifies;
 *   - both refuse a changed bit of the message and of an ML-DSA signature, a changed bit in either half of a composite
 *     signature (the page failing that half alone), and a composite signed under another composite's label;
 *   - Conscrypt reads RFC 9881 Appendix C's public keys and seed-form private keys, each re-encoded byte for byte, and
 *     verifies its three certificates, and reads RFC 10073 Appendix E's keys as raw bytes and in the certificate and
 *     PKCS #8 encodings, re-encoding both byte for byte, verifies each s and each certificate's signature, and signs
 *     with each private key what the page verifies under its public key;
 *   - for each of the eighteen, Conscrypt's CertificateFactory, KeyFactory and Signature verify a /pki root and its end
 *     entity, and refuse the end entity with one byte of its signature changed; a root and an end entity whose keys
 *     Conscrypt made and whose TBSCertificates Conscrypt signed pass every check of /pki's, and with one byte of the
 *     end entity's signature changed fail the signature check alone.
 * Known differences, pinned below: Conscrypt 2.10.0 has no id-MLDSA65-ECDSA-brainpoolP256r1-SHA512,
 * id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 or id-MLDSA87-Ed448-SHAKE256 (RFC 10073 section 10.4 lets an implementation
 * offer fewer), and refuses each by its name and its OID; its ML-DSA and composite Signatures take no context string
 * (FIPS 204 sections 5.2 and 5.3 allow up to 255 bytes, RFC 10073 section 3.2 lets the application give one), so they
 * sign with the empty one and refuse the page's signatures made with a context and Appendix E's sWithContext; its
 * ML-DSA KeyFactory reads RFC 9881's seed form alone and refuses the expanded and both forms, so it refuses the three
 * inconsistent keys of RFC 9881 C.4 as it refuses any key in those forms, before any check of consistency.
 *
 * Runs only with CONSCRYPT set: the command that starts the checker, its words separated by spaces. The checker reads
 * one request per line and answers one per line, so one JVM answers the whole file.
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ALGORITHMS, algorithm, checkChain, issue, keyIdentifier, KU, makeChain, makeMlDsaChain, name, type LabAlg,
  type Party, type SetName } from "./build";
import { checkTraditionalKey, COMPOSITE_BY_NAME, COMPOSITES, generateComposite, readCompositePrivateKey, signComposite,
  split, verifyComposite, type CompositeAlg } from "./composite";
import { bitString, decode, expect as expectNode, fromBase64, integer, octetString, oid, readBitStringBytes, readInteger,
  readOid, seq, tlv, TAG } from "./der";
import { checkPrivateKey, ML_DSA, readPrivateKeyInfo, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";
import { CERTIFICATES, INCONSISTENT, PRIVATE_KEYS, PUBLIC_KEYS, type MlDsaSetName } from "./vectors/rfc9881AppendixC";
import { checkCertificate, readCertificate, type Certificate } from "./x509";

const CMD = (process.env.CONSCRYPT ?? "").split(/\s+/).filter((a) => a !== "");
/** The release and the BoringSSL commit its jar names: the tag 0.20261105.0 of google/boringssl. */
const CONSCRYPT_VERSION = "2.10.0";
const BORINGSSL_COMMIT = "3dc4b63808921e914a3fb1fa61869abc3938781b";
const std = (b: Uint8Array) => Buffer.from(b).toString("base64");
const fromStd = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const M = fromBase64(APPENDIX_E.m);
const CTX = fromBase64(APPENDIX_E.ctx);
const MLDSA_SETS: MlDsaSet[] = Object.values(ML_DSA);
const flipBit = (b: Uint8Array, at: number) => {
  const c = b.slice();
  c[at < 0 ? c.length + at : at] ^= 0x01;
  return c;
};

/** The fifteen composites Conscrypt 2.10.0 has, in RFC 10073 section 6's order, and the three it does not. */
const CONSCRYPT_COMPOSITES = [
  "id-MLDSA44-RSA2048-PSS-SHA256", "id-MLDSA44-RSA2048-PKCS15-SHA256", "id-MLDSA44-Ed25519-SHA512",
  "id-MLDSA44-ECDSA-P256-SHA256", "id-MLDSA65-RSA3072-PSS-SHA512", "id-MLDSA65-RSA3072-PKCS15-SHA512",
  "id-MLDSA65-RSA4096-PSS-SHA512", "id-MLDSA65-RSA4096-PKCS15-SHA512", "id-MLDSA65-ECDSA-P256-SHA512",
  "id-MLDSA65-ECDSA-P384-SHA512", "id-MLDSA65-Ed25519-SHA512", "id-MLDSA87-ECDSA-P384-SHA512",
  "id-MLDSA87-RSA3072-PSS-SHA512", "id-MLDSA87-RSA4096-PSS-SHA512", "id-MLDSA87-ECDSA-P521-SHA512",
];
const NOT_IN_CONSCRYPT = [
  "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "id-MLDSA87-Ed448-SHAKE256",
];
/** Conscrypt names a composite as RFC 10073 section 6 does, without its "id-"; an ML-DSA set as FIPS 204 does. */
const nameIn = (rfcName: string) => (rfcName.startsWith("id-ML-DSA-") ? rfcName.slice(3) : rfcName.replace(/^id-/, ""));
/** The composite whose label stands in for `alg`'s: the next of Conscrypt's fifteen. */
const otherLabel = (alg: CompositeAlg): CompositeAlg => {
  const i = CONSCRYPT_COMPOSITES.indexOf(alg.name);
  return { ...alg, label: COMPOSITE_BY_NAME[CONSCRYPT_COMPOSITES[(i + 1) % CONSCRYPT_COMPOSITES.length]].label };
};

/** A SubjectPublicKeyInfo for a key whose AlgorithmIdentifier is its OID alone (RFC 9881, RFC 10073 section 5). */
const spkiOf = (algOid: string, key: Uint8Array) => seq(seq(oid(algOid)), bitString(key));
/** A certificate's SubjectPublicKeyInfo, as its TBSCertificate carries it. */
const spkiOfCertificate = (cert: Certificate) => seq(cert.spkiAlgorithm.raw, bitString(cert.publicKey));
function readSpki(der: Uint8Array): { oid: string; parameters: number; key: Uint8Array } {
  const [algId, key] = expectNode(decode(der), TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
  return { oid: readOid(algId.children[0]), parameters: algId.children.length - 1, key: readBitStringBytes(key) };
}
/** OneAsymmetricKey (RFC 5958): the version, the algorithm, and the privateKey's octets. */
function readPkcs8(der: Uint8Array): { version: bigint; oid: string; parameters: number; key: Uint8Array; fields: number } {
  const parts = expectNode(decode(der), TAG.SEQUENCE, "OneAsymmetricKey").children;
  return { version: readInteger(parts[0]), oid: readOid(parts[1].children[0]), parameters: parts[1].children.length - 1,
    key: expectNode(parts[2], TAG.OCTET_STRING, "privateKey").value, fields: parts.length };
}

type Answer = { ok: boolean; error?: string; [field: string]: unknown };

/** The checker: one JVM for the file, one JSON request per line on its stdin, one answer per line on its stdout. */
class Checker {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly lines: string[] = [];
  private readonly waiting: { resolve: (line: string) => void; reject: (e: Error) => void }[] = [];
  private stderr = "";
  private exited: string | undefined;

  constructor(cmd: string[]) {
    this.proc = spawn(cmd[0], cmd.slice(1), { stdio: ["pipe", "pipe", "pipe"] });
    createInterface({ input: this.proc.stdout }).on("line", (line) => {
      const w = this.waiting.shift();
      if (w) w.resolve(line); else this.lines.push(line);
    });
    this.proc.stderr.on("data", (d: Buffer) => { this.stderr += d.toString(); });
    this.proc.on("close", (code) => {
      this.exited = `the checker exited ${code}: ${this.stderr.trim()}`;
      for (const w of this.waiting.splice(0)) w.reject(new Error(this.exited));
    });
  }

  next(): Promise<string> {
    const line = this.lines.shift();
    if (line !== undefined) return Promise.resolve(line);
    if (this.exited) return Promise.reject(new Error(this.exited));
    return new Promise((resolve, reject) => this.waiting.push({ resolve, reject }));
  }

  async ask(request: Record<string, string>): Promise<Answer> {
    this.proc.stdin.write(`${JSON.stringify(request)}\n`);
    return JSON.parse(await this.next()) as Answer;
  }

  close() {
    this.proc.stdin.end();
  }
}

let checker: Checker;
let first: Answer;
const ask = (request: Record<string, string>) => checker.ask(request);
/** What Conscrypt answered, which must not be an error. */
async function answered(request: Record<string, string>): Promise<Answer> {
  const a = await ask(request);
  expect(a.error, `${request.op} ${request.alg ?? ""}`).toBeUndefined();
  expect(a.ok).toBe(true);
  return a;
}
const field = (a: Answer, key: string) => fromStd(a[key] as string);
/** Conscrypt signs `m` with a key of `alg` it reads ("PKCS#8" unless `format` is "raw"). */
const conscryptSigns = async (alg: string, priv: Uint8Array, m: Uint8Array, format = "PKCS#8") =>
  field(await answered({ op: "sign", alg, private: std(priv), privateFormat: format, message: std(m) }), "signature");
/** Whether Conscrypt's Signature takes `signature` over `m` under the key ("X.509" unless `format` is "raw"). */
const conscryptVerifies = async (alg: string, pub: Uint8Array, m: Uint8Array, signature: Uint8Array, format = "X.509") =>
  (await answered({ op: "verify", alg, public: std(pub), publicFormat: format, message: std(m), signature: std(signature) }))
    .verified as boolean;
/** Conscrypt's verdict on a certificate under its issuer's SubjectPublicKeyInfo. */
async function conscryptCertificate(der: Uint8Array, issuer: Certificate): Promise<Answer> {
  return answered({ op: "certificate", certificate: std(der), issuer: std(spkiOfCertificate(issuer)), issuerAlg: issuer.spkiOid });
}

// A test asks the checker several times and may make RSA keys in the page: a minute each, whatever the load.
describe.skipIf(!CMD.length)(`/pki and Conscrypt ${CONSCRYPT_VERSION} check each other's ML-DSA and composite signatures and certificates`, { timeout: 60_000 }, () => {
  beforeAll(async () => {
    checker = new Checker(CMD);
    first = JSON.parse(await checker.next()) as Answer;
  }, 120_000);
  afterAll(() => checker?.close());

  describe("the algorithms Conscrypt has", () => {
    it("names Conscrypt 2.10.0 and the BoringSSL commit its jar was built from", () => {
      expect(first).toMatchObject({ ok: true, conscrypt: CONSCRYPT_VERSION, boringssl: BORINGSSL_COMMIT });
      expect(first.jdk).toMatch(/^JDK \d+\.\d+\.\d+ patch \d+, build \d+ /);
    });

    it("has ML-DSA-44, -65 and -87 and fifteen of RFC 10073's composites, each under its name and OID, and none of the other three", async () => {
      const services = (await answered({ op: "algorithms" })).services as { type: string; algorithm: string; aliases: string[] }[];
      for (const type of ["Signature", "KeyFactory", "KeyPairGenerator"]) {
        const of = services.filter((s) => s.type === type);
        // ML-DSA, which takes a key of any of the three sets, and each set under its OID, in the plain and "OID." forms.
        expect(of.filter((s) => s.algorithm.startsWith("ML-DSA")).map((s) => [s.algorithm, s.aliases])).toEqual([
          ["ML-DSA", []],
          ...MLDSA_SETS.map((s) => [s.name, [s.oid, `OID.${s.oid}`]]),
        ]);
        // The composites under their names and their OIDs, the OID's plain form alone.
        const composites = of.filter((s) => s.algorithm.startsWith("MLDSA"));
        expect(composites.map((s) => s.algorithm).sort()).toEqual(CONSCRYPT_COMPOSITES.map(nameIn).sort());
        for (const s of composites) expect(s.aliases, s.algorithm).toEqual([COMPOSITE_BY_NAME[`id-${s.algorithm}`].oid]);
      }
      expect(COMPOSITES.map((c) => c.name).filter((n) => !CONSCRYPT_COMPOSITES.includes(n))).toEqual(NOT_IN_CONSCRYPT);
      for (const missing of NOT_IN_CONSCRYPT) {
        for (const alg of [nameIn(missing), COMPOSITE_BY_NAME[missing].oid]) {
          for (const op of ["generate", "sign", "verify"]) {
            const out = await ask({ op, alg, public: "AA==", private: "AA==", message: "AA==", signature: "AA==" });
            expect(out.error, `${op} ${alg}`).toBe(`java.security.NoSuchAlgorithmException: no such algorithm: ${alg} for provider Conscrypt`);
          }
        }
      }
    });
  });

  describe("ML-DSA (FIPS 204, RFC 9881), the empty context", () => {
    it.each(MLDSA_SETS.map((s) => [s.name, s] as const))("%s: Conscrypt makes a key and signs and the page verifies; its keys are RFC 9881's, the private key in the seed form", async (_n, set) => {
      const g = await answered({ op: "generate", alg: set.name });
      expect([g.publicFormat, g.privateFormat]).toEqual(["X.509", "PKCS#8"]);
      const spki = readSpki(field(g, "public"));
      expect([spki.oid, spki.parameters, spki.key.length]).toEqual([set.oid, 0, set.pkBytes]);
      const priv = readPrivateKeyInfo(field(g, "private"));
      expect([priv.set.name, priv.form]).toEqual([set.name, "seed"]);
      expect(checkPrivateKey(priv, spki.key).checks.filter((c) => !c.ok)).toEqual([]);
      expect(verifyMlDsa(set, spki.key, M, await conscryptSigns(set.name, field(g, "private"), M))).toBe(true);
    });

    it.each(MLDSA_SETS.map((s) => [s.name, s] as const))("%s: the page signs and Conscrypt verifies, under its SubjectPublicKeyInfo and its raw key; Conscrypt reads the page's seed and signs what the page verifies", async (_n, set) => {
      const seed = random(32);
      const { publicKey, secretKey } = set.impl.keygen(seed);
      const ours = set.impl.sign(M, secretKey);
      expect(await conscryptVerifies(set.name, spkiOf(set.oid, publicKey), M, ours)).toBe(true);
      expect(await conscryptVerifies(set.name, publicKey, M, ours, "raw")).toBe(true);
      // RFC 9881 section 6's seed form, as the page writes it, which Conscrypt writes back as it was.
      const pkcs8 = seq(integer(0), seq(oid(set.oid)), octetString(tlv(0x80, seed)));
      expect((await answered({ op: "encode", alg: set.name, private: std(pkcs8) })).private).toBe(std(pkcs8));
      expect(verifyMlDsa(set, publicKey, M, await conscryptSigns(set.name, pkcs8, M))).toBe(true);
      expect(verifyMlDsa(set, publicKey, M, await conscryptSigns(set.name, seed, M, "raw"))).toBe(true);
    });

    it.each(MLDSA_SETS.map((s) => [s.name, s] as const))("%s: both refuse a changed bit of the message or of the signature", async (_n, set) => {
      const g = await answered({ op: "generate", alg: set.name });
      const pk = readSpki(field(g, "public")).key;
      const theirs = await conscryptSigns(set.name, field(g, "private"), M);
      expect(verifyMlDsa(set, pk, flipBit(M, 0), theirs)).toBe(false);
      expect(verifyMlDsa(set, pk, M, flipBit(theirs, 10))).toBe(false);
      const { publicKey, secretKey } = set.impl.keygen(random(32));
      const ours = set.impl.sign(M, secretKey);
      expect(await conscryptVerifies(set.name, spkiOf(set.oid, publicKey), flipBit(M, 0), ours)).toBe(false);
      expect(await conscryptVerifies(set.name, spkiOf(set.oid, publicKey), M, flipBit(ours, 10))).toBe(false);
    });

    it.each(MLDSA_SETS.map((s) => [s.name, s] as const))("%s: known difference: Conscrypt takes no context string, so it refuses a signature made with one", async (_n, set) => {
      const { publicKey, secretKey } = set.impl.keygen(random(32));
      const withContext = set.impl.sign(M, secretKey, { context: CTX });
      expect(verifyMlDsa(set, publicKey, M, withContext, CTX)).toBe(true);
      expect(await conscryptVerifies(set.name, spkiOf(set.oid, publicKey), M, withContext)).toBe(false);
      const g = await answered({ op: "generate", alg: set.name });
      const theirs = await conscryptSigns(set.name, field(g, "private"), M);
      expect(verifyMlDsa(set, readSpki(field(g, "public")).key, M, theirs, CTX), "Conscrypt signs with the empty context").toBe(false);
    });

    it("RFC 9881 Appendix C: Conscrypt reads the public keys and the seed form, verifies the three certificates, and refuses the expanded and both forms and the keys of C.4", async () => {
      const seedOnly = "java.security.spec.InvalidKeySpecException: Unable to parse key. Only ML-DSA-44, ML-DSA-65 and "
        + "ML-DSA-87 are currently supported. Please use ML-DSA 'seed format' as specified and recommended in RFC 9881.";
      for (const [setName, keys] of Object.entries(PRIVATE_KEYS) as [MlDsaSetName, (typeof PRIVATE_KEYS)[MlDsaSetName]][]) {
        const set = MLDSA_SETS.find((s) => s.name === setName)!;
        const pub = fromBase64(PUBLIC_KEYS[setName]);
        expect((await answered({ op: "encode", alg: setName, public: std(pub) })).public, setName).toBe(std(pub));
        const seedForm = fromBase64(keys.seed);
        expect((await answered({ op: "encode", alg: setName, private: std(seedForm) })).private, setName).toBe(std(seedForm));
        expect(verifyMlDsa(set, readSpki(pub).key, M, await conscryptSigns(setName, seedForm, M))).toBe(true);
        const cert = readCertificate(fromBase64(CERTIFICATES[setName]));
        expect(await conscryptCertificate(cert.raw, cert)).toMatchObject({ sigAlgOid: set.oid, verified: true, x509Verify: true });
        for (const form of ["expanded", "both"] as const) {
          expect((await ask({ op: "encode", alg: setName, private: std(fromBase64(keys[form])) })).error, `${setName} ${form}`).toBe(seedOnly);
        }
      }
      for (const [i, key] of INCONSISTENT.entries()) {
        const set = ML_DSA[readOid(decode(fromBase64(key)).children[1].children[0])];
        expect((await ask({ op: "encode", alg: set.name, private: std(fromBase64(key)) })).error, `C.4 key ${i + 1}`).toBe(seedOnly);
      }
    });
  });

  describe("Composite ML-DSA (RFC 10073), the empty context", () => {
    const cases = CONSCRYPT_COMPOSITES.map((n) => [n, COMPOSITE_BY_NAME[n]] as const);

    it.each(cases)("%s: Conscrypt makes a key and signs and the page verifies; its keys are sections 4 and 5's, and the page signs with its private key what Conscrypt verifies", async (_n, alg) => {
      const g = await answered({ op: "generate", alg: nameIn(alg.name) });
      const spki = readSpki(field(g, "public"));
      expect([spki.oid, spki.parameters]).toEqual([alg.oid, 0]);
      const [mldsaPk, tradPk] = split(spki.key, alg.mldsa.pkBytes)!;
      const checks = checkTraditionalKey(alg.trad, tradPk);
      expect(checks.encoding.ok, checks.encoding.detail).toBe(true);
      expect(checks.key.ok, checks.key.detail).toBe(true);
      // PKCS #8 version 0, the OID alone, and section 4.2's private key: the 32-byte ML-DSA seed, then the traditional key.
      const p8 = readPkcs8(field(g, "private"));
      expect([p8.version, p8.oid, p8.parameters, p8.fields]).toEqual([0n, alg.oid, 0, 3]);
      const priv = await readCompositePrivateKey(alg, p8.key);
      expect(std(alg.mldsa.impl.keygen(priv.mldsaSeed).publicKey), "the ML-DSA half from Conscrypt's seed").toBe(std(mldsaPk));
      const theirs = await conscryptSigns(nameIn(alg.name), field(g, "private"), M);
      expect(verifyComposite(alg, spki.key, M, theirs)).toEqual({ splits: true, mldsa: true, traditional: true, ok: true });
      expect(verifyComposite(alg, spki.key, M, flipBit(theirs, 10))).toMatchObject({ mldsa: false, traditional: true, ok: false });
      expect(verifyComposite(alg, spki.key, M, flipBit(theirs, -3))).toMatchObject({ mldsa: true, traditional: false, ok: false });
      expect(verifyComposite(otherLabel(alg), spki.key, M, theirs)).toMatchObject({ mldsa: false, traditional: false, ok: false });
      expect(verifyComposite(alg, spki.key, flipBit(M, 0), theirs)).toMatchObject({ mldsa: false, traditional: false, ok: false });
      expect(await conscryptVerifies(nameIn(alg.name), field(g, "public"), M, await signComposite(priv, M))).toBe(true);
    });

    it.each(cases)("%s: the page signs and Conscrypt verifies, under its SubjectPublicKeyInfo and its raw key, and refuses each half changed, another label and a changed message", async (_n, alg) => {
      const { publicKey, priv } = await generateComposite(alg, random);
      const ours = await signComposite(priv, M);
      const c = nameIn(alg.name);
      const spki = spkiOf(alg.oid, publicKey);
      expect(verifyComposite(alg, publicKey, M, ours).ok).toBe(true);
      expect(await conscryptVerifies(c, spki, M, ours)).toBe(true);
      expect(await conscryptVerifies(c, publicKey, M, ours, "raw")).toBe(true);
      expect(await conscryptVerifies(c, spki, M, flipBit(ours, 10))).toBe(false);
      expect(await conscryptVerifies(c, spki, M, flipBit(ours, -3))).toBe(false);
      expect(await conscryptVerifies(c, spki, flipBit(M, 0), ours)).toBe(false);
      const relabelled = await signComposite({ ...priv, alg: otherLabel(alg) }, M);
      expect(verifyComposite(otherLabel(alg), publicKey, M, relabelled).ok, "the page signed under the other label").toBe(true);
      expect(await conscryptVerifies(c, spki, M, relabelled)).toBe(false);
    });

    it.each(cases)("%s: known difference: Conscrypt takes no context string, so it refuses a signature made with one", async (_n, alg) => {
      const { publicKey, priv } = await generateComposite(alg, random);
      const withContext = await signComposite(priv, M, CTX);
      expect(verifyComposite(alg, publicKey, M, withContext, CTX).ok).toBe(true);
      expect(await conscryptVerifies(nameIn(alg.name), spkiOf(alg.oid, publicKey), M, withContext)).toBe(false);
    });
  });

  describe("RFC 10073 Appendix E in Conscrypt", () => {
    const vectors = APPENDIX_E.tests.filter((t) => CONSCRYPT_COMPOSITES.includes(t.tcId) || /^id-ML-DSA-/.test(t.tcId));

    it("has the three ML-DSA sets and Conscrypt's fifteen composites, and the three it has none for", () => {
      expect(vectors).toHaveLength(18);
      expect(APPENDIX_E.tests.filter((t) => !vectors.includes(t)).map((t) => t.tcId)).toEqual(NOT_IN_CONSCRYPT);
    });

    it.each(vectors.map((t) => [t.tcId, t] as const))("%s: Conscrypt reads its keys as one key and re-encodes them byte for byte, verifies s and its certificate, refuses sWithContext, and signs with sk what the page verifies", async (_n, t) => {
      const alg = nameIn(t.tcId);
      const cert = readCertificate(fromBase64(t.x5c));
      const spki = spkiOfCertificate(cert);
      expect(std(cert.publicKey), "x5c holds pk").toBe(t.pk);
      expect((await answered({ op: "encode", alg, public: std(spki) })).public).toBe(std(spki));
      expect((await answered({ op: "encode", alg, public: t.pk, publicFormat: "raw" })).public).toBe(std(spki));
      expect((await answered({ op: "encode", alg, private: t.sk_pkcs8 })).private).toBe(t.sk_pkcs8);
      expect((await answered({ op: "encode", alg, private: t.sk, privateFormat: "raw" })).private).toBe(t.sk_pkcs8);
      expect(await conscryptVerifies(alg, spki, M, fromBase64(t.s))).toBe(true);
      expect(await conscryptVerifies(alg, spki, M, fromBase64(t.sWithContext)), "sWithContext: no context string").toBe(false);
      expect(await conscryptCertificate(cert.raw, cert)).toMatchObject({ sigAlgOid: cert.spkiOid, verified: true, x509Verify: true });
      const theirs = await conscryptSigns(alg, fromBase64(t.sk_pkcs8), M);
      const composite = COMPOSITE_BY_NAME[t.tcId];
      if (composite) expect(verifyComposite(composite, cert.publicKey, M, theirs).ok).toBe(true);
      else expect(verifyMlDsa(ML_DSA[cert.spkiOid], cert.publicKey, M, theirs)).toBe(true);
    });
  });

  describe("/pki's certificates in Conscrypt, and Conscrypt's in /pki", () => {
    const labAlgs: LabAlg[] = ALGORITHMS.filter((a) => a.kind === "ml-dsa" || CONSCRYPT_COMPOSITES.includes(a.name));

    /** A key holder whose key Conscrypt makes and whose TBSCertificates Conscrypt signs. */
    async function conscryptParty(alg: LabAlg, commonName: string): Promise<Party> {
      const c = nameIn(alg.name);
      const g = await answered({ op: "generate", alg: c });
      const publicKey = readSpki(field(g, "public")).key;
      return { alg, publicKey, name: name(commonName), keyId: keyIdentifier(publicKey),
        sign: (tbs) => conscryptSigns(c, field(g, "private"), tbs) };
    }
    /** The certificate with one byte of its signature changed: the eleventh, in the ML-DSA signature or half. */
    const changedSignature = (cert: Certificate) =>
      seq(cert.tbs, cert.outerAlgorithm.raw, bitString(flipBit(cert.signature, 10)));

    it("has the three ML-DSA sets and Conscrypt's fifteen composites", () => {
      expect(labAlgs.map((a) => a.name)).toEqual([...MLDSA_SETS.map((s) => s.name), ...CONSCRYPT_COMPOSITES]);
    });

    it.each(labAlgs.map((a) => [a.name, a] as const))("%s: Conscrypt verifies a /pki root and its end entity and refuses a changed byte; a root and end entity Conscrypt signs pass every check of /pki's", async (_n, alg) => {
      const chain = alg.kind === "ml-dsa" ? makeMlDsaChain(alg.name as SetName, alg.name as SetName) : await makeChain(alg.name, alg.name);
      for (const cert of [chain.root.cert, chain.leaf.cert]) {
        expect(await conscryptCertificate(cert.raw, chain.root.cert)).toMatchObject({ sigAlgOid: alg.oid, verified: true, x509Verify: true });
      }
      const changed = await conscryptCertificate(changedSignature(chain.leaf.cert), chain.root.cert);
      expect([changed.verified, changed.x509Verify]).toEqual([false, false]);

      // The other way: Conscrypt's keys, the page's TBSCertificates, Conscrypt's signatures, the page's checks.
      const at = new Date();
      const notBefore = new Date(Math.floor(at.getTime() / 1000) * 1000 - 60_000);
      const notAfter = new Date(notBefore.getTime() + 86_400_000);
      const root = await conscryptParty(algorithm(alg.name), "Conscrypt root (simulated)");
      const leaf = await conscryptParty(algorithm(alg.name), "Conscrypt end entity (simulated)");
      const rootCert = readCertificate(await issue({ subject: root, issuer: root, notBefore, notAfter, ca: true,
        usages: [KU.keyCertSign, KU.cRLSign], random }));
      const leafCert = readCertificate(await issue({ subject: leaf, issuer: root, notBefore, notAfter, ca: false,
        usages: [KU.digitalSignature], random }));
      expect(checkChain(rootCert, leafCert, at).flatMap((r) => r.checks.filter((c) => !c.ok))).toEqual([]);
      const failed = checkCertificate(readCertificate(changedSignature(leafCert)), root.publicKey, at).filter((c) => !c.ok);
      expect(failed.map((c) => c.name)).toEqual([alg.kind === "ml-dsa" ? "signature verifies over the TBSCertificate" : "ML-DSA part verifies over M'"]);
    });
  });
});
