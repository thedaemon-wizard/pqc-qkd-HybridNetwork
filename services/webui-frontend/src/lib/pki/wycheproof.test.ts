/**
 * The checks of /pki and /ca against Project Wycheproof (C2SP/wycheproof, Apache-2.0), read from the pinned submodule
 * submodules/wycheproof: every case of 34 of its files, each run through the function the page runs for that step
 * rather than through a library alone (checklist rows 4.4f.13, 4.4f.14, 4.4h.29 and 4.4f.15). The /tls key shares
 * read seven more of its files (src/lib/tls/wycheproof.test.ts, row 4.4g.10).
 *
 *   files                                           cases  run through
 *   mldsa_{44,65,87}_verify_test.json                 631  checkSubjectKey on the SubjectPublicKeyInfo; checkSignature,
 *                                                          as a certificate's signature (empty context); verifyMlDsa,
 *                                                          which every ML-DSA verification of the lab calls, with the
 *                                                          case's context (as a composite's ML-DSA part has its label)
 *   mldsa_{44,65,87}_sign_seed_test.json              287  readPrivateKeyInfo and checkPrivateKey on RFC 9881's seed
 *                                                          form; verifyMlDsa under the public key the key implies
 *   mldsa_{44,65,87}_sign_noseed_test.json            220  the same on the expanded form, whose public key
 *                                                          checkPrivateKey rebuilds with the lab's own FIPS 204
 *                                                          arithmetic (skDecode, ExpandA, NTT, Power2Round)
 *   mlkem_{512,768,1024}_keygen_seed_test.json        300  readMlKemPrivateKeyInfo and checkMlKemPrivateKey on each of
 *                                                          RFC 9935's three forms
 *   mlkem_{512,768,1024}_encaps_test.json             795  checkSubjectKey on the key as a certificate's; kemRecipientInfo,
 *                                                          which encapsulates for /ca's CMS (RFC 9629)
 *   mlkem_{512,768,1024}_test.json                    603  the key from its seed as above; openEnvelope on a
 *   mlkem_{512,768,1024}_semi_expanded_decaps_test.json 27  KEMRecipientInfo carrying the case's ciphertext, the
 *                                                          content-encryption key wrapped under the KEK that Wycheproof's
 *                                                          shared secret gives, so it opens only if decapsulation gives it
 *   ed25519_test.json, ed448_test.json                297  verifyTraditional and checkTraditionalKey: the traditional
 *   ecdsa_{secp256r1_sha256,secp384r1_sha384,              halves of the 18 composites of RFC 10073 section 6, one file
 *     secp521r1_sha512,brainpoolP256r1_sha256,             for each, which x509.ts also runs on a plain traditional
 *     brainpoolP384r1_sha384}_test.json              2531  signature
 *   rsa_pss_{2048,3072}_sha256_mgf1_32_test.json,
 *     rsa_pss_4096_sha384_mgf1_48_test.json           357
 *   rsa_signature_{2048,3072}_sha256_test.json,
 *     rsa_signature_4096_sha384_test.json             777
 *
 * Where Wycheproof says "acceptable", the latitude a verifier may take, the lab's choice is pinned:
 *   - Ed25519: a public key of small order is refused (8 cases) and one of mixed order accepted (21), as RFC 8032
 *     section 5.1.7 reads without the cofactor; and RFC 8032 section 5.1.3's decoding is applied as written, so an R
 *     with y = 1 and the sign bit of x set is refused (tcId 151), which noble's ZIP 215 default accepts.
 *   - RSASSA-PKCS1-v1_5: a DigestInfo without the NULL parameters is refused (1 case in each file): the lab compares
 *     the whole encoded message with the one RFC 8017 section 9.2 makes, which has them.
 * The cases Wycheproof flags "Internal" sign mu with Sign_internal; the lab only ever calls the external ML-DSA.Verify,
 * so those are counted and left out. The count of each kind is pinned, so an update of the submodule that adds or drops
 * cases shows here first.
 */
import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { aeskw } from "@noble/ciphers/aes.js";
import { setByName } from "./build";
import { cmsOriForKemOtherInfo, deriveKek, encodeKemRecipientInfo, envelopedData, kemRecipientInfo, MANDATORY_WRAP, OPEN_STEP, openEnvelope } from "./cms";
import { checkTraditionalKey, COMPOSITES, verifyTraditional, type Trad } from "./composite";
import { decode, hex, integer, octetString, oid, readBitStringBytes, readOid, seq, tlv } from "./der";
import { checkPrivateKey, MAX_CONTEXT_BYTES, readPrivateKeyInfo, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import {
  checkMlKemPrivateKey, KEM_KEY_CHECK, ML_KEM_BY_NAME, mlKemPrivateKeyInfo, mlKemSpki, readMlKemPrivateKeyInfo, type MlKemSet,
} from "./mlkemKeys";
import { CMS_OID } from "./oids";
import { checkSignature, checkSubjectKey } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FRONTEND = join(HERE, "../../..");
const WYCHEPROOF = join(FRONTEND, "../../submodules/wycheproof");
const VECTORS = join(WYCHEPROOF, "testvectors_v1");
if (!existsSync(join(VECTORS, "mldsa_44_verify_test.json"))) {
  throw new Error(`${WYCHEPROOF} is not checked out: git submodule update --init --depth 1 submodules/wycheproof`);
}

interface Case {
  tcId: number;
  comment: string;
  flags: string[];
  result: "valid" | "invalid" | "acceptable";
  [field: string]: unknown;
}
interface Group {
  tests: Case[];
  [field: string]: unknown;
}

const groupsOf = (file: string): Group[] => JSON.parse(readFileSync(join(VECTORS, file), "utf8")).testGroups;
/** A hex field, "" when the case or group has none (an absent context is the empty one). */
const field = (o: Case | Group, name: string) => (o[name] as string | undefined) ?? "";
const bytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const tally = (all: Case[]) => all.reduce<Record<string, number>>((t, c) => ({ ...t, [c.result]: (t[c.result] ?? 0) + 1 }), {});
const label = (c: Case) => `tcId ${c.tcId} ${c.comment}`;

// --- ML-DSA ------------------------------------------------------------------------------------------------------

/** RFC 9881 section 6's seed form: OneAsymmetricKey version 0, the set's AlgorithmIdentifier, the seed as [0] IMPLICIT. */
const seedPkcs8 = (set: MlDsaSet, seed: Uint8Array) => seq(integer(0), seq(oid(set.oid)), octetString(tlv(0x80, seed)));
/** RFC 9881 section 6's expanded form: FIPS 204's private key as an OCTET STRING. */
const expandedPkcs8 = (set: MlDsaSet, sk: Uint8Array) => seq(integer(0), seq(oid(set.oid)), octetString(octetString(sk)));

const KEY_CHECKS = ["tr is H(pk)", "t0 is the low bits of A*s1 + s2", "public key matches"];

describe.each([
  { file: "mldsa_44_verify_test.json", name: "ML-DSA-44" as const, groups: 27, counts: { valid: 77, invalid: 103 } },
  { file: "mldsa_65_verify_test.json", name: "ML-DSA-65" as const, groups: 25, counts: { valid: 79, invalid: 131 } },
  { file: "mldsa_87_verify_test.json", name: "ML-DSA-87" as const, groups: 26, counts: { valid: 71, invalid: 170 } },
])("Wycheproof's $file", ({ file, name, groups: groupCount, counts }) => {
  const set = setByName(name);
  const groups = groupsOf(file);
  const cases = groups.flatMap((g) => g.tests.map((c) => ({ g, c })));
  const noContext = cases.filter(({ c }) => !field(c, "ctx"));

  it("holds the cases this test was written against", () => {
    expect(groups.length).toBe(groupCount);
    expect(tally(cases.map(({ c }) => c))).toEqual(counts);
    // Seven cases carry a context: two valid ones (7 and 255 bytes), five of 256 bytes, which FIPS 204 refuses.
    const withContext = cases.filter(({ c }) => field(c, "ctx"));
    expect(withContext.map(({ c }) => [bytes(field(c, "ctx")).length, c.result])).toEqual(
      [[7, "valid"], [255, "valid"], [256, "invalid"], [256, "invalid"], [256, "invalid"], [256, "invalid"], [256, "invalid"]]);
    expect(groups.filter((g) => bytes(field(g, "publicKey")).length !== set.pkBytes).length).toBe(4);
    expect(cases.filter(({ c }) => c.flags.includes("IncorrectSignatureLength")).length).toBe(3);
  });

  it("reads each SubjectPublicKeyInfo as checkSubjectKey does, refusing the four keys of another length for their size", () => {
    let refused = 0;
    for (const g of groups) {
      const spki = decode(bytes(field(g, "publicKeyDer")));
      const publicKey = readBitStringBytes(spki.children[1]);
      expect(hex(publicKey)).toBe(field(g, "publicKey"));
      const checks = checkSubjectKey({ spkiOid: readOid(spki.children[0].children[0]), spkiAlgorithm: spki.children[0], publicKey });
      const sizeOk = publicKey.length === set.pkBytes;
      expect(checks.map((k) => [k.name, k.ok])).toEqual([["subject key is a well-formed ML-DSA key", sizeOk]]);
      if (!sizeOk) {
        expect(checks[0].detail).toBe(`${publicKey.length} bytes; ${name} public keys are ${set.pkBytes}`);
        refused++;
      }
    }
    expect(refused).toBe(4);
  });

  it("as a certificate's signature, empty context, checkSignature passes each valid case and fails each invalid one at its step", () => {
    const algorithm = decode(seq(oid(set.oid)));
    for (const { g, c } of noContext) {
      const checks = checkSignature({ outerAlgorithm: algorithm, signature: bytes(field(c, "sig")), tbs: bytes(field(c, "msg")) },
        bytes(field(g, "publicKey")), "message");
      const failed = checks.filter((k) => !k.ok).map((k) => k.name);
      if (c.result === "valid") expect(failed, label(c)).toEqual([]);
      else if (c.flags.includes("IncorrectSignatureLength")) {
        expect(failed, label(c)).toEqual(["signature has its parameter set's length", "signature verifies over the message"]);
      } else expect(failed, label(c)).toEqual(["signature verifies over the message"]);
    }
    expect(noContext.length).toBe(counts.valid + counts.invalid - 7);
  }, 60_000);

  it("verifyMlDsa, with each case's context, says yes to exactly the valid cases", () => {
    for (const { g, c } of cases) {
      const yes = verifyMlDsa(set, bytes(field(g, "publicKey")), bytes(field(c, "msg")), bytes(field(c, "sig")), bytes(field(c, "ctx")));
      expect(yes, label(c)).toBe(c.result === "valid");
    }
  }, 60_000);
});

it("every context the lab passes to ML-DSA is within the 255 bytes the InvalidContext cases exceed", () => {
  // The empty one (certificates, requests, CRLs, CertificateVerify, cosignatures) and each composite's label.
  for (const a of COMPOSITES) expect(new TextEncoder().encode(a.label).length, a.name).toBeLessThanOrEqual(MAX_CONTEXT_BYTES);
  expect(MAX_CONTEXT_BYTES).toBe(255);
});

/** Each signature over a message of `g`, through verifyMlDsa under `publicKey`; the Internal ones (mu, no message) are counted. */
function verifyGroupSignatures(set: MlDsaSet, g: Group, publicKey: Uint8Array, seen: { verified: number; internal: number }): void {
  for (const c of g.tests) {
    if (c.flags.includes("Internal")) {
      expect(field(c, "msg"), label(c)).toBe("");
      seen.internal++;
      continue;
    }
    const yes = verifyMlDsa(set, publicKey, bytes(field(c, "msg")), bytes(field(c, "sig")), bytes(field(c, "ctx")));
    expect(yes, label(c)).toBe(c.result === "valid");
    if (yes) seen.verified++;
  }
}

describe.each([
  { file: "mldsa_44_sign_seed_test.json", name: "ML-DSA-44" as const, counts: { valid: 82, invalid: 4 }, pkcs8: 16, seedsOnly: 9, internal: 8 },
  { file: "mldsa_65_sign_seed_test.json", name: "ML-DSA-65" as const, counts: { valid: 101, invalid: 4 }, pkcs8: 27, seedsOnly: 12, internal: 17 },
  { file: "mldsa_87_sign_seed_test.json", name: "ML-DSA-87" as const, counts: { valid: 92, invalid: 4 }, pkcs8: 27, seedsOnly: 12, internal: 17 },
])("Wycheproof's $file through readPrivateKeyInfo, checkPrivateKey and verifyMlDsa", ({ file, name, counts, pkcs8, seedsOnly, internal }) => {
  const set = setByName(name);
  const groups = groupsOf(file);
  const good = groups.filter((g) => bytes(field(g, "privateSeed")).length === 32);

  it("holds the cases this test was written against", () => {
    const all = groups.flatMap((g) => g.tests);
    expect(tally(all)).toEqual(counts);
    expect(groups.filter((g) => field(g, "privateKeyPkcs8")).length).toBe(pkcs8);
    expect(good.filter((g) => !field(g, "privateKeyPkcs8")).length).toBe(seedsOnly);
    expect(all.filter((c) => c.flags.includes("Internal")).length).toBe(internal);
    // The four invalid cases: a context of 256 bytes, and three seeds of another length.
    expect(all.filter((c) => c.result === "invalid").map((c) => c.flags))
      .toEqual([["InvalidContext"], ["IncorrectPrivateKeyLength"], ["IncorrectPrivateKeyLength"], ["IncorrectPrivateKeyLength"]]);
  });

  it("reads each PKCS #8 Wycheproof gives as the seed form, which is RFC 9881's byte for byte", () => {
    for (const g of groups.filter((g) => field(g, "privateKeyPkcs8"))) {
      expect(hex(seedPkcs8(set, bytes(field(g, "privateSeed"))))).toBe(field(g, "privateKeyPkcs8"));
      const key = readPrivateKeyInfo(bytes(field(g, "privateKeyPkcs8")));
      expect([key.set.name, key.form, hex(key.seed!)]).toEqual([name, "seed", field(g, "privateSeed")]);
    }
  });

  it("finds every check ok on each 32-byte seed, implies Wycheproof's public key, and verifies each signature under it", () => {
    const seen = { verified: 0, internal: 0 };
    for (const g of good) {
      const { checks, publicKey } = checkPrivateKey(readPrivateKeyInfo(seedPkcs8(set, bytes(field(g, "privateSeed")))), bytes(field(g, "publicKey")));
      expect(checks.map((k) => [k.name, k.ok]), `group with seed ${field(g, "privateSeed")}`).toEqual(KEY_CHECKS.map((k) => [k, true]));
      expect(hex(publicKey)).toBe(field(g, "publicKey"));
      verifyGroupSignatures(set, g, publicKey, seen);
    }
    expect(seen).toEqual({ verified: counts.valid - internal, internal });
  }, 120_000);

  it("refuses each seed of another length when it reads the key", () => {
    const bad = groups.filter((g) => bytes(field(g, "privateSeed")).length !== 32);
    expect(bad.map((g) => bytes(field(g, "privateSeed")).length)).toEqual([0, 31, 33]);
    for (const g of bad) {
      const seed = bytes(field(g, "privateSeed"));
      expect(() => readPrivateKeyInfo(seedPkcs8(set, seed))).toThrow(`${name}: a seed is 32 bytes, this one ${seed.length}`);
    }
  });
});

describe.each([
  { file: "mldsa_44_sign_noseed_test.json", name: "ML-DSA-44" as const, counts: { valid: 68, invalid: 5 }, internal: 7 },
  { file: "mldsa_65_sign_noseed_test.json", name: "ML-DSA-65" as const, counts: { valid: 73, invalid: 5 }, internal: 10 },
  { file: "mldsa_87_sign_noseed_test.json", name: "ML-DSA-87" as const, counts: { valid: 64, invalid: 5 }, internal: 10 },
])("Wycheproof's $file through readPrivateKeyInfo, checkPrivateKey and verifyMlDsa", ({ file, name, counts, internal }) => {
  const set = setByName(name);
  const groups = groupsOf(file);
  const outOfRange = (g: Group) => g.tests.some((c) => c.flags.includes("InvalidPrivateKey"));
  const rightLength = groups.filter((g) => bytes(field(g, "privateKey")).length === set.skBytes);
  const good = rightLength.filter((g) => !outOfRange(g));

  it("holds the cases this test was written against", () => {
    const all = groups.flatMap((g) => g.tests);
    expect(tally(all)).toEqual(counts);
    expect([groups.length, rightLength.length, good.length]).toEqual([23, 21, 19]);
    expect(all.filter((c) => c.flags.includes("Internal")).length).toBe(internal);
    expect(all.filter((c) => c.result === "invalid").map((c) => c.flags)).toEqual([["InvalidContext"], ["IncorrectPrivateKeyLength"],
      ["IncorrectPrivateKeyLength"], ["InvalidPrivateKey"], ["InvalidPrivateKey"]]);
  });

  it("rebuilds the public key of each expanded key with the lab's own FIPS 204 arithmetic, every check ok, and verifies each signature under it", () => {
    const seen = { verified: 0, internal: 0 };
    for (const g of good) {
      const key = readPrivateKeyInfo(expandedPkcs8(set, bytes(field(g, "privateKey"))));
      expect(key.form).toBe("expanded");
      const { checks, publicKey } = checkPrivateKey(key, bytes(field(g, "publicKey")));
      expect(checks.map((k) => [k.name, k.ok])).toEqual(KEY_CHECKS.map((k) => [k, true]));
      expect(hex(publicKey)).toBe(field(g, "publicKey"));
      verifyGroupSignatures(set, g, publicKey, seen);
    }
    expect(seen).toEqual({ verified: counts.valid - internal, internal });
  }, 120_000);

  it("refuses the two keys with a coefficient of s1 or s2 out of range when it decodes them, and the two of another length when it reads them", () => {
    const invalid = rightLength.filter(outOfRange);
    expect(invalid.map((g) => g.tests[0].comment)).toEqual(["private key with s1 vector out of range", "private key with s2 vector out of range"]);
    for (const g of invalid) {
      const key = readPrivateKeyInfo(expandedPkcs8(set, bytes(field(g, "privateKey"))));
      expect(() => checkPrivateKey(key, bytes(field(g, "publicKey")))).toThrow(`${name}: a coefficient of s1 or s2 is outside [-${set.eta}, ${set.eta}]`);
    }
    const wrong = groups.filter((g) => bytes(field(g, "privateKey")).length !== set.skBytes);
    expect(wrong.map((g) => bytes(field(g, "privateKey")).length)).toEqual([set.skBytes - 1, set.skBytes + 1]);
    for (const g of wrong) {
      const sk = bytes(field(g, "privateKey"));
      expect(() => readPrivateKeyInfo(expandedPkcs8(set, sk))).toThrow(`${name}: an expanded key is ${set.skBytes} bytes, this one ${sk.length}`);
    }
  });
});

// --- ML-KEM ------------------------------------------------------------------------------------------------------

const NAMES = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const;
const fileOf = (name: (typeof NAMES)[number], kind: string) => `mlkem_${name.slice("ML-KEM-".length)}_${kind}test.json`;

const KEY_ID = new Uint8Array(20).fill(0x5c);
const CEK = new Uint8Array(32).fill(0x2a);
const IV = new Uint8Array(16).fill(0x17);
const CONTENT = new TextEncoder().encode("a certificate /ca encrypts to an ML-KEM key");

/** What /ca would check of `ek` as a certificate's ML-KEM subject key (RFC 9935): its SubjectPublicKeyInfo through checkSubjectKey. */
function asSubjectKey(s: MlKemSet, ek: Uint8Array) {
  const spki = decode(mlKemSpki(s, ek));
  return checkSubjectKey({ spkiOid: s.oid, spkiAlgorithm: spki.children[0], publicKey: readBitStringBytes(spki.children[1]) });
}

/**
 * An EnvelopedData to key KEY_ID whose KEMRecipientInfo carries `kemct`, with CEK wrapped under the KEK that
 * `sharedSecret` gives (RFC 9629 section 5, RFC 9936 section 2.1): openEnvelope unwraps CEK only if decapsulating
 * `kemct` gives `sharedSecret`.
 */
function envelopeFor(s: MlKemSet, kemct: Uint8Array, sharedSecret: Uint8Array): Uint8Array {
  const { oid: wrapOid, kekLength } = MANDATORY_WRAP[s.name];
  const kek = deriveKek(sharedSecret, cmsOriForKemOtherInfo(wrapOid, kekLength), kekLength);
  const ri = encodeKemRecipientInfo({ keyId: KEY_ID, set: s, kemct, kekLength, wrapOid, encryptedKey: aeskw(kek).encrypt(CEK) });
  return envelopedData([ri], CMS_OID.data, CONTENT, CEK, IV);
}

/** That openEnvelope gives CONTENT back with every step ok. */
function expectOpens(s: MlKemSet, secretKey: Uint8Array, kemct: Uint8Array, sharedSecret: Uint8Array, what: string): void {
  const opened = openEnvelope(envelopeFor(s, kemct, sharedSecret), { set: s, secretKey, keyId: KEY_ID });
  expect(opened.steps.filter((k) => !k.ok), what).toEqual([]);
  expect(hex(opened.content!), what).toBe(hex(CONTENT));
}

/** That openEnvelope stops at the ciphertext's length, the step a ciphertext of another length must fail. */
function expectStopsAtLength(s: MlKemSet, secretKey: Uint8Array, kemct: Uint8Array, what: string): void {
  const opened = openEnvelope(envelopeFor(s, kemct, new Uint8Array(32)), { set: s, secretKey, keyId: KEY_ID });
  const last = opened.steps.at(-1)!;
  expect([last.name, last.ok, last.detail], what).toEqual([OPEN_STEP.kemct, false, `${kemct.length} bytes; ${s.name} ciphertexts are ${s.ctBytes}`]);
  expect(opened.content, what).toBeUndefined();
}

describe.each(NAMES)("Wycheproof's keygen_seed file of %s through readMlKemPrivateKeyInfo and checkMlKemPrivateKey", (name) => {
  const s = ML_KEM_BY_NAME[name];
  const all = groupsOf(fileOf(name, "keygen_seed_")).flatMap((g) => g.tests);

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual({ valid: 100 });
  });

  it("gives Wycheproof's ek and dk from each seed, and finds every check ok on each of RFC 9935's three forms", () => {
    const names = { seed: 4, expanded: 4, both: 5 };
    for (const c of all) {
      for (const form of ["seed", "expanded", "both"] as const) {
        const key = readMlKemPrivateKeyInfo(mlKemPrivateKeyInfo(s, form, bytes(field(c, "seed")), bytes(field(c, "dk"))));
        const r = checkMlKemPrivateKey(key, { expectedPublicKey: bytes(field(c, "ek")) });
        expect(r.checks.filter((k) => !k.ok), `${label(c)}, ${form}`).toEqual([]);
        expect(r.checks.length, form).toBe(names[form]);
        expect(hex(r.publicKey), `${label(c)}, ${form}`).toBe(field(c, "ek"));
        expect(hex(r.secretKey), `${label(c)}, ${form}`).toBe(field(c, "dk"));
      }
    }
  }, 60_000);
});

describe.each([
  { name: "ML-KEM-512" as const, counts: { valid: 133, invalid: 128 }, notReduced: 108 },
  { name: "ML-KEM-768" as const, counts: { valid: 133, invalid: 132 }, notReduced: 112 },
  { name: "ML-KEM-1024" as const, counts: { valid: 133, invalid: 136 }, notReduced: 116 },
])("Wycheproof's encaps file of $name through checkSubjectKey and kemRecipientInfo", ({ name, counts, notReduced }) => {
  const s = ML_KEM_BY_NAME[name];
  const all = groupsOf(fileOf(name, "encaps_")).flatMap((g) => g.tests);

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual(counts);
    expect(all.filter((c) => c.result === "invalid" && bytes(field(c, "ek")).length === s.ekBytes).length).toBe(notReduced);
  });

  it("passes each valid key as a certificate's, and encapsulating to it with the case's m gives Wycheproof's ciphertext and shared secret", () => {
    for (const c of all.filter((c) => c.result === "valid")) {
      const ek = bytes(field(c, "ek"));
      expect(asSubjectKey(s, ek).filter((k) => !k.ok), label(c)).toEqual([]);
      const made = kemRecipientInfo({ set: s, publicKey: ek, keyId: KEY_ID }, CEK, { message: bytes(field(c, "m")) });
      expect(hex(made.kemct), label(c)).toBe(field(c, "c"));
      expect(hex(made.sharedSecret), label(c)).toBe(field(c, "K"));
    }
  }, 60_000);

  it("refuses each invalid key as a certificate's, by the modulus check or its size, and kemRecipientInfo will not encapsulate to it", () => {
    for (const c of all.filter((c) => c.result === "invalid")) {
      const ek = bytes(field(c, "ek"));
      const checks = asSubjectKey(s, ek);
      expect(checks[0].name, label(c)).toBe("subject key is a well-formed ML-KEM key");
      expect(checks[0].ok, label(c)).toBe(false);
      expect(checks[0].detail, label(c)).toMatch(ek.length === s.ekBytes
        ? new RegExp(`^\\d+ of ${256 * s.k} coefficients are 3329 or more$`) : new RegExp(`^${ek.length} bytes; ${name} public keys are ${s.ekBytes}$`));
      expect(() => kemRecipientInfo({ set: s, publicKey: ek, keyId: KEY_ID }, CEK, { message: bytes(field(c, "m")) }), label(c)).toThrow();
    }
  }, 60_000);
});

describe.each([
  { name: "ML-KEM-512" as const, counts: { valid: 160, invalid: 40 } },
  { name: "ML-KEM-768" as const, counts: { valid: 161, invalid: 40 } },
  { name: "ML-KEM-1024" as const, counts: { valid: 162, invalid: 40 } },
])("Wycheproof's decapsulation file of $name through checkMlKemPrivateKey and openEnvelope", ({ name, counts }) => {
  const s = ML_KEM_BY_NAME[name];
  const all = groupsOf(fileOf(name, "")).flatMap((g) => g.tests);
  const seed64 = (c: Case) => bytes(field(c, "seed")).length === 64;
  const keyFromSeed = (c: Case) => checkMlKemPrivateKey(readMlKemPrivateKeyInfo(mlKemPrivateKeyInfo(s, "seed", bytes(field(c, "seed")))),
    { expectedPublicKey: bytes(field(c, "ek")) });

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual(counts);
    // Twenty seeds of another length and twenty ciphertexts of another length; nothing else is invalid.
    const invalid = all.filter((c) => c.result === "invalid");
    expect(invalid.filter((c) => !seed64(c)).length).toBe(20);
    expect(invalid.filter((c) => seed64(c) && bytes(field(c, "c")).length !== s.ctBytes).length).toBe(20);
  });

  it("makes Wycheproof's ek from each seed with every check ok, and each valid ciphertext opens the envelope, implicit rejection included", () => {
    for (const c of all.filter((c) => c.result === "valid")) {
      const key = keyFromSeed(c);
      expect(key.checks.filter((k) => !k.ok), label(c)).toEqual([]);
      expectOpens(s, key.secretKey, bytes(field(c, "c")), bytes(field(c, "K")), `${label(c)} ${c.flags.join(",")}`);
    }
  }, 60_000);

  it("stops at the ciphertext's length for each ciphertext of another length, and refuses each seed of another length when it reads the key", () => {
    for (const c of all.filter((c) => c.result === "invalid")) {
      if (seed64(c)) {
        expectStopsAtLength(s, keyFromSeed(c).secretKey, bytes(field(c, "c")), label(c));
      } else {
        const seed = bytes(field(c, "seed"));
        expect(() => readMlKemPrivateKeyInfo(mlKemPrivateKeyInfo(s, "seed", seed)), label(c)).toThrow(`${name}: a seed is 64 bytes, this one ${seed.length}`);
      }
    }
  }, 60_000);
});

describe.each(NAMES)("Wycheproof's semi_expanded_decaps file of %s through checkMlKemPrivateKey and openEnvelope", (name) => {
  const s = ML_KEM_BY_NAME[name];
  const all = groupsOf(fileOf(name, "semi_expanded_decaps_")).flatMap((g) => g.tests);
  const expanded = (c: Case) => readMlKemPrivateKeyInfo(mlKemPrivateKeyInfo(s, "expanded", undefined, bytes(field(c, "dk"))));

  it("holds the cases this test was written against", () => {
    expect(all.map((c) => [c.result, c.flags.join(",")])).toEqual([
      ["valid", ""], ["invalid", "IncorrectCiphertextLength"], ["invalid", "IncorrectCiphertextLength"],
      ["invalid", "IncorrectDecapsulationKeyLength"], ["invalid", "IncorrectDecapsulationKeyLength"],
      ["invalid", "InvalidDecapsulationKey"], ["invalid", "InvalidDecapsulationKey"],
      ["valid", "MalleableCiphertext"], ["valid", "MalleableCiphertext"],
    ]);
  });

  it("passes each well-formed key, opens the envelope with each valid ciphertext, and stops at the length of the two others", () => {
    for (const c of all.filter((c) => c.result === "valid" || c.flags.includes("IncorrectCiphertextLength"))) {
      const r = checkMlKemPrivateKey(expanded(c), { expectedPublicKey: bytes(field(c, "ek")) });
      expect(r.checks.filter((k) => !k.ok), label(c)).toEqual([]);
      if (c.result === "valid") expectOpens(s, r.secretKey, bytes(field(c, "c")), bytes(field(c, "K")), label(c));
      else expectStopsAtLength(s, r.secretKey, bytes(field(c, "c")), label(c));
    }
  });

  it("refuses the two keys of another length when it reads them, and fails the hash check of FIPS 203 section 7.3 on the two corrupted ones", () => {
    for (const c of all.filter((c) => c.flags.includes("IncorrectDecapsulationKeyLength"))) {
      expect(() => expanded(c), label(c)).toThrow(`${name}: an expanded key is ${s.dkBytes} bytes, this one ${bytes(field(c, "dk")).length}`);
    }
    for (const c of all.filter((c) => c.flags.includes("InvalidDecapsulationKey"))) {
      const failed = checkMlKemPrivateKey(expanded(c), { expectedPublicKey: bytes(field(c, "ek")) }).checks.filter((k) => !k.ok).map((k) => k.name);
      expect(failed, label(c)).toContain(KEM_KEY_CHECK.hash);
    }
  });
});

// --- The composites' traditional halves -------------------------------------------------------------------------

/** One file for each traditional algorithm of RFC 10073 section 6, with where its groups keep the public key. */
const TRADITIONAL: { file: string; trad: Trad; key: (g: Group) => string; counts: Record<string, number> }[] = [
  { file: "ed25519_test.json", trad: { kind: "ed25519" }, key: (g) => (g.publicKey as { pk: string }).pk, counts: { valid: 117, invalid: 64, acceptable: 29 } },
  { file: "ed448_test.json", trad: { kind: "ed448" }, key: (g) => (g.publicKey as { pk: string }).pk, counts: { valid: 17, invalid: 70 } },
  ...([
    ["secp256r1_sha256", "P-256", { valid: 174, invalid: 310 }],
    ["secp384r1_sha384", "P-384", { valid: 194, invalid: 310 }],
    ["secp521r1_sha512", "P-521", { valid: 232, invalid: 310 }],
    ["brainpoolP256r1_sha256", "brainpoolP256r1", { valid: 176, invalid: 309 }],
    ["brainpoolP384r1_sha384", "brainpoolP384r1", { valid: 207, invalid: 309 }],
  ] as const).map(([f, curve, counts]) => ({
    file: `ecdsa_${f}_test.json`, trad: { kind: "ecdsa", curve } as Trad, key: (g: Group) => (g.publicKey as { uncompressed: string }).uncompressed, counts,
  })),
  ...([
    ["rsa_pss_2048_sha256_mgf1_32_test.json", { kind: "rsa-pss", bits: 2048, hash: "SHA-256", saltLength: 32 }, { valid: 63, invalid: 45 }],
    ["rsa_pss_3072_sha256_mgf1_32_test.json", { kind: "rsa-pss", bits: 3072, hash: "SHA-256", saltLength: 32 }, { valid: 63, invalid: 45 }],
    ["rsa_pss_4096_sha384_mgf1_48_test.json", { kind: "rsa-pss", bits: 4096, hash: "SHA-384", saltLength: 48 }, { valid: 95, invalid: 46 }],
    ["rsa_signature_2048_sha256_test.json", { kind: "rsa-pkcs1", bits: 2048, hash: "SHA-256" }, { valid: 9, invalid: 249, acceptable: 1 }],
    ["rsa_signature_3072_sha256_test.json", { kind: "rsa-pkcs1", bits: 3072, hash: "SHA-256" }, { valid: 8, invalid: 250, acceptable: 1 }],
    ["rsa_signature_4096_sha384_test.json", { kind: "rsa-pkcs1", bits: 4096, hash: "SHA-384" }, { valid: 7, invalid: 251, acceptable: 1 }],
  ] as const).map(([file, trad, counts]) => ({ file, trad: trad as Trad, key: (g: Group) => field(g, "publicKeyAsn"), counts })),
];

/** The traditional algorithm as one string, to compare with the composites' table. */
const tradName = (t: Trad) => [t.kind, "curve" in t ? t.curve : "", "bits" in t ? t.bits : "", "hash" in t ? t.hash : "", "saltLength" in t ? t.saltLength : ""].join(" ");

/** What the lab does with a case Wycheproof calls acceptable (see the comment at the top). */
function acceptedWhenAcceptable(c: Case): boolean {
  if (c.flags.includes("MixedOrderPublicKey")) return true;
  if (c.flags.includes("SmallOrderPublicKey") || c.flags.includes("MissingNull")) return false;
  throw new Error(`${label(c)}: an acceptable case of a kind this test does not know (${c.flags.join(",")})`);
}

it("has one Wycheproof file for each traditional algorithm of the 18 composites, and none for any other", () => {
  const ours = new Set(TRADITIONAL.map((t) => tradName(t.trad)));
  const composites = new Set(COMPOSITES.map((a) => tradName(a.trad)));
  expect([...ours].sort()).toEqual([...composites].sort());
  expect(COMPOSITES.length).toBe(18);
  expect(ours.size).toBe(13);
});

describe.each(TRADITIONAL)("Wycheproof's $file through checkTraditionalKey and verifyTraditional", ({ file, trad, key, counts }) => {
  const groups = groupsOf(file);
  const all = groups.flatMap((g) => g.tests);

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual(counts);
  });

  it("finds each group's public key encoded as RFC 10073 section 4 asks and a key of its algorithm", () => {
    for (const g of groups) {
      const k = checkTraditionalKey(trad, bytes(key(g)));
      expect([k.encoding.ok, k.key.ok], `${k.encoding.detail}; ${k.key.detail}`).toEqual([true, true]);
    }
  });

  it("says yes to each valid signature, no to each invalid one, and as the lab chose to each acceptable one", () => {
    for (const g of groups) {
      const publicKey = bytes(key(g));
      for (const c of g.tests) {
        const want = c.result === "valid" || (c.result === "acceptable" && acceptedWhenAcceptable(c));
        expect(verifyTraditional(trad, publicKey, bytes(field(c, "msg")), bytes(field(c, "sig"))), `${label(c)} ${c.flags.join(",")}`).toBe(want);
      }
    }
  }, 120_000);
});
