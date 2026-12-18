/**
 * /pki's ML-DSA and RFC 10073 composites against SymCrypt v103.13.1's, through the SymCrypt provider for OpenSSL
 * (SymCrypt-OpenSSL 1.11.3) in an OpenSSL 3.5.10 that loads it and OpenSSL's base provider alone (the CI job symcrypt,
 * checklist row 4.4f.30). tools/symcrypt/symcrypt_pki.py drives that OpenSSL between the two halves of this file.
 *
 * - With SYMCRYPT_EXPORT_DIR set, the page writes what SymCrypt is to check: a message and a context (m.bin, ctx.bin);
 *   for ML-DSA-44, -65 and -87, five 32-byte seeds each (seeds.tsv), for SymCrypt to make its keys from; and under
 *   page/, for each of the three sets and the four composites SymCrypt has, a key pair the page makes, its public key
 *   (a SubjectPublicKeyInfo, PEM) and its signatures over the message with the empty context and with the context.
 * - With SYMCRYPT_DIR set, the page reads what SymCrypt made there: for each seed, SymCrypt's private key and public key
 *   and its two signatures; for each composite, a key pair SymCrypt generated and its two signatures. SymCrypt's public
 *   key from a seed must be the one the page makes from it, its private key RFC 9881's seed form with that seed; each of
 *   its signatures must verify with the page's verifiers (verifyMlDsa, verifyComposite) and fail with one bit changed;
 *   each composite public key must be RFC 10073's encoding, its OID alone; and each composite private key must be
 *   RFC 10073's (the ML-DSA seed, then the ECPrivateKey), which the page reads and signs with, its signature verifying
 *   under SymCrypt's public key.
 *
 * SymCrypt's ML-DSA signs hedged only: the provider refuses OpenSSL's "deterministic" parameter, so signatures are
 * compared by verifying them, not byte for byte.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  COMPOSITE_BY_NAME, compositeSpki, generateComposite, readCompositePrivateKey, signComposite, verifyComposite,
} from "./composite";
import {
  bitString, decode, equalBytes, expect as expectNode, hex, oid, pemBlocks, readBitStringBytes, readInteger, readOid, seq, TAG, toPem,
} from "./der";
import { ML_DSA, readPrivateKeyInfo, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";

const EXPORT = process.env.SYMCRYPT_EXPORT_DIR;
const DIR = process.env.SYMCRYPT_DIR;
/** The composites SymCrypt v103.13.1 and its provider have, by their RFC 10073 names without "id-". */
const SYMCRYPT_COMPOSITES = ["MLDSA44-ECDSA-P256-SHA256", "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512",
  "MLDSA87-ECDSA-P384-SHA512"] as const;
const SETS: MlDsaSet[] = Object.values(ML_DSA);
const SEEDS = 5;
const MESSAGE = new TextEncoder().encode("A message /pki and SymCrypt each sign and verify.");
const CONTEXT = new TextEncoder().encode("the lab's context string");

/** The seeds SymCrypt makes its ML-DSA keys from, the same in both halves of the file. */
function seedsOf(set: MlDsaSet): Uint8Array[] {
  const random = seeded(`seeds/${set.name}`);
  return Array.from({ length: SEEDS }, () => random(32));
}

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`symcrypt/${label}/${n++}`), { dkLen: len });
}
const read = (dir: string, f: string) => Uint8Array.from(readFileSync(join(dir, f)));
const flip = (b: Uint8Array, at: number) => { const c = Uint8Array.from(b); c[at] ^= 1; return c; };

function readSpki(der: Uint8Array): { oid: string; parameters: number; key: Uint8Array } {
  const [algId, key] = expectNode(decode(der), TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
  return { oid: readOid(algId.children[0]), parameters: algId.children.length - 1, key: readBitStringBytes(key) };
}
function readPkcs8(der: Uint8Array): { version: bigint; oid: string; parameters: number; key: Uint8Array } {
  const parts = expectNode(decode(der), TAG.SEQUENCE, "OneAsymmetricKey").children;
  return { version: readInteger(parts[0]), oid: readOid(parts[1].children[0]), parameters: parts[1].children.length - 1,
    key: expectNode(parts[2], TAG.OCTET_STRING, "privateKey").value };
}
const pkcs8Of = (dir: string, f: string) => pemBlocks(readFileSync(join(dir, f), "utf8"), "PRIVATE\x20KEY")[0];
/** A SubjectPublicKeyInfo whose AlgorithmIdentifier is the OID alone (RFC 9881 section 4, RFC 10073 section 5). */
const spkiOf = (algOid: string, key: Uint8Array) => seq(seq(oid(algOid)), bitString(key));

describe.skipIf(!EXPORT)("what /pki signs, written out for SymCrypt", () => {
  it("writes the message, the context, the seeds and the page's keys and signatures for ML-DSA and SymCrypt's composites", async () => {
    const out = EXPORT!;
    mkdirSync(join(out, "page"), { recursive: true });
    writeFileSync(join(out, "m.bin"), MESSAGE);
    writeFileSync(join(out, "ctx.bin"), CONTEXT);
    const rows: string[] = [];
    for (const set of SETS) seedsOf(set).forEach((seed, i) => rows.push(`${set.name}\t${i}\t${hex(seed)}`));
    writeFileSync(join(out, "seeds.tsv"), `${rows.join("\n")}\n`);

    const keys = seeded("page");
    for (const set of SETS) {
      const { publicKey, secretKey } = set.impl.keygen(keys(32));
      const sig = set.impl.sign(MESSAGE, secretKey);
      const sigCtx = set.impl.sign(MESSAGE, secretKey, { context: CONTEXT });
      expect(verifyMlDsa(set, publicKey, MESSAGE, sig) && verifyMlDsa(set, publicKey, MESSAGE, sigCtx, CONTEXT)).toBe(true);
      writeFileSync(join(out, "page", `${set.name}.pub.pem`), toPem("PUBLIC KEY", spkiOf(set.oid, publicKey)));
      writeFileSync(join(out, "page", `${set.name}.sig`), sig);
      writeFileSync(join(out, "page", `${set.name}.sig-ctx`), sigCtx);
    }
    for (const name of SYMCRYPT_COMPOSITES) {
      const alg = COMPOSITE_BY_NAME[`id-${name}`];
      const { publicKey, priv } = await generateComposite(alg, keys);
      const sig = await signComposite(priv, MESSAGE);
      const sigCtx = await signComposite(priv, MESSAGE, CONTEXT);
      expect(verifyComposite(alg, publicKey, MESSAGE, sig).ok && verifyComposite(alg, publicKey, MESSAGE, sigCtx, CONTEXT).ok).toBe(true);
      writeFileSync(join(out, "page", `${name}.pub.pem`), toPem("PUBLIC KEY", compositeSpki(alg, publicKey)));
      writeFileSync(join(out, "page", `${name}.sig`), sig);
      writeFileSync(join(out, "page", `${name}.sig-ctx`), sigCtx);
    }
    expect(existsSync(join(out, "page", "MLDSA87-ECDSA-P384-SHA512.sig-ctx"))).toBe(true);
  });
});

describe.skipIf(!DIR)("what SymCrypt made, read by /pki's verifiers", () => {
  const dir = DIR!;
  const message = () => MESSAGE;

  it.each(SETS.map((s) => [s.name, s] as const))("%s: SymCrypt's keys from the page's seeds are the page's, and its signatures verify", (name, set) => {
    for (const [i, seed] of seedsOf(set).entries()) {
      const seedHex = hex(seed);
      const base = join("mldsa", `${name}-${i}`);
      const pub = readSpki(read(dir, `${base}.pub.der`));
      expect([pub.oid, pub.parameters]).toEqual([set.oid, 0]);
      expect(hex(pub.key), `${name} seed ${i}: public key`).toBe(hex(set.impl.keygen(seed).publicKey));
      const key = readPrivateKeyInfo(pkcs8Of(dir, `${base}.key.pem`));
      expect([key.set.name, key.form, hex(key.seed!)]).toEqual([name, "seed", seedHex]);
      const sig = read(dir, `${base}.sig`);
      const sigCtx = read(dir, `${base}.sig-ctx`);
      expect(verifyMlDsa(set, pub.key, message(), sig), `${name} seed ${i}: signature`).toBe(true);
      expect(verifyMlDsa(set, pub.key, message(), sigCtx, CONTEXT), `${name} seed ${i}: with the context`).toBe(true);
      expect(verifyMlDsa(set, pub.key, message(), sigCtx)).toBe(false);
      expect(verifyMlDsa(set, pub.key, message(), flip(sig, 7))).toBe(false);
      expect(verifyMlDsa(set, pub.key, flip(message(), 0), sig)).toBe(false);
    }
  });

  it.each(SYMCRYPT_COMPOSITES.map((n) => [n] as const))("%s: SymCrypt's key and signatures are RFC 10073's, and the page signs with its key", async (name) => {
    const alg = COMPOSITE_BY_NAME[`id-${name}`];
    const base = join("composite", name);
    const pub = readSpki(read(dir, `${base}.pub.der`));
    expect([pub.oid, pub.parameters]).toEqual([alg.oid, 0]);
    expect(equalBytes(read(dir, `${base}.pub.der`), compositeSpki(alg, pub.key))).toBe(true);
    const sig = read(dir, `${base}.sig`);
    const sigCtx = read(dir, `${base}.sig-ctx`);
    expect(verifyComposite(alg, pub.key, message(), sig)).toEqual({ splits: true, mldsa: true, traditional: true, ok: true });
    expect(verifyComposite(alg, pub.key, message(), sigCtx, CONTEXT).ok).toBe(true);
    expect(verifyComposite(alg, pub.key, message(), sigCtx).ok).toBe(false);
    expect(verifyComposite(alg, pub.key, message(), flip(sig, 7))).toMatchObject({ mldsa: false, traditional: true, ok: false });
    expect(verifyComposite(alg, pub.key, message(), flip(sig, sig.length - 3)).ok).toBe(false);
    // Its private key: OneAsymmetricKey version 0 around RFC 10073 section 4.2's encoding, which the page reads.
    const pkcs8 = readPkcs8(pkcs8Of(dir, `${base}.key.pem`));
    expect([pkcs8.version, pkcs8.oid, pkcs8.parameters]).toEqual([0n, alg.oid, 0]);
    const priv = await readCompositePrivateKey(alg, pkcs8.key);
    const mine = await signComposite(priv, message(), CONTEXT);
    expect(verifyComposite(alg, pub.key, message(), mine, CONTEXT).ok).toBe(true);
    expect(equalBytes(alg.mldsa.impl.keygen(priv.mldsaSeed).publicKey, pub.key.subarray(0, alg.mldsa.pkBytes))).toBe(true);
  });
});
