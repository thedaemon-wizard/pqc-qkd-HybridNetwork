/**
 * /pki's checks and OpenSSL 3.5 agree on ML-DSA chains, both ways.
 *
 * - A chain OpenSSL made (an ML-DSA-65 root over an ML-DSA-44 server certificate,
 *   with SHA-1 key identifiers, as OpenSSL makes them) passes every check of /pki.
 *   The two in fixtures/ were made with OpenSSL 3.5.8 on 2026-11-29; with
 *   OPENSSL_CHAIN_DIR set, the pair the TLS demo's image made in CI is checked too.
 * - With PKI_EXPORT_DIR set, the chains /pki makes are written there as PEM, for
 *   OpenSSL 3.5 in the TLS demo's image to verify (CI job `tls-demo`), and under ca/
 *   the hierarchies /ca makes, a good one and nine broken ones, with the tiers'
 *   requests and the issuing CA's CRL: OpenSSL must accept the good one and verify its
 *   requests, refuse seven of the broken ones for the reason /ca names (three in the path,
 *   four in the CRL or the revocation it gives), and accept the end entity that outlives
 *   its issuer, which RFC 5280 does not forbid, and the CRL whose number does not
 *   increase, which only a relying party that remembers the last number can tell.
 * - Under ca-mlkem/<set>/, for each ML-KEM set, the certificate /ca issues by CMP (RFC 9810,
 *   the indirect method) over an ML-DSA hierarchy, with the hierarchy and the end entity's
 *   ML-KEM private key in each form of RFC 9935 section 6 (seed, expanded, both), and one
 *   "both" key whose two halves disagree: OpenSSL must verify the certificate's path at the
 *   time it was made (at.txt), read each consistent form as the certificate's key, refuse the
 *   inconsistent one, and encapsulate to the certificate's key. With OPENSSL_KEM_DIR set, the ciphertexts and
 *   shared secrets OpenSSL wrote there are opened with the page's key: the same secret.
 */
import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { shake256 } from "@noble/hashes/sha3.js";
import { equalBytes, pemBlocks, toPem } from "./der";
import { checkChain, makeMlDsaChain, SET_NAMES } from "./build";
import { runCmp } from "./cmp";
import { checkPath, expectedHierarchyFailure, HIERARCHY_TAMPERS, makeMlDsaHierarchy, TIERS } from "./hierarchy";
import { checkMlKemPrivateKey, ML_KEM_SETS, mlKemPrivateKeyInfo, readMlKemPrivateKeyInfo, type KemKeyForm } from "./mlkemKeys";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const pem = (path: string): Certificate => readCertificate(pemBlocks(readFileSync(path, "utf8"), "CERTIFICATE")[0]);
const failed = (root: Certificate, leaf: Certificate) =>
  Object.fromEntries(checkChain(root, leaf, new Date(leaf.notBefore.getTime() + 86_400_000))
    .map((r) => [r.which, r.checks.filter((c) => !c.ok).map((c) => c.name)]));

describe("a chain OpenSSL 3.5 made", () => {
  const dirs = [join(HERE, "fixtures"), process.env.OPENSSL_CHAIN_DIR].filter((d): d is string => !!d);

  it.each(dirs.map((d) => [d] as const))("passes every check of /pki: %s", (dir) => {
    const name = dir.endsWith("fixtures") ? "openssl-3.5.8-" : "";
    const root = pem(join(dir, `${name}root.pem`));
    const leaf = pem(join(dir, `${name}server.pem`));
    expect(failed(root, leaf)).toEqual({ root: [], "end entity": [] });
    expect([root.spkiOid, leaf.spkiOid]).toEqual(["2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.17"]);
  });
});

describe("the chains /pki makes, for OpenSSL", () => {
  const out = process.env.PKI_EXPORT_DIR;

  it.each(SET_NAMES.flatMap((r) => SET_NAMES.map((l) => [r, l] as const)))("a %s root over a %s end entity passes /pki's own checks", (r, l) => {
    const chain = makeMlDsaChain(r, l);
    expect(failed(chain.root.cert, chain.leaf.cert)).toEqual({ root: [], "end entity": [] });
    if (out) {
      if (!existsSync(out)) mkdirSync(out, { recursive: true });
      const stem = join(out, `${r}-over-${l}`.toLowerCase());
      writeFileSync(`${stem}-root.pem`, toPem("CERTIFICATE", chain.root.der));
      writeFileSync(`${stem}-leaf.pem`, toPem("CERTIFICATE", chain.leaf.der));
    }
  });
});

describe("the hierarchies /ca makes, for OpenSSL", () => {
  const out = process.env.PKI_EXPORT_DIR;
  const cases = [["good", undefined], ...HIERARCHY_TAMPERS.filter((t) => t.id !== "request-signature").map((t) => [t.id, t.id])] as const;

  it.each(cases.map(([label, t]) => [label, t] as const))("%s: written with each tier's certificate and request", (label, t) => {
    const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], undefined, undefined, t);
    const failing = checkPath(h, new Date(h.madeAt.getTime() + 60_000)).flatMap((r) => r.checks.filter((c) => !c.ok));
    expect(failing.map((c) => c.name)).toEqual(t ? expectedHierarchyFailure(h, t) : []);
    if (!out) return;
    const dir = join(out, "ca");
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    h.tiers.forEach((tier, i) => {
      const stem = join(dir, `${label}-${i}-${TIERS[i].replace(" ", "-")}`);
      writeFileSync(`${stem}.pem`, toPem("CERTIFICATE", tier.der!));
      if (tier.request) writeFileSync(`${stem}-request.pem`, toPem("CERTIFICATE REQUEST", tier.request));
    });
    writeFileSync(join(dir, `${label}-crl.pem`), toPem("X509 CRL", h.crl!.der));
  });
});

/** A reproducible `random` for one case, as the enterprise-pki export makes its own. */
function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`openssl-interop/${label}/${n++}`), { dkLen: len });
}

const KEM_AT = new Date(Date.UTC(2026, 11, 1, 12));
const KEY_FORMS: KemKeyForm[] = ["seed", "expanded", "both"];

describe("the ML-KEM certificates /ca issues by CMP, for OpenSSL", () => {
  const out = process.env.PKI_EXPORT_DIR;

  it.each(ML_KEM_SETS.map((s) => [s.name, s] as const))("%s: issued over an ML-DSA hierarchy, with the key in each form of RFC 9935", async (name, set) => {
    const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], KEM_AT, seeded(`hierarchy ${name}`));
    const run = await runCmp(h, set, seeded(`cmp ${name}`), new Date(KEM_AT.getTime() + 60_000));
    expect([run.checks.filter((c) => !c.ok).map((c) => c.name), run.published]).toEqual([[], true]);
    const certificate = readCertificate(run.certificate!);
    expect(certificate.spkiOid).toBe(set.oid);
    const { publicKey: ek, secretKey: dk } = set.impl.keygen(run.keySeed);
    expect(equalBytes(certificate.publicKey, ek)).toBe(true);
    // Each form passes the page's own checks and is the certificate's key; the inconsistent one does not pass.
    const other = set.impl.keygen(shake256(run.keySeed, { dkLen: 64 })).secretKey;
    const keys: Record<string, Uint8Array> = {
      seed: mlKemPrivateKeyInfo(set, "seed", run.keySeed),
      expanded: mlKemPrivateKeyInfo(set, "expanded", undefined, dk),
      both: mlKemPrivateKeyInfo(set, "both", run.keySeed, dk),
      inconsistent: mlKemPrivateKeyInfo(set, "both", run.keySeed, other),
    };
    for (const form of KEY_FORMS) {
      const checked = checkMlKemPrivateKey(readMlKemPrivateKeyInfo(keys[form]));
      expect([form, checked.checks.filter((c) => !c.ok).map((c) => c.name), equalBytes(checked.publicKey, ek)]).toEqual([form, [], true]);
    }
    expect(checkMlKemPrivateKey(readMlKemPrivateKeyInfo(keys.inconsistent)).checks.some((c) => !c.ok)).toBe(true);
    if (!out) return;
    const dir = join(out, "ca-mlkem", name);
    mkdirSync(dir, { recursive: true });
    h.tiers.slice(0, 3).forEach((tier, i) => writeFileSync(join(dir, `${i}-${TIERS[i].replace(" ", "-")}.pem`), toPem("CERTIFICATE", tier.der!)));
    writeFileSync(join(dir, "certificate.pem"), toPem("CERTIFICATE", run.certificate!));
    // The hierarchy is made at a fixed time, so its path is checked at that time (openssl verify -attime), not at the run's.
    writeFileSync(join(dir, "at.txt"), `${Math.floor(KEM_AT.getTime() / 1000) + 120}\n`);
    // DER, as the enterprise-pki export writes its ML-KEM keys: OpenSSL reads it with -inform DER.
    for (const [form, der] of Object.entries(keys)) writeFileSync(join(dir, `key-${form}.der`), der);
  }, 60_000);
});

describe("what OpenSSL encapsulated to /ca's ML-KEM certificates, opened with the page's key", () => {
  const dir = process.env.OPENSSL_KEM_DIR;

  it.skipIf(!dir).each(ML_KEM_SETS.map((s) => [s.name, s] as const))("%s: the page decapsulates OpenSSL's ciphertext to OpenSSL's shared secret", (name, set) => {
    const d = join(dir!, name);
    const key = readMlKemPrivateKeyInfo(new Uint8Array(readFileSync(join(d, "key-seed.der"))));
    const { secretKey } = checkMlKemPrivateKey(key);
    const ct = new Uint8Array(readFileSync(join(d, "openssl-ct.bin")));
    const ss = new Uint8Array(readFileSync(join(d, "openssl-ss.bin")));
    expect([ct.length, ss.length]).toEqual([set.ctBytes, 32]);
    expect(equalBytes(set.impl.decapsulate(ct, secretKey), ss)).toBe(true);
  });
});
