/**
 * /ca's CMP exchanges protected with PBMAC1, written out for Bouncy Castle 1.87 to read (the CI job enterprise-pki,
 * tools/enterprise-pki/CmpMacAgrees.java, checklist row 4.4h.102). Runs only with CMP_MAC_EXPORT_DIR set.
 *
 * Seven exchanges that end with a published certificate: each ML-DSA set for the new key with each of the three
 * hashes under an ML-DSA hierarchy (1,000, 10,000 and 100,000 iterations), and one under each of four issuing CAs of
 * composites, whose certConf names no hashAlg; and one for each way /ca breaks the exchange. /ca's own verdict is
 * checked before a file is written.
 *
 * It writes secrets.tsv (the reference number and the lab's shared secret, as text: a published test value),
 * cases.tsv (label, how it is broken or "-", the new key's set, the issuing CA's algorithm, the hash, the iteration
 * count, the messages there are) and, for each label, the messages, the three CA certificates and the certificate
 * issued, DER.
 */
import { appendFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { CMP_MAC_TAMPERS, labCmpSecret, runCmpMac, type CmpMacRun } from "./cmpMac";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy, type Hierarchy } from "./hierarchy";

const DIR = process.env.CMP_MAC_EXPORT_DIR ?? "";
const AT = new Date();

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`cmp mac export/${label}/${n++}`), { dkLen: len });
}

const mlDsa = () => makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy ml-dsa"));
async function composite(issuer: string): Promise<Hierarchy> {
  const algs = [...COMPOSITE_DEFAULT];
  algs[2] = issuer;
  return makeHierarchy(algs, AT, seeded(`hierarchy ${issuer}`));
}

function write(label: string, h: Hierarchy, run: CmpMacRun) {
  for (const m of run.messages) writeFileSync(join(DIR, `${label}-${m.name}.der`), m.der);
  writeFileSync(join(DIR, `${label}-root.der`), h.tiers[0].der!);
  writeFileSync(join(DIR, `${label}-intermediate.der`), h.tiers[1].der!);
  writeFileSync(join(DIR, `${label}-ca.der`), h.tiers[2].der!);
  if (run.certificate) writeFileSync(join(DIR, `${label}-certificate.der`), run.certificate);
  appendFileSync(join(DIR, "cases.tsv"), [label, run.tamper ?? "-", run.set, h.tiers[2].party.alg.name, run.choice.hash, run.choice.iterations,
    run.messages.map((m) => m.name).join(",")].join("\t") + "\n");
}

describe.skipIf(!DIR)("/ca's CMP exchanges protected with PBMAC1, written out for the enterprise-pki job", () => {
  beforeAll(() => {
    rmSync(DIR, { recursive: true, force: true });
    mkdirSync(DIR, { recursive: true });
    const lab = labCmpSecret();
    writeFileSync(join(DIR, "secrets.tsv"), `${lab.reference}\t${lab.text}\n`);
    writeFileSync(join(DIR, "made.txt"), `${AT.getTime()}\n`);
  });

  it.each([["ML-DSA-44", "SHA-256", 10_000], ["ML-DSA-65", "SHA-384", 1_000], ["ML-DSA-87", "SHA-512", 100_000]] as const)(
    "an %s key with HMAC-%s, %i iterations, under an ML-DSA issuing CA: published", async (set, hash, iterations) => {
      const h = mlDsa();
      const run = await runCmpMac(h, seeded(`good ${set}`), new Date(h.madeAt.getTime() + 60_000), undefined, { set, hash, iterations });
      expect([run.checks.filter((c) => !c.ok).map((c) => c.name), run.published]).toEqual([[], true]);
      write(`ml-dsa-${hash.toLowerCase()}`, h, run);
    }, 60_000);

  it.each([["default", COMPOSITE_DEFAULT[2]], ["sha256", "id-MLDSA44-ECDSA-P256-SHA256"], ["ed448", "id-MLDSA87-Ed448-SHAKE256"],
    ["rsa-pss", "id-MLDSA65-RSA3072-PSS-SHA512"]] as const)("under a composite issuing CA (%s): published", async (label, issuer) => {
    const h = await composite(issuer);
    const run = await runCmpMac(h, seeded(`good ${label}`), new Date(h.madeAt.getTime() + 60_000));
    expect([run.checks.filter((c) => !c.ok).map((c) => c.name), run.published]).toEqual([[], true]);
    write(`composite-${label}`, h, run);
  }, 180_000);

  it.each(CMP_MAC_TAMPERS.map((t) => [t.id, t] as const))("broken: %s stops the party and message it names", async (id, t) => {
    const h = mlDsa();
    const run = await runCmpMac(h, seeded(`broken ${id}`), new Date(h.madeAt.getTime() + 60_000), id);
    expect([run.stop?.by, run.stop?.on, run.published]).toEqual([t.stops, t.on, false]);
    write(`broken-${id}`, h, run);
  }, 60_000);
});
