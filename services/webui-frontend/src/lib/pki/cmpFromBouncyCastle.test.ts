/**
 * /ca's CMP checks reading exchanges another implementation made (checklist row 4.4h.17): `checkCmpExchange` takes the
 * messages of an exchange, the two parties' certificates and the end entity's ML-KEM seed, and checks each message as
 * /ca's own parties check each other's (the same functions `runCmp` uses).
 *
 * First, what `runCmp` makes, read back: the reader must reach the run's own verdict, check for check.
 *
 * Then, with BC_CMP_DIR set (the CI job enterprise-pki), the exchanges tools/enterprise-pki/CmpMakes.java has Bouncy
 * Castle 1.87 make, playing both parties: ML-KEM-512, -768 and -1024 under an ML-DSA-65 issuing CA, and ML-KEM-768
 * under three composite ones. Every message of every exchange passes, with one exception that follows from RFC 9810
 * section 5.3.18: Bouncy Castle's CertificateConfirmationContentBuilder writes no hashAlg, and hashes an ML-DSA
 * certificate with SHA-512, the digest its finder names for ML-DSA. ML-DSA names no hash, so the CA reading certConf
 * has no hash to check certHash with, and does not publish; the same certConf with SHA-512 named in hashAlg, which
 * CmpMakes builds from Bouncy Castle's ASN.1 classes, passes. Three exchanges Bouncy Castle broke before signing, and
 * three this test breaks, each stop at the message and on the check /ca's own breakages do.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { checkCmpExchange, CMP_CHECK, CMP_TAMPERS, readCertConf, readPkiMessage, runCmp, type CmpExchange, type CmpMessage,
  type CmpRun } from "./cmp";
import { OPEN_STEP } from "./cms";
import { bitString, context, decode, equalBytes, readBitStringBytes, seq } from "./der";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy, type Hierarchy } from "./hierarchy";
import { ML_KEM_BY_NAME, type MlKemSetName } from "./mlkemKeys";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`cmp reader/${label}/${n++}`), { dkLen: len });
}

const failing = (run: CmpRun) => run.checks.filter((c) => !c.ok).map((c) => `${c.by} / ${c.on}: ${c.name}`);

/** The message with one bit of its protection changed. */
function breakProtection(der: Uint8Array): Uint8Array {
  const [header, body, protection, extra] = decode(der).children;
  const bits = Uint8Array.from(readBitStringBytes(protection.children[0]));
  bits[10] ^= 0x01;
  return seq(header.raw, body.raw, context(0, bitString(bits)), extra.raw);
}

const replace = (messages: CmpMessage[], name: string, der: Uint8Array) => messages.map((m) => (m.name === name ? { ...m, der } : m));

describe("checkCmpExchange reaches the verdict runCmp's own parties reach", async () => {
  const AT = new Date(Date.UTC(2026, 11, 1, 12));
  const hierarchies: [string, Promise<Hierarchy>][] = [
    ["ML-DSA", Promise.resolve(makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("ml-dsa")))],
    ["the composite default", makeHierarchy([...COMPOSITE_DEFAULT], AT, seeded("composite"))],
  ];
  const exchange = (h: Hierarchy, run: CmpRun): CmpExchange => ({ set: run.set, ca: h.tiers[2].der!, ee: h.tiers[3].der!,
    issued: run.certificate ?? new Uint8Array(0), keySeed: run.keySeed, messages: run.messages });

  for (const [name, made] of hierarchies) {
    it.each(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const)(`${name}, %s: every check, as the run made it`, async (set) => {
      const h = await made;
      const at = new Date(h.madeAt.getTime() + 60_000);
      const run = await runCmp(h, ML_KEM_BY_NAME[set], seeded(`${name} ${set}`), at);
      const read = checkCmpExchange(exchange(h, run), at);
      expect(failing(run)).toEqual([]);
      expect(read.checks).toEqual(run.checks);
      expect([read.stop, read.published, read.opened]).toEqual([run.stop, run.published, run.opened]);
      expect(read.checks.filter((c) => c.name === CMP_CHECK.body).map((c) => c.detail))
        .toEqual(["PKIBody choice [2], cr", "PKIBody choice [3], cp", "PKIBody choice [24], certConf", "PKIBody choice [19], pkiconf"]);
    });
  }

  it.each(CMP_TAMPERS.filter((t) => t.id !== "other-key").map((t) => [t.id] as const))("broken by %s: the same stop, on the same check", async (id) => {
    const h = await hierarchies[0][1];
    const at = new Date(h.madeAt.getTime() + 60_000);
    const run = await runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded(`broken ${id}`), at, id);
    const read = checkCmpExchange(exchange(h, run), at);
    expect(read.checks).toEqual(run.checks);
    expect(read.stop).toEqual(run.stop);
    expect(read.published).toBe(false);
  });

  it("opened with another ML-KEM key, it stops where runCmp's other-key breakage does", async () => {
    const h = await hierarchies[0][1];
    const at = new Date(h.madeAt.getTime() + 60_000);
    const run = await runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded("good for another key"), at);
    const broken = await runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded("other-key"), at, "other-key");
    const read = checkCmpExchange({ ...exchange(h, run), keySeed: seeded("another seed")(64) }, at);
    expect(failing(read)).toEqual(failing(broken));
    expect(failing(read)).toEqual([`end entity / cp: ${OPEN_STEP.unwrap}`]);
  });

  it("a message whose body is another message's is refused for it, as well as for its protection", async () => {
    const h = await hierarchies[0][1];
    const at = new Date(h.madeAt.getTime() + 60_000);
    const run = await runCmp(h, ML_KEM_BY_NAME["ML-KEM-512"], seeded("body"), at);
    const cr = run.messages.find((m) => m.name === "cr")!.der;
    const [header, body, protection, extra] = decode(cr).children;
    const asIr = seq(header.raw, Uint8Array.from([0xa0, ...body.raw.subarray(1)]), protection.raw, extra.raw); // [2] cr -> [0] ir
    const read = checkCmpExchange({ ...exchange(h, run), messages: replace(run.messages, "cr", asIr) }, at);
    expect(failing(read)).toEqual([`issuing CA / cr: ${CMP_CHECK.body}`, `issuing CA / cr: ${CMP_CHECK.protection}`]);
  });
});

const BC = process.env.BC_CMP_DIR ?? "";

describe.skipIf(!BC)("/ca's checks read the CMP exchanges Bouncy Castle 1.87 makes", () => {
  // A skipped describe still collects its tests, so nothing is read without BC_CMP_DIR.
  const file = (name: string) => Uint8Array.from(readFileSync(join(BC, name)));
  const made = BC ? new Date(Number(readFileSync(join(BC, "made.txt"), "utf8").trim())) : new Date(0);
  const at = new Date(made.getTime() + 60_000);
  const cases = (BC ? readFileSync(join(BC, "cases.tsv"), "utf8").trim().split("\n") : []).map((line) => {
    const [label, broken, set, issuer, certConf, messages] = line.split("\t");
    return { label, broken, set: set as MlKemSetName, issuer, certConf, messages: messages.split(",") };
  });
  const exchangeOf = (c: (typeof cases)[number]): CmpExchange => ({
    set: ML_KEM_BY_NAME[c.set], ca: file(`${c.label}-ca.der`), ee: file(`${c.label}-ee.der`), issued: file(`${c.label}-certificate.der`),
    keySeed: file(`${c.label}-ee-kem-seed.bin`),
    messages: c.messages.map((name) => ({ name: name as CmpMessage["name"], from: name === "cr" || name === "certConf" ? "end entity" : "issuing CA",
      der: file(`${c.label}-${name}.der`) })),
  });

  it("are the twelve CmpMakes makes", () => {
    expect(cases.map((c) => [c.broken, c.set, c.issuer, c.certConf, c.messages.join(",")])).toEqual([
      ...["512", "768", "1024"].flatMap((n) => [
        ["-", `ML-KEM-${n}`, "ML-DSA-65", "hashAlg", "cr,cp,certConf,pkiconf"],
        ["-", `ML-KEM-${n}`, "ML-DSA-65", "builder", "cr,cp,certConf,pkiconf"],
      ]),
      ...["id-MLDSA65-ECDSA-P256-SHA512", "id-MLDSA44-ECDSA-P256-SHA256", "id-MLDSA87-Ed448-SHAKE256"]
        .map((issuer) => ["-", "ML-KEM-768", issuer, "builder", "cr,cp,certConf,pkiconf"]),
      ["kem-ciphertext", "ML-KEM-768", "ML-DSA-65", "hashAlg", "cr,cp"],
      ["wrapped-key", "ML-KEM-768", "ML-DSA-65", "hashAlg", "cr,cp"],
      ["cert-hash", "ML-KEM-768", "ML-DSA-65", "hashAlg", "cr,cp,certConf"],
    ]);
  });

  const complete = cases.filter((c) => c.broken === "-" && (c.certConf === "hashAlg" || c.issuer !== "ML-DSA-65"));
  it.each(complete.map((c) => [c.label, c] as const))("%s: every check passes, and the CA may publish", (_, c) => {
    const run = checkCmpExchange(exchangeOf(c), at);
    expect(failing(run)).toEqual([]);
    expect(run.stop).toBeUndefined();
    expect(run.published).toBe(true);
    expect(run.checks.filter((ch) => ch.on === "pkiconf").length).toBeGreaterThan(0);
    expect(equalBytes(run.certificate!, file(`${c.label}-certificate.der`))).toBe(true);
    expect(run.checks.find((ch) => ch.name === CMP_CHECK.hashAlg)!.detail).toMatch(c.certConf === "hashAlg"
      ? /^hashAlg names SHA-512$/ : /, the pre-hash id-MLDSA\d\d-\S+ names; no hashAlg, as RFC 9810 section 5\.3\.18 asks$/);
  });

  const builderMlDsa = cases.filter((c) => c.broken === "-" && c.certConf === "builder" && c.issuer === "ML-DSA-65");
  it.each(builderMlDsa.map((c) => [c.label, c] as const))(
    "%s: Bouncy Castle's builder sends certConf for an ML-DSA certificate without hashAlg, so the CA finds no hash to check",
    (_, c) => {
      const run = checkCmpExchange(exchangeOf(c), at);
      expect(failing(run)).toEqual([`issuing CA / certConf: ${CMP_CHECK.hashAlg}`, `issuing CA / certConf: ${CMP_CHECK.certHash}`]);
      expect(run.checks.find((ch) => ch.name === CMP_CHECK.hashAlg)!.detail)
        .toBe("no hashAlg, and ML-DSA-65 names no hash for the certificate (RFC 9810 section 5.3.18)");
      expect(run.published).toBe(false);
      // What the builder sent: SHA-512 of the certificate, the digest its finder names for ML-DSA, not named in hashAlg.
      const status = readCertConf(readPkiMessage(file(`${c.label}-certConf.der`)).body);
      expect(status.hashAlg).toBeUndefined();
      expect(equalBytes(status.certHash, sha512(file(`${c.label}-certificate.der`)))).toBe(true);
    });

  const BROKEN: Record<string, string> = {
    "kem-ciphertext": `end entity / cp: ${OPEN_STEP.unwrap}`,
    "wrapped-key": `end entity / cp: ${OPEN_STEP.unwrap}`,
    "cert-hash": `issuing CA / certConf: ${CMP_CHECK.certHash}`,
  };
  it.each(cases.filter((c) => c.broken !== "-").map((c) => [c.broken, c] as const))("broken by Bouncy Castle (%s): stops there, on that check alone",
    (broken, c) => {
      const run = checkCmpExchange(exchangeOf(c), at);
      expect(failing(run)).toEqual([BROKEN[broken]]);
      expect(run.published).toBe(false);
    });

  it("broken here, Bouncy Castle's exchange stops where /ca's own does", () => {
    const c = cases.find((x) => x.label === "ml-dsa-hashalg-768")!;
    const good = exchangeOf(c);
    const der = (name: string) => good.messages.find((m) => m.name === name)!.der;
    const run = (ex: CmpExchange) => failing(checkCmpExchange(ex, at));
    expect(run({ ...good, messages: replace(good.messages, "cr", breakProtection(der("cr"))) })).toEqual([`issuing CA / cr: ${CMP_CHECK.protection}`]);
    expect(run({ ...good, messages: replace(good.messages, "cp", breakProtection(der("cp"))) })).toEqual([`end entity / cp: ${CMP_CHECK.protection}`]);
    expect(run({ ...good, keySeed: seeded("not the end entity's")(64) })).toEqual([`end entity / cp: ${OPEN_STEP.unwrap}`]);
    expect(run({ ...good, messages: replace(good.messages, "certConf", breakProtection(der("certConf"))) }))
      .toEqual([`issuing CA / certConf: ${CMP_CHECK.protection}`]);
  });
});
