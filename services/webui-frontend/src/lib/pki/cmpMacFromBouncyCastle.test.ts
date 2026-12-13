/**
 * /ca's checks of a CMP exchange protected with PBMAC1, reading exchanges Bouncy Castle 1.87 made (the CI job
 * enterprise-pki, tools/enterprise-pki/CmpMacMakes.java, checklist row 4.4h.102). Runs only with BC_CMP_MAC_DIR set.
 *
 * Bouncy Castle plays both parties with the lab's published secret. `checkCmpMacExchange` reads each message as /ca's
 * own parties read each other's. Six exchanges pass whole: the builder's defaults (HMAC-SHA-256, 8,192 iterations, a
 * 32-octet salt), HMAC-SHA-384 and -512, a PRF of another hash than the MAC's, a new salt for every message, and a
 * composite CA. Four stop /ca's CA at the ir: another secret, at the MAC; and 100 iterations, a 20-octet key for
 * HMAC-SHA-256 and HMAC-SHA-1 as the PRF, at the parameters, each of which Bouncy Castle itself completed. RFC 9481
 * rules none of the three out: the limits are RFC 8018's recommendations and this lab's own, and the test pins what
 * each party does, not a fault of either.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ALGORITHM_BY_OID } from "./build";
import { readPkiMessage } from "./cmp";
import { checkCmpMacExchange, CMP_MAC_CHECK, describeProtectionAlg, labCmpSecret, readIp, readIr, readProtectionAlg, type CmpMacMessage,
  type ProtectionAlg } from "./cmpMac";
import { decode, hex, readOid } from "./der";
import { ML_DSA } from "./mldsaKeys";
import { readCertificate } from "./x509";

const BC = process.env.BC_CMP_MAC_DIR ?? "";

describe.skipIf(!BC)("/ca's checks read the PBMAC1-protected CMP exchanges Bouncy Castle 1.87 makes", () => {
  // A skipped describe still collects its tests, so nothing is read without BC_CMP_MAC_DIR.
  const file = (name: string) => Uint8Array.from(readFileSync(join(BC, name)));
  const made = BC ? new Date(Number(readFileSync(join(BC, "made.txt"), "utf8").trim())) : new Date(0);
  const at = new Date(made.getTime() + 60_000);
  const [reference, secretText] = (BC ? readFileSync(join(BC, "secrets.tsv"), "utf8").trim() : "\t").split("\t");
  const secrets = { [reference]: new TextEncoder().encode(secretText) };
  const cases = (BC ? readFileSync(join(BC, "cases.tsv"), "utf8").trim().split("\n") : []).map((line) => {
    const [label, expected, set, issuer, messages] = line.split("\t");
    return { label, expected, set, issuer, messages: messages.split(",") };
  });
  const messagesOf = (c: (typeof cases)[number]): CmpMacMessage[] => c.messages.map((name) => ({ name: name as CmpMacMessage["name"],
    from: name === "ir" || name === "certConf" ? "end entity" : "issuing CA", der: file(`${c.label}-${name}.der`) }));
  const read = (c: (typeof cases)[number]) => checkCmpMacExchange({ secrets, messages: messagesOf(c) }, at);
  const protection = (c: (typeof cases)[number], name = "ir") => describeProtectionAlg(readProtectionAlg(readPkiMessage(file(`${c.label}-${name}.der`)).protectionAlg!));
  const byLabel = (label: string) => cases.find((c) => c.label === label)!;

  it("are the ten CmpMacMakes makes, under the lab's own secret and reference", () => {
    const lab = labCmpSecret();
    expect([reference, secretText]).toEqual([lab.reference, lab.text]);
    expect(cases.map((c) => [c.label, c.expected, c.set, c.issuer, c.messages.join(",")])).toEqual([
      ["defaults", "complete", "ML-DSA-65", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
      ["sha384", "complete", "ML-DSA-44", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
      ["sha512", "complete", "ML-DSA-87", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
      ["prf-sha512", "complete", "ML-DSA-65", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
      ["fresh-salts", "complete", "ML-DSA-65", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
      ["composite", "complete", "ML-DSA-65", "id-MLDSA65-ECDSA-P256-SHA512", "ir,ip,certConf,pkiconf"],
      ["other-secret", "mac", "ML-DSA-65", "ML-DSA-65", "ir"],
      ["iterations-100", "parameters", "ML-DSA-65", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
      ["key-20-octets", "parameters", "ML-DSA-65", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
      ["prf-sha1", "parameters", "ML-DSA-65", "ML-DSA-65", "ir,ip,certConf,pkiconf"],
    ]);
  });

  it.each(["defaults", "sha384", "sha512", "prf-sha512", "fresh-salts", "composite"])("%s: every check of every message passes, and the CA may publish", (label) => {
    const c = byLabel(label);
    const run = read(c);
    expect(run.checks.filter((x) => !x.ok).map((x) => `${x.by} / ${x.on}: ${x.name}: ${x.detail}`)).toEqual([]);
    expect([run.stop, run.published]).toEqual([undefined, true]);
    // The MAC was checked on all four, and the certificate is the one Bouncy Castle's CA issued, for the key in its ir.
    expect(run.checks.filter((x) => x.name === CMP_MAC_CHECK.mac).map((x) => x.on)).toEqual(["ir", "ip", "certConf", "pkiconf"]);
    expect(hex(run.certificate!)).toBe(hex(file(`${label}-certificate.der`)));
    expect(hex(run.trustAnchor!)).toBe(hex(file(`${label}-ca.der`)));
    const cert = readCertificate(run.certificate!);
    expect(ML_DSA[cert.spkiOid].name).toBe(c.set);
    expect(ALGORITHM_BY_OID[readOid(cert.outerAlgorithm.children[0])].name).toBe(c.issuer);
    const ir = readIr(readPkiMessage(file(`${label}-ir.der`)).body);
    expect(ir.pop).toMatchObject({ kind: "signature", hasInput: false });
    expect(hex(decode(ir.spki!).children[1].value.subarray(1))).toBe(hex(cert.publicKey));
    // The CA's own certificate is the one trust anchor in caPubs, and nothing comes in extraCerts.
    const ip = readPkiMessage(file(`${label}-ip.der`));
    expect([readIp(ip.body).caPubs.length, ip.extraCerts.length]).toEqual([1, 0]);
  });

  it("the builder's defaults are HMAC-SHA-256 as PRF and MAC, 8,192 iterations, a 32-octet salt and a 32-octet key, which /ca's parties take", () => {
    expect(protection(byLabel("defaults"))).toBe("PBMAC1: PBKDF2 with HMAC-SHA-256, 32 octets of salt, 8192 iterations and a key of 32 octets; HMAC-SHA-256");
    expect(protection(byLabel("sha384"))).toBe("PBMAC1: PBKDF2 with HMAC-SHA-384, 16 octets of salt, 2000 iterations and a key of 48 octets; HMAC-SHA-384");
    expect(protection(byLabel("sha512"))).toBe("PBMAC1: PBKDF2 with HMAC-SHA-512, 8 octets of salt, 1000 iterations and a key of 64 octets; HMAC-SHA-512");
    expect(protection(byLabel("prf-sha512"))).toBe("PBMAC1: PBKDF2 with HMAC-SHA-512, 16 octets of salt, 4096 iterations and a key of 32 octets; HMAC-SHA-256");
  });

  it("answers with the request's parameters, but for the exchange whose every message has a new salt, which /ca's parties take too", () => {
    const salts = (label: string) => byLabel(label).messages.map((m) => {
      const a = readProtectionAlg(readPkiMessage(file(`${label}-${m}.der`)).protectionAlg!) as Extract<ProtectionAlg, { kind: "pbmac1" }>;
      return hex(a.salt!);
    });
    expect(new Set(salts("defaults")).size).toBe(1);
    expect(new Set(salts("fresh-salts")).size).toBe(4);
  });

  it("another secret: /ca's CA stops at the ir's MAC, as Bouncy Castle's did", () => {
    const run = read(byLabel("other-secret"));
    expect(run.stop).toEqual({ by: "issuing CA", on: "ir", why: CMP_MAC_CHECK.mac });
    expect(run.published).toBe(false);
  });

  it.each([
    ["iterations-100", "the iteration count is 100, under the 1,000 RFC 8018 section 4.2 recommends as a minimum",
      "PBMAC1: PBKDF2 with HMAC-SHA-256, 16 octets of salt, 100 iterations and a key of 32 octets; HMAC-SHA-256"],
    ["key-20-octets", "the key length is 20 octets, not the 32 of HMAC-SHA-256's output, which this party asks for",
      "PBMAC1: PBKDF2 with HMAC-SHA-256, 16 octets of salt, 8192 iterations and a key of 20 octets; HMAC-SHA-256"],
    ["prf-sha1", "the PRF is HMAC-SHA-1, not HMAC with SHA-256, SHA-384 or SHA-512",
      "PBMAC1: PBKDF2 with HMAC-SHA-1, 16 octets of salt, 8192 iterations and a key of 32 octets; HMAC-SHA-256"],
  ])("%s, which Bouncy Castle completed: /ca's CA stops at the ir's parameters, and computes no MAC", (label, why, sent) => {
    const c = byLabel(label);
    expect(protection(c)).toBe(sent);
    const run = read(c);
    expect(run.stop).toEqual({ by: "issuing CA", on: "ir", why: CMP_MAC_CHECK.parameters });
    expect(run.checks.find((x) => x.name === CMP_MAC_CHECK.parameters)!.detail).toBe(why);
    expect(run.checks.some((x) => x.name === CMP_MAC_CHECK.mac)).toBe(false);
    expect(run.published).toBe(false);
  });

  it("a control: with another secret under the reference, every exchange stops at its ir, at the MAC or at the parameters", () => {
    for (const c of cases) {
      const run = checkCmpMacExchange({ secrets: { [reference]: new TextEncoder().encode("not the secret") }, messages: messagesOf(c) }, at);
      expect(run.stop, c.label).toMatchObject({ by: "issuing CA", on: "ir", why: c.expected === "parameters" ? CMP_MAC_CHECK.parameters : CMP_MAC_CHECK.mac });
    }
  });
});
