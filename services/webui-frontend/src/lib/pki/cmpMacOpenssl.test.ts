/**
 * OpenSSL 4.1.1's cmp client, given the lab's shared secret, against /ca's issuing CA, live over HTTP on 127.0.0.1
 * (the CI job enterprise-pki, checklist row 4.4h.103). OpenSSL holds no certificate: it is given the reference number
 * and the secret (`-ref`, `-secret`), a new ML-DSA-65 key, and asks with `openssl cmp -cmd ir`. The CA reads the
 * request with the checks its own PBMAC1 exchange makes (`caAnswersIr`).
 *
 * What OpenSSL 4.1.1 does, pinned: it protects the request with PasswordBasedMac, the older algorithm (RFC 9810
 * section 5.1.3 on shared secret information), not PBMAC1, in cmp2000; its one-way function is SHA-256, 1,024 times, over a 16-octet salt, and
 * its MAC is HMAC-SHA1 unless `-mac` names another. OpenSSL 4.1.1 has no PBMAC1 for CMP. /ca's CA takes PBMAC1 alone, in
 * cmp2021, and answers with an error it signs: badAlg and unsupportedVersion. That is a difference between what each
 * side supports, not a fault of either: RFC 9481 section 7.1 lists PBMAC1 as mandatory and PasswordBasedMac as
 * optional, and recommends PBMAC1.
 *
 * The request's MAC is a correct PasswordBasedMac for the lab's secret, which this test computes itself, as RFC 9810
 * section 5.1.3 on shared secret information defines it: OpenSSL holds the same secret, and the CA refuses the algorithm, not the value. Given
 * another secret, OpenSSL's MAC is not that one.
 *
 * With the CA's certificate pinned (`-srvcert`) OpenSSL verifies the signed error and reports it. With the secret
 * alone, as the end entity of /ca's exchange holds, it has nothing to verify a signature with and says so: what the
 * page says of its own end entity.
 *
 * Runs only with OPENSSL41 set: the path of an OpenSSL 4.1.1 command.
 */
import { execFile } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { FAIL_INFO, readError, readPkiMessage } from "./cmp";
import { caAnswersIr, CMP_MAC_CHECK, labCmpSecret, passwordBasedMac, type CmpMacCheck, type ProtectionAlg } from "./cmpMac";
import { hex, integer, octetString, oid, seq, tlv, toPem } from "./der";
import { makeMlDsaHierarchy } from "./hierarchy";
import { ML_DSA } from "./mldsaKeys";
import { MAC_OID, TRAD_OID } from "./oids";
import { commonName } from "./x509";

const OPENSSL = process.env.OPENSSL41 ?? "";
const lab = labCmpSecret();
const ML_DSA_65 = Object.values(ML_DSA).find((s) => s.name === "ML-DSA-65")!;

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`cmp mac openssl/${label}/${n++}`), { dkLen: len });
}

/** The answer of the `openssl` command run with `args`: its exit code and what it printed. */
function openssl(args: string[]): Promise<{ code: number; out: string }> {
  return new Promise((resolve) => {
    execFile(OPENSSL, args, { timeout: 60_000 }, (error, stdout, stderr) => {
      const code = error ? (typeof error.code === "number" ? error.code : -1) : 0;
      resolve({ code, out: `${stdout}${stderr}` });
    });
  });
}

/** PasswordBasedMac (RFC 9810 section 5.1.3 on shared secret information) with Node's own hashes: the one-way function `times` times, then the HMAC. */
function pbm(secret: Uint8Array, salt: Uint8Array, times: number, owf: string, mac: string, message: Uint8Array): string {
  let key = createHash(owf).update(secret).update(salt).digest();
  for (let i = 1; i < times; i++) key = createHash(owf).update(key).digest();
  return createHmac(mac, key).update(message).digest("hex");
}

interface Asked { checks: CmpMacCheck[]; protection?: ProtectionAlg; request: Uint8Array; error?: Uint8Array }

/**
 * `openssl cmp -cmd ir` with a reference and a secret against /ca's issuing CA served on 127.0.0.1: the CA's checks of
 * each request it got, the request itself, its answer, and what OpenSSL said.
 */
async function askWithOpenssl(label: string, opts: { secret?: string; mac?: string; pinned?: boolean } = {}) {
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), seeded(`${label}/hierarchy`));
  const ca = h.tiers[2];
  const dir = mkdtempSync(join(tmpdir(), "cmp-mac-openssl-"));
  const asked: Asked[] = [];
  const random = seeded(`${label}/ca`);
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const request = new Uint8Array(Buffer.concat(chunks));
      caAnswersIr(h, { [lab.reference]: lab.secret }, request, random, new Date()).then((got) => {
        asked.push({ ...got, request });
        if (!got.error) {
          res.writeHead(500).end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/pkixcmp", "Content-Length": got.error.length });
        res.end(Buffer.from(got.error));
      }, (e: unknown) => res.writeHead(500).end(String(e)));
    });
  });
  try {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    writeFileSync(join(dir, "empty.cnf"), "[default]\n");
    writeFileSync(join(dir, "ca.pem"), toPem("CERTIFICATE", ca.der!));
    // The new key in RFC 9881's seed form: OneAsymmetricKey { 0, id-ml-dsa-65, OCTET STRING { [0] the 32-byte seed } }.
    writeFileSync(join(dir, "new-key.der"), seq(integer(0), seq(oid(ML_DSA_65.oid)), octetString(tlv(0x80, seeded(`${label}/key`)(32)))));
    const run = await openssl(["cmp", "-config", join(dir, "empty.cnf"), "-cmd", "ir", "-server", `127.0.0.1:${port}/pkix/`,
      "-ref", lab.reference, "-secret", `pass:${opts.secret ?? lab.text}`, "-newkey", join(dir, "new-key.der"),
      "-subject", `/CN=${lab.reference}`, ...(opts.pinned === false ? ["-recipient", "/CN=Lab issuing CA (simulated)"] : ["-srvcert", join(dir, "ca.pem")]),
      ...(opts.mac ? ["-mac", opts.mac] : []), "-certout", join(dir, "new.pem"), "-msg_timeout", "20", "-total_timeout", "40"]);
    return { asked, run };
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

describe.skipIf(!OPENSSL)("OpenSSL 4.1.1's cmp client, given the shared secret, and /ca's issuing CA, live", () => {
  it("OpenSSL protects its ir with PasswordBasedMac in cmp2000; the CA answers badAlg and unsupportedVersion, signed; OpenSSL verifies and reports it", async () => {
    const { asked, run } = await askWithOpenssl("default");
    // One request, which fails the CA's version and algorithm checks and no other; the CA computes no MAC for it.
    expect(asked).toHaveLength(1);
    const { checks, protection, request, error } = asked[0];
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CMP_MAC_CHECK.version, CMP_MAC_CHECK.algorithm]);
    expect(checks.filter((c) => c.ok).map((c) => c.name)).toEqual([CMP_MAC_CHECK.body, CMP_MAC_CHECK.reference, CMP_MAC_CHECK.transaction,
      CMP_MAC_CHECK.senderNonce]);
    expect(checks.find((c) => c.name === CMP_MAC_CHECK.version)!.detail).toBe("pvno 2, cmp2000");
    expect(checks.some((c) => c.name === CMP_MAC_CHECK.mac)).toBe(false);
    // What OpenSSL sent: PasswordBasedMac { a 16-octet salt, SHA-256, 1024, HMAC-SHA1 }, the reference in senderKID and in the sender.
    const ir = readPkiMessage(request);
    expect(protection).toMatchObject({ kind: "passwordBasedMac", owf: TRAD_OID.sha256, iterations: 1024n, mac: MAC_OID.hmacSha1 });
    if (protection?.kind !== "passwordBasedMac") throw new Error("not PasswordBasedMac");
    expect(protection.salt).toHaveLength(16);
    expect(checks.find((c) => c.name === CMP_MAC_CHECK.algorithm)!.detail).toMatch(/^PasswordBasedMac: SHA-256 as the one-way function, 1024 times, 16 octets of salt; HMAC-SHA-1\. This party takes PBMAC1 alone/);
    expect([ir.bodyType, new TextDecoder().decode(ir.senderKID!), commonName(ir.sender), ir.extraCerts.length]).toEqual([0, lab.reference, lab.reference, 0]);
    // A correct PasswordBasedMac for the lab's secret: OpenSSL holds the secret, and the CA refuses the algorithm, not the value.
    expect(hex(ir.protection!)).toBe(pbm(lab.secret, protection.salt, 1024, "sha256", "sha1", ir.protectedPart));
    // The CA's answer: an error it signs, in cmp2021, naming both.
    const e = readError(readPkiMessage(error!).body);
    expect([e.status, e.failInfo.map((b) => FAIL_INFO[b])]).toEqual([2n, ["badAlg", "unsupportedVersion"]]);
    expect(readPkiMessage(error!).pvno).toBe(3n);
    // OpenSSL verified the signed error with the pinned CA certificate, reported it, and stopped with exit code 1.
    expect(run.code, run.out).toBe(1);
    expect(run.out).not.toMatch(/error validating protection|missing trust anchor/i);
    expect(run.out).toMatch(/CMP info: sending IR\nCMP info: received ERROR\nCMP error: received error:PKIStatus: rejection; /);
    expect(run.out).toMatch(/PKIFailureInfo: badAlg, unsupportedVersion; StatusString: "/);
  }, 120_000);

  it("with -mac hmacWithSHA256 its MAC is the PasswordBasedMac this page's own code computes for the lab's secret, and the CA's answer is the same", async () => {
    const { asked, run } = await askWithOpenssl("hmac-sha256", { mac: "hmacWithSHA256" });
    expect(asked).toHaveLength(1);
    const { protection, request, error } = asked[0];
    expect(protection).toMatchObject({ kind: "passwordBasedMac", owf: TRAD_OID.sha256, iterations: 1024n, mac: MAC_OID.hmacWithSha256 });
    if (protection?.kind !== "passwordBasedMac") throw new Error("not PasswordBasedMac");
    const ir = readPkiMessage(request);
    expect(hex(ir.protection!)).toBe(hex(passwordBasedMac(lab.secret, { salt: protection.salt, iterations: 1024 }, ir.protectedPart)));
    expect(readError(readPkiMessage(error!).body).failInfo.map((b) => FAIL_INFO[b])).toEqual(["badAlg", "unsupportedVersion"]);
    expect(run.out).toMatch(/PKIFailureInfo: badAlg, unsupportedVersion; /);
  }, 120_000);

  it("a control: given another secret, OpenSSL's MAC is not the lab's PasswordBasedMac", async () => {
    const { asked } = await askWithOpenssl("other secret", { mac: "hmacWithSHA256", secret: "not the lab's secret" });
    const { protection, request } = asked[0];
    if (protection?.kind !== "passwordBasedMac") throw new Error("not PasswordBasedMac");
    const ir = readPkiMessage(request);
    expect(hex(ir.protection!)).not.toBe(hex(passwordBasedMac(lab.secret, { salt: protection.salt, iterations: 1024 }, ir.protectedPart)));
    expect(hex(ir.protection!)).toBe(pbm(new TextEncoder().encode("not the lab's secret"), protection.salt, 1024, "sha256", "sha256", ir.protectedPart));
  }, 120_000);

  it("with the secret alone and no certificate to trust, OpenSSL cannot verify the CA's signed error, and says so", async () => {
    const { asked, run } = await askWithOpenssl("secret alone", { pinned: false });
    expect(asked).toHaveLength(1);
    expect(readError(readPkiMessage(asked[0].error!).body).failInfo.map((b) => FAIL_INFO[b])).toEqual(["badAlg", "unsupportedVersion"]);
    expect(run.code, run.out).toBe(1);
    expect(run.out).toMatch(/CMP info: no trust store nor pinned sender cert available for verifying signature-based CMP message protection\nCMP error: missing trust anchor\nCMP error: error validating protection/);
    expect(run.out).not.toMatch(/PKIFailureInfo: badAlg/);
  }, 120_000);
});
