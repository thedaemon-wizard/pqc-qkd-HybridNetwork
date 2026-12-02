/**
 * OpenSSL 4.1.1's cmp client against `/ca`'s issuing CA, live over HTTP on 127.0.0.1 (the CI
 * job enterprise-pki, checklist row 4.4h.34). OpenSSL holds the end entity's ML-DSA-44
 * signature certificate and key, and a new ML-KEM-768 key, and asks with `openssl cmp -cmd cr
 * -popo 2` for a certificate by the indirect method (RFC 9810 section 5.2.8.3.2). The CA reads
 * the request with the checks its own exchange makes (`caAnswersCr`).
 *
 * What OpenSSL 4.1.1 does, pinned: it sends the request in cmp2000 (pvno 2), though the
 * certificate it asks for comes back encrypted to its ML-KEM key in an EnvelopedData, which is
 * cmp2021 syntax (sections 5.2.2 and 7). Every other check of the request passes. The CA answers
 * with the error message section 7 asks for, unsupportedVersion, in cmp2021; OpenSSL verifies its
 * protection with the CA's certificate, reports unsupportedVersion and stops, without asking
 * again in cmp2021, which section 7 allows. Were OpenSSL to ask in cmp2021, this test would fail,
 * and the whole exchange could then be run. The same error with one byte of its protection
 * changed, OpenSSL refuses: the first test's green means OpenSSL verified the protection.
 *
 * Runs only with OPENSSL41 set: the path of an OpenSSL 4.1.1 command.
 */
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { caAnswersCr, CMP_CHECK, type CmpCheck } from "./cmp";
import { bitString, context, decode, equalBytes, integer, octetString, oid, readBitStringBytes, seq, tlv, toPem } from "./der";
import { makeMlDsaHierarchy } from "./hierarchy";
import { mlDsaSet } from "./mldsaKeys";
import { ML_KEM_BY_NAME, mlKemPrivateKeyInfo } from "./mlkemKeys";

const OPENSSL = process.env.OPENSSL41 ?? "";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`cmp openssl/${label}/${n++}`), { dkLen: len });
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

/** The message with one bit of its protection changed. */
function breakProtection(der: Uint8Array): Uint8Array {
  const [header, body, protection, extra] = decode(der).children;
  const bits = Uint8Array.from(readBitStringBytes(protection.children[0]));
  bits[10] ^= 0x01;
  return seq(header.raw, body.raw, context(0, bitString(bits)), extra.raw);
}

/**
 * `openssl cmp -cmd cr -popo 2` against /ca's issuing CA served on 127.0.0.1, the CA's answer changed by `answer`:
 * the CA's checks of each request it got, and what OpenSSL said.
 */
async function askWithOpenssl(label: string, answer: (der: Uint8Array) => Uint8Array = (d) => d) {
  // The hierarchy's keys come from the draws below, the end entity's ML-DSA-44 seed the fourth (one per tier, root first).
  const draws: Uint8Array[] = [];
  const draw = seeded(`${label}/hierarchy`);
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), (n) => {
    const b = draw(n);
    draws.push(b);
    return b;
  });
  const ee = h.tiers[3];
  const ca = h.tiers[2];
  const eeSeed = draws[3];
  expect(equalBytes(mlDsaSet(ee.party.alg.oid).impl.keygen(eeSeed).publicKey, ee.party.publicKey)).toBe(true);

  const dir = mkdtempSync(join(tmpdir(), "cmp-openssl-"));
  const answered: CmpCheck[][] = [];
  const random = seeded(`${label}/ca`);
  const kem = ML_KEM_BY_NAME["ML-KEM-768"];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      caAnswersCr(h, kem, new Uint8Array(Buffer.concat(chunks)), random, new Date()).then((got) => {
        answered.push(got.checks);
        if (!got.error) {
          res.writeHead(500).end();
          return;
        }
        const der = answer(got.error);
        res.writeHead(200, { "Content-Type": "application/pkixcmp", "Content-Length": der.length });
        res.end(Buffer.from(der));
      }, (e: unknown) => res.writeHead(500).end(String(e)));
    });
  });
  try {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    writeFileSync(join(dir, "empty.cnf"), "[default]\n");
    writeFileSync(join(dir, "ca.pem"), toPem("CERTIFICATE", ca.der!));
    writeFileSync(join(dir, "ee.pem"), toPem("CERTIFICATE", ee.der!));
    // RFC 9881's seed form: OneAsymmetricKey { 0, id-ml-dsa-44, OCTET STRING { [0] the 32-byte seed } }.
    // The keys as DER, which OpenSSL recognises as such.
    writeFileSync(join(dir, "ee-key.der"), seq(integer(0), seq(oid(ee.party.alg.oid)), octetString(tlv(0x80, eeSeed))));
    writeFileSync(join(dir, "kem-key.der"), mlKemPrivateKeyInfo(kem, "seed", seeded(`${label}/kem`)(64)));
    const run = await openssl(["cmp", "-config", join(dir, "empty.cnf"), "-cmd", "cr", "-server", `127.0.0.1:${port}/pkix/`,
      "-srvcert", join(dir, "ca.pem"), "-cert", join(dir, "ee.pem"), "-key", join(dir, "ee-key.der"),
      "-newkey", join(dir, "kem-key.der"), "-popo", "2", "-subject", "/CN=OpenSSL end entity",
      "-certout", join(dir, "new.pem"), "-msg_timeout", "20", "-total_timeout", "40"]);
    return { answered, run };
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

describe.skipIf(!OPENSSL)("OpenSSL 4.1.1's cmp client and /ca's issuing CA, live", () => {
  it("OpenSSL asks in cmp2000; the CA answers unsupportedVersion in cmp2021; OpenSSL verifies it, reports it and does not ask again", async () => {
    const { answered, run } = await askWithOpenssl("good");
    // One request, which fails the CA's version check alone.
    expect(answered).toHaveLength(1);
    const failed = answered[0].filter((c) => !c.ok);
    expect(failed.map((c) => [c.name, c.detail])).toEqual([[CMP_CHECK.version, "pvno 2, cmp2000"]]);
    expect(answered[0].filter((c) => c.ok).map((c) => c.name)).toEqual([CMP_CHECK.body, CMP_CHECK.protection, CMP_CHECK.signer,
      CMP_CHECK.transaction, CMP_CHECK.senderIssued, CMP_CHECK.template, CMP_CHECK.pop]);
    // OpenSSL verified the error's protection with the CA's certificate (else it reports "error validating protection"),
    // reported it, and stopped with exit code 1.
    expect(run.code, run.out).toBe(1);
    expect(run.out).not.toMatch(/error validating protection/);
    expect(run.out).toMatch(/CMP info: sending CR\nCMP info: received ERROR\nCMP error: received error:PKIStatus: rejection; /);
    expect(run.out).toMatch(/PKIFailureInfo: unsupportedVersion; StatusString: "pvno 2 is not supported; this CA supports cmp2021 \(pvno 3\) alone"/);
  }, 120_000);

  it("the same error with one byte of its protection changed, OpenSSL refuses as one whose protection does not verify", async () => {
    const { answered, run } = await askWithOpenssl("broken", breakProtection);
    expect(answered).toHaveLength(1);
    expect(run.code, run.out).toBe(1);
    expect(run.out).toMatch(/error validating protection/);
    expect(run.out).not.toMatch(/PKIFailureInfo: unsupportedVersion/);
  }, 120_000);
});
