/**
 * eggsampler/acme v3.9.0, the ACME client library that gained ML-DSA account keys in that release (eggsampler/acme#34,
 * through Go 1.27's crypto/mldsa), gets certificates from /ca's ACME server model (the CI job enterprise-pki, checklist
 * row 4.4h.87): a third client beside the page's own and lego (row 4.4h.40), written by others than lego's authors. The
 * model sits behind a Node HTTPS server on 127.0.0.1, and its http-01 validation fetches the key authorization from the
 * client's own server (`tools/eggsampler-acme`), as a CA's would (RFC 8555 section 8.3).
 *
 * For each account key, ML-DSA-44, -65 and -87 (AKP, RFC 9964) and ES256, the client registers, orders lab.example,
 * answers http-01 and finalizes with a CSR for an ML-DSA key whose subject is empty (Go's crypto/x509 makes it). Every
 * check of the server's passes, each JWS carries the alg of the account key, and the chain the client saved passes
 * /ca's checks under the issuing CA, its subjectAltName critical. Then the client changes the account's key (section
 * 7.3.5) and revokes the certificate with the account, with the reason given (eggsampler sends a reason always, 0
 * included), then again, refused with alreadyRevoked; the issuing CA's CRL lists it, with no reasonCode for 0 (RFC 5280
 * section 5.3.1).
 *
 * Runs only with LAB_EGGSAMPLER (the tools/eggsampler-acme command), LAB_EGGSAMPLER_TLS (a directory holding cert.pem
 * and key.pem, a TLS certificate for 127.0.0.1 and its key) and LAB_EGGSAMPLER_CA (the certificate the client trusts for
 * it) set.
 */
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { createServer } from "node:https";
import { createServer as createNetServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_CHECK, AcmeServerModel, type AcmeCheck, type AcmeRequest } from "./acme";
import { readCrl } from "./crl";
import { equalBytes, pemBlocks } from "./der";
import { makeMlDsaHierarchy } from "./hierarchy";
import { OID } from "./oids";
import { checkCertificate, readCertificate, subjectAltNames } from "./x509";

const CLIENT = process.env.LAB_EGGSAMPLER ?? "";
const TLS = process.env.LAB_EGGSAMPLER_TLS ?? "";
const CA_FOR_CLIENT = process.env.LAB_EGGSAMPLER_CA ?? "";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`acme eggsampler/${label}/${n++}`), { dkLen: len });
}

/** The OID of each ML-DSA certificate key (RFC 9881). */
const ML_DSA_OID: Record<string, string> = { "ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18", "ML-DSA-87": "2.16.840.1.101.3.4.3.19" };
/** Each run's account key, the certificate key it asks for, and the revocation reason it sends. */
const RUNS = [
  { account: "ML-DSA-44", certificate: "ML-DSA-44", reason: 1 },
  { account: "ML-DSA-65", certificate: "ML-DSA-65", reason: 0 },
  { account: "ML-DSA-87", certificate: "ML-DSA-87", reason: 4 },
  { account: "ES256", certificate: "ML-DSA-44", reason: 5 },
] as const;

interface Step { ok: boolean; error?: string; problem?: string }
interface Result { register: Step; order: Step; challenge: Step; finalize: Step; fetch: Step; rollover: Step; revoke: Step; again: Step; chain: number }

/** The client run with `args`: its exit code and what it printed. */
function client(args: string[]): Promise<{ code: number; out: string }> {
  return new Promise((resolve) => {
    execFile(CLIENT, args, { timeout: 120_000 },
      (error, stdout, stderr) => resolve({ code: error ? (typeof error.code === "number" ? error.code : -1) : 0, out: `${stdout}${stderr}` }));
  });
}

/** A port on 127.0.0.1 that nothing listened on a moment ago, for the client's challenge server. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createNetServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

/** What a CA's validation reads at http://<identifier>/.well-known/acme-challenge/<token>, sent to the client's server. */
function fetchFrom(port: number) {
  return (identifier: string, token: string) => new Promise<string | undefined>((resolve) => {
    const r = request({ host: "127.0.0.1", port, path: `/.well-known/acme-challenge/${token}`, headers: { Host: identifier }, timeout: 10_000 }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c: string) => (body += c));
      res.on("end", () => resolve(res.statusCode === 200 ? body : undefined));
    });
    r.on("error", () => resolve(undefined));
    r.on("timeout", () => r.destroy());
    r.end();
  });
}

/** `run` against the model served over HTTPS on 127.0.0.1: the model's checks before and after the rollover, the client's result, its chain and the CRL. */
async function runEggsampler(run: (typeof RUNS)[number]) {
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), seeded(`${run.account}/hierarchy`));
  const ca = h.tiers[2];
  const challengePort = await freePort();
  let model: AcmeServerModel | undefined;
  let rolledAt = -1;
  const server = createServer({ cert: readFileSync(join(TLS, "cert.pem")), key: readFileSync(join(TLS, "key.pem")) }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const asked: AcmeRequest = { method: req.method as AcmeRequest["method"], url: `${base}${req.url}`,
        ...(chunks.length ? { body: Buffer.concat(chunks).toString("utf8") } : {}) };
      // The checks made before the key change are the issuance's; those from it on, the rollover's and revocation's.
      if (rolledAt < 0 && req.url?.includes("key-change")) rolledAt = model!.checks.length;
      model!.handle(asked).then((r) => {
        res.writeHead(r.status, r.headers);
        res.end(req.method === "HEAD" ? undefined : r.body);
      }, (e: unknown) => res.writeHead(500).end(String(e)));
    });
  });
  let base = "";
  const dir = mkdtempSync(join(tmpdir(), "acme-eggsampler-"));
  try {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    model = new AcmeServerModel({ base, ca: { party: ca.party, der: ca.der! }, random: (n) => crypto.getRandomValues(new Uint8Array(n)),
      at: new Date(), fetchHttp01: fetchFrom(challengePort) });
    const ran = await client(["-directory", model.directoryUrl, "-ca", CA_FOR_CLIENT, "-account", run.account, "-certificate", run.certificate,
      "-http", `127.0.0.1:${challengePort}`, "-out", dir, "-reason", String(run.reason)]);
    let result: Result | undefined;
    try {
      result = JSON.parse(readFileSync(join(dir, "result.json"), "utf8")) as Result;
    } catch {
      result = undefined;
    }
    let chain: Uint8Array[] = [];
    try {
      chain = pemBlocks(readFileSync(join(dir, "chain.pem"), "utf8"), "CERTIFICATE");
    } catch {
      chain = [];
    }
    const split = rolledAt < 0 ? model.checks.length : rolledAt;
    const crl = result?.revoke.ok ? readCrl(await model.crl(new Date())) : undefined;
    return { ran, result, chain, ca, crl, checks: model.checks.slice(0, split) as AcmeCheck[], after: model.checks.slice(split) as AcmeCheck[] };
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

describe.skipIf(!CLIENT || !TLS || !CA_FOR_CLIENT)("eggsampler/acme v3.9.0 gets certificates from /ca's ACME server model", () => {
  it.each(RUNS.map((r) => [r.account, r.certificate, r] as const))("with an %s account key: an %s certificate for lab.example, http-01 fetched from the client; then a key change and a revocation, twice", async (_a, _c, run) => {
    const got = await runEggsampler(run);
    expect(got.ran.code, got.ran.out).toBe(0);
    const r = got.result!;
    for (const [name, s] of Object.entries({ register: r.register, order: r.order, challenge: r.challenge, finalize: r.finalize, fetch: r.fetch,
      rollover: r.rollover, revoke: r.revoke })) {
      expect(s, name).toEqual({ ok: true });
    }
    // Every check of the server's passed, the http-01 one on what the client served, and every JWS was signed with the account key's alg.
    expect(got.checks.filter((c) => !c.ok).map((c) => `${c.on}: ${c.name}: ${c.detail}`)).toEqual([]);
    const challenge = got.checks.filter((c) => c.name === ACME_CHECK.challenge);
    expect(challenge.map((c) => c.ok)).toEqual([true]);
    expect(challenge[0].detail).toMatch(/ characters, the same$/);
    const algs = new Set(got.checks.filter((c) => c.name === ACME_CHECK.alg).map((c) => c.detail));
    expect([...algs]).toEqual([`alg ${JSON.stringify(run.account)}`]);
    expect(got.checks.filter((c) => c.name === ACME_CHECK.csrNames).map((c) => c.detail)).toEqual(["the CSR names lab.example; the order lab.example"]);
    // The chain the client saved: the certificate of its key for lab.example, under /ca's issuing CA, then the issuing CA.
    expect(r.chain).toBe(2);
    expect(got.chain).toHaveLength(2);
    const ee = readCertificate(got.chain[0]);
    expect(equalBytes(got.chain[1], got.ca.der!)).toBe(true);
    expect(ee.spkiOid).toBe(ML_DSA_OID[run.certificate]);
    expect(subjectAltNames(ee)).toEqual(["lab.example"]);
    expect(ee.subject.children).toHaveLength(0);
    expect(ee.extensions.find((e) => e.oid === OID.subjectAltName)?.critical).toBe(true);
    expect(checkCertificate(ee, got.ca.party.publicKey, new Date()).filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);

    // The key change: the client's inner JWS passes each of section 7.3.5's steps.
    const kc = got.after.filter((c) => c.on === "key-change");
    expect(kc.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
    expect(kc.map((c) => c.name)).toEqual(expect.arrayContaining([ACME_CHECK.innerJws, ACME_CHECK.innerSignature, ACME_CHECK.keyChangeObject,
      ACME_CHECK.innerUrl, ACME_CHECK.keyChange, ACME_CHECK.newKeyFree]));
    // The revocation, signed with the new key, then again, refused as already revoked: the one check that fails.
    expect(r.again.ok).toBe(false);
    expect(r.again.problem).toBe("urn:ietf:params:acme:error:alreadyRevoked");
    expect(got.after.filter((c) => !c.ok).map((c) => [c.on, c.name])).toEqual([["revoke-cert", ACME_CHECK.notRevoked]]);
    expect(got.after.filter((c) => c.name === ACME_CHECK.mayRevoke).map((c) => c.detail)).toEqual(["the account that ordered it"]);
    // The issuing CA's CRL: the certificate's serial, with the reason sent, and no reasonCode for 0.
    expect(got.crl?.revoked.map((e) => [e.serial, e.reason])).toEqual([[ee.serial, run.reason === 0 ? undefined : run.reason]]);
  }, 180_000);
});
