/**
 * lego 5.10.3 (go-acme/lego), an ACME client, built from submodules/lego with Go 1.27 for its ML-DSA keys, gets
 * certificates from /ca's ACME server model (the CI job enterprise-pki, checklist row 4.4h.40). The model sits behind
 * a Node HTTPS server on 127.0.0.1, and its http-01 validation fetches the key authorization from lego's own challenge
 * server, as a CA's would (RFC 8555 section 8.3): nothing here is made valid in advance.
 *
 * For each account key, ML-DSA-44, -65 and -87 (AKP, RFC 9964) and ES256, `lego accounts register` registers it and
 * `lego run --http` orders lab.example. With an ML-DSA account the certificate key is of the same set, with ES256 it
 * is ML-DSA-44 (the model issues for ML-DSA keys alone). Every check of the server's passes, each JWS carries the alg
 * of the account key, and the chain lego saves passes /ca's checks under the issuing CA. lego's requests leave the
 * subject empty, so the certificate carries its subjectAltName critical (RFC 5280 section 4.2.1, subject alternative
 * name); the first run against lego showed the model issuing it not critical, and /ca's checks not asking.
 *
 * Then `lego accounts keyrollover` rolls the account over to a new key of its type (RFC 8555 section 7.3.5), and `lego
 * certificates revoke` revokes the certificate with the new key, with a reason or with lego's default, 0 (section 7.6);
 * revoking it again is refused with alreadyRevoked, and the issuing CA's CRL lists it, with no reasonCode for 0 (RFC
 * 5280 section 5.3.1): checklist row 4.4h.77.
 *
 * Beside these, `lego run` is run twice more (RFC 9773, checklist row 4.4h.118): on the certificate just issued, when it
 * asks the server for the renewal window, finds it still to come and orders nothing; and after the revocation, when the
 * window is past, and it orders again at once, naming the certificate in replaces.
 *
 * Runs only with LAB_LEGO (the lego command), LAB_LEGO_TLS (a directory holding cert.pem and key.pem, a TLS certificate
 * for 127.0.0.1 and its key) and LEGO_CA_CERTIFICATES (the certificate lego trusts for it, read by lego itself) set.
 * lego also takes each of its flags from a LEGO_ variable (LEGO_TLS is its --tls), so it is given no LEGO_ variable but
 * the two this file sets.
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

const LEGO = process.env.LAB_LEGO ?? "";
const TLS = process.env.LAB_LEGO_TLS ?? "";
const CA_FOR_LEGO = process.env.LEGO_CA_CERTIFICATES ?? "";
/** lego's environment: this process's without its LEGO_ variables, then the CA lego trusts and its logs as text. */
const LEGO_ENV = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("LEGO_"))),
  LEGO_CA_CERTIFICATES: CA_FOR_LEGO, LEGO_LOG_FORMAT: "text" };

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`acme lego/${label}/${n++}`), { dkLen: len });
}

/** lego's key types, and the OID of the certificate key it makes of each ML-DSA one (RFC 9881). */
const ML_DSA_OID: Record<string, string> = { MLDSA44: "2.16.840.1.101.3.4.3.17", MLDSA65: "2.16.840.1.101.3.4.3.18", MLDSA87: "2.16.840.1.101.3.4.3.19" };
/** Each run's revocation reason: a code given with --reason, or none, lego's default, 0 (unspecified). */
const RUNS = [
  { account: "MLDSA44", alg: "ML-DSA-44", certificate: "MLDSA44", reason: 1 },
  { account: "MLDSA65", alg: "ML-DSA-65", certificate: "MLDSA65", reason: undefined },
  { account: "MLDSA87", alg: "ML-DSA-87", certificate: "MLDSA87", reason: 4 },
  { account: "EC256", alg: "ES256", certificate: "MLDSA44", reason: 5 },
] as const;

/** The answer of the `lego` command run with `args`, `input` on its standard input: its exit code and what it printed. */
function lego(args: string[], input = ""): Promise<{ code: number; out: string }> {
  return new Promise((resolve) => {
    const child = execFile(LEGO, args, { timeout: 90_000, env: LEGO_ENV },
      (error, stdout, stderr) => resolve({ code: error ? (typeof error.code === "number" ? error.code : -1) : 0, out: `${stdout}${stderr}` }));
    child.stdin?.end(input);
  });
}

/** A port on 127.0.0.1 that nothing listened on a moment ago, for lego's challenge server. */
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

/** What a CA's validation reads at http://<identifier>/.well-known/acme-challenge/<token>, sent to lego's challenge server. */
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

/**
 * `run`'s account registered and its certificate obtained by lego from the model, served over HTTPS on 127.0.0.1: the
 * model's checks, what lego printed at each step, and the chain lego saved.
 */
async function obtainWithLego(run: (typeof RUNS)[number]) {
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), seeded(`${run.account}/hierarchy`));
  const ca = h.tiers[2];
  const challengePort = await freePort();
  let model: AcmeServerModel | undefined;
  const server = createServer({ cert: readFileSync(join(TLS, "cert.pem")), key: readFileSync(join(TLS, "key.pem")) }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const asked: AcmeRequest = { method: req.method as AcmeRequest["method"], url: `${base}${req.url}`,
        ...(chunks.length ? { body: Buffer.concat(chunks).toString("utf8") } : {}) };
      model!.handle(asked).then((r) => {
        res.writeHead(r.status, r.headers);
        res.end(req.method === "HEAD" ? undefined : r.body);
      }, (e: unknown) => res.writeHead(500).end(String(e)));
    });
  });
  let base = "";
  const dir = mkdtempSync(join(tmpdir(), "acme-lego-"));
  try {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    model = new AcmeServerModel({ base, ca: { party: ca.party, der: ca.der! }, random: (n) => crypto.getRandomValues(new Uint8Array(n)),
      at: new Date(), fetchHttp01: fetchFrom(challengePort) });
    const account = ["--server", model.directoryUrl, "--account-id", `lab-${run.account}`, "--path", dir];
    const common = [...account, "--accept-tos"];
    const register = await lego(["accounts", "register", ...common, "--key-type", run.account]);
    const order = ["run", ...common, "--key-type", run.certificate, "--domains", "lab.example", "--http", "--http.address", `127.0.0.1:${challengePort}`,
      "--no-random-sleep"];
    const obtain = register.code ? undefined : await lego(order);
    const saved = (): Uint8Array[] => {
      try {
        return pemBlocks(readFileSync(join(dir, "certificates", "lab.example.crt"), "utf8"), "CERTIFICATE");
      } catch {
        return [];
      }
    };
    const chain = saved();
    // Run again at once: the certificate's renewal window is still to come.
    const issued = model.checks.length;
    const early = obtain?.code !== 0 ? undefined : await lego(order);
    const before = model.checks.length;
    // keyrollover asks "Do you want to proceed? Y/n" on its standard input. revoke keeps the certificate's files
    // (--keep), so that the second revoke reads them.
    const rollover = obtain?.code !== 0 ? undefined : await lego(["accounts", "keyrollover", ...account, "--key-type", run.account], "Y\n");
    const revoke = ["certificates", "revoke", ...account, "--key-type", run.account, "--cert.name", "lab.example", "--keep",
      ...(run.reason === undefined ? [] : ["--reason", String(run.reason)])];
    const revoked = rollover?.code !== 0 ? undefined : await lego(revoke);
    const again = revoked?.code !== 0 ? undefined : await lego(revoke);
    const crl = revoked?.code !== 0 ? undefined : readCrl(await model.crl(new Date()));
    // Run once more: the revoked certificate's window is past.
    const ended = model.checks.length;
    const renewed = revoked?.code !== 0 ? undefined : await lego(order);
    return { checks: model.checks.slice(0, issued) as AcmeCheck[], asked: model.checks.slice(issued, before) as AcmeCheck[],
      after: model.checks.slice(before, ended) as AcmeCheck[], replacing: model.checks.slice(ended) as AcmeCheck[], register, obtain, chain, ca,
      early, rollover, revoked, again, crl, renewed, renewedChain: saved() };
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

describe.skipIf(!LEGO || !TLS || !CA_FOR_LEGO)("lego 5.10.3 gets certificates from /ca's ACME server model", () => {
  it.each(RUNS.map((r) => [r.alg, r.certificate, r] as const))("with an %s account key: an %s certificate for lab.example, http-01 fetched from lego; then a key rollover, a revocation and a renewal", async (_alg, _cert, run) => {
    const got = await obtainWithLego(run);
    expect(got.register.code, got.register.out).toBe(0);
    expect(got.obtain?.code, got.obtain?.out).toBe(0);
    // Every check of the server's passed, the http-01 one on what lego served, and every JWS was signed with the account key's alg.
    expect(got.checks.filter((c) => !c.ok).map((c) => `${c.on}: ${c.name}: ${c.detail}`)).toEqual([]);
    const challenge = got.checks.filter((c) => c.name === ACME_CHECK.challenge);
    expect(challenge.map((c) => c.ok)).toEqual([true]);
    expect(challenge[0].detail).toMatch(/ characters, the same$/);
    const algs = new Set(got.checks.filter((c) => c.name === ACME_CHECK.alg).map((c) => c.detail));
    expect([...algs]).toEqual([`alg ${JSON.stringify(run.alg)}`]);
    expect(got.checks.filter((c) => c.name === ACME_CHECK.csrNames).map((c) => c.detail)).toEqual(["the CSR names lab.example; the order lab.example"]);
    // The chain lego saved: the certificate of lego's key for lab.example, under /ca's issuing CA, then the issuing CA.
    expect(got.chain).toHaveLength(2);
    const ee = readCertificate(got.chain[0]);
    expect(equalBytes(got.chain[1], got.ca.der!)).toBe(true);
    expect(ee.spkiOid).toBe(ML_DSA_OID[run.certificate]);
    expect(subjectAltNames(ee)).toEqual(["lab.example"]);
    // lego asks with an empty subject (it sets no common name unless told to), so the subjectAltName is critical
    // (RFC 5280 section 4.2.1, subject alternative name): what running lego against the model first showed the model not doing.
    expect(ee.subject.children).toHaveLength(0);
    expect(ee.extensions.find((e) => e.oid === OID.subjectAltName)?.critical).toBe(true);
    expect(checkCertificate(ee, got.ca.party.publicKey, new Date()).filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);

    // Run again on the certificate just issued, lego asks for its renewal window (RFC 9773) and orders nothing.
    const serial = `serial ${ee.serial.toString(16)}`;
    expect(got.early?.code, got.early?.out).toBe(0);
    expect(got.asked.filter((c) => c.on === "renewal-info").map((c) => [c.ok, c.detail])).toEqual([[true, serial]]);
    expect(got.asked.filter((c) => c.on === "new-order")).toEqual([]);

    // The key change: lego's inner JWS passes each of section 7.3.5's steps.
    expect(got.rollover?.code, got.rollover?.out).toBe(0);
    const kc = got.after.filter((c) => c.on === "key-change");
    expect(kc.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
    expect(kc.map((c) => c.name)).toEqual(expect.arrayContaining([ACME_CHECK.innerJws, ACME_CHECK.innerSignature, ACME_CHECK.keyChangeObject,
      ACME_CHECK.innerUrl, ACME_CHECK.keyChange, ACME_CHECK.newKeyFree]));
    // The revocation, signed with the new key, then again, refused as already revoked: the one check that fails.
    expect(got.revoked?.code, got.revoked?.out).toBe(0);
    expect(got.again?.code, got.again?.out).not.toBe(0);
    expect(got.again?.out).toContain("urn:ietf:params:acme:error:alreadyRevoked");
    expect(got.after.filter((c) => !c.ok).map((c) => [c.on, c.name])).toEqual([["revoke-cert", ACME_CHECK.notRevoked]]);
    expect(got.after.filter((c) => c.name === ACME_CHECK.mayRevoke).map((c) => c.detail)).toEqual(["the account that ordered it"]);
    // The issuing CA's CRL: the certificate's serial, with the reason given, and no reasonCode for lego's default, 0.
    expect(got.crl?.revoked.map((r) => [r.serial, r.reason])).toEqual([[ee.serial, run.reason]]);

    // Run once more, lego finds the window of the revoked certificate past, and its new order replaces that certificate.
    expect(got.renewed?.code, got.renewed?.out).toBe(0);
    expect(got.replacing.filter((c) => !c.ok).map((c) => `${c.on}: ${c.name}: ${c.detail}`)).toEqual([]);
    expect(got.replacing.filter((c) => c.name === ACME_CHECK.knownId).map((c) => [c.on, c.detail])).toEqual([["renewal-info", serial], ["new-order", serial]]);
    expect(got.replacing.filter((c) => c.name === ACME_CHECK.replacesOnce).map((c) => c.detail)).toEqual(["none does"]);
    const next = readCertificate(got.renewedChain[0]);
    expect([next.serial === ee.serial, next.spkiOid, subjectAltNames(next)]).toEqual([false, ML_DSA_OID[run.certificate], ["lab.example"]]);
  }, 180_000);
});
