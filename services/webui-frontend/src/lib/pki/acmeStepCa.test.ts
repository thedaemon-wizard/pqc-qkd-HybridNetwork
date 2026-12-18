/**
 * smallstep's step-ca v0.31.0, an open-source certificate authority with an ACME server, serves the page's ACME client
 * (the CI job step-ca, checklist rows 4.4h.106 and 4.4h.107). step-ca is built from submodules/step-ca (the commit of
 * its tag v0.31.0, Apache-2.0) with Go 1.27, whose crypto/mldsa gives it ML-DSA keys (smallstep/certificates#2785; its
 * JOSE flows other than ACME account keys have no ML-DSA yet), and the release accepts ML-DSA-44, -65 and -87 ACME
 * account keys (smallstep/certificates#2882). Its CA was made by its own initializer, the pki package that
 * `step ca init` calls, run by tools/stepca: an ML-DSA-65 root and intermediate, its default JWK provisioner, the ACME
 * provisioner acme, and a CRL made on each revocation. step-ca runs on the runner's loopback address with --insecure
 * --acme-http-port, so that its http-01 validation fetches from an unprivileged port, and --resolver, so that its DNS
 * lookups come to this file's own resolver, which answers the names under lab.example (RFC 2606 reserves example) with
 * the loopback address and every other name with NXDOMAIN: step-ca's validation reads the key authorization from this
 * file's own HTTP server, which serves what the client gives it, and nothing is asked of anyone's domain. Node trusts
 * step-ca's root (NODE_EXTRA_CA_CERTS), and its OpenSSL 3.5 verifies step-ca's own TLS certificate, an EC P-256 key
 * that step-ca's intermediate certifies with ML-DSA-65.
 *
 * Twenty-one tests. Nineteen cases, each with fresh keys, each held to the outcome pinned below, in the form
 * tools/boulder-acme gives its own: "issued a chain of 2" when the client took the chain and each of its checks passed
 * (and how the certificate was then revoked, if it was), "<resource>: <problem type> <HTTP status>" for a refusal, and
 * "authz: timeout" when the authorization did not change in the client's twenty polls. Four issuances, one for each
 * account key, ML-DSA-44, -65, -87 (AKP, RFC 9964) and ES256, each with a certificate key of the account's set
 * (ML-DSA-44 for ES256): step-ca fetches the key authorization from the well-known path once and takes it, so it
 * computed the account key's JWK Thumbprint as the client did, and the path from step-ca's root to the certificate
 * passes the checks /ca makes of a path. The twelve breakages of the page's client, each with an ML-DSA-65 account. A
 * key change, and two revocations, each read back from the CRL step-ca serves. Then step-ca's own TLS certificate, read
 * from a connection Node verified, and the names the resolver was asked for.
 *
 * Answered as the page's model answers them: a used nonce, badNonce and then issued, as the client sends the new order
 * again with the fresh nonce (RFC 8555 section 6.5); a changed signature and a header with both jwk and kid, malformed;
 * a CSR naming another identifier, badCSR (section 7.4); a second revocation, alreadyRevoked; reason 7,
 * badRevocationReason; another account, which never ordered the certificate, unauthorized (403, as section 7.6's
 * example has it). Pinned differences, findings about step-ca 0.31.0 but the last, which is /ca's:
 *
 *   - a url that is not the request's is malformed (400), where section 6.4 says the server MUST reject it as
 *     unauthorized: acme/api/middleware.go answers ErrorMalformedType when the JWS's url is not the request's;
 *   - another account key's thumbprint at the well-known path leaves the authorization pending: step-ca answers the
 *     challenge POST 200 with the challenge invalid, its error rejectedIdentifier (the page's model answers
 *     incorrectResponse; RFC 8555 names no type for it), and the authorization stays pending with its dns-01 and
 *     tls-alpn-01 challenges pending, where section 7.1.6 says that if the client attempts to fulfill a challenge and
 *     fails, the authorization transitions to invalid; Authorization.UpdateStatus in acme/authorization.go turns a
 *     pending authorization valid on a valid challenge and changes nothing on an invalid one. The client polls the
 *     authorization twenty times and stops;
 *   - the key change (section 7.3.5), which the directory names, is answered 501 with the detail "The requested
 *     operation is not implemented" and the problem type rejectedIdentifier, which section 6.7 describes as "The server
 *     will not issue certificates for the identifier": acme/api/handler.go routes the key-change URL to its
 *     NotImplemented handler once the JWS verifies, and acme/errors.go gives ErrorNotImplementedType the type string of
 *     ErrorRejectedIdentifierType. Section 7.1 says the server MUST provide the directory and newNonce resources and
 *     names no other as required. Upstream: smallstep/certificates#2900 (open, 2026-12-16) asks for key rollovers. The
 *     same answer ends the three breakages of the key change;
 *   - step-ca backdates each certificate it issues by a minute (its default backdate, authority/config/config.go), and
 *     its pki package gives the CA certificates it makes no backdate: a certificate issued within a minute of the CA's
 *     making, as in CI, starts before its issuer, and the one check of /ca's path checks that fails is then "valid
 *     within its issuer's period", a CA practice and not a rule of RFC 5280; the test holds the validity to a day and a
 *     minute and that check to the two notBefore dates. The same package gives the root and the intermediate ten years
 *     (10 * 365 * 24 hours, pki/pki.go) from the second it signs each: signed in different seconds, the intermediate
 *     ends that second after the root and fails the same check (CI, 2026-12-18: 10:17:19 and 10:17:20); the test holds
 *     the two lifetimes equal and that check to a lag of at most five seconds;
 *   - step-ca's CRL carries the issuing distribution point, marked critical as RFC 5280 section 5.2.5 has it, which
 *     /ca's CRL checks do not process: they fail "no critical extension it cannot process", as section 5.2 asks of a
 *     relying party that cannot process it, and "not revoked", as they must; every other check passes.
 *
 * Runs only with STEPCA_DIRECTORY (step-ca's ACME directory), STEPCA_ROOT (a PEM file of its root certificate),
 * STEPCA_HTTP01_PORT and STEPCA_DNS_PORT (the ports step-ca was started with, --acme-http-port and --resolver) set.
 * STEPCA_MISLABEL=1 swaps the expected outcomes of the first issuance and of the key change, so that a run that must
 * fail can be shown failing on exactly those two.
 */
import { createSocket, type Socket } from "node:dgram";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { connect as tlsConnect, type DetailedPeerCertificate } from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ACME_CLIENT_CHECK, PROBLEM, runAcme, type AcmeClientOptions, type AcmeRequest, type AcmeResponse, type AcmeRun, type AcmeTamperId,
} from "./acme";
import { mlDsaParty, setByName, type SetName } from "./build";
import { CRL_CHECK, KEY_COMPROMISE, SUPERSEDED, checkRevocation, readCrl, type CertList } from "./crl";
import { equalBytes, pemBlocks, readOid } from "./der";
import { CHECK, checkCertificatePath } from "./hierarchy";
import { ES256, type JoseAlg } from "./jose";
import { ID_CE } from "./oids";
import { ecdsaKey } from "./traditional";
import { checkCertificate, readCertificate, subjectAltNames, type Certificate } from "./x509";

const DIRECTORY = process.env.STEPCA_DIRECTORY ?? "";
const ROOT = process.env.STEPCA_ROOT ?? "";
const HTTP01_PORT = Number(process.env.STEPCA_HTTP01_PORT ?? "0");
const DNS_PORT = Number(process.env.STEPCA_DNS_PORT ?? "0");
const MISLABEL = process.env.STEPCA_MISLABEL === "1";
const LOOPBACK = [127, 0, 0, 1];
const MINUTE_MS = 60_000;
const DAY_MS = 86_400_000;
const IDENTIFIER = "lab.example";
/** The issuing distribution point, RFC 5280 section 5.2.5. */
const ISSUING_DISTRIBUTION_POINT = `${ID_CE}.28`;

/** One exchange as the transport saw it, in the order of the run's steps. */
interface Exchange { method: string; url: string; status: number; body: string }

/** The header names runAcme reads, as fetch gives them in lower case. */
const NAMES: Record<string, string> = { "replay-nonce": "Replay-Nonce", location: "Location", link: "Link", "content-type": "Content-Type" };

/** An HTTP request to step-ca, kept in `log`: a POST is application/jose+json (RFC 8555 section 6.2). */
function transport(log: Exchange[]) {
  return async (req: AcmeRequest): Promise<AcmeResponse> => {
    const res = await fetch(req.url, { method: req.method, ...(req.body ? { body: req.body, headers: { "Content-Type": "application/jose+json" } } : {}) });
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => { headers[NAMES[k] ?? k] = v; });
    const body = req.method === "HEAD" ? "" : await res.text();
    log.push({ method: req.method, url: req.url, status: res.status, body });
    return { status: res.status, headers, body };
  };
}

const bytes = (n: number) => new Uint8Array(randomBytes(n));

/** A run's outcome in tools/boulder-acme's form. */
function outcome(run: AcmeRun): string {
  if (run.stop) {
    const refused = run.steps.filter((s) => s.resource === run.stop!.resource && s.problem).pop();
    return `${run.stop.resource}: ${run.stop.problem}${refused ? ` ${refused.status}` : ""}`;
  }
  const failed = run.clientChecks.filter((c) => !c.ok);
  if (failed.length) return `refused what it got: ${failed.map((c) => c.name).join("; ")}`;
  const revoked = run.revoked === "account" ? ", revoked with the account's key" : run.revoked === "certificate" ? ", revoked with its own key" : "";
  return `issued a chain of ${run.chain!.length}${revoked}`;
}

interface Case {
  name: string;
  account: JoseAlg | typeof ES256;
  /** The certificate key's ML-DSA set. */
  key: SetName;
  then?: AcmeClientOptions["then"];
  expected: string;
}

const ISSUED = "issued a chain of 2";
const NOT_IMPLEMENTED = "key-change: rejectedIdentifier 501";
const ISSUANCES: Case[] = [
  { name: "an ML-DSA-44 account gets an ML-DSA-44 certificate", account: "ML-DSA-44", key: "ML-DSA-44", expected: ISSUED },
  { name: "an ML-DSA-65 account gets an ML-DSA-65 certificate", account: "ML-DSA-65", key: "ML-DSA-65", expected: ISSUED },
  { name: "an ML-DSA-87 account gets an ML-DSA-87 certificate", account: "ML-DSA-87", key: "ML-DSA-87", expected: ISSUED },
  { name: "an ES256 account gets an ML-DSA-44 certificate", account: ES256, key: "ML-DSA-44", expected: ISSUED },
];
const BREAKAGES: [AcmeTamperId, string][] = [
  ["nonce", ISSUED], // badNonce, then the client sends the new order again with the fresh nonce
  ["url", "new-order: malformed 400"], // RFC 8555 section 6.4: the server MUST reject it as unauthorized
  ["signature", "new-order: malformed 400"],
  ["jwk-and-kid", "new-order: malformed 400"],
  ["key-authorization", "authz: timeout"], // the challenge invalid, the authorization pending (RFC 8555 section 7.1.6)
  ["csr-name", "finalize: badCSR 400"],
  ["revoke-twice", "revoke-cert: alreadyRevoked 400"],
  ["revoke-reason", "revoke-cert: badRevocationReason 400"],
  ["revoke-stranger", "revoke-cert: unauthorized 403"],
  ["rollover-taken", NOT_IMPLEMENTED],
  ["rollover-url", NOT_IMPLEMENTED],
  ["rollover-oldkey", NOT_IMPLEMENTED],
];
const KEY_CHANGE: Case = { name: "an ML-DSA-65 account asks to change its key (RFC 8555 section 7.3.5)", account: "ML-DSA-65", key: "ML-DSA-44",
  then: { rollover: { alg: "ML-DSA-65", seed: bytes(32) } }, expected: NOT_IMPLEMENTED };
const REVOCATIONS: (Case & { reason: number })[] = [
  { name: "an ML-DSA-65 account revokes its certificate, reason superseded", account: "ML-DSA-65", key: "ML-DSA-44",
    then: { revoke: { with: "account", reason: SUPERSEDED } }, reason: SUPERSEDED, expected: `${ISSUED}, revoked with the account's key` },
  { name: "an ES256 account's ML-DSA-44 certificate is revoked with its own key, reason keyCompromise", account: ES256, key: "ML-DSA-44",
    then: { revoke: { with: "certificate", reason: KEY_COMPROMISE } }, reason: KEY_COMPROMISE, expected: `${ISSUED}, revoked with its own key` },
];

// The negative control: the first issuance and the key change, their expectations swapped.
if (MISLABEL) [ISSUANCES[0].expected, KEY_CHANGE.expected] = [KEY_CHANGE.expected, ISSUANCES[0].expected];

/** A DNS answer to `query` (RFC 1035 section 4.1): the loopback address for an A query under lab.example, else nothing. */
function answer(query: Buffer, asked: string[]): Buffer {
  let at = 12;
  const labels: string[] = [];
  while (query[at] !== 0) {
    labels.push(query.subarray(at + 1, at + 1 + query[at]).toString("ascii"));
    at += 1 + query[at];
  }
  const type = query.readUInt16BE(at + 1);
  const name = labels.join(".").toLowerCase();
  asked.push(`${name} ${type === 1 ? "A" : type === 28 ? "AAAA" : `type ${type}`}`);
  const ours = name === IDENTIFIER || name.endsWith(`.${IDENTIFIER}`);
  const record = ours && type === 1 ? Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, ...LOOPBACK]) : Buffer.alloc(0);
  const header = Buffer.alloc(12);
  query.copy(header, 0, 0, 2);
  // QR and AA set, RD as asked, RCODE 0 or 3 (NXDOMAIN); one question, and one answer or none.
  header.writeUInt16BE(0x8400 | (query.readUInt16BE(2) & 0x0100) | (ours ? 0 : 3), 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(record.length ? 1 : 0, 6);
  return Buffer.concat([header, query.subarray(12, at + 5), record]);
}

describe.skipIf(!DIRECTORY || !ROOT || !HTTP01_PORT || !DNS_PORT)("step-ca v0.31.0 serves the page's ACME client", () => {
  const root = ROOT ? readCertificate(pemBlocks(readFileSync(ROOT, "utf8"), "CERTIFICATE")[0]) : undefined;
  const served = new Map<string, string>();
  /** What step-ca's validation asked of this file's HTTP server: the Host header and the path. */
  const fetched: string[] = [];
  const asked: string[] = [];
  let http: Server;
  let dns: Socket;

  beforeAll(async () => {
    http = createServer((req, res) => {
      fetched.push(`${req.headers.host} ${req.url}`);
      const m = /^\/\.well-known\/acme-challenge\/([A-Za-z0-9_-]+)$/.exec(req.url ?? "");
      const keyAuthorization = m ? served.get(m[1]) : undefined;
      res.writeHead(keyAuthorization ? 200 : 404, { "Content-Type": "text/plain" });
      res.end(keyAuthorization ?? "");
    });
    await new Promise<void>((resolve) => http.listen(HTTP01_PORT, LOOPBACK.join("."), resolve));
    dns = createSocket("udp4");
    dns.on("message", (m, from) => dns.send(answer(m, asked), from.port, from.address));
    await new Promise<void>((resolve) => dns.bind(DNS_PORT, LOOPBACK.join("."), resolve));
  });
  afterAll(() => {
    http?.close();
    dns?.close();
  });

  const crlUrl = () => `${new URL(DIRECTORY).origin}/crl`;
  /** The CRL step-ca serves, if it has one yet. */
  async function crl(): Promise<CertList | undefined> {
    const res = await fetch(crlUrl());
    return res.status === 200 ? readCrl(new Uint8Array(await res.arrayBuffer())) : undefined;
  }

  async function run(c: Case, tamper?: AcmeTamperId) {
    const log: Exchange[] = [];
    const tokens: string[] = [];
    const account = c.account === ES256 ? { alg: ES256, d: bytes(32) } as const : { alg: c.account, seed: bytes(32) };
    const r = await runAcme({
      transport: transport(log), directoryUrl: DIRECTORY, account, at: () => new Date(), pause: () => new Promise((p) => setTimeout(p, 200)),
      serveHttp01: (_identifier, token, keyAuthorization) => {
        tokens.push(token);
        served.set(token, keyAuthorization);
      },
      ...(tamper ? { tamper } : {}), ...(c.then ? { then: c.then } : {}),
    }, IDENTIFIER, mlDsaParty(c.key, IDENTIFIER, bytes));
    return { run: r, log, tokens };
  }
  const why = (r: AcmeRun) => JSON.stringify({ stop: r.stop, checks: r.clientChecks.filter((x) => !x.ok), steps: r.steps.map((s) => `${s.resource}:${s.status}`) });
  /** How often step-ca's validation fetched `token`, through this file's resolver, from this file's server. */
  const fetches = (token: string) => fetched.filter((f) => f === `${IDENTIFIER}:${HTTP01_PORT} /.well-known/acme-challenge/${token}`).length;

  for (const c of ISSUANCES) it(c.name, async () => {
    const { run: r, tokens } = await run(c);
    expect(outcome(r), why(r)).toBe(c.expected);
    expect(r.clientChecks.map((x) => x.name)).toEqual([ACME_CLIENT_CHECK.chain, ACME_CLIENT_CHECK.key, ACME_CLIENT_CHECK.names]);
    expect(tokens.map(fetches)).toEqual([1]);
    const [ee, intermediate] = r.chain!.map(readCertificate);
    expect([ee.spkiOid, intermediate.spkiOid, root!.spkiOid]).toEqual([setByName(c.key).oid, setByName("ML-DSA-65").oid, setByName("ML-DSA-65").oid]);
    expect(subjectAltNames(ee)).toEqual([IDENTIFIER]);
    // step-ca backdates what it issues by a minute, and its pki package backdated neither CA certificate: issued in the
    // CA's first minute, the certificate starts before its issuer, and the one check that fails then is that one.
    expect(ee.notAfter.getTime() - ee.notBefore.getTime()).toBe(DAY_MS + MINUTE_MS);
    const tiers = ["root", "intermediate", "end entity"];
    const checks = checkCertificatePath([root!, intermediate, ee], new Date(), { names: tiers.map((t) => (t === "end entity" ? t : `${t} CA`)) });
    const failing = checks.flatMap((list, i) => list.filter((x) => !x.ok).map((x) => `${tiers[i]}: ${x.name}`));
    const early = ee.notBefore < intermediate.notBefore;
    // The root and the intermediate have the same lifetime from the second step-ca signed each: a second apart, the
    // intermediate ends a second after the root, and the same check fails for it.
    const lifetime = (c: { notBefore: Date; notAfter: Date }) => c.notAfter.getTime() - c.notBefore.getTime();
    expect(lifetime(intermediate)).toBe(lifetime(root!));
    const lag = intermediate.notBefore.getTime() - root!.notBefore.getTime();
    expect(lag).toBeGreaterThanOrEqual(0);
    expect(lag).toBeLessThanOrEqual(5_000);
    const expected = [...(lag > 0 ? [`intermediate: ${CHECK.within}`] : []), ...(early ? [`end entity: ${CHECK.within}`] : [])];
    expect(failing, JSON.stringify(checks.flat().filter((x) => !x.ok))).toEqual(expected);
  }, 60_000);

  for (const [tamper, expected] of BREAKAGES) it(`the breakage ${tamper}: ${expected}`, async () => {
    const { run: r, log, tokens } = await run({ name: tamper, account: "ML-DSA-65", key: "ML-DSA-44", expected }, tamper);
    expect(outcome(r), why(r)).toBe(expected);
    if (tamper === "nonce") {
      expect(r.steps.filter((s) => s.problem).map((s) => `${s.resource}: ${s.problem!.type.replace(PROBLEM, "")}`)).toEqual(["new-order: badNonce"]);
    }
    if (tamper === "key-authorization") {
      // step-ca fetched the key authorization once, refused it in the challenge, and left the authorization pending.
      expect(tokens.map(fetches)).toEqual([1]);
      const challenge = JSON.parse(log[r.steps.findIndex((s) => s.resource === "chall")].body) as Record<string, unknown>;
      expect([r.steps.find((s) => s.resource === "chall")!.status, challenge.status, (challenge.error as Record<string, unknown>).type])
        .toEqual([200, "invalid", `${PROBLEM}rejectedIdentifier`]);
      const last = JSON.parse(log[r.steps.map((s) => s.resource).lastIndexOf("authz")].body) as { status: string; challenges: Record<string, unknown>[] };
      expect([last.status, ...last.challenges.map((ch) => `${String(ch.type)} ${String(ch.status)}`).sort()])
        .toEqual(["pending", "dns-01 pending", "http-01 invalid", "tls-alpn-01 pending"]);
      expect(r.stop!.detail).toBe("the resource did not change in 20 polls");
    }
    if (tamper === "revoke-stranger") expect(r.stop!.detail).toBe(`No authorization provided for name ${IDENTIFIER}`);
    if (expected === NOT_IMPLEMENTED) expect(r.stop!.detail).toBe("The requested operation is not implemented");
  }, 60_000);

  it(KEY_CHANGE.name, async () => {
    const { run: r } = await run(KEY_CHANGE);
    expect(outcome(r), why(r)).toBe(KEY_CHANGE.expected);
    expect(r.stop!.detail).toBe("The requested operation is not implemented");
    // The key change is the request after the certificate, which the client took.
    expect(r.steps.slice(-2).map((s) => `${s.resource}:${s.status}`)).toEqual(["cert:200", "key-change:501"]);
    expect(r.clientChecks.filter((x) => !x.ok)).toEqual([]);
  }, 60_000);

  for (const c of REVOCATIONS) it(`${c.name}; step-ca's CRL lists it`, async () => {
    // step-ca makes a CRL when it starts and another on each revocation.
    const before = await crl();
    expect(before, `${crlUrl()} serves no CRL`).toBeDefined();
    const { run: r } = await run(c);
    expect(outcome(r), why(r)).toBe(c.expected);
    expect([r.revoked, r.revokedReason]).toEqual([c.then!.revoke!.with, c.reason]);
    const [ee, intermediate] = r.chain!.map(readCertificate) as [Certificate, Certificate];
    const list = await crl();
    expect(list, `${crlUrl()} serves no CRL`).toBeDefined();
    const entry = list!.revoked.find((e) => e.serial === ee.serial);
    expect(entry?.reason).toBe(c.reason);
    expect(list!.extensions.filter((e) => e.oid === ISSUING_DISTRIBUTION_POINT).map((e) => e.critical)).toEqual([true]);
    // The intermediate's ML-DSA-65 signs it; its number goes up from the one served before the run.
    expect(readOid(list!.outerAlgorithm.children[0])).toBe(setByName("ML-DSA-65").oid);
    expect(list!.number! > before!.number!, `cRLNumber ${list!.number} after ${before!.number}`).toBe(true);
    const failing = checkRevocation(list!, ee, intermediate, new Date(), before!.number).filter((x) => !x.ok).map((x) => x.name);
    expect(failing).toEqual([CRL_CHECK.processable, CRL_CHECK.notRevoked]);
  }, 60_000);

  it("its own TLS certificate is an EC P-256 key its intermediate signs with ML-DSA-65, on a connection Node verified", async () => {
    // NODE_EXTRA_CA_CERTS is step-ca's root, so Node's default trust is what verified the connection; STEPCA_ROOT is not
    // read here, so that a root with a changed key, told to the path checks, leaves this test as it is.
    const url = new URL(DIRECTORY);
    const { authorized, chain } = await new Promise<{ authorized: boolean; chain: Uint8Array[] }>((resolve, reject) => {
      const socket = tlsConnect({ host: url.hostname, port: Number(url.port) }, () => {
        const ders: Uint8Array[] = [];
        for (let c: DetailedPeerCertificate | undefined = socket.getPeerCertificate(true); c?.raw && !ders.some((d) => equalBytes(d, c!.raw));
          c = c.issuerCertificate) ders.push(new Uint8Array(c.raw));
        resolve({ authorized: socket.authorized, chain: ders });
        socket.end();
      });
      socket.on("error", reject);
    });
    expect(authorized).toBe(true);
    const [leaf, intermediate] = chain.map(readCertificate);
    expect(chain.length).toBe(3);
    expect(ecdsaKey(leaf.spkiAlgorithm)).toEqual({ kind: "ecdsa", curve: "P-256" });
    expect([readOid(leaf.outerAlgorithm.children[0]), intermediate.spkiOid]).toEqual([setByName("ML-DSA-65").oid, setByName("ML-DSA-65").oid]);
    expect(checkCertificate(leaf, intermediate.publicKey, new Date()).filter((x) => !x.ok)).toEqual([]);
  });

  it("asked its resolver for lab.example alone, and fetched nothing but the key authorizations", () => {
    expect([...new Set(asked)].sort()).toEqual([`${IDENTIFIER} A`, `${IDENTIFIER} AAAA`]);
    expect(fetched.length).toBeGreaterThan(0);
    expect(fetched.every((f) => f.startsWith(`${IDENTIFIER}:${HTTP01_PORT} /.well-known/acme-challenge/`))).toBe(true);
  });
});
