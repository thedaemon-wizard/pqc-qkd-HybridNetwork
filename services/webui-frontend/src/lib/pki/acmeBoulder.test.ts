/**
 * Let's Encrypt's Boulder serves the page's ACME client (checklist row 4.4h.92). The CI job boulder runs Boulder
 * v0.20261214.0 (submodules/boulder) from its own docker-compose.yml with its test/config-next configuration, a test
 * configuration of Boulder's and not what Let's Encrypt runs in production. Its directory advertises the profile
 * mtcshortlived (draft-ietf-acme-profiles-03 section 3), which issues Merkle Tree certificates for ML-DSA-44 keys; its
 * default profile takes no ML-DSA certificate key, and its WFE takes ML-DSA-44 JWS and no other ML-DSA.
 *
 * Seven cases, each with fresh keys and a fresh random name under .com, each held to the outcome pinned below in the form
 * tools/boulder-acme gives its own: "issued an MTC" when the client took one Merkle Tree certificate and each of its
 * checks passed, "<resource>: <problem type> <HTTP status>" for a refusal, and "refused what it got: <the checks that
 * failed>" when the client refused the certificate. The client names the profile in its new order (section 4) only
 * because the directory names it, and checks that the order names it back; told the profile is a Merkle Tree one and
 * given Boulder's MTCA certificate, it verifies the single certificate as /ca's relying party does
 * (draft-ietf-plants-merkle-tree-certs-09 section 7.2). Asked for the same profile without being told so, it refuses
 * the single certificate, having no issuing CA's certificate to check it under; asked for a profile the directory does
 * not name, it sends nothing past the directory. http-01 is answered by putting the key authorization into Boulder's
 * challenge test server through its management API before the client asks Boulder to validate.
 *
 * Three tests of ACME Renewal Information (RFC 9773, row 4.4h.119). Under Boulder's default profile the client, with an
 * ECDSA certificate key made here, gets a certificate whose suggested window is the one src/lib/pki/ari.ts computes from
 * the moment of issuance, revokes it, gets a window in the past and renews at once with replaces; its three breakages of
 * the renewal are refused as the lab's server refuses them. For the Merkle Tree certificate, whose authority key
 * identifier Boulder fills with its CA's trust anchor ID, Boulder answers malformed with 404 (letsencrypt/boulder#9226).
 *
 * Eleven tests of CAA with RFC 8657's parameters (row 4.4h.120): each puts a record set at the parent of the name ordered,
 * through the challenge test server that is also Boulder's resolver, and compares whether Boulder's va/caa.go lets it be
 * issued with src/lib/pki/caa.ts. Nine agree and two are pinned as differences. That server's management API sets no
 * flags, so an unknown critical property is not among them.
 *
 * Runs only with BOULDER_DIRECTORY (Boulder's ACME directory), BOULDER_CHALLSRV (the challenge test server's management
 * API) and BOULDER_MTCA (a PEM file holding Boulder's MTCA certificate) set.
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import {
  ACME_CLIENT_CHECK, ACME_PROFILE_CHECK, ACME_RENEWAL_CHECK, RENEWAL_RETRY_AFTER_S, runAcme, type AcmeClientOptions, type AcmeRequest, type AcmeResponse, type AcmeRun, type AcmeTamperId,
} from "./acme";
import { certificateId, pastWindow, suggestedWindow } from "./ari";
import { algorithm, authorityKeyId, keyIdentifier, mlDsaParty, name, type MlDsaParty } from "./build";
import { checkCaa, relevantCaa, type CaaRecord } from "./caa";
import { SUPERSEDED } from "./crl";
import { oid, pemBlocks, seq } from "./der";
import { ES256, type JoseAlg } from "./jose";
import { readMtcCaCertificate } from "./mtcCert";
import { EC_OID, TRAD_OID } from "./oids";
import { readCertificate } from "./x509";

const DIRECTORY = process.env.BOULDER_DIRECTORY ?? "";
const CHALLSRV = process.env.BOULDER_CHALLSRV ?? "";
const MTCA = process.env.BOULDER_MTCA ?? "";

/** The header names runAcme reads, as fetch gives them in lower case. */
const NAMES: Record<string, string> = { "replay-nonce": "Replay-Nonce", location: "Location", link: "Link", "content-type": "Content-Type",
  "retry-after": "Retry-After" };

/** An HTTP request to Boulder's WFE: a POST is application/jose+json (RFC 8555 section 6.2). */
async function transport(req: AcmeRequest): Promise<AcmeResponse> {
  const res = await fetch(req.url, { method: req.method, ...(req.body ? { body: req.body, headers: { "Content-Type": "application/jose+json" } } : {}) });
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => { headers[NAMES[k] ?? k] = v; });
  return { status: res.status, headers, body: req.method === "HEAD" ? "" : await res.text() };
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
  return run.chain!.length === 1 ? "issued an MTC" : `issued a chain of ${run.chain!.length}`;
}

interface Case {
  name: string;
  account: JoseAlg | typeof ES256;
  /** The profile asked for, and whether the client is told it issues Merkle Tree certificates. */
  profile?: { name: string; mtc: boolean };
  expected: string;
}

const MTC = { name: "mtcshortlived", mtc: true };
const CASES: Case[] = [
  { name: "an ML-DSA-44 account asks for mtcshortlived, taken as a Merkle Tree profile", account: "ML-DSA-44", profile: MTC,
    expected: "issued an MTC" },
  { name: "an ES256 account asks for mtcshortlived, taken as a Merkle Tree profile", account: ES256, profile: MTC,
    expected: "issued an MTC" },
  { name: "an ML-DSA-65 account asks for mtcshortlived", account: "ML-DSA-65", profile: MTC,
    expected: "new-account: badSignatureAlgorithm 400" },
  { name: "an ML-DSA-87 account asks for mtcshortlived", account: "ML-DSA-87", profile: MTC,
    expected: "new-account: badSignatureAlgorithm 400" },
  { name: "an ML-DSA-44 account asks for no profile", account: "ML-DSA-44",
    expected: "finalize: badCSR 400" },
  { name: "an ML-DSA-44 account asks for mtcshortlived, not taken as a Merkle Tree profile", account: "ML-DSA-44",
    profile: { name: "mtcshortlived", mtc: false }, expected: `refused what it got: ${ACME_CLIENT_CHECK.chain}` },
  { name: "an ML-DSA-44 account asks for a profile the directory does not name", account: "ML-DSA-44",
    profile: { name: "mtcnotoffered", mtc: true }, expected: "directory: profile not advertised" },
];

/** What Boulder's test/config-next/va.json gives its CAA checks: its issuer domain name, and the prefix of its accounts' URIs. */
const CAA_ISSUER = "happy-hacker-ca.invalid";
const CAA_ACCOUNT_PREFIX = "http://boulder.service.consul:4001/acme/acct/";
/**
 * CAA record sets, as tag and value (the challenge test server sets no flags, so no critical property can be tried): what
 * the set says, the set for an account's URI, whether Boulder issues, and whether the lab's checkCaa differs.
 */
const CAA_CASES: [string, (account: string) => [string, string][], boolean, boolean?][] = [
  ["this account by http-01: issued", (a) => [["issue", `${CAA_ISSUER}; accounturi=${a}; validationmethods=http-01`]], true],
  ["either method, for any account: issued", () => [["issue", `${CAA_ISSUER}; validationmethods=dns-01,http-01`]], true],
  ["this CA beside another: issued", () => [["issue", "other-ca.example"], ["issue", CAA_ISSUER]], true],
  ["no issue property: issued", () => [["iodef", "mailto:security@example.com"]], true],
  ["another account: refused", (a) => [["issue", `${CAA_ISSUER}; accounturi=${a}0`]], false],
  ["dns-01 alone: refused", () => [["issue", `${CAA_ISSUER}; validationmethods=dns-01`]], false],
  ["another CA: refused", () => [["issue", "other-ca.example"]], false],
  ["accounturi twice: refused", (a) => [["issue", `${CAA_ISSUER}; accounturi=${a}; accounturi=${a}`]], false],
  ["a value that does not follow the grammar: refused", () => [["issue", "%%%%%"]], false],
  // Known differences: Boulder compares its name byte for byte, where DNS names match without case (RFC 4343); and it takes
  // http-01 before it reads the label after it, which RFC 8657 section 4's grammar does not allow, and the lab refuses the list.
  ["this CA's name in capitals: refused, where the lab issues", () => [["issue", CAA_ISSUER.toUpperCase()]], false, true],
  ["http-01 before a malformed label: issued, where the lab refuses", () => [["issue", `${CAA_ISSUER}; validationmethods=http-01,http_01`]], true, true],
];
/** How far Boulder sets notBefore before it issues: nine tenths (issuance/cert.go) of ca.json's maxValidityBackdate, 1h5m. */
const BACKDATE_MS = 3_510_000;

describe.skipIf(!DIRECTORY || !CHALLSRV || !MTCA)("Boulder v0.20261214.0 serves the page's ACME client", () => {
  const mtcCa = MTCA ? pemBlocks(readFileSync(MTCA, "utf8"), "CERTIFICATE")[0] : new Uint8Array(0);

  const challsrv = async (what: string, body: unknown) => {
    const res = await fetch(`${CHALLSRV}/${what}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (res.status !== 200) throw new Error(`the challenge test server's ${what} answered ${res.status}`);
  };
  const client = (account: JoseAlg | typeof ES256): AcmeClientOptions => ({ transport, directoryUrl: DIRECTORY, at: () => new Date(),
    account: account === ES256 ? { alg: ES256, d: bytes(32) } : { alg: account, seed: bytes(32) }, pause: () => new Promise((r) => setTimeout(r, 500)),
    serveHttp01: (_identifier, token, keyAuthorization) => challsrv("add-http01", { token, content: keyAuthorization }) });
  const freshDomain = () => `${Buffer.from(bytes(5)).toString("hex")}.com`;
  const why = (run: AcmeRun) => JSON.stringify({ stop: run.stop, checks: run.clientChecks, steps: run.steps.map((s) => `${s.resource}:${s.status}`) });

  for (const c of CASES) it(c.name, async () => {
    const domain = freshDomain();
    const run = await runAcme({ ...client(c.account), ...(c.profile ? { profile: { name: c.profile.name, ...(c.profile.mtc ? { mtcCa } : {}) } } : {}) },
      domain, mlDsaParty("ML-DSA-44", domain, bytes));
    expect(outcome(run), why(run)).toBe(c.expected);
    if (c.expected === "issued an MTC") {
      expect(run.clientChecks.map((x) => x.name)).toEqual([ACME_PROFILE_CHECK.profile, ACME_PROFILE_CHECK.mtc, ACME_CLIENT_CHECK.key,
        ACME_CLIENT_CHECK.names]);
    }
  }, 120_000);

  /** An ECDSA P-256 certificate key for the client's CSR: Boulder's default profile takes no ML-DSA one. */
  function ecdsaParty(domain: string): MlDsaParty {
    const secret = p256.utils.randomSecretKey(bytes(48));
    const publicKey = p256.getPublicKey(secret, false);
    const signNow = (m: Uint8Array) => p256.sign(m, secret, { format: "der" });
    return { alg: { ...algorithm("ML-DSA-44"), oid: TRAD_OID.ecdsaWithSHA256 }, spkiAlgorithm: seq(oid(EC_OID.ecPublicKey), oid(EC_OID["P-256"])), publicKey,
      name: name(domain), keyId: keyIdentifier(publicKey), signNow, sign: async (m) => signNow(m) };
  }

  it("suggests a window for an ECDSA certificate as the lab's server computes it, one in the past once revoked, and takes the order that replaces it (RFC 9773)", async () => {
    const domain = freshDomain();
    const run = await runAcme({ ...client("ML-DSA-44"), then: { revoke: { with: "account", reason: SUPERSEDED }, renew: { key: ecdsaParty(domain) } } },
      domain, ecdsaParty(domain));
    expect(outcome(run), why(run)).toBe("issued a chain of 2");
    const [issued, revoked] = run.windows;
    const [first, second] = [run.chain!, run.renewal!.chain!].map((c) => readCertificate(c[0]));
    const id = certificateId(first)!;
    expect([issued.id, revoked.id, certificateId(second) === id]).toEqual([id, id, false]);
    expect(run.clientChecks.filter((c) => c.name === ACME_RENEWAL_CHECK.replaces).map((c) => [c.ok, c.detail])).toEqual([[true, `the order names ${id}`]]);
    // Boulder counts the validity period from the moment it issued, the lab from notBefore, which Boulder backdates.
    const near = (w: { start: Date; end: Date }, x: { start: Date; end: Date }) => [w.start.getTime() - x.start.getTime(), w.end.getTime() - x.end.getTime()]
      .every((d) => Math.abs(d) <= 1000);
    const fromIssuance = suggestedWindow({ notBefore: new Date(first.notBefore.getTime() + BACKDATE_MS), notAfter: first.notAfter });
    expect(near(issued, fromIssuance), JSON.stringify([issued, fromIssuance])).toBe(true);
    expect(near(revoked, pastWindow(revoked.askedAt)), JSON.stringify(revoked)).toBe(true);
    // Six hours, spread by up to a fifth either way; no explanation, which Boulder gives for an incident alone.
    for (const w of run.windows) {
      expect(Math.abs(w.retryAfter! - RENEWAL_RETRY_AFTER_S), String(w.retryAfter)).toBeLessThanOrEqual(RENEWAL_RETRY_AFTER_S / 5);
      expect(w.explanationURL).toBeUndefined();
    }
  }, 120_000);

  it("refuses the client's three breakages of the renewal with the lab's problem types and statuses", async () => {
    const expected = { "renew-identifier": "renewal-info: malformed 404", "renew-other-name": "new-order: malformed 400", "renew-twice": "new-order: alreadyReplaced 409" };
    for (const [tamper, refused] of Object.entries(expected) as [AcmeTamperId, string][]) {
      const domain = freshDomain();
      const run = await runAcme({ ...client("ML-DSA-44"), tamper }, domain, ecdsaParty(domain));
      expect(outcome(run), why(run)).toBe(refused);
    }
  }, 120_000);

  it("knows no renewal window for a Merkle Tree certificate, whose authority key identifier is its CA's trust anchor ID (letsencrypt/boulder#9226)", async () => {
    const domain = freshDomain();
    const run = await runAcme({ ...client("ML-DSA-44"), profile: { name: "mtcshortlived", mtcCa }, then: { renew: {} } }, domain,
      mlDsaParty("ML-DSA-44", domain, bytes));
    expect(outcome(run), why(run)).toBe("renewal-info: malformed 404");
    expect(authorityKeyId(readCertificate(run.chain![0]))).toEqual(readMtcCaCertificate(mtcCa).caId);
  }, 120_000);

  it.each(CAA_CASES)("CAA at the name's parent, %s", async (_, values, issues, labDiffers) => {
    // Boulder knows an account in CAA by its configured prefix and the account's number, not by the URL its clients see.
    const parent = freshDomain();
    let uri = "";
    let records: CaaRecord[] = [];
    const run = await runAcme({ ...client("ML-DSA-44"), transport: async (req) => {
      const res = await transport(req);
      if (req.url.endsWith("/new-acct") && res.status === 201) {
        uri = `${CAA_ACCOUNT_PREFIX}${res.headers.Location.split("/").pop()}`;
        records = values(uri).map(([tag, value]) => ({ flags: 0, tag, value }));
        await challsrv("add-caa", { host: parent, policies: records.map(({ tag, value }) => ({ tag, value })) });
      }
      return res;
    } }, `www.${parent}`, ecdsaParty(`www.${parent}`));
    expect(outcome(run), why(run)).toBe(issues ? "issued a chain of 2" : "chall: caa");
    const lab = checkCaa(relevantCaa(`www.${parent}`, (n) => (n === parent ? records : [])), { issuer: CAA_ISSUER, accountUri: uri, method: "http-01" });
    expect(lab.ok, lab.detail).toBe(labDiffers ? !issues : issues);
  }, 120_000);
});
