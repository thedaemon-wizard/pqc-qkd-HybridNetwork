/**
 * Let's Encrypt's Boulder serves the page's ACME client (checklist row 4.4h.92). The CI job boulder runs Boulder
 * v0.20261207.0 (submodules/boulder) from its own docker-compose.yml with its test/config-next configuration, a test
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
 * Runs only with BOULDER_DIRECTORY (Boulder's ACME directory), BOULDER_CHALLSRV (the challenge test server's management
 * API) and BOULDER_MTCA (a PEM file holding Boulder's MTCA certificate) set.
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ACME_CLIENT_CHECK, ACME_PROFILE_CHECK, runAcme, type AcmeRequest, type AcmeResponse, type AcmeRun } from "./acme";
import { mlDsaParty } from "./build";
import { pemBlocks } from "./der";
import { ES256, type JoseAlg } from "./jose";

const DIRECTORY = process.env.BOULDER_DIRECTORY ?? "";
const CHALLSRV = process.env.BOULDER_CHALLSRV ?? "";
const MTCA = process.env.BOULDER_MTCA ?? "";

/** The header names runAcme reads, as fetch gives them in lower case. */
const NAMES: Record<string, string> = { "replay-nonce": "Replay-Nonce", location: "Location", link: "Link", "content-type": "Content-Type" };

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

describe.skipIf(!DIRECTORY || !CHALLSRV || !MTCA)("Boulder v0.20261207.0 serves the page's ACME client", () => {
  const mtcCa = MTCA ? pemBlocks(readFileSync(MTCA, "utf8"), "CERTIFICATE")[0] : new Uint8Array(0);

  for (const c of CASES) it(c.name, async () => {
    const domain = `${Buffer.from(bytes(5)).toString("hex")}.com`;
    const account = c.account === ES256 ? { alg: ES256, d: bytes(32) } as const : { alg: c.account, seed: bytes(32) };
    const run = await runAcme({
      transport, directoryUrl: DIRECTORY, account, at: () => new Date(), pause: () => new Promise((r) => setTimeout(r, 500)),
      serveHttp01: async (_identifier, token, keyAuthorization) => {
        const res = await fetch(`${CHALLSRV}/add-http01`, { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token, content: keyAuthorization }) });
        if (res.status !== 200) throw new Error(`the challenge test server's add-http01 answered ${res.status}`);
      },
      ...(c.profile ? { profile: { name: c.profile.name, ...(c.profile.mtc ? { mtcCa } : {}) } } : {}),
    }, domain, mlDsaParty("ML-DSA-44", domain, bytes));
    expect(outcome(run), JSON.stringify({ stop: run.stop, checks: run.clientChecks, steps: run.steps.map((s) => `${s.resource}:${s.status}`) }))
      .toBe(c.expected);
    if (c.expected === "issued an MTC") {
      expect(run.clientChecks.map((x) => x.name)).toEqual([ACME_PROFILE_CHECK.profile, ACME_PROFILE_CHECK.mtc, ACME_CLIENT_CHECK.key,
        ACME_CLIENT_CHECK.names]);
    }
  }, 120_000);
});
