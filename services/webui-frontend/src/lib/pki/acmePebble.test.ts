/**
 * Pebble 2.10.3, Let's Encrypt's ACME test server, built from submodules/pebble with Go 1.27 for
 * its ML-DSA CA and account keys, serves the page's ACME client (the CI job enterprise-pki,
 * checklist row 4.4h.39). Pebble's root and intermediate are ML-DSA-65 (keyAlgorithm mldsa);
 * PEBBLE_VA_ALWAYS_VALID makes every challenge valid, so http-01 is not served here.
 *
 * For each account key, ML-DSA-44, -65, -87 (AKP, RFC 9964) and ES256, the client orders
 * lab.example, finalizes with an ML-DSA-44 CSR naming it, and gets a chain whose certificate
 * passes the client's checks under Pebble's intermediate, which in turn verifies under Pebble's
 * root. Pebble refuses some good nonces at random (PEBBLE_WFE_NONCEREJECT, 5% by default), before
 * it reads the url; the client sends such a request again with the fresh nonce, as RFC 8555
 * section 6.5 asks, a broken new order still broken, up to three times.
 *
 * The client's six breakages, sent to Pebble, are answered as pinned below: four as the
 * page's model answers them, and two with another problem than RFC 8555 names, a finding
 * about Pebble 2.10.3: a url that is not the request's is malformed where section 6.4 says the
 * server MUST reject it as unauthorized, and a CSR missing the order's identifier is
 * unauthorized where section 7.4 says the server SHOULD use badCSR. Pebble validates no
 * challenge here, so another account key's thumbprint at the well-known path goes unseen.
 *
 * Runs only with PEBBLE_DIRECTORY set (Pebble's directory URL) and Node trusting Pebble's
 * minica (NODE_EXTRA_CA_CERTS); PEBBLE_ROOTS names its management endpoint for the root.
 * Each run uses fresh keys, so that a Pebble left running sees new accounts each time.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_TAMPERS, runAcme, type AcmeRequest, type AcmeResponse, type AcmeTamperId } from "./acme";
import { mlDsaParty } from "./build";
import { pemBlocks } from "./der";
import { ACCOUNT_ALGS, ES256 } from "./jose";
import { checkCertificate, readCertificate, subjectAltNames } from "./x509";

const DIRECTORY = process.env.PEBBLE_DIRECTORY ?? "";
const ROOTS = process.env.PEBBLE_ROOTS ?? "";
const ML_DSA_65 = "2.16.840.1.101.3.4.3.18";

/** Fresh bytes each run: a label and the time, through SHAKE256. */
function seeded(label: string) {
  let n = 0;
  const start = `${Date.now()}/${Math.random()}`;
  return (len: number) => shake256(new TextEncoder().encode(`acme pebble/${start}/${label}/${n++}`), { dkLen: len });
}

/** The header names runAcme reads, as fetch gives them in lower case. */
const NAMES: Record<string, string> = { "replay-nonce": "Replay-Nonce", location: "Location", link: "Link", "content-type": "Content-Type" };

/** An HTTP request to Pebble: a POST is application/jose+json (RFC 8555 section 6.2). */
async function transport(req: AcmeRequest): Promise<AcmeResponse> {
  const res = await fetch(req.url, { method: req.method, ...(req.body ? { body: req.body, headers: { "Content-Type": "application/jose+json" } } : {}) });
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => { headers[NAMES[k] ?? k] = v; });
  return { status: res.status, headers, body: req.method === "HEAD" ? "" : await res.text() };
}

describe.skipIf(!DIRECTORY)("Pebble 2.10.3 serves the page's ACME client", () => {
  it.each(ACCOUNT_ALGS.map((a) => [a] as const))("with an %s account key: an ML-DSA-44 certificate for lab.example under Pebble's ML-DSA CA", async (alg) => {
    const account = alg === ES256 ? { alg, d: seeded(`${alg}/account`)(32) } as const : { alg, seed: seeded(`${alg}/account`)(32) };
    const certKey = mlDsaParty("ML-DSA-44", "lab.example", seeded(`${alg}/certificate key`));
    // Pebble issues as it goes, its notBefore the moment of issuance: the client checks at the time it checks.
    const run = await runAcme({ transport, directoryUrl: DIRECTORY, account, serveHttp01: () => {}, at: () => new Date(),
      pause: () => new Promise((r) => setTimeout(r, 500)) }, "lab.example", certKey);
    expect(run.stop, JSON.stringify(run.stop)).toBeUndefined();
    expect(run.clientChecks.filter((c) => !c.ok), JSON.stringify(run.steps.map((x) => `${x.resource}:${x.status}`))).toEqual([]);
    const [ee, intermediate] = run.chain!.map(readCertificate);
    expect(subjectAltNames(ee)).toEqual(["lab.example"]);
    expect(intermediate.spkiOid).toBe(ML_DSA_65);
    if (ROOTS) {
      const root = readCertificate(pemBlocks(await (await fetch(ROOTS)).text(), "CERTIFICATE")[0]);
      expect(root.spkiOid).toBe(ML_DSA_65);
      expect(checkCertificate(intermediate, root.publicKey, new Date()).filter((c) => !c.ok).map((c) => c.name)).toEqual([]);
    }
  }, 120_000);

  it("answers each of the client's breakages as pinned, two with another problem than RFC 8555 names", async () => {
    const expected: Record<AcmeTamperId, string> = {
      nonce: "issued", // badNonce, then the client sends the new order again with the fresh nonce
      url: "malformed", // RFC 8555 section 6.4: the server MUST reject it as unauthorized
      signature: "malformed",
      "jwk-and-kid": "malformed",
      "key-authorization": "issued", // PEBBLE_VA_ALWAYS_VALID: Pebble reads no well-known path
      "csr-name": "unauthorized", // RFC 8555 section 7.4: the server SHOULD use badCSR
    };
    for (const t of ACME_TAMPERS) {
      const run = await runAcme({ transport, directoryUrl: DIRECTORY, account: { alg: "ML-DSA-65", seed: seeded(`${t.id}/account`)(32) },
        serveHttp01: () => {}, at: () => new Date(), pause: () => new Promise((r) => setTimeout(r, 500)), tamper: t.id }, "lab.example",
        mlDsaParty("ML-DSA-44", "lab.example", seeded(`${t.id}/certificate key`)));
      expect(run.stop ? run.stop.problem : run.chain ? "issued" : "neither", t.id).toBe(expected[t.id]);
      if (t.id === "nonce") expect(run.steps.find((x) => x.resource === "new-order" && x.problem)?.problem?.type).toBe("urn:ietf:params:acme:error:badNonce");
    }
  }, 300_000);
});
