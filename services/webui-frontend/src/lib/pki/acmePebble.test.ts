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
 * After the certificate, the account rolls over to a new key (section 7.3.5) and the certificate
 * is revoked (section 7.6), by the account or by the certificate's own ML-DSA key, and Pebble's
 * management endpoint reports it revoked with the reason given (checklist row 4.4h.76).
 *
 * Pebble suggests when to renew the certificate, an hour ago once it is revoked, and takes the
 * order whose replaces names it (RFC 9773, checklist row 4.4h.117).
 *
 * The client's fifteen breakages, sent to Pebble, are answered as pinned below: ten as the page's
 * model answers them; one, another account key's thumbprint at the well-known path, goes unseen, as
 * Pebble validates no challenge here; and four otherwise, findings about Pebble 2.10.3: a url that
 * is not the request's is malformed where section 6.4 says the server MUST reject it as
 * unauthorized; a CSR missing the order's identifier is unauthorized where section 7.4 says the
 * server SHOULD use badCSR; a key change to a key another account holds is answered 200 with an
 * empty body, the account keeping its old key, where section 7.3.5 says the server SHOULD answer
 * 409 with that account's URL (its store returns the error as a value, which the handler's
 * errors.As, asking for a pointer, does not match, so it writes nothing; letsencrypt/pebble#583
 * proposes the one-line fix with a test); and an order that shares no name with the certificate it
 * replaces is refused, as RFC 9773 section 5 says, but with 500 and serverInternal, as if the
 * server had failed and not the request.
 *
 * Runs only with PEBBLE_DIRECTORY set (Pebble's directory URL) and Node trusting Pebble's
 * minica (NODE_EXTRA_CA_CERTS); PEBBLE_ROOTS names its management endpoint for the root.
 * Each run uses fresh keys, so that a Pebble left running sees new accounts each time.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_CLIENT_CHECK, ACME_RENEWAL_CHECK, ACME_TAMPERS, runAcme, type AcmeClientOptions, type AcmeRequest, type AcmeResponse, type AcmeTamperId } from "./acme";
import { certificateId } from "./ari";
import { mlDsaParty } from "./build";
import { pemBlocks } from "./der";
import { KEY_COMPROMISE, SUPERSEDED } from "./crl";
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
const NAMES: Record<string, string> = { "replay-nonce": "Replay-Nonce", location: "Location", link: "Link", "content-type": "Content-Type",
  "retry-after": "Retry-After" };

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
      "revoke-twice": "alreadyRevoked",
      "revoke-reason": "badRevocationReason",
      "revoke-stranger": "unauthorized",
      "rollover-taken": "issued", // RFC 8555 section 7.3.5: the server SHOULD answer 409; Pebble answers 200 and keeps the old key
      "rollover-url": "malformed",
      "rollover-oldkey": "malformed",
      "renew-identifier": "malformed",
      "renew-other-name": "serverInternal", // RFC 9773 section 5 names no type; the page's model answers malformed, as Boulder
      "renew-twice": "alreadyReplaced",
    };
    for (const t of ACME_TAMPERS) {
      const run = await runAcme({ transport, directoryUrl: DIRECTORY, account: { alg: "ML-DSA-65", seed: seeded(`${t.id}/account`)(32) },
        serveHttp01: () => {}, at: () => new Date(), pause: () => new Promise((r) => setTimeout(r, 500)), tamper: t.id }, "lab.example",
        mlDsaParty("ML-DSA-44", "lab.example", seeded(`${t.id}/certificate key`)));
      expect(run.stop ? run.stop.problem : run.chain ? "issued" : "neither", t.id).toBe(expected[t.id]);
      if (t.id === "nonce") expect(run.steps.find((x) => x.resource === "new-order" && x.problem)?.problem?.type).toBe("urn:ietf:params:acme:error:badNonce");
      if (t.id !== "rollover-taken" && run.stop) expect(run.stop.resource, t.id).toBe(t.at);
      if (t.id === "rollover-taken") {
        // 200 with an empty body: the client takes the account as rolled over, and then finds that it is not. Pebble
        // refuses some good nonces at random, and the client sends such a request again with the fresh nonce (RFC 8555
        // section 6.5), so a badNonce answer before the 200 is left out here.
        const kc = run.steps.filter((x) => x.resource === "key-change" && x.problem?.type !== "urn:ietf:params:acme:error:badNonce");
        expect(kc.map((x) => [x.status, x.received])).toEqual([[200, 0]]);
        expect(run.clientChecks.filter((c) => !c.ok).map((c) => c.name)).toEqual([ACME_CLIENT_CHECK.newKey, ACME_CLIENT_CHECK.oldKey]);
      }
    }
  }, 600_000);

  it("suggests a window for the certificate it issued and one in the past once revoked, and takes the order that replaces it (RFC 9773)", async () => {
    const key = (n: number) => mlDsaParty("ML-DSA-44", "lab.example", seeded(`renewal/certificate key ${n}`));
    const run = await runAcme({ transport, directoryUrl: DIRECTORY, account: { alg: "ML-DSA-65", seed: seeded("renewal/account")(32) },
      serveHttp01: () => {}, at: () => new Date(), pause: () => new Promise((r) => setTimeout(r, 500)),
      then: { revoke: { with: "account", reason: SUPERSEDED }, renew: { key: key(2) } } }, "lab.example", key(1));
    expect(run.stop, JSON.stringify(run.stop)).toBeUndefined();
    expect(run.clientChecks.filter((c) => !c.ok)).toEqual([]);
    const [issued, revoked] = run.windows;
    const [first, second] = [run.chain!, run.renewal!.chain!].map((c) => readCertificate(c[0]));
    expect([issued.id, revoked.id, issued.retryAfter, revoked.retryAfter]).toEqual([certificateId(first), certificateId(first), 21_600, 21_600]);
    // Pebble's window is a day to each side of two thirds of the validity period; after the revocation, a second an hour ago.
    const middle = (issued.start.getTime() + issued.end.getTime()) / 2;
    const period = first.notAfter.getTime() - first.notBefore.getTime();
    expect([issued.end.getTime() - issued.start.getTime(), Math.round((middle - first.notBefore.getTime()) / period * 1000)]).toEqual([2 * 86_400_000, 667]);
    expect(revoked.end < revoked.askedAt).toBe(true);
    expect(run.clientChecks.filter((c) => c.name === ACME_RENEWAL_CHECK.replaces).map((c) => c.detail)).toEqual([`the order names ${issued.id}`]);
    expect(certificateId(second)).not.toBe(issued.id);
  }, 120_000);

  const LIFECYCLES: [string, AcmeClientOptions["account"]["alg"], { with: "account" | "certificate"; reason: number }, boolean][] = [
    ["rolls an ML-DSA-65 account over to a new key, then revokes with the account, reason superseded", "ML-DSA-65", { with: "account", reason: SUPERSEDED }, true],
    ["revokes with the certificate's own ML-DSA-44 key, from an ES256 account, reason keyCompromise", "ES256", { with: "certificate", reason: KEY_COMPROMISE }, false],
  ];
  it.each(LIFECYCLES)("%s; Pebble's management endpoint reports it revoked", async (name, alg, revoke, rollover) => {
    const account = alg === ES256 ? { alg, d: seeded(`${name}/account`)(32) } as const : { alg, seed: seeded(`${name}/account`)(32) };
    const next = alg === ES256 ? { alg, d: seeded(`${name}/next`)(32) } as const : { alg, seed: seeded(`${name}/next`)(32) };
    const run = await runAcme({ transport, directoryUrl: DIRECTORY, account, serveHttp01: () => {}, at: () => new Date(),
      pause: () => new Promise((r) => setTimeout(r, 500)), then: { revoke, ...(rollover ? { rollover: next } : {}) } }, "lab.example",
      mlDsaParty("ML-DSA-44", "lab.example", seeded(`${name}/certificate key`)));
    expect(run.stop, JSON.stringify(run.stop)).toBeUndefined();
    expect(run.clientChecks.filter((c) => !c.ok)).toEqual([]);
    expect(run.clientChecks.length).toBe(rollover ? 5 : 3);
    expect([run.revoked, !!run.rolledOver]).toEqual([revoke.with, rollover]);
    if (ROOTS) {
      const serial = readCertificate(run.chain![0]).serial.toString(16);
      const status = await (await fetch(`${new URL(ROOTS).origin}/cert-status-by-serial/${serial}`)).json() as Record<string, unknown>;
      expect([status.Status, status.Serial, status.Reason]).toEqual(["Revoked", serial, revoke.reason]);
    }
  }, 120_000);
});
