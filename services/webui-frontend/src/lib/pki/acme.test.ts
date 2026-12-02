/**
 * ACME (RFC 8555) with ML-DSA, both parties in the tab (checklist row 4.4h.36): an account
 * whose key is an AKP key (RFC 9964) orders a certificate for lab.example, proves control
 * with http-01, finalizes with an ML-DSA CSR whose subjectAltName is lab.example, and gets a
 * chain that passes the client's checks under /ca's issuing CA, every check of the server's
 * passing on the way. Each way of breaking the exchange is answered with the problem RFC 8555
 * names for it (a used nonce once, after which the client asks again with the fresh one), and
 * the server refuses what else RFC 8555 makes it refuse.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_CHECK, ACME_CLIENT_CHECK, ACME_TAMPERS, AcmeServerModel, NONCE_RETRIES, PROBLEM, runAcme, type AcmeClientOptions, type AcmeResponse } from "./acme";
import { mlDsaParty } from "./build";
import { equalBytes, seq } from "./der";
import { makeMlDsaHierarchy } from "./hierarchy";
import {
  accountThumbprint, ACCOUNT_ALGS, b64u, ES256, fromB64u, privateJwk, publicJwk, readAccountJwk, signJws, type AccountAlg, type JoseAlg,
} from "./jose";
import { OID } from "./oids";
import { readCertificate, subjectAltNames } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`acme/${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 3, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy"));
const LATER = new Date(h.madeAt.getTime() + 60_000);
const BASE = "https://acme.lab.example";

function setup(label: string, alg: AccountAlg = "ML-DSA-65", tamper?: AcmeClientOptions["tamper"]) {
  const wellKnown = new Map<string, string>();
  const server = new AcmeServerModel({ base: BASE, ca: { party: h.tiers[2].party, der: h.tiers[2].der! }, random: seeded(`${label}/server`),
    at: LATER, fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`) });
  const options: AcmeClientOptions = {
    transport: (req) => server.handle(req), directoryUrl: server.directoryUrl,
    account: alg === ES256 ? { alg, d: seeded(`${label}/account`)(32) } : { alg, seed: seeded(`${label}/account`)(32) },
    random: seeded(`${label}/sign`), serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), serverChecks: () => server.checks,
    at: LATER, ...(tamper ? { tamper } : {}),
  };
  return { server, options, certKey: mlDsaParty("ML-DSA-44", "lab.example", seeded(`${label}/certificate key`)) };
}
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);
const body = (r: AcmeResponse) => JSON.parse(r.body) as Record<string, unknown>;

/** A POST to the server with the JWS made from `header` and `payload`, signed with `seed`'s key of `alg`. */
async function postAs(server: AcmeServerModel, url: string, header: Record<string, unknown>, payload: unknown, alg: JoseAlg, seed: Uint8Array) {
  const bytes = payload === "" ? new Uint8Array(0) : new TextEncoder().encode(JSON.stringify(payload));
  return server.handle({ method: "POST", url, body: JSON.stringify(signJws(header, bytes, alg, seed)) });
}
async function nonceOf(server: AcmeServerModel) {
  return (await server.handle({ method: "HEAD", url: `${BASE}/new-nonce` })).headers["Replay-Nonce"];
}

describe("an ML-DSA certificate by ACME, end to end", () => {
  it("goes directory, nonce, account, order, authorization, http-01, finalize and certificate, every check passing", async () => {
    const { options, certKey } = setup("good");
    const run = await runAcme(options, "lab.example", certKey);
    expect(run.stop).toBeUndefined();
    expect(run.steps.map((s) => [s.resource, s.status])).toEqual([["directory", 200], ["new-nonce", 200], ["new-account", 201],
      ["new-order", 201], ["authz", 200], ["chall", 200], ["authz", 200], ["order", 200], ["finalize", 200], ["order", 200], ["cert", 200]]);
    expect([failing(run.checks), failing(run.clientChecks)]).toEqual([[], []]);
    expect(run.clientChecks.map((c) => c.name)).toEqual(Object.values(ACME_CLIENT_CHECK));
    expect(run.checks.filter((c) => c.on === "chall").map((c) => c.name)).toContain(ACME_CHECK.challenge);
  });

  it("gets lab.example's certificate for the CSR's key, under /ca's issuing CA, and the CA's certificate after it", async () => {
    const { options, certKey } = setup("chain");
    const run = await runAcme(options, "lab.example", certKey);
    const ee = readCertificate(run.chain![0]);
    expect(subjectAltNames(ee)).toEqual(["lab.example"]);
    expect(equalBytes(ee.publicKey, certKey.publicKey)).toBe(true);
    expect(equalBytes(run.chain![1], h.tiers[2].der!)).toBe(true);
    expect(ee.extensions.find((e) => e.oid === OID.subjectAltName)?.critical).toBe(false);
  });

  it("issues for a request whose subject is empty, as lego's are, with the subjectAltName critical (RFC 5280 section 4.2.1, subject alternative name)", async () => {
    const { options, certKey } = setup("empty subject");
    const run = await runAcme(options, "lab.example", { ...certKey, name: seq() });
    expect([run.stop, failing(run.checks), failing(run.clientChecks)]).toEqual([undefined, [], []]);
    const ee = readCertificate(run.chain![0]);
    expect(ee.subject.children).toHaveLength(0);
    expect(subjectAltNames(ee)).toEqual(["lab.example"]);
    expect(ee.extensions.find((e) => e.oid === OID.subjectAltName)?.critical).toBe(true);
  });

  it("serves the key authorization of RFC 8555 section 8.1, the token and the account key's JWK Thumbprint", async () => {
    const { options, certKey } = setup("key authorization");
    const run = await runAcme(options, "lab.example", certKey);
    const a = options.account as { alg: JoseAlg; seed: Uint8Array };
    const thumbprint = accountThumbprint(readAccountJwk(privateJwk(a.alg, a.seed)).key!);
    expect(run.thumbprint).toBe(thumbprint);
    expect(run.keyAuthorization?.endsWith(`.${thumbprint}`)).toBe(true);
    expect(run.keyAuthorization!.split(".")[0]).toHaveLength(43);
  });

  it.each(ACCOUNT_ALGS.map((a) => [a] as const))("with an %s account key", async (alg) => {
    const { options, certKey } = setup(`alg ${alg}`, alg);
    const run = await runAcme(options, "lab.example", certKey);
    expect([run.stop, failing(run.checks), failing(run.clientChecks)]).toEqual([undefined, [], []]);
  });
});

describe("each way of breaking the exchange", () => {
  it.each(ACME_TAMPERS.map((t) => [t.id, t.problem, t] as const))("%s is answered with %s", async (id, _, t) => {
    const { options, certKey } = setup(`broken ${id}`, "ML-DSA-65", id);
    const run = await runAcme(options, "lab.example", certKey);
    // A refused request answers with the problem document; a challenge that fails carries it in the challenge (RFC 8555 section 8.2).
    if (id !== "key-authorization") expect(run.steps.find((s) => s.problem)?.problem?.type).toBe(PROBLEM + t.problem);
    if (id === "nonce") {
      // The client asks again with the nonce the error carried (RFC 8555 section 6.5), and the exchange goes on.
      expect([run.nonceRetries, run.stop, failing(run.clientChecks)]).toEqual([1, undefined, []]);
      expect(run.steps.filter((s) => s.resource === "new-order").map((s) => s.status)).toEqual([400, 201]);
    } else {
      expect(run.stop?.problem).toBe(t.problem);
      expect(run.chain).toBeUndefined();
    }
  });

  it("each refusal is the server's own check failing, one per breakage", async () => {
    const expected: Record<string, string> = {
      nonce: ACME_CHECK.nonce, url: ACME_CHECK.url, signature: ACME_CHECK.signature, "jwk-and-kid": ACME_CHECK.keyRef,
      "key-authorization": ACME_CHECK.challenge, "csr-name": ACME_CHECK.csrNames,
    };
    for (const t of ACME_TAMPERS) {
      const { options, certKey } = setup(`check ${t.id}`, "ML-DSA-65", t.id);
      const run = await runAcme(options, "lab.example", certKey);
      expect(failing(run.checks), t.id).toEqual([expected[t.id]]);
    }
  });
});

/**
 * A server may refuse a good nonce (RFC 8555 section 6.5), and Pebble does so at random
 * (PEBBLE_WFE_NONCEREJECT, 5% by default) before it reads the url. This transport refuses the
 * first `n` new orders with badNonce, each answer carrying a fresh nonce from the model.
 */
function refusingNewOrders(server: AcmeServerModel, n: number): AcmeClientOptions["transport"] {
  let refused = 0;
  return async (req) => {
    if (req.method === "POST" && req.url === `${BASE}/new-order` && refused < n) {
      refused++;
      return { status: 400, headers: { "Replay-Nonce": await nonceOf(server), "Content-Type": "application/problem+json" },
        body: JSON.stringify({ type: `${PROBLEM}badNonce`, detail: "a good nonce refused" }) };
    }
    return server.handle(req);
  };
}

describe("a server that refuses good nonces", () => {
  const BROKEN = ACME_TAMPERS.filter((t) => ["url", "signature", "jwk-and-kid"].includes(t.id));

  it.each(BROKEN.flatMap((t) => [1, NONCE_RETRIES].map((n) => [t.id, n, t] as const)))(
    "%s: refused %i time(s), the client sends the new order again still broken, and the server answers the breakage", async (id, n, t) => {
      const { server, options, certKey } = setup(`refused ${id} ${n}`, "ML-DSA-65", id);
      const run = await runAcme({ ...options, transport: refusingNewOrders(server, n) }, "lab.example", certKey);
      expect(run.steps.filter((s) => s.resource === "new-order").map((s) => s.problem?.type.replace(PROBLEM, "")))
        .toEqual([...Array<string>(n).fill("badNonce"), t.problem]);
      expect([run.nonceRetries, run.stop?.problem, run.chain]).toEqual([n, t.problem, undefined]);
    });

  it("a good new order refused once goes on to its certificate", async () => {
    const { server, options, certKey } = setup("refused good");
    const run = await runAcme({ ...options, transport: refusingNewOrders(server, 1) }, "lab.example", certKey);
    expect([run.nonceRetries, run.stop, failing(run.clientChecks)]).toEqual([1, undefined, []]);
  });

  it(`gives up after ${NONCE_RETRIES} times sent again, with the server's badNonce`, async () => {
    const { server, options, certKey } = setup("refused always");
    const run = await runAcme({ ...options, transport: refusingNewOrders(server, NONCE_RETRIES + 1) }, "lab.example", certKey);
    expect([run.nonceRetries, run.stop?.resource, run.stop?.problem]).toEqual([NONCE_RETRIES, "new-order", "badNonce"]);
  });
});

describe("what else the server refuses", () => {
  const seed = seeded("refusals/account")(32);
  const jwk = publicJwk("ML-DSA-65", fromB64u(privateJwk("ML-DSA-65", seed).pub));

  it("an alg it does not accept, with the algorithms it does", async () => {
    const { server } = setup("refusals alg");
    // signJws names the key's alg; a header naming RS256 is written out by hand, its signature beside the point.
    const forged = { protected: b64u(new TextEncoder().encode(JSON.stringify({ alg: "RS256", nonce: await nonceOf(server), url: `${BASE}/new-account`, jwk }))),
      payload: b64u(new TextEncoder().encode("{}")), signature: b64u(new Uint8Array(64)) };
    const refused = await server.handle({ method: "POST", url: `${BASE}/new-account`, body: JSON.stringify(forged) });
    expect([refused.status, body(refused).type, body(refused).algorithms]).toEqual([400, `${PROBLEM}badSignatureAlgorithm`, [...ACCOUNT_ALGS]]);
    expect(refused.headers["Replay-Nonce"]).toBeTruthy();
  });

  it("a kid that names no account", async () => {
    const { server } = setup("refusals kid");
    const r = await postAs(server, `${BASE}/new-order`, { nonce: await nonceOf(server), url: `${BASE}/new-order`, kid: `${BASE}/acct/nobody` },
      { identifiers: [{ type: "dns", value: "lab.example" }] }, "ML-DSA-65", seed);
    expect([r.status, body(r).type]).toEqual([400, `${PROBLEM}accountDoesNotExist`]);
  });

  it("the same key for a new account, which answers with the account it has", async () => {
    const { server } = setup("refusals same key");
    const first = await postAs(server, `${BASE}/new-account`, { nonce: await nonceOf(server), url: `${BASE}/new-account`, jwk }, { termsOfServiceAgreed: true }, "ML-DSA-65", seed);
    const again = await postAs(server, `${BASE}/new-account`, { nonce: await nonceOf(server), url: `${BASE}/new-account`, jwk }, { termsOfServiceAgreed: true }, "ML-DSA-65", seed);
    expect([first.status, again.status, again.headers.Location]).toEqual([201, 200, first.headers.Location]);
  });

  it("another account's order, and a finalize before the order is ready", async () => {
    const { server } = setup("refusals owner");
    const other = seeded("refusals/other")(32);
    const otherJwk = publicJwk("ML-DSA-65", fromB64u(privateJwk("ML-DSA-65", other).pub));
    const mine = (await postAs(server, `${BASE}/new-account`, { nonce: await nonceOf(server), url: `${BASE}/new-account`, jwk }, {}, "ML-DSA-65", seed)).headers.Location;
    const theirs = (await postAs(server, `${BASE}/new-account`, { nonce: await nonceOf(server), url: `${BASE}/new-account`, jwk: otherJwk }, {}, "ML-DSA-65", other)).headers.Location;
    const order = await postAs(server, `${BASE}/new-order`, { nonce: await nonceOf(server), url: `${BASE}/new-order`, kid: mine },
      { identifiers: [{ type: "dns", value: "lab.example" }] }, "ML-DSA-65", seed);
    const url = order.headers.Location;
    const stolen = await postAs(server, url, { nonce: await nonceOf(server), url, kid: theirs }, "", "ML-DSA-65", other);
    expect([stolen.status, body(stolen).type]).toEqual([403, `${PROBLEM}unauthorized`]);
    const finalize = String(body(order).finalize);
    const early = await postAs(server, finalize, { nonce: await nonceOf(server), url: finalize, kid: mine }, { csr: "" }, "ML-DSA-65", seed);
    expect([early.status, body(early).type]).toEqual([403, `${PROBLEM}orderNotReady`]);
  });

  it("a GET of a resource that takes POST, and an identifier that is not a DNS name", async () => {
    const { server } = setup("refusals get");
    const got = await server.handle({ method: "GET", url: `${BASE}/new-order` });
    expect(got.status).toBe(404);
    const acct = (await postAs(server, `${BASE}/new-account`, { nonce: await nonceOf(server), url: `${BASE}/new-account`, jwk }, {}, "ML-DSA-65", seed)).headers.Location;
    const ip = await postAs(server, `${BASE}/new-order`, { nonce: await nonceOf(server), url: `${BASE}/new-order`, kid: acct },
      { identifiers: [{ type: "ip", value: "lab" }] }, "ML-DSA-65", seed);
    expect([ip.status, body(ip).type]).toEqual([400, `${PROBLEM}unsupportedIdentifier`]);
  });
});
