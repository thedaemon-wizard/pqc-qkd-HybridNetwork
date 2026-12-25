/**
 * The steps `/ca` replays for an ACME exchange, from the run's record: a finished exchange goes
 * the account key, each HTTP exchange as one arrow, the server's own steps where its state
 * changes, and the client's checks of the chain; the account key is lit at the client alone and
 * the certificate at the client only once its checks pass; each way of breaking the exchange
 * ends where the server refuses it, but a used nonce, which the client sends again. A run that
 * rolls the account over and revokes the certificate replays the key change, the request with
 * the old key the server must refuse, the client's checks of it, and the revocation. A run that
 * renews (RFC 9773) replays each window, the time picked, the order that replaces the
 * certificate and the new one, lit apart from the first.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_TAMPERS, AcmeServerModel, PROBLEM, runAcme, type AcmeClientOptions } from "../pki/acme";
import { mlDsaParty } from "../pki/build";
import { makeMlDsaHierarchy } from "../pki/hierarchy";
import { ACME_LANES, ACME_ROWS, acmeOutcome, acmeSteps } from "./acmeSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`acme steps/${label}/${n++}`), { dkLen: len });
}
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(Date.UTC(2026, 11, 3, 12)), seeded("hierarchy"));
const at = new Date(h.madeAt.getTime() + 60_000);
const lit = (steps: ReturnType<typeof acmeSteps>) => steps.flatMap((s) => s.lights);

/** A run against the model; `refuse` new orders are first answered badNonce with a fresh nonce, as Pebble does at random. */
async function run(label: string, tamper?: AcmeClientOptions["tamper"], refuse = 0, then?: AcmeClientOptions["then"]) {
  const wellKnown = new Map<string, string>();
  const server = new AcmeServerModel({ base: "https://acme.lab.example", ca: { party: h.tiers[2].party, der: h.tiers[2].der! },
    random: seeded(`${label}/server`), at, fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`) });
  let refused = 0;
  const transport: AcmeClientOptions["transport"] = async (r) => {
    if (r.method === "POST" && r.url.endsWith("/new-order") && refused < refuse) {
      refused++;
      const nonce = (await server.handle({ method: "HEAD", url: "https://acme.lab.example/new-nonce" })).headers["Replay-Nonce"];
      return { status: 400, headers: { "Replay-Nonce": nonce }, body: JSON.stringify({ type: `${PROBLEM}badNonce`, detail: "a good nonce refused" }) };
    }
    return server.handle(r);
  };
  return runAcme({ transport, directoryUrl: server.directoryUrl, account: { alg: "ML-DSA-65", seed: seeded(`${label}/account`)(32) },
    random: seeded(`${label}/sign`), serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), serverChecks: () => server.checks, at,
    ...(tamper ? { tamper } : {}), ...(then ? { then } : {}) }, "lab.example", mlDsaParty("ML-DSA-44", "lab.example", seeded(`${label}/certificate key`)));
}

describe("a finished exchange", () => {
  it("replays the key, each exchange, the server's steps and the client's checks, in the order the run made them", async () => {
    const steps = acmeSteps(await run("good"), "ML-DSA-65");
    expect(steps.map((s) => s.label)).toEqual(["ML-DSA-65 account key", "GET directory", "HEAD new-nonce", "new-account", "account registered",
      "new-order", "authz", "chall", "http-01 checked", "authz", "order", "finalize", "certificate issued", "order", "cert", "✓ 3 checks"]);
    expect(steps.filter((s) => s.message).every((s) => s.message!.from === "client" && s.message!.to === "server")).toBe(true);
    expect(lit(steps)).toEqual(["key:client", "account:server", "authz:server", "certificate:server", "certificate:client"]);
    expect(steps.some((s) => s.failure || s.check?.ok === false)).toBe(false);
  });

  it("lights only cells the figure draws, and never the account key at the server", async () => {
    const steps = acmeSteps(await run("cells"), "ML-DSA-65");
    const cells = new Set(ACME_ROWS.flatMap((r) => ACME_LANES.map((l) => `${r.id}:${l.id}`)));
    for (const id of lit(steps)) expect(cells.has(id), id).toBe(true);
    expect(lit(steps)).not.toContain("key:server");
  });
});

describe.each(ACME_TAMPERS.map((t) => [t.id, t] as const))("broken: %s", (id, t) => {
  it("ends where the server refuses it, with the problem it names; the certificate at the client only if the breakage follows it", async () => {
    const steps = acmeSteps(await run(`broken ${id}`, id), "ML-DSA-65");
    const refused = steps.filter((s) => s.check?.ok === false);
    expect(refused.map((s) => s.label)).toEqual([`✕ ${t.problem}`]);
    if (id === "nonce") {
      // The client sends the new order again with the fresh nonce, and the exchange finishes.
      expect([steps.some((s) => s.failure), steps.at(-1)!.label, lit(steps)]).toEqual([false, "✓ 3 checks",
        ["key:client", "account:server", "authz:server", "certificate:server", "certificate:client"]]);
    } else {
      expect(steps.at(-1)!.failure).toMatchObject({ by: "server", alert: t.problem, message: id === "renew-identifier" ? `GET ${t.at}` : t.at });
      expect(lit(steps).includes("certificate:client")).toBe(t.at === "revoke-cert" || t.at === "key-change" || id.startsWith("renew-"));
      expect(lit(steps).includes("revocation:server")).toBe(["revoke-twice", "renew-other-name", "renew-twice"].includes(id));
      expect(lit(steps).includes("renewal:client")).toBe(id === "renew-twice");
    }
  });
});

describe("after the certificate", () => {
  it("replays the key change, the old key refused as the client asked, its checks, and the revocation", async () => {
    const steps = acmeSteps(await run("rolled and revoked", undefined, 0, { rollover: { alg: "ML-DSA-65", seed: seeded("rolled/next")(32) },
      revoke: { with: "account", reason: 4 } }), "ML-DSA-65");
    expect(steps.map((s) => s.label).slice(steps.findIndex((s) => s.label === "cert"))).toEqual(["cert", "✓ 3 checks", "key-change",
      "account key changed", "acct", "acct", "old key refused", "✓ 2 checks", "revoke-cert", "certificate revoked"]);
    expect(steps.some((s) => s.failure || s.check?.ok === false)).toBe(false);
    expect(lit(steps)).toEqual(["key:client", "account:server", "authz:server", "certificate:server", "certificate:client", "revocation:server"]);
    expect(steps.find((s) => s.label === "old key refused")!.text).toMatch(/^The server refuses the old key: malformed, /);
  });

  it("says when the certificate's own key signed the revocation", async () => {
    const steps = acmeSteps(await run("revoked by key", undefined, 0, { revoke: { with: "certificate" } }), "ML-DSA-65");
    expect(steps.at(-1)!.text).toContain("the request signed with the certificate's own key");
  });
});

describe("a renewal (RFC 9773)", () => {
  const ORDER = ["new-order", "certificate replaced", "authz", "chall", "http-01 checked", "authz", "order", "finalize", "certificate issued", "order", "cert", "✓ 3 checks"];
  const after = (steps: ReturnType<typeof acmeSteps>) => steps.map((s) => s.label).slice(steps.findIndex((s) => s.label === "✓ 3 checks") + 1);

  it("replays the window, and the time picked, still to come on this run's clock", async () => {
    const r = await run("window", undefined, 0, { renew: {} });
    expect(after(acmeSteps(r, "ML-DSA-65"))).toEqual(["GET renewal-info", "a window to renew in", "a time to come"]);
    expect(acmeOutcome(r)).toMatch(/ The server suggested renewing it from [-0-9]+ [:0-9]+ UTC to [-0-9]+ [:0-9]+ UTC; the client picked [-0-9]+ [:0-9]+ UTC\.$/);
  });

  it("after a revocation replays the window in the past and the order at once, the new certificate lit as the renewal", async () => {
    const r = await run("revoked and renewed", undefined, 0, { revoke: { with: "account", reason: 4 }, renew: {} });
    const steps = acmeSteps(r, "ML-DSA-65");
    expect(after(steps)).toEqual(["GET renewal-info", "a window to renew in", "revoke-cert", "certificate revoked", "GET renewal-info", "a window in the past",
      "renews at once", ...ORDER]);
    expect(lit(steps)).toEqual(["key:client", "account:server", "authz:server", "certificate:server", "certificate:client", "revocation:server",
      "authz:server", "renewal:server", "renewal:client"]);
    expect(steps.some((s) => s.failure || s.check?.ok === false)).toBe(false);
    expect(acmeOutcome(r)).toMatch(/ The server then put the renewal window in the past, .*, and the client renewed at once: it has a certificate that replaces the revoked one\.$/);
  });
});

describe("a server that refuses good nonces, as Pebble does at random", () => {
  it("replays each refused nonce as sent again, the new order still broken, and the breakage as where it ends", async () => {
    const steps = acmeSteps(await run("refused url", "url", 2), "ML-DSA-65");
    const refused = steps.filter((s) => s.check?.ok === false);
    expect(refused.map((s) => s.label)).toEqual(["✕ badNonce", "✕ badNonce", "✕ unauthorized"]);
    expect(refused.map((s) => !!s.failure)).toEqual([false, false, true]);
    expect(refused[0].text).toContain("The client sends it again with the nonce the answer carried.");
  });
});

describe("what a run came to, in words", () => {
  it("a finished run, rolled over and revoked: the checks counted, the old key's refusal named as the one asked for", async () => {
    const r = await run("outcome rolled", undefined, 0, { rollover: { alg: "ML-DSA-65", seed: seeded("outcome/next")(32) }, revoke: { with: "account", reason: 4 } });
    expect(acmeOutcome(r)).toBe(`The client got the certificate for lab.example: ${r.steps.length} HTTP exchanges, ${r.checks.length} checks at the server, `
      + "all passing but the one the client asked to see fail, its request signed with the old key, and 5 at the client, all passing. "
      + "The account then changed to a new key: the server takes it, and the old one no longer. "
      + "Then the certificate was revoked, the request signed with the account key, reason superseded.");
  });

  it("a run that only got its certificate", async () => {
    const r = await run("outcome plain");
    expect(acmeOutcome(r)).toMatch(/^The client got the certificate for lab\.example: 11 HTTP exchanges, \d+ checks at the server, all passing, and 3 at the client, all passing\.$/);
  });

  it.each(ACME_TAMPERS.filter((t) => t.id !== "nonce").map((t) => [t.id, t] as const))("broken: %s", async (id, t) => {
    const o = acmeOutcome(await run(`outcome ${id}`, id));
    if (id.startsWith("renew-")) {
      expect(o).toMatch(new RegExp(`^The client got the certificate for lab\\.example, then the server refused the ${id === "renew-identifier" ? "" : "renewal's "}${t.at} request: ${t.problem}, `));
      expect(o.endsWith(id === "renew-twice" ? " The first renewal stands." : " Nothing replaces the certificate.")).toBe(true);
    } else if (t.at === "revoke-cert" || t.at === "key-change") {
      expect(o).toMatch(new RegExp(`^The client got the certificate for lab\\.example, then the server refused the ${t.at} request: ${t.problem}, `));
      expect(o.endsWith(t.at === "key-change" ? " The account keeps its key." : id === "revoke-twice" ? " The first revocation stands." : " The certificate is not revoked.")).toBe(true);
    } else {
      expect(o).toMatch(new RegExp(`^The server refused the ${t.at} request: ${t.problem}, .*No certificate reached the client\\.$`));
    }
  });
});
