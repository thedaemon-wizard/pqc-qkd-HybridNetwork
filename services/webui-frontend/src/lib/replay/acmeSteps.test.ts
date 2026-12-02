/**
 * The steps `/ca` replays for an ACME exchange, from the run's record: a finished exchange goes
 * the account key, each HTTP exchange as one arrow, the server's own steps where its state
 * changes, and the client's checks of the chain; the account key is lit at the client alone and
 * the certificate at the client only once its checks pass; each way of breaking the exchange
 * ends where the server refuses it, but a used nonce, which the client sends again.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_TAMPERS, AcmeServerModel, PROBLEM, runAcme, type AcmeClientOptions } from "../pki/acme";
import { mlDsaParty } from "../pki/build";
import { makeMlDsaHierarchy } from "../pki/hierarchy";
import { ACME_LANES, ACME_ROWS, acmeSteps } from "./acmeSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`acme steps/${label}/${n++}`), { dkLen: len });
}
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(Date.UTC(2026, 11, 3, 12)), seeded("hierarchy"));
const at = new Date(h.madeAt.getTime() + 60_000);
const lit = (steps: ReturnType<typeof acmeSteps>) => steps.flatMap((s) => s.lights);

/** A run against the model; `refuse` new orders are first answered badNonce with a fresh nonce, as Pebble does at random. */
async function run(label: string, tamper?: AcmeClientOptions["tamper"], refuse = 0) {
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
    ...(tamper ? { tamper } : {}) }, "lab.example", mlDsaParty("ML-DSA-44", "lab.example", seeded(`${label}/certificate key`)));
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
  it("ends where the server refuses it, with the problem it names, the certificate not at the client", async () => {
    const steps = acmeSteps(await run(`broken ${id}`, id), "ML-DSA-65");
    const refused = steps.filter((s) => s.check?.ok === false);
    expect(refused.map((s) => s.label)).toEqual([`✕ ${t.problem}`]);
    if (id === "nonce") {
      // The client sends the new order again with the fresh nonce, and the exchange finishes.
      expect([steps.some((s) => s.failure), steps.at(-1)!.label, lit(steps)]).toEqual([false, "✓ 3 checks",
        ["key:client", "account:server", "authz:server", "certificate:server", "certificate:client"]]);
    } else {
      expect(steps.at(-1)!.failure).toMatchObject({ by: "server", alert: t.problem });
      expect(lit(steps)).not.toContain("certificate:client");
    }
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
