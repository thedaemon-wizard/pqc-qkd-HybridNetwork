/**
 * ACME Renewal Information (RFC 9773) on /ca (checklist row 4.4h.115): the identifier of the certificate in the RFC's
 * Appendix A, the window's arithmetic and the client's reading of it, the renewal of ML-DSA and composite CAs'
 * certificates in and before their window, and what the server refuses beside the page's breakages.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  ACME_CHECK, ACME_CLIENT_CHECK, ACME_RENEWAL_CHECK, AcmeServerModel, PROBLEM, RENEWAL_RETRY_AFTER_S, runAcme,
  type AcmeClientOptions, type AcmeRun,
} from "./acme";
import { certificateId, pastWindow, pickTime, readWindow, suggestedWindow } from "./ari";
import { mlDsaParty, setByName } from "./build";
import { hex, pemBlocks } from "./der";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy, type Hierarchy } from "./hierarchy";
import { fromB64u, publicJwk, signJws } from "./jose";
import { newWorld } from "./mtcScenario";
import { OID } from "./oids";
import { readCertificate } from "./x509";

/** RFC 9773 Appendix A. */
const APPENDIX_A = `-----BEGIN CERTIFICATE-----
MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
-----END CERTIFICATE-----`;

const DAY_MS = 86_400_000;
const BASE = "https://acme.lab.example";
function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`ari/${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 3, 12));
const ML_DSA = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy"));

/** The page's client and server on one clock, which the client's wait moves. */
function setup(label: string, h: Hierarchy = ML_DSA) {
  const clock = { now: new Date(h.madeAt.getTime() + 60_000) };
  const wellKnown = new Map<string, string>();
  const server = new AcmeServerModel({ base: BASE, ca: { party: h.tiers[2].party, der: h.tiers[2].der! }, random: seeded(`${label}/server`),
    get at() { return clock.now; }, fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`) });
  const options: AcmeClientOptions = { transport: (r) => server.handle(r), directoryUrl: server.directoryUrl,
    account: { alg: "ML-DSA-65", seed: seeded(`${label}/account`)(32) }, random: seeded(`${label}/client`), at: () => clock.now,
    serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), serverChecks: () => server.checks };
  const key = (n: number) => mlDsaParty("ML-DSA-44", "lab.example", seeded(`${label}/key ${n}`));
  return { clock, server, options, key, wait: (until: Date) => { clock.now = until; } };
}
const failing = (run: AcmeRun) => [...run.checks, ...run.clientChecks].filter((c) => !c.ok).map((c) => c.name);

describe("the certificate's identifier (section 4.1)", () => {
  const cert = readCertificate(pemBlocks(APPENDIX_A, "CERTIFICATE")[0]);

  it("is the RFC's for its Appendix A certificate, the serial's leading zero octet kept", () => {
    expect(certificateId(cert)).toBe("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");
    expect(hex(fromB64u("AIdlQyE"))).toBe("0087654321");
  });

  it("is undefined without an authorityKeyIdentifier: a self-signed root's, and each of this lab's Merkle Tree certificates", () => {
    expect(certificateId(ML_DSA.tiers[0].cert!)).toBeUndefined();
    const mtc = readCertificate(newWorld("ca", seeded("mtc")).site[0].standalone);
    expect(mtc.extensions.map((e) => e.oid)).toEqual([OID.keyUsage]);
    expect(certificateId(mtc)).toBeUndefined();
  });
});

describe("the window (section 4.2)", () => {
  const period = (days: number) => ({ notBefore: AT, notAfter: new Date(AT.getTime() + days * DAY_MS - 1000) });

  it("lies a third of the period before its end, half for one under ten days, a hundredth to each side", () => {
    const at = (d: Date) => (d.getTime() - AT.getTime()) / DAY_MS;
    // The end of the period is a second after notAfter, and the window is counted back from notAfter: within a second.
    const near = (w: { start: Date; end: Date }, start: number, end: number) => {
      expect(Math.abs(at(w.start) - start) * 86_400).toBeLessThanOrEqual(2);
      expect(Math.abs(at(w.end) - end) * 86_400).toBeLessThanOrEqual(2);
    };
    near(suggestedWindow(period(90)), 59.1, 60.9);
    near(suggestedWindow(period(10)), 10 * (2 / 3) - 0.1, 10 * (2 / 3) + 0.1);
    near(suggestedWindow(period(6)), 2.94, 3.06);
  });

  it("of a revoked certificate is past", () => {
    const w = pastWindow(AT);
    expect([AT.getTime() - w.start.getTime(), AT.getTime() - w.end.getTime()]).toEqual([3_600_000, 1_800_000]);
  });

  it("is read from RFC 3339 times, and is none when it ends at or before its start or holds another form", () => {
    const read = (start: unknown, end: unknown) => readWindow({ suggestedWindow: { start, end } });
    expect(read("2025-01-02T04:00:00Z", "2025-01-03T04:00:00Z")).toEqual({ start: new Date("2025-01-02T04:00:00Z"), end: new Date("2025-01-03T04:00:00Z") });
    expect(read("2025-01-02T04:00:00.5+09:00", "2025-01-03T04:00:00Z")).toBeDefined();
    for (const [start, end] of [["2025-01-02T04:00:00Z", "2025-01-02T04:00:00Z"], ["2025-01-03T04:00:00Z", "2025-01-02T04:00:00Z"],
      ["2025-01-02", "2025-01-03"], [1, 2], [undefined, "2025-01-03T04:00:00Z"]]) expect(read(start, end)).toBeUndefined();
    expect(readWindow({})).toBeUndefined();
    expect(readWindow({ suggestedWindow: null })).toBeUndefined();
  });

  it("has every picked time inside it, the first and the last included", () => {
    const w = { start: AT, end: new Date(AT.getTime() + DAY_MS) };
    expect(pickTime(w, (n) => new Uint8Array(n))).toEqual(w.start);
    expect(pickTime(w, (n) => new Uint8Array(n).fill(0xff)).getTime()).toBeLessThanOrEqual(w.end.getTime());
    expect(pickTime(w, () => Uint8Array.of(0x80, 0, 0, 0)).getTime()).toBe(AT.getTime() + DAY_MS / 2);
  });
});

describe("a renewal", () => {
  it.each([["ML-DSA alone", async () => ML_DSA], ["composites", async () => makeHierarchy([...COMPOSITE_DEFAULT], AT, seeded("composite"))]] as const)(
    "under an issuing CA of %s: the client waits for the time it picks and orders with replaces", async (name, hierarchy) => {
      const { clock, options, key, wait } = setup(`in the window ${name}`, await hierarchy());
      const asked = clock.now;
      const run = await runAcme({ ...options, then: { renew: { key: key(2), wait } } }, "lab.example", key(1));
      expect([run.stop, failing(run)]).toEqual([undefined, []]);
      const [w] = run.windows;
      const [first, second] = [run.chain!, run.renewal!.chain!].map((c) => readCertificate(c[0]));
      expect(run.windows).toHaveLength(1);
      expect([w.id, w.askedAt, w.retryAfter, w.explanationURL, w.revoked]).toEqual([certificateId(first), asked, RENEWAL_RETRY_AFTER_S, undefined, false]);
      expect([w.start, w.end]).toEqual(Object.values(suggestedWindow(first)));
      expect(run.renewal!.picked >= w.start && run.renewal!.picked <= w.end).toBe(true);
      expect(run.renewal!.orderedAt).toEqual(run.renewal!.picked);
      expect(run.renewal!.picked > asked).toBe(true);
      expect(second.notBefore > first.notBefore && second.notAfter > first.notAfter).toBe(true);
      expect(certificateId(second)).not.toBe(certificateId(first));
      expect(run.clientChecks.map((c) => c.name)).toEqual([ACME_CLIENT_CHECK.chain, ACME_CLIENT_CHECK.key, ACME_CLIENT_CHECK.names,
        ACME_RENEWAL_CHECK.window, ACME_RENEWAL_CHECK.replaces, ACME_CLIENT_CHECK.chain, ACME_CLIENT_CHECK.key, ACME_CLIENT_CHECK.names]);
    });

  it("without a wait only records the time picked, which is still to come", async () => {
    const { options, key } = setup("no wait");
    const run = await runAcme({ ...options, then: { renew: {} } }, "lab.example", key(1));
    expect([run.stop, run.renewal!.orderedAt, run.renewal!.chain]).toEqual([undefined, undefined, undefined]);
    expect(run.steps.filter((s) => s.resource === "new-order")).toHaveLength(1);
  });

  it("follows a revocation at once: the window is past and explained, and the client waits for nothing", async () => {
    const { clock, options, key } = setup("revoked");
    const now = clock.now;
    const run = await runAcme({ ...options, then: { revoke: { with: "account" }, renew: { key: key(2),
      wait: () => { throw new Error("it waited"); } } } }, "lab.example", key(1));
    expect([run.stop, failing(run)]).toEqual([undefined, []]);
    expect(run.windows.map((w) => [w.revoked, w.end > now, w.explanationURL])).toEqual([[false, true, undefined], [true, false, `${BASE}/docs/revoked`]]);
    expect(run.renewal!.orderedAt).toEqual(now);
    expect(run.renewal!.chain).toHaveLength(2);
  });
});

describe("what the client does with an answer it cannot use", () => {
  const altered = (label: string, change: (o: Record<string, unknown>) => void, resource: string) => {
    const { server, options, key } = setup(label);
    const transport: AcmeClientOptions["transport"] = async (r) => {
      const res = await server.handle(r);
      if (!r.url.startsWith(`${BASE}/${resource}`)) return res;
      const o = JSON.parse(res.body) as Record<string, unknown>;
      change(o);
      return { ...res, body: JSON.stringify(o) };
    };
    return runAcme({ ...options, transport, then: { revoke: { with: "account" }, renew: {} } }, "lab.example", key(1));
  };

  it("takes a window that ends before it starts as no answer, and stops", async () => {
    const run = await altered("inverted", (o) => { o.suggestedWindow = { start: "2026-12-05T00:00:00Z", end: "2026-12-04T00:00:00Z" }; }, "renewal-info");
    expect([run.stop?.resource, run.stop?.problem, run.renewal, failing(run)]).toEqual(["renewal-info", "invalid window", undefined, [ACME_RENEWAL_CHECK.window]]);
  });

  it("does not ask a server whose directory names no renewalInfo", async () => {
    const run = await altered("not advertised", (o) => { delete o.renewalInfo; }, "directory");
    expect([run.stop?.problem, run.steps.some((s) => s.resource === "renewal-info")]).toEqual(["no renewalInfo", false]);
  });

  it("fails its check when the order does not name the certificate it replaces", async () => {
    const run = await altered("not reflected", (o) => { delete o.replaces; }, "new-order");
    expect(failing(run)).toEqual([ACME_RENEWAL_CHECK.replaces]);
  });
});

describe("what the server refuses", () => {
  const seed = seeded("a stranger/account")(32);
  /** A new order for lab.example that says it replaces `replaces`, from the account at `kid`; without a `kid`, a new account. */
  const orderAt = (server: AcmeServerModel) => async (kid: string | undefined, secret: Uint8Array, replaces: unknown) => {
    const nonce = (await server.handle({ method: "HEAD", url: `${BASE}/new-nonce` })).headers["Replay-Nonce"];
    const url = kid ? `${BASE}/new-order` : `${BASE}/new-account`;
    const payload = new TextEncoder().encode(JSON.stringify(kid ? { identifiers: [{ type: "dns", value: "lab.example" }], replaces } : {}));
    const ref = kid ? { kid } : { jwk: publicJwk("ML-DSA-65", setByName("ML-DSA-65").impl.keygen(secret).publicKey) };
    const res = await server.handle({ method: "POST", url, body: JSON.stringify(signJws({ nonce, url, ...ref }, payload, "ML-DSA-65", secret)) });
    return { res, got: [res.status, String((JSON.parse(res.body) as Record<string, unknown>).type ?? "").replace(PROBLEM, "")] };
  };

  it("an unknown identifier, another account's certificate, and a second order while the first may still end in a certificate", async () => {
    const { server, options, key } = setup("refusals");
    const order = orderAt(server);
    const run = await runAcme(options, "lab.example", key(1));
    const id = certificateId(readCertificate(run.chain![0]))!;
    const mine = (options.account as { seed: Uint8Array }).seed;
    const other = (await order(undefined, seed, undefined)).res.headers.Location;
    expect((await order(run.accountUrl, mine, `${id}A`)).got).toEqual([404, "malformed"]);
    expect((await order(run.accountUrl, mine, 7)).got).toEqual([404, "malformed"]);
    expect((await order(other, seed, id)).got).toEqual([403, "unauthorized"]);
    const first = await order(run.accountUrl, mine, id);
    expect([first.got, (JSON.parse(first.res.body) as Record<string, unknown>).replaces]).toEqual([[201, ""], id]);
    expect((await order(run.accountUrl, mine, id)).got).toEqual([409, "alreadyReplaced"]);
    expect(server.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([ACME_CHECK.knownId, ACME_CHECK.knownId, ACME_CHECK.replacesOwn, ACME_CHECK.replacesOnce]);
  });

  it("not another order once the one that replaces the certificate is invalid", async () => {
    const { server, options, key } = setup("invalid order");
    let served = 0;
    const failed = await runAcme({ ...options, serveHttp01: (...a) => (served++ ? undefined : options.serveHttp01(...a)),
      then: { revoke: { with: "account" }, renew: {} } }, "lab.example", key(1));
    expect([failed.stop?.problem, failed.renewal?.chain]).toEqual(["incorrectResponse", undefined]);
    const again = await orderAt(server)(failed.accountUrl, (options.account as { seed: Uint8Array }).seed, failed.windows[0].id);
    expect(again.got).toEqual([201, ""]);
  });
});
