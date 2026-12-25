/**
 * CAA (RFC 8659) with accounturi and validationmethods (RFC 8657) on /ca (checklist row 4.4h.116): the examples of the two
 * RFCs, each way a record refuses, and the model of the ACME server, which issues to the account a record names, by the
 * method it names, and answers any other request with RFC 8555's problem type caa.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_CHECK, AcmeServerModel, runAcme } from "./acme";
import { mlDsaParty } from "./build";
import { CAA_ISSUER, checkCaa, labCaa, presentCaa, readIssueValue, relevantCaa, type CaaChoice, type CaaRecord } from "./caa";
import { makeMlDsaHierarchy } from "./hierarchy";

const issue = (value: string, flags = 0): CaaRecord => ({ flags, tag: "issue", value });
const REQUEST = { issuer: "example.net", accountUri: "https://example.net/account/1234", method: "http-01" };
const allows = (records: CaaRecord[], change: Partial<typeof REQUEST> = {}) => checkCaa(records, { ...REQUEST, ...change }).ok;

describe("RFC 8657's examples (Appendix A)", () => {
  it("two account URIs: either account, no other, and no other CA", () => {
    const zone = [issue("example.net; accounturi=https://example.net/account/1234"), issue("example.net; accounturi=https://example.net/account/2345")];
    expect([allows(zone), allows(zone, { accountUri: "https://example.net/account/2345" }), allows(zone, { accountUri: "https://example.net/account/3456" }),
      allows(zone, { issuer: "example.org" })]).toEqual([true, true, false, false]);
  });

  it("the methods dns-01 and xyz-01, in one record or two", () => {
    for (const zone of [[issue("example.net; validationmethods=dns-01,xyz-01")],
      [issue("example.net; validationmethods=dns-01"), issue("example.net; validationmethods=xyz-01")]]) {
      expect(["dns-01", "xyz-01", "http-01"].map((method) => allows(zone, { method }))).toEqual([true, true, false]);
    }
  });

  it("one account by dns-01 and another by http-01", () => {
    const zone = [issue("example.net; accounturi=https://example.net/account/1234; validationmethods=dns-01"),
      issue("example.net; accounturi=https://example.net/account/2345; validationmethods=http-01")];
    const accountUri = "https://example.net/account/2345";
    expect([allows(zone, { method: "dns-01" }), allows(zone), allows(zone, { accountUri }), allows(zone, { accountUri, method: "dns-01" })])
      .toEqual([true, false, true, false]);
  });
});

describe("RFC 8659's rules", () => {
  it("climbs from the name to the root and takes the first record set (section 3)", () => {
    const zone: Record<string, CaaRecord[]> = { "b.c": [issue("example.com")], c: [issue(";")] };
    const asked: string[] = [];
    const at = (n: string) => { asked.push(n); return zone[n] ?? []; };
    expect(relevantCaa("a.b.c", at)).toBe(zone["b.c"]);
    expect(asked).toEqual(["a.b.c", "b.c"]);
    expect(relevantCaa("x.y.z", at)).toEqual([]);
    expect(asked.slice(2)).toEqual(["x.y.z", "y.z", "z"]);
  });

  it("restricts nothing without an issue property, and with none at all (sections 3 and 4.4)", () => {
    expect([allows([]), allows([{ flags: 0, tag: "iodef", value: "mailto:security@example.com" }]), allows([{ flags: 0, tag: "tbs", value: "x" }]),
      allows([{ flags: 0, tag: "issuewild", value: "example.org" }])]).toEqual([true, true, true, true]);
  });

  it("forbids issuing with \";\", with a value that does not follow the grammar, and with an unknown critical property (sections 4.2 and 4.5)", () => {
    expect([allows([issue(";")]), allows([issue("%%%%%")]), allows([issue("")])]).toEqual([false, false, false]);
    const critical = [issue("example.net"), { flags: 128, tag: "tbs", value: "Unknown" }];
    expect(checkCaa(critical, REQUEST)).toEqual({ ok: false, detail: "the property tbs is critical and this CA does not know it" });
    // Only bit 0 is the critical flag; the reserved bits are ignored, and a critical property the CA knows is processed (section 4.1).
    expect([allows([issue("example.net"), { flags: 1, tag: "tbs", value: "Unknown" }]), allows([issue("example.net", 128)])]).toEqual([true, true]);
  });

  it("adds authorizations up, and matches tags and names without case (sections 4.1 and 4.2)", () => {
    expect([allows([issue(";"), issue("example.net")]), allows([{ flags: 0, tag: "ISSUE", value: "Example.NET" }])]).toEqual([true, true]);
  });

  it("reads an issue value by section 4.2's grammar", () => {
    expect(readIssueValue("ca1.example.net; account=230123")).toEqual({ issuer: "ca1.example.net", parameters: [["account", "230123"]] });
    expect(readIssueValue(" ca1.example.net\t; a = b=c ;d=")).toEqual({ issuer: "ca1.example.net", parameters: [["a", "b=c"], ["d", ""]] });
    expect(readIssueValue("ca1.example.net;")).toEqual({ issuer: "ca1.example.net", parameters: [] });
    for (const bad of ["ca1.example.net; account", "ca1.example.net; a=b;", "ca1.example.net; a=b c", "-ca.example", "ca..example", "ca.example a=b"]) {
      expect(readIssueValue(bad), bad).toBeUndefined();
    }
  });

  it("is presented as section 4.1.1 writes it, a quote or a backslash in the value escaped", () => {
    expect(presentCaa("example.com", issue("example.net; validationmethods=dns-01"))).toBe('example.com. IN CAA 0 issue "example.net; validationmethods=dns-01"');
    expect(presentCaa("example.com", { flags: 128, tag: "tbs", value: 'a"b\\c' })).toBe('example.com. IN CAA 128 tbs "a\\"b\\\\c"');
  });
});

describe("RFC 8657's parameters", () => {
  it("refuses two accounturi, two validationmethods, an empty list and a malformed one (sections 3 and 4)", () => {
    const uri = "accounturi=https://example.net/account/1234";
    for (const p of [`${uri}; ${uri}`, "validationmethods=http-01; validationmethods=http-01", "validationmethods=", "validationmethods=http-01,",
      "validationmethods=http_01,http-01", "accounturi="]) expect(allows([issue(`example.net; ${p}`)]), p).toBe(false);
    expect(allows([issue(`example.net; ${uri}; other=1`)])).toBe(true);
  });

  it("refuses a parameter of the two written in capitals, rather than read past the limit it was meant to set", () => {
    for (const p of ["AccountURI=https://example.net/account/1234", "accountURI=x", "ValidationMethods=http-01"]) {
      expect(allows([issue(`example.net; ${p}`)]), p).toBe(false);
    }
    expect(allows([issue("example.net; Other=1")])).toBe(true);
  });
});

describe("the model of the ACME server", () => {
  let n = 0;
  const random = (len: number) => shake256(new TextEncoder().encode(`caa/${n++}`), { dkLen: len });
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(Date.UTC(2026, 11, 3, 12)), random);
  const at = new Date(h.madeAt.getTime() + 60_000);

  async function run(choice?: CaaChoice) {
    let accountUrl = "";
    const wellKnown = new Map<string, string>();
    const server = new AcmeServerModel({ base: "https://acme.lab.example", ca: { party: h.tiers[2].party, der: h.tiers[2].der! }, random, at,
      fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`),
      ...(choice ? { caa: { issuer: CAA_ISSUER, records: (name) => (name === "lab.example" ? labCaa(choice, accountUrl) : []) } } : {}) });
    const r = await runAcme({ directoryUrl: server.directoryUrl, account: { alg: "ML-DSA-65", seed: random(32) }, random, at,
      transport: async (req) => {
        const res = await server.handle(req);
        if (req.url.endsWith("/new-account")) accountUrl = res.headers.Location;
        return res;
      }, serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), serverChecks: () => server.checks },
    "lab.example", mlDsaParty("ML-DSA-44", "lab.example", random));
    return { r, server };
  }
  const GOOD: CaaChoice = { issuer: "this", account: "this", methods: "http-01", critical: false };

  it.each([["this account by http-01", {}], ["any account", { account: "any" }], ["any method", { methods: "any" }]] as [string, Partial<CaaChoice>][])(
    "issues under a record for %s", async (_, change) => {
      const { r, server } = await run({ ...GOOD, ...change });
      expect([r.stop, r.chain?.length, r.checks.filter((c) => c.name === ACME_CHECK.caa).map((c) => c.ok)]).toEqual([undefined, 2, [true]]);
      expect(server.directory().meta).toEqual({ externalAccountRequired: false, caaIdentities: [CAA_ISSUER] });
    });

  it.each([["another account", { account: "other" }, /accounturi is .*, not this account/], ["dns-01 alone", { methods: "dns-01" }, /validationmethods is dns-01, without http-01/],
    ["another CA", { issuer: "other" }, /it names other-ca\.example, not ca\.lab\.example/], ["an unknown critical property", { critical: true }, /is critical and this CA does not know it/]] as
    [string, Partial<CaaChoice>, RegExp][])("refuses under a record for %s, and issues nothing", async (_, change, why) => {
    const { r } = await run({ ...GOOD, ...change });
    expect([r.stop?.resource, r.stop?.problem, r.chain]).toEqual(["finalize", "caa", undefined]);
    expect(r.stop?.detail).toMatch(why);
    expect(r.steps.at(-1)?.status).toBe(403);
    expect(r.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([ACME_CHECK.caa]);
  });

  it("reads no CAA records when it is given none to read", async () => {
    const { r, server } = await run();
    expect([r.stop, r.checks.some((c) => c.name === ACME_CHECK.caa), server.directory().meta]).toEqual([undefined, false, { externalAccountRequired: false }]);
  });
});
