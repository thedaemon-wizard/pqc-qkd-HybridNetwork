import { describe, expect, it } from "vitest";
import { PROGRAMS, SHIPPED, SYSTEMS } from "./shippedPairs";
import { BROWSERS, count, KINDS, STOP, STORES, TRUST, WEAK, type Kind } from "./trustStores";

/** The record of tools/shipped-pairs/trust.py and what /tls says of it (checklist row 4.4m.10). */
describe("the lists of trusted authorities", () => {
  it("are those of every system and of every runtime that has its own, and of the browsers' makers", () => {
    const own = PROGRAMS.filter((n) => !/^(Go|Erlang)/.test(n));
    expect(STORES).toEqual([...SYSTEMS.filter((n) => !n.includes("DEFAULT:PQ")), ...own, "Python certifi", ...BROWSERS]);
    for (const n of own) expect(TRUST.stores[n].version, n).toBe(SHIPPED.programs[n].version);
  });

  it("are counted whole: each certificate under one kind of key, and each authority with P-256 by name", () => {
    for (const n of STORES) {
      const all = Object.values(TRUST.stores[n].keys).reduce((a, b) => a + b, 0);
      expect((Object.keys(KINDS) as Kind[]).reduce((a, k) => a + count(n, k), 0), n).toBe(all);
      expect(all, n).toBeGreaterThan(50);
      expect(Object.values(TRUST.p256).filter((w) => w.in.includes(n)).length, n).toBe(count(n, "P-256"));
    }
    expect(Object.keys(TRUST.p256).every((x) => /^[0-9a-f]{64}$/.test(x))).toBe(true);
  });

  it("had three or four authorities with P-256 and none that is post-quantum, on 2 January 2027", () => {
    const has = (n: string) => WEAK.filter((w) => w.in.includes(n)).length;
    expect([...new Set(STORES.map(has))].sort()).toEqual([3, 4]);
    expect(STORES.filter((n) => has(n) === 4)).toEqual(["Debian 12", "Debian 13", "Amazon Linux 2023", "Bun 1", "Microsoft's list"]);
    expect(STORES.filter((n) => count(n, "post-quantum") > 0)).toEqual([]);
    expect(WEAK.map((w) => `${w.name}, ${w.owner}, ${w.until}, ${w.in.length}`)).toEqual(["Amazon Root CA 3, Amazon Trust Services, 2040-05-26, 23", "GlobalSign ECC Root CA - R4, Google Trust Services LLC, 2038-01-19, 23",
      "e-Szigno Root CA 2017, Microsec Ltd., 2042-08-22, 23", "Trustwave Global ECC P256 Certification Authority, SSL.com, 2042-08-23, 5"]);
    for (const w of WEAK) { expect(w.until > STOP).toBe(true); expect(w.in.some((n) => BROWSERS.includes(n)), w.name).toBe(true); }
  });

  it("are not changed by the merging of two certificates of one authority", () => {
    expect(Object.keys(TRUST.p256).length).toBe(5);
    expect(Object.values(TRUST.p256).filter((x) => x.name.startsWith("GlobalSign")).map((x) => x.in.length)).toEqual([23, 1]);
  });
});
