import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import ShippedPairsPanel, { ShippedPairsFigure } from "../../components/ShippedPairsPanel";
import { choose, NAMED_GROUPS, type NamedGroupName } from "./groupChoice";
import { drawn, isPostQuantum, lists, meaning, PROTOCOLS, recorded, SHIPPED, shippedFigure, shippedSteps, SYSTEMS, taken, type System } from "./shippedPairs";

const pairs = SYSTEMS.flatMap((c) => SYSTEMS.map((s) => [c, s] as const)), got = (p: (typeof PROTOCOLS)[number], c: System, s: System) => recorded(c, s)[p === "SSH" ? "ssh" : "tls"];
const known = (g: readonly string[]) => g.filter((x): x is NamedGroupName => x in NAMED_GROUPS);

describe("the record of the systems as shipped", () => {
  it("has every pair once, and is given for both protocols by the two systems' own lists", () => {
    expect([SHIPPED.pairs.length, new Set(SHIPPED.pairs.map((p) => `${p.client}|${p.server}`)).size]).toEqual([SYSTEMS.length ** 2, SYSTEMS.length ** 2]);
    for (const [c, s] of pairs) for (const p of PROTOCOLS) expect(taken(p, c, s), `${p}, ${c} to ${s}`).toBe(got(p, c, s));
  });
  it("needs the client's order for SSH and the server's groups for TLS: without them the rule misses the record", () => {
    const misses = (p: (typeof PROTOCOLS)[number], f: (c: readonly string[], s: readonly string[]) => string | undefined) => pairs.filter(([c, s]) => { const l = lists(p, c, s); return f(l.client, l.server) !== got(p, c, s); }).length;
    expect(misses("SSH", (c, s) => s.find((m) => c.includes(m)))).toBeGreaterThan(0);
    expect(misses("SSH", (c, s) => [...c].sort((a, b) => Number(isPostQuantum(b)) - Number(isPostQuantum(a))).find((m) => s.includes(m)))).toBeGreaterThan(0);
    expect(misses("TLS 1.3", (c) => c[0])).toBeGreaterThan(0);
  });
  it("is what the page's group choice gives for these ClientHellos, under OpenSSL's tuples and by the shares alone", () => {
    for (const [c, s] of pairs) {
      const client = SHIPPED.systems[c], groups = known(SHIPPED.systems[s].tls_groups), kem = groups.filter(isPostQuantum), offer = { supportedGroups: known(client.tls_groups), keyShares: known(client.tls_shares) };
      const servers = [{ groups, policy: "share-first" as const }, { groups, policy: "openssl-tuples" as const, tuples: kem.length ? [kem, groups.filter((g) => !kem.includes(g))] : [groups] }];
      for (const server of servers) expect(choose(offer, server), `${c} to ${s}, ${server.policy}`).toMatchObject({ kind: "server-hello", group: recorded(c, s).tls });
    }
  });
  it("bears out what the page says of it", () => {
    const kem = SYSTEMS.filter((n) => SHIPPED.systems[n].tls_groups.some(isPostQuantum));
    expect(kem).toEqual(["Ubuntu 26.04", "Debian 13", "RHEL 9, DEFAULT:PQ", "RHEL 10", "openSUSE Leap 16.0", "Fedora 45"]);
    for (const [c, s] of pairs) expect(isPostQuantum(recorded(c, s).tls), `${c} to ${s}`).toBe(kem.includes(c) && kem.includes(s));
    // The policy module that some have and do not use.
    expect(SYSTEMS.filter((n) => SHIPPED.systems[n].has_pq_policy && !kem.includes(n))).toEqual(["RHEL 9", "Amazon Linux 2023"]);
    // Ubuntu 22.04's client never uses the method it has, also with the six servers that have it.
    const old = pairs.filter(([c]) => c === "Ubuntu 22.04");
    expect(old.some(([c, s]) => isPostQuantum(recorded(c, s).ssh))).toBe(false);
    expect(old.filter(([c, s]) => lists("SSH", c, s).server.includes("sntrup761x25519-sha512@openssh.com")).map(([, s]) => s)).toEqual(["Ubuntu 22.04", "Ubuntu 24.04", "Ubuntu 26.04", "Debian 12", "Debian 13", "openSUSE Leap 16.0"]);
    // Only one of the clients says when the exchange is not post-quantum.
    expect([...new Set(SHIPPED.pairs.filter((p) => p.ssh_warned).map((p) => p.client))]).toEqual(["Ubuntu 26.04"]);
    for (const p of SHIPPED.pairs.filter((x) => x.client === "Ubuntu 26.04")) expect(p.ssh_warned, p.server).toBe(!isPostQuantum(p.ssh));
  });
});

describe("what the page says of a pair", () => {
  it("names the method's family and why there is none", () => {
    for (const [c, s] of pairs) for (const p of PROTOCOLS) {
      const m = got(p, c, s), { word, tone, text } = meaning(p, c, s), l = lists(p, c, s), mine = l.client.some(isPostQuantum), theirs = l.server.some(isPostQuantum), at = `${p}, ${c} to ${s}`;
      expect([word, tone], at).toEqual(/mlkem/i.test(m) ? ["ML-KEM", "good"] : /sntrup/.test(m) ? ["NTRU Prime", "good"] : ["classical", "bad"]);
      if (tone === "good" && word === "ML-KEM") expect(text.includes("the client lists it first"), at).toBe(l.client[0] === m);
      if (word === "classical") expect(text, at).toMatch(!mine || !theirs ? /has no ML-KEM|leaves it out|offers? no post-quantum method/ : /^Both ends have .*(before it, and in SSH the client's order decides|not the same one)/);
    }
    expect(meaning("TLS 1.3", "RHEL 9", "Fedora 45").text).toBe("RHEL 9's OpenSSL 3.5.10 has ML-KEM and its system-wide policy leaves it out.");
    expect(meaning("TLS 1.3", "Fedora 45", "Debian 12").text).toMatch(/^Debian 12's OpenSSL 3\.0\.\d+ has no ML-KEM\.$/);
    expect(meaning("SSH", "Ubuntu 22.04", "Debian 13").text).toBe("Both ends have sntrup761x25519-sha512@openssh.com, but the client lists curve25519-sha256 before it, and in SSH the client's order decides.");
    expect(meaning("SSH", "Debian 12", "RHEL 10").text).toBe("Both ends have a post-quantum method, but not the same one: the client sntrup761x25519-sha512, the server mlkem768x25519-sha256.");
    expect(meaning("SSH", "RHEL 9", "Amazon Linux 2023").text).toBe("RHEL 9's ssh and Amazon Linux 2023's sshd offer no post-quantum method.");
    expect(meaning("SSH", "RHEL 9", "Debian 13").text).toBe("RHEL 9's ssh offers no post-quantum method.");
  });
});

describe("the choice, step by step", () => {
  it("goes through the client's list to the first the server has, and draws every method that a step names", () => {
    for (const [c, s] of pairs) {
      const steps = shippedSteps(c, s), last = steps.at(-1)!;
      for (const p of PROTOCOLS) expect(last.tried[p].at(-1), `${p}, ${c} to ${s}`).toBe(got(p, c, s));
      for (const step of steps) {
        const figure = shippedFigure(c, s, step), names = figure.links.map((l) => l.name);
        for (const light of step.lights) expect(names, `${c} to ${s}, ${step.label}`).toContain(light);
        // A closed link ends on the server's box of that name; an open one before the server's frame.
        for (const l of figure.links) { const [x, y] = l.ps.at(-1)!, hit = figure.parts.find((q) => q.node.startsWith("server") && Math.abs(q.x - q.w / 2 - x) < 1 && Math.abs(q.y - y) < 1); expect(!!hit, l.name).toBe(l.state === "closed"); if (hit) expect(l.name.endsWith(hit.name.split(". ")[1])).toBe(true); }
        for (const q of figure.parts) expect(q.y + q.h / 2, q.name).toBeLessThanOrEqual(figure.frames.find((f) => Math.abs(f.x + f.w / 2 - q.x) < 1 && q.y > f.y && q.y < f.y + f.h)!.y + 154);
      }
    }
  });
  it("draws at most four methods of a list, with their places in it", () => {
    for (const [c, s] of pairs) for (const p of PROTOCOLS) for (const list of Object.values(lists(p, c, s))) expect(drawn(list).length).toBeLessThanOrEqual(4);
    expect(drawn(SHIPPED.systems["Ubuntu 22.04"].ssh_client)).toEqual([{ name: "curve25519-sha256", place: 1 }, { name: "sntrup761x25519-sha512@openssh.com", place: 6 }]);
  });
});

describe("the section", () => {
  const plain = (e: Parameters<typeof renderToStaticMarkup>[0]) => renderToStaticMarkup(e).replace(/<!-- -->/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/\s+/g, " ");
  it("says what was measured, when, and what it does not cover", () => {
    const text = plain(createElement(MemoryRouter, null, createElement(ShippedPairsPanel)));
    expect(text).toContain(`measured on ${SHIPPED.measured}`);
    expect(text).toContain("121 pairs");
    expect(text).toContain("A record of measurements, not a simulation");
    expect(text).toContain("update-crypto-policies --set DEFAULT:PQ");
    // Which systems the sentences name, one by one: they come from the record, and a swapped list must not pass.
    for (const says of ["As shipped, Ubuntu 26.04, Debian 13, RHEL 10, openSUSE Leap 16.0 and Fedora 45 do.", "RHEL 9 and Amazon Linux 2023 have an OpenSSL with ML-KEM, and their system-wide policy leaves it out",
      "Ubuntu 22.04, Ubuntu 24.04 and Debian 12 have only the first, RHEL 10 and Fedora 45 only the second.", "only the ssh of Ubuntu 26.04 warned", "Ubuntu 22.04.5 LTS, OpenSSL 3.0.2, OpenSSH 8.9p1"]) expect(text).toContain(says);
    expect(text).toMatch(/A web server, a browser or a language's own TLS library can have a list of its own/);
    expect(text).not.toMatch(/\b(secure|safe|compliant|certified)\b/i);
  });
  it("labels the drawing as a record", () => {
    expect(plain(createElement(ShippedPairsFigure, { client: "Ubuntu 22.04", server: "Debian 13", step: null, playing: false }))).toContain(`measured ${SHIPPED.measured}, not a simulation`);
  });
});
