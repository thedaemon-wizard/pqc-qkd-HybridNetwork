/**
 * Who can compute a relayed key (relayKnowledge.ts), checked against two methods that share none of its code:
 * every assignment of the secrets' bits enumerated (a key is computable exactly when no two assignments give the same
 * view and different keys), and Menger's theorem by removing every set of nodes.
 */
import { describe, expect, it } from "vitest";

import { PRESETS } from "./publishedNetworks";
import { chainOf, CENTRAL, RELAY_SCHEMES, combine, disjointRoutes, fewestReaders, held, readsAlone, relayOf, relayedPairs, type Relay, type RelayScheme } from "./relayKnowledge";
import { simplePaths, type RouteGraph } from "./routing";

const CHAIN = ["A", "B", "C", "D"];
const parity = (x: number) => { let p = 0; while (x) { p ^= x & 1; x >>>= 1; } return p; };

/** By enumeration: is the key a function of what these terms show? */
function determined(r: Relay, masks: number[]): boolean {
  const seen = new Map<string, number>();
  for (let bits = 0; bits < 1 << r.variables.length; bits++) {
    const view = masks.map((m) => parity(m & bits)).join(""), key = parity(r.key & bits);
    if ((seen.get(view) ?? key) !== key) return false;
    seen.set(view, key);
  }
  return true;
}
const subsets = <T,>(xs: T[]) => Array.from({ length: 1 << xs.length }, (_, i) => xs.filter((_, k) => i & (1 << k)));
const graphOf = (p: (typeof PRESETS)[number]): RouteGraph => ({ nodes: p.nodes.map((n) => n.id), links: p.links.filter((l) => l.kind === "qkd") });

describe("who can compute a relayed key", () => {
  it("agrees with every assignment of the secrets, for every scheme, set of nodes and view of the ciphertexts", () => {
    let checked = 0, readable = 0;
    const cases: [RelayScheme, string[][]][] = [];
    for (const { id } of RELAY_SCHEMES) {
      for (const chain of [["A", "B", "C"], CHAIN, [...CHAIN, "E"]]) cases.push([id, [chain]]);
    }
    cases.push(["split", [["A", "B", "D"], ["A", "C", "D"]]], ["split", [["A", "B", "C", "F"], ["A", "D", "E", "F"]]]);
    for (const [scheme, routes] of cases) {
      const r = relayOf(scheme, routes);
      for (const nodes of subsets([...r.knows.keys()])) for (const ciphertexts of [false, true]) for (const broken of r.mlkem.length ? [false, true] : [false]) {
        const terms = held(r, nodes, ciphertexts, broken), way = combine(terms, r.key);
        expect(way !== null, `${scheme} ${nodes} ${ciphertexts} ${broken}`).toBe(determined(r, terms.map((t) => t.mask)));
        if (way) { expect(way.reduce((x, t) => x ^ t.mask, 0)).toBe(r.key); readable++; }
        checked++;
      }
    }
    expect([checked, readable]).toEqual([292, 174]);
  });

  it("gives the reader's answer for each scheme on a chain of four", () => {
    const alone = (s: RelayScheme, c: boolean) => readsAlone(relayOf(s, [CHAIN]), c);
    expect(alone("key-hop", false)).toEqual(["B", "C"]);
    expect(alone("random-hop", false)).toEqual(["B", "C"]);
    // Figures 7 and 8 keep the key out of C, not out of B, whose first link's key it is.
    expect(alone("destination", false)).toEqual(["B"]);
    expect(alone("central", false)).toEqual(["B"]);
    // With the ciphertexts, either relay's own link keys are enough; the central node holds no key at all.
    expect(alone("destination", true)).toEqual(["B", "C"]);
    expect(alone("central", true)).toEqual(["B", "C"]);
    const central = relayOf("central", [CHAIN]);
    expect(combine(held(central, [CENTRAL, "C"], false), central.key)).not.toBeNull();
    // One route is no split: it is the random key hop by hop.
    expect(alone("split", false)).toEqual(["B", "C"]);
  });

  it("needs one node on every route when the key is split, and nothing outside the nodes ever reads it", () => {
    const r = relayOf("split", [["A", "B", "F"], ["A", "C", "D", "F"]]);
    expect(readsAlone(r, true)).toEqual([]);
    expect(combine(held(r, ["C", "D"], true), r.key)).toBeNull();
    expect(combine(held(r, ["B", "D"], false), r.key)).not.toBeNull();
    for (const { id } of RELAY_SCHEMES) {
      const x = relayOf(id, [CHAIN]);
      expect(combine(held(x, [], true), x.key), id).toBeNull();
    }
  });

  it("keeps the key from one relay under keys shared past the neighbour, and from two or three together only with one relay", () => {
    const skip = (...nodes: string[]) => relayOf("skip", [nodes]);
    expect(skip("A", "B", "C").variables).toEqual(["R", "K(A, B)", "K(A, C)", "K(B, C)"]);
    expect(fewestReaders(skip("A", "B", "C"))).toEqual([]);
    expect(fewestReaders(skip(...CHAIN))).toEqual([["B", "C"]]);
    expect(fewestReaders(skip(...CHAIN, "E"))).toEqual([["B", "C"], ["C", "D"]]);
    expect(combine(held(skip(...CHAIN, "E"), ["B", "D"], true), skip(...CHAIN, "E").key)).toBeNull();
  });

  it("under keys shared past the neighbour, is read by exactly the pairs an odd number of places apart, neighbours or not, and by neighbours alone once each message is under its link's key too", () => {
    for (let relays = 2; relays <= 10; relays++) {
      const r = relayOf("skip", chainOf(relays).routes), names = [...r.knows.keys()];
      const odd = names.flatMap((a, i) => names.slice(i + 1).filter((_, j) => j % 2 === 0).map((b) => [a, b])), next = names.slice(1).map((b, i) => [names[i], b]);
      expect([...fewestReaders(r)].sort(), `${relays} relays`).toEqual(odd.sort());
      expect(odd.length).toBe(Math.floor(relays ** 2 / 4));
      // The same messages, each also under a key that only the two ends of its link hold.
      const link = r.sent.map((_, i) => 1 << (r.variables.length + i)), sent = r.sent.map((t, i) => ({ ...t, mask: t.mask ^ link[i] }));
      const has = (k: number) => [...r.knows.get(names[k])!.filter((t) => !t.text.includes("\u2295")), { mask: link[k], text: "" }, { mask: link[k + 1], text: "" }];
      const reads = names.flatMap((a, i) => names.slice(i + 1).map((b, j) => [i, i + 1 + j, a, b] as const)).filter(([i, j]) => combine([...has(i), ...has(j), ...sent], r.key)).map(([, , a, b]) => [a, b]);
      expect(reads.sort(), `${relays} relays, each hop encrypted`).toEqual(next.sort());
    }
    expect(fewestReaders(relayOf("skip", chainOf(4).routes))).toContainEqual(["N1", "N4"]);
  });

  it("keeps the key from every relay under the ends' own post-quantum layer, until ML-KEM is broken", () => {
    const layered = relayOf("pqc-layer", [[...CHAIN, "E"]]);
    expect(fewestReaders(layered)).toEqual([]);
    expect(fewestReaders(layered, true)).toEqual([["B"], ["C"], ["D"]]);
    // A broken ML-KEM is not enough without a relay, and changes nothing for a way that does not use it.
    expect(combine(held(layered, [], true, true), layered.key)).toBeNull();
    for (const { id } of RELAY_SCHEMES.filter((s) => s.id !== "pqc-layer")) expect(relayOf(id, [CHAIN]).mlkem, id).toEqual([]);
  });

  it("applies both to every pair that needs a relay on the published networks, and no single relay reads the key", () => {
    const pairs = PRESETS.flatMap((p) => relayedPairs(graphOf(p)));
    expect([pairs.length, pairs.filter((x) => x.routes.length > 1).length]).toEqual([60, 6]);
    expect(Math.max(...pairs.map((x) => x.routes[0].length - 2))).toBe(4);
    const fewest = (s: RelayScheme, broken = false) => pairs.map((x) => fewestReaders(relayOf(s, x.routes), broken)[0]?.length ?? 0);
    const count = (sizes: number[]) => [0, 1, 2, 3].map((n) => sizes.filter((x) => x === n).length);
    // Columns: pairs whose relays cannot read the key even all together, and pairs where one, two or three can.
    expect(count(fewest("skip"))).toEqual([30, 0, 30, 0]);
    expect(count(fewest("pqc-layer"))).toEqual([60, 0, 0, 0]);
    expect(count(fewest("pqc-layer", true))).toEqual([0, 60, 0, 0]);
    expect(count(fewest("random-hop"))).toEqual([0, 60, 0, 0]);
  });

  it("finds as many disjoint routes as Menger's theorem says, on every published network", () => {
    for (const p of PRESETS) {
      const g = graphOf(p);
      for (const { from, to, routes } of relayedPairs(g)) {
        const cut = Math.min(...subsets(g.nodes.filter((n) => n !== from && n !== to))
          .filter((down) => simplePaths(g, from, to, { nodes: new Set(down), links: new Set() }).length === 0).map((d) => d.length));
        expect(routes.length, `${p.meta.id} ${from}-${to}`).toBe(cut);
        const inner = routes.flatMap((r) => r.slice(1, -1));
        expect(new Set(inner).size).toBe(inner.length);
      }
    }
  });

  it("says how few pairs of the published networks could split a key", () => {
    const rows = PRESETS.map((p) => { const pairs = relayedPairs(graphOf(p)); return [p.meta.id, pairs.length, pairs.filter((x) => x.routes.length > 1).length]; });
    expect(rows).toEqual([["cambridge-2019", 0, 0], ["secoqc-vienna-2008", 7, 0], ["tokyo-2010", 9, 2], ["madqci-2024", 27, 0], ["thuringia-2026", 1, 0],
      // The two pairs of a ring of four that have no link, and with the switch to N1 the pairs across it.
      ["nicosia-2026-n1", 14, 2], ["nicosia-2026-n4", 2, 2]]);
  });

  it("counts a direct link as one route, not many", () => {
    const g: RouteGraph = { nodes: ["A", "B", "C"], links: [{ id: "1", a: "A", b: "B" }, { id: "2", a: "A", b: "B" }, { id: "3", a: "A", b: "C" }, { id: "4", a: "C", b: "B" }] };
    expect(disjointRoutes(g, "A", "B")).toEqual([["A", "B"], ["A", "C", "B"]]);
  });
});
