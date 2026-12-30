/**
 * Many demands at once (manyDemands.ts): the figures of three published networks, the two papers' own examples, and
 * the optima against cuts and against every whole-number answer, which share no code with the simplex and the prices.
 */
import { describe, expect, it } from "vitest";

import {
  ROUTE_RULES, bestSameRate, bestTotal, cannotUse, isDry, maxMinRoute, maximise, pairsOf, place, rateNetwork, sameRate,
  scaleKav, shareByPriority, type Demand, type PerLink, type Rule,
} from "./manyDemands";
import { PRESETS, presetById } from "./publishedNetworks";
import { simplePaths } from "./routing";

const NETWORKS = ["cambridge-2019", "secoqc-vienna-2008", "tokyo-2010", "nicosia-2026-n1"];
const net = (id: string) => rateNetwork(presetById(id));
const demand = (from: string, to: string, bps: number, priority = 1): Demand => ({ from, to, bps, priority });
/** What crosses each split of the nodes in two: the links' rates, and how many of `pairs` it parts. */
const cuts = (n: ReturnType<typeof net>, pairs: [string, string][]) =>
  Array.from({ length: 2 ** (n.nodes.length - 1) - 1 }, (_, mask) => {
    const side = (x: string) => (mask + 1) >> n.nodes.indexOf(x) & 1;
    return { bps: n.links.filter((l) => side(l.a) !== side(l.b)).reduce((s, l) => s + l.bps, 0),
             parted: pairs.filter(([a, b]) => side(a) !== side(b)).length };
  });

describe("the same rate for every pair of nodes", () => {
  it("can be asked of four networks, and says why not of the others", () => {
    expect(PRESETS.map((p) => [p.meta.id, cannotUse(p)])).toEqual([
      ["cambridge-2019", null], ["secoqc-vienna-2008", null], ["tokyo-2010", null],
      ["madqci-2024", "no rate"], ["thuringia-2026", "one route"], ["nicosia-2026-n1", null], ["nicosia-2026-n4", "no route"],
    ]);
    expect(NETWORKS.map((id) => [net(id).nodes.length, net(id).links.length, pairsOf(net(id)).length])).toEqual([[3, 3, 3], [5, 5, 10], [4, 4, 6], [7, 7, 21]]);
  });

  it.each([
    ["cambridge-2019", 2_220_000, 1_200_000, 1_200_000, 2_310_000],
    ["secoqc-vienna-2008", 1000 / 3, 2500 / 6, 500, 1750 / 3],
    ["tokyo-2010", 700, 525, 1000, 1025],
    ["nicosia-2026-n1", 240, 500 / 3, 240, 240],
  ])("%s: fewest hops, widest, max-min and the best possible", (id, hops, widest, maxMin, best) => {
    const got = ROUTE_RULES.map((r) => sameRate(r, net(id)).bps);
    expect(got[0]).toBeCloseTo(hops, 6);
    expect(got[1]).toBeCloseTo(widest, 6);
    expect(got[2]).toBeCloseTo(maxMin, 6);
    expect(bestSameRate(net(id))).toBeCloseTo(best, 6);
  });

  it("cannot be beaten: on these networks the best is the tightest cut, a bound no routing passes", () => {
    for (const id of NETWORKS) {
      const n = net(id);
      expect(bestSameRate(n)).toBeCloseTo(Math.min(...cuts(n, pairsOf(n)).map((c) => c.bps / c.parted)), 6);
    }
  });

  it("depends on the order of the pairs under max-min on SECOQC, where usage is counted as pairs are routed", () => {
    const n = net("secoqc-vienna-2008");
    const rate = (nodes: string[]) => Math.round(sameRate("max-min", { ...n, nodes }).bps);
    expect([rate(["BRT", "GUD", "SIE", "ERD", "FRM"]), rate(["SIE", "ERD", "FRM", "GUD", "BRT"])]).toEqual([500, 333]);
  });
});

describe("max-min, Eq. (3) of arXiv:2608.17539", () => {
  it("takes the paper's sequence of routes in its five-node example, 16 requests from node 4 to node 0", () => {
    const kav: PerLink = { "0-1": 8, "0-4": 5, "0-2": 10, "1-4": 9, "2-3": 10, "3-4": 6 };
    const graph = { nodes: ["0", "1", "2", "3", "4"], links: Object.keys(kav).map((id) => ({ id, a: id[0], b: id[2] })) };
    const usage: PerLink = {};
    const hops = Array.from({ length: 16 }, () => {
      const r = maxMinRoute(simplePaths(graph, "4", "0"), kav, usage)!;
      for (const id of r.linkIds) usage[id] = (usage[id] ?? 0) + 1;
      return r.linkIds.length;
    });
    expect(hops.join()).toBe("2,2,2,2,3,2,1,3,2,1,3,2,1,3,2,1");
  });
  it("scales what is left to whole numbers from 1 to 10", () => {
    expect(scaleKav({ a: 2_220, b: 2_400, c: 2_580 })).toEqual({ a: 1, b: 6, c: 10 });
    expect(scaleKav({ a: 7, b: 7 })).toEqual({ a: 10, b: 10 });
  });
});

describe("demands placed one after another", () => {
  it("gives each demand what is left on its route, by each rule", () => {
    const asks = [demand("BRT", "FRM", 2000), demand("SIE", "ERD", 1000), demand("BRT", "SIE", 2000)];
    const routes = (rule: Rule) => place(rule, net("secoqc-vienna-2008"), asks).at(-1)!.grants.map((g) => [g.route?.nodes.join("-") ?? "none", Math.round(g.bps)]);
    expect(routes("hops")).toEqual([["BRT-ERD-FRM", 1000], ["SIE-ERD", 1000], ["BRT-SIE", 2000]]);
    expect(routes("widest")).toEqual([["BRT-SIE-ERD-FRM", 2000], ["SIE-BRT-ERD", 1000], ["BRT-SIE", 100]]);
    expect(bestTotal(net("secoqc-vienna-2008"), asks).total).toBeCloseTo(5000, 6);
  });

  it("refuses a demand when no route has key left, and a demand for nothing", () => {
    const n = net("tokyo-2010");
    const after = place("hops", n, [demand("O2", "O1", 2000), demand("K1", "K2", 2100), demand("K1", "O2", 500), demand("K1", "O1", 0)]);
    expect(after[1].grants.map((g) => g.bps)).toEqual([2000, 2100]);
    expect(n.links.filter((l) => isDry(after[1].left[l.id])).map((l) => l.id)).toEqual(["K1-K2", "O1-O2"]);
    expect(after[3].grants.slice(2)).toEqual([{ route: null, bps: 0 }, { route: null, bps: 0 }]);
  });

  it("never spends more than a link has, gives more than is asked, or beats the best possible", () => {
    let checked = 0;
    for (const id of NETWORKS) {
      const n = net(id), pairs = pairsOf(n), least = Math.min(...n.links.map((l) => l.bps));
      for (let k = 0; k < 120; k += 1) {
        // Spread over pairs, amounts and priorities without a random source, so a failure can be run again.
        const asks = Array.from({ length: 2 + (k % 4) }, (_, i) => {
          const [a, b] = pairs[(k * 7 + i * i * 3 + i) % pairs.length];
          return demand(a, b, Math.round(least * (0.2 + ((k * 13 + i * 29) % 40) / 10)), [1, 10, 100][(k + i) % 3]);
        });
        const best = bestTotal(n, asks);
        for (const rule of ["hops", "widest", "max-min", "priority"] as const) {
          const end = place(rule, n, asks).at(-1)!;
          expect(Math.min(...Object.values(end.left)), `${id} ${k} ${rule}`).toBeGreaterThan(-1);
          end.grants.forEach((g, i) => { expect(g.bps).toBeGreaterThanOrEqual(0); expect(g.bps).toBeLessThanOrEqual(asks[i].bps); });
          expect(end.grants.reduce((s, g) => s + g.bps, 0)).toBeLessThan(best.total + 1);
          checked += 1;
        }
        expect(best.got.reduce((s, g) => s + g, 0)).toBeCloseTo(best.total, 3);
      }
    }
    expect(checked).toBe(1920);
  });

  it("finds one demand's best as the smallest cut between its ends", () => {
    for (const id of NETWORKS) for (const [a, b] of pairsOf(net(id))) {
      const cut = Math.min(...cuts(net(id), [[a, b]]).filter((c) => c.parted).map((c) => c.bps));
      expect(bestTotal(net(id), [demand(a, b, 1e9)]).total).toBeCloseTo(cut, 3);
    }
  });
});

describe("shares by priority, Eq. (1) of arXiv:2508.09735", () => {
  // The paper's three-node example (its Fig. 2): a link a direction, 1>2, 1>3, 2>1, 2>3, 3>1, 3>2, and three contracts.
  const caps = [2, 2, 1, 3, 3, 2];
  const options = [[[0], [1, 5]], [[2], [3, 4]], [[3], [2, 1]]];
  const asks = [{ bps: 2, priority: 1 }, { bps: 3, priority: 10 }, { bps: 2, priority: 100 }];
  const cost = (got: number[]) => got.reduce((s, g, i) => s + asks[i].priority * (asks[i].bps - g) ** 2, 0);

  it("costs less than the paper's whole-number answer (2, 1, 2), the best of all whole-number answers", () => {
    let whole = { got: [0, 0, 0], cost: Infinity };
    for (const a of [0, 1]) for (const b of [0, 1]) for (const c of [0, 1]) {
      for (let x = 0; x <= 2; x += 1) for (let y = 0; y <= 3; y += 1) for (let z = 0; z <= 2; z += 1) {
        const used = caps.map((_, l) => [options[0][a], options[1][b], options[2][c]].reduce((s, r, i) => s + (r.includes(l) ? [x, y, z][i] : 0), 0));
        if (used.every((u, l) => u <= caps[l]) && cost([x, y, z]) < whole.cost) whole = { got: [x, y, z], cost: cost([x, y, z]) };
      }
    }
    expect(whole).toEqual({ got: [2, 1, 2], cost: 40 });
    const shared = shareByPriority(caps, options, asks);
    expect(shared.pick).toEqual([0, 1, 0]);
    [2, 13 / 11, 20 / 11].forEach((g, i) => expect(shared.got[i]).toBeCloseTo(g, 5));
    expect(shared.cost).toBeCloseTo(400 / 11, 4);
  });

  it("splits one link by the priorities, and gives the lowest nothing when its share would be below zero", () => {
    const one = (bps: number[], priority: number[]) =>
      shareByPriority([10], bps.map(() => [[0]]), bps.map((b, i) => ({ bps: b, priority: priority[i] }))).got.map((g) => Number(g.toFixed(4)));
    // 6 too much is asked: the shortfalls stand as 1/1 to 1/2, 4 and 2.
    expect(one([8, 8], [1, 2])).toEqual([4, 6]);
    expect(one([1, 20], [1, 1])).toEqual([0, 10]);
  });

  it("settles where a demand over two links outweighs those on each, for amounts far above what the links have", () => {
    const { got } = shareByPriority([3_100, 1_000], [[[0, 1]], [[0]], [[1]]], [100, 1, 1].map((priority) => ({ bps: 100_000, priority })));
    expect(got.map(Math.round)).toEqual([1_000, 2_100, 0]);
  });
});

describe("the simplex method", () => {
  it("solves a textbook programme and refuses one without a bound", () => {
    const r = maximise([3, 5], [[1, 0], [0, 2], [3, 2]], [4, 12, 18]);
    expect(r.value).toBeCloseTo(36, 9);
    expect(r.x.map((v) => Number(v.toFixed(9)))).toEqual([2, 6]);
    expect(() => maximise([1], [[-1]], [1])).toThrow(/no upper bound/);
  });
});
