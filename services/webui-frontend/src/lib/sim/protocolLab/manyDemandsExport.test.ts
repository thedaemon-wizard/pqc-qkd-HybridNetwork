/**
 * What "Many demands at once" on /protocol-lab computes, written out for CI to check with other code (checklist
 * row 4.4c.41): the max-min routes, for the authors' released code to take again, and the largest rate every pair of
 * nodes can have, for SciPy's linear-programming solver. Skipped unless MANY_DEMANDS_EXPORT names a file.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { expect, it } from "vitest";
import { ROUTE_RULES, bestSameRate, bestTotal, maxMinRoute, pairsOf, rateNetwork, sameRate, scaleKav, type PerLink } from "./manyDemands";
import { presetById } from "./publishedNetworks";
import { simplePaths } from "./routing";

const OUT = process.env.MANY_DEMANDS_EXPORT;
/** The five-node example of arXiv:2608.17539, its key available already counted from 1 to 10. */
const EXAMPLE: PerLink = { "0-1": 8, "0-4": 5, "0-2": 10, "1-4": 9, "2-3": 10, "3-4": 6 };
const REQUESTS = 16;

it.skipIf(!OUT)("writes the routes and the rates", () => {
  const graph = { nodes: ["0", "1", "2", "3", "4"], links: Object.keys(EXAMPLE).map((id) => ({ id, a: id[0], b: id[2] })) };
  const sequences = graph.nodes.flatMap((from) => graph.nodes.filter((to) => to !== from).map((to) => {
    const usage: PerLink = {};
    return { from, to, routes: Array.from({ length: REQUESTS }, () => {
      const r = maxMinRoute(simplePaths(graph, from, to), EXAMPLE, usage)!;
      for (const id of r.linkIds) usage[id] = (usage[id] ?? 0) + 1;
      return r.nodes;
    }) };
  }));
  const networks = Object.fromEntries(["cambridge-2019", "secoqc-vienna-2008", "tokyo-2010", "nicosia-2026-n1"].map((id) => {
    const net = rateNetwork(presetById(id));
    // Three demands for more than the network has, so that the most key together is a question of the links.
    const demands = pairsOf(net).slice(-3).map(([from, to], i) => ({ from, to, bps: net.links[0].bps * (i + 1), priority: 1 }));
    return [id, {
      links: net.links, pairs: pairsOf(net), kav: scaleKav(Object.fromEntries(net.links.map((l) => [l.id, l.bps]))),
      max_min_routes: sameRate("max-min", net).routes.map((r) => r.route.nodes),
      same_rate_bps: Object.fromEntries(ROUTE_RULES.map((r) => [r, sameRate(r, net).bps])), best_bps: bestSameRate(net),
      demands, most_together_bps: bestTotal(net, demands).total,
    }];
  }));
  expect(sequences).toHaveLength(20);
  mkdirSync(dirname(OUT!), { recursive: true });
  writeFileSync(OUT!, JSON.stringify({ example: EXAMPLE, sequences, networks }));
});
