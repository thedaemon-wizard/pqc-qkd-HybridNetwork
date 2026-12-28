/**
 * The largest rate every pair of nodes can have at once (`bestSameRate`), held to another group's answers: the maximum
 * multi-commodity flow of generated networks by M. Alvarez Roa, S. Verschoor and S. Rommel, doi:10.5281/zenodo.24504271
 * (tools/qkdn-routing/published_capacities.py; checklist row 4.4c.44). Criterion, set before the first comparison: twice
 * their rate on every network, within a part in a million. The first run missed it on 63 of 237, all with more than 64
 * routes between some pair, where `simplePaths` stopped without a word; it now lists every route or throws.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { bestSameRate, ROUTE_RULES, sameRate, type RateNetwork } from "./manyDemands";
import { MAX_SIMPLE_PATHS, simplePaths } from "./routing";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROWS = JSON.parse(readFileSync(join(HERE, "generatedNetworks.json"), "utf8")) as [string, string, number][];

const network = (links: string): RateNetwork => {
  const ends = links.split(" ").map((l) => l.split("-") as [string, string]);
  return { nodes: [...new Set(ends.flat())], links: ends.map(([a, b]) => ({ id: `${a}-${b}`, a, b, bps: 8000 })) };
};
const median = (xs: number[]) => xs.sort((a, b) => a - b)[Math.floor(xs.length / 2)];

describe("188 generated networks with published capacities", () => {
  const results = ROWS.map(([name, links, theirs]) => {
    const net = network(links), best = bestSameRate(net);
    return { name, best, theirs, rules: ROUTE_RULES.map((r) => sameRate(r, net).bps / best) };
  });

  it("gives twice the published rate on every one, a pair counting once here and once a direction there", () => {
    expect(results).toHaveLength(188);
    for (const r of results) expect(Math.abs(r.best / (2 * r.theirs) - 1), r.name).toBeLessThan(1e-6);
  }, 60_000);

  it("no rule beats the best, and one route a pair costs what docs/webui-pages.md says", () => {
    for (const r of results) for (const share of r.rules) expect(share, r.name).toBeLessThanOrEqual(1 + 1e-9);
    expect(ROUTE_RULES.map((rule, i) => [rule, Number(median(results.map((r) => r.rules[i])).toFixed(2))]))
      .toEqual([["hops", 0.67], ["widest", 0.67], ["max-min", 0.83]]);
  });
});

it("a list of routes is complete or refused, never cut short", () => {
  const n = 9, nodes = Array.from({ length: n }, (_, i) => String(i));
  const links = nodes.flatMap((a, i) => nodes.slice(i + 1).map((b) => ({ id: `${a}-${b}`, a, b })));
  expect(() => simplePaths({ nodes, links }, "0", "8")).toThrow(`more than ${MAX_SIMPLE_PATHS} paths`);
});
