/**
 * What levelRouting.ts and relayKnowledge.ts decide, written out for tools/qkdn-routing/levels_and_relays_agree.py to
 * decide again from the cited sources (checklist row 4.4c.45): on the page's five networks, and on random graphs small
 * enough to enumerate. Skipped unless ROUTING_EXPORT names a file.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { expect, it } from "vitest";
import { seededDraw } from "../qkdRounds";
import {
  LEVEL_ROUTING_SEED, LEVEL_ROUTING_TRIALS, PAGE_TABLES, compareTables, drawReading, linkLevel, pairsWithAChoice, pickRoute,
  reportedLevels, routingGraph, supplyBits, type RouteTaken,
} from "./levelRouting";
import { PRESETS, type TopologyPreset } from "./publishedNetworks";
import { RELAY_SCHEMES, fewestReaders, readsAlone, relayOf, relayedPairs } from "./relayKnowledge";

const OUT = process.env.ROUTING_EXPORT;
const GRAPHS = 240;
const GRAPH_SEED = 20261228;
const GRAPH_TRIALS = 20;

/** Connected: a random tree over 3 to 7 nodes, then up to five more links between nodes that have none. */
function randomGraphs(): TopologyPreset[] {
  const rnd = seededDraw(GRAPH_SEED);
  const below = (n: number) => Math.floor(rnd() * n);
  return Array.from({ length: GRAPHS }, (_, i) => {
    const nodes = [..."ABCDEFG"].slice(0, 3 + below(5));
    const links = nodes.slice(1).map((b, k) => ({ a: nodes[below(k + 1)], b }));
    for (let more = below(6); more > 0; more--) {
      const [a, b] = [nodes[below(nodes.length)], nodes[below(nodes.length)]];
      if (a !== b && !links.some((l) => (l.a === a && l.b === b) || (l.a === b && l.b === a))) links.push({ a, b });
    }
    return { meta: { id: `random-${i}` }, nodes: nodes.map((id) => ({ id })),
             links: links.map((l, k) => ({ ...l, id: `L${k}`, kind: "qkd" })) } as unknown as TopologyPreset;
  });
}

const takenOut = (r: RouteTaken) => [r.nodes, r.weakestLevel, r.weakestLevelLink, r.weakestBits, r.weakestBitsLink];

function exported(preset: TopologyPreset, trials: number, seed: number) {
  const g = routingGraph(preset), pairs = pairsWithAChoice(preset), rnd = seededDraw(seed);
  const idx = pairs.map((p) => p.routes.map((r) => r.linkIds.map((id) => g.links.findIndex((l) => l.id === id))));
  const names = pairs.map((p) => p.routes.map((r) => r.nodes.join("-")));
  const draws = Array.from({ length: trials }, () => {
    const readings = g.links.map(() => drawReading(rnd));
    const levels = readings.map(reportedLevels);
    const seen = [readings.map(supplyBits), ...PAGE_TABLES.map((t) => levels.map((l) => linkLevel(l, t.table, t.upsideDown)))];
    return {
      readings: readings.map((r) => [r.rateBps, r.qber, r.storedBits, supplyBits(r)]),
      levels: levels.map((l) => [l.rate, l.qber, l.store, l.supply]),
      // For each pair, the route the numbers controller takes, then each table's.
      taken: pairs.map((_, p) => seen.map((v) => names[p][pickRoute(idx[p], names[p], v)])),
    };
  });
  return {
    id: preset.meta.id, nodes: g.nodes, links: g.links.map(({ id, a, b }) => ({ id, a, b })), seed, draws,
    pairs: pairs.map((p) => ({ from: p.from, to: p.to, routes: p.routes.map((r) => r.nodes) })),
    tables: compareTables(preset, PAGE_TABLES, { trials, seed, examples: Infinity }).map((c) => ({
      decisions: c.decisions, differ: c.differ, mean: c.meanShare, lowest: c.lowestShare, median: c.medianShareWhereDiffer,
      differing: c.examples.map(({ decision: d }) => [d.trial, d.from, d.to, takenOut(d.byNumbers), takenOut(d.byLevels), d.share]),
    })),
    relayed: relayedPairs(g).map((p) => ({
      ...p, readers: Object.fromEntries(RELAY_SCHEMES.map(({ id }) => {
        const r = relayOf(id, p.routes);
        return [id, [false, true].map((broken) => ({
          alone: readsAlone(r, false, broken), with_ciphertexts: readsAlone(r, true, broken), fewest: fewestReaders(r, broken),
        }))];
      })),
    })),
  };
}

it.skipIf(!OUT)("writes every decision and every reader", () => {
  const networks = [
    ...PRESETS.map((p) => exported(p, LEVEL_ROUTING_TRIALS, LEVEL_ROUTING_SEED)),
    ...randomGraphs().map((p, i) => exported(p, GRAPH_TRIALS, i)),
  ];
  expect(networks).toHaveLength(PRESETS.length + GRAPHS);
  mkdirSync(dirname(OUT!), { recursive: true });
  writeFileSync(OUT!, JSON.stringify(networks));
}, 120_000);
