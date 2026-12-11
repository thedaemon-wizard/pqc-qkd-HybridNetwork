/**
 * Routing on levels instead of numbers: how often a route chosen from levels
 * 1 to 5 differs from one chosen from a link's numbers, and how much key the
 * level route can relay in its place. For /protocol-lab's section of that name
 * (checklist rows 4.4c.28 to 4.4c.31).
 *
 * WHY THE QUESTION. ITU-T Y.3810 (09/2024) clause 6 says that the topologies
 * and technology of a QKD network are confidential and not usually disclosed to
 * another QKDN provider, even when the two interwork, and clause 7.1 has the
 * gateway between them filter confidential parameters. Y.3813 (09/2024)
 * recommends that interworking networks exchange routing control information
 * (Req_C 4), which may include the key consumption rate and the residual number
 * of keys (its NOTE 3), and lets them share the QBER, the key rate and the link
 * status (Req_M 6). Y.3804 (04/2025) clause 8.1 names the same inputs for
 * routing inside one network. None says how coarse what crosses the boundary
 * may be. RFC 7926 section 3.2 says the trade-off in words for classical
 * traffic engineering: the less information made available, the more likely a
 * less optimal path. Laschet et al. (arXiv:2608.17539v1, sections V-A and V-C)
 * route on key availability scaled to whole numbers from 1 to 10, by the
 * weakest edge, and propose, in their part VII, that providers choose
 * inter-domain paths without disclosing their internals; they do not measure
 * what the scaling costs. This module measures it, on the page's published layouts.
 *
 * WHAT IT IS NOT. It is this project's model. No operator's or vendor's scheme
 * is reproduced, and no network's data is used: every link's reading is drawn
 * at random from the ranges below, and a published network contributes only
 * its layout -- which node links to which. The table of levels is this
 * project's. Nothing here is fetched, and nothing is a key.
 *
 * THE MODEL.
 *   - A link's reading is its secret-key rate R, its QBER q and the key in its
 *     store S. What it can relay in the next minute is S + R x 60 s; the rate is
 *     a secret-key rate, so a QBER below 11 % changes no key here.
 *   - Relay spends the same key on every hop (routing.ts), so a route can relay
 *     what its weakest link can. The NUMBERS controller sees every reading and
 *     takes the route whose weakest link can relay the most in the next minute.
 *   - The LEVELS controller sees levels only, from one table every network
 *     uses: each reading's range is cut into fifths on the scale it is drawn on
 *     (`levelIn`). Two tables are offered. "three": a link reports a level for
 *     its rate, its QBER and its store, and counts as the weakest of the three.
 *     "supply": a link reports one level, for what it can relay in the next
 *     minute. The controller takes the route whose weakest link has the highest
 *     level.
 *   - Ties, for both: fewer hops first -- each relay is another trusted node
 *     holding the key in the clear, and spends key on one more link -- then the
 *     next-weakest link (Laschet et al., section V-C, step 4), then the route's
 *     node names, so the same draw always gives the same choice.
 *   - Compared: whether the two routes differ, and what the level route's
 *     weakest link can relay in the next minute as a share of the numbers
 *     route's (at most 1, since the numbers route has the most).
 *
 * A CHECK THAT CAN FAIL. The same table turned upside down (`upsideDown`, a
 * level l read as 6 - l) prefers weak links; it must pick other routes and
 * relay less, and levelRouting.test.ts holds it to that.
 */
import { BUNDLED_PARAMS } from "../keyrate";
import { seededDraw } from "../qkdRounds";
import { PRESETS, quantityValue, scenarioById, type TopologyPreset } from "./publishedNetworks";
import { simplePaths, type RouteGraph } from "./routing";
import { formatReported } from "../../formatRate";

export type Level = 1 | 2 | 3 | 4 | 5;

/** A link's numbers at the moment a route is chosen. */
export interface LinkReading {
  /** Secret-key rate, bit/s. */
  rateBps: number;
  /** Quantum bit error rate, a fraction. */
  qber: number;
  /** Key in the link's store, bits. */
  storedBits: number;
}

/**
 * How far ahead a link's key is counted: one minute, the resolution the SECOQC
 * prototype reported at (Peev et al., New J. Phys. 11, 075001 (2009), section
 * 5.1.1), which the page's SECOQC replay also steps at.
 */
export const HORIZON_S = 60;

/**
 * The QBER at which the BB84 key rate of Shor and Preskill's proof falls to
 * zero: PRL 85, 441 (2000), where the protocol works "as long as the measured
 * bit and phase error rates are less than 11%". Readings are drawn below it, so
 * no link is too noisy to use.
 */
export const QBER_LIMIT = 0.11;

/** A range readings are drawn from and levels are cut from, with where it comes from. */
export interface ReadingRange {
  lo: number;
  hi: number;
  /** The scale the range is drawn on, and cut into fifths on. */
  scale: "log" | "linear";
  /** Whether a higher value earns a higher level. */
  better: "higher" | "lower";
  source: string;
}

/** The slowest and fastest secret-key rates the page's published networks report, as the sources print them. */
function reportedRateRange(): ReadingRange {
  const rated = PRESETS.flatMap((p) => p.links.filter((l) => l.kind === "qkd" && l.rate)
    .map((l) => ({ bps: quantityValue(l.rate!), at: `${l.id} on ${p.meta.title}`, printed: formatReported(l.rate) })));
  const lo = rated.reduce((a, b) => (b.bps < a.bps ? b : a));
  const hi = rated.reduce((a, b) => (b.bps > a.bps ? b : a));
  return {
    lo: lo.bps, hi: hi.bps, scale: "log", better: "higher",
    source: `Key rate: between the slowest and the fastest rates the page's networks report, ${lo.at}, ${lo.printed}, `
      + `and ${hi.at}, ${hi.printed}.`,
  };
}

/**
 * From the smallest full store on the page, this project's KeyPool, which stops
 * making key at pool_low_watermark keys of out_bits_per_key bits
 * (config/qkd_params.yaml), to the largest store SECOQC reports (section 5.1.2).
 */
function storeRange(): ReadingRange {
  const sc = scenarioById("secoqc-reroute-2008");
  if (sc.accounting !== "stores") throw new Error("the SECOQC replay no longer cites its stores");
  const largest = Object.values(sc.stores).reduce((a, b) => (quantityValue(b) > quantityValue(a) ? b : a));
  const { poolLowWatermark: keys, outBitsPerKey: bits } = BUNDLED_PARAMS;
  return {
    lo: keys * bits, hi: quantityValue(largest), scale: "log", better: "higher",
    source: `Stored key: from this project's key pool when full, ${keys} keys of ${bits} bits (config/qkd_params.yaml), `
      + `to the largest store SECOQC reports, ${formatReported(largest)} (Peev et al. 2009, section 5.1.2).`,
  };
}

export const RATE_RANGE: ReadingRange = reportedRateRange();
export const STORE_RANGE: ReadingRange = storeRange();
export const QBER_RANGE: ReadingRange = {
  lo: 0, hi: QBER_LIMIT, scale: "linear", better: "lower",
  source: "QBER: from 0 up to 11 %, below which BB84 makes key in Shor and Preskill's proof (PRL 85, 441, 2000); a lower QBER is a higher level.",
};
/** Every value S + R x 60 s can take over the ranges above. */
export const SUPPLY_RANGE: ReadingRange = {
  lo: STORE_RANGE.lo + RATE_RANGE.lo * HORIZON_S, hi: STORE_RANGE.hi + RATE_RANGE.hi * HORIZON_S,
  scale: "log", better: "higher",
  source: `Key in the next minute: every value the stored key plus ${HORIZON_S} s at the key rate can take over the two `
    + "ranges above. A minute is the resolution the SECOQC prototype reported at (Peev et al. 2009, section 5.1.1).",
};

/** What a link can relay in the next minute: its store plus a minute at its rate. */
export function supplyBits(r: LinkReading): number {
  return r.storedBits + r.rateBps * HORIZON_S;
}

/** The four values that cut a range into fifths, ascending, on its scale. */
export function levelEdges(range: ReadingRange): number[] {
  if (range.scale === "linear") return [1, 2, 3, 4].map((k) => range.lo + (k * (range.hi - range.lo)) / 5);
  const a = Math.log10(range.lo);
  const b = Math.log10(range.hi);
  return [1, 2, 3, 4].map((k) => 10 ** (a + (k * (b - a)) / 5));
}

const EDGES = new Map<ReadingRange, number[]>();
function edgesOf(range: ReadingRange): number[] {
  let e = EDGES.get(range);
  if (!e) { e = levelEdges(range); EDGES.set(range, e); }
  return e;
}

/**
 * The level of a value: which fifth of its range it falls in, 5 for the best.
 * A value on an edge belongs to the fifth above it, and values outside the
 * range take the nearest end's level.
 */
export function levelIn(x: number, range: ReadingRange): Level {
  const e = edgesOf(range);
  let fifth = 0;
  for (let k = 0; k < e.length; k++) if (x >= e[k]) fifth += 1;
  return (range.better === "higher" ? fifth + 1 : 5 - fifth) as Level;
}

/** What one link reports, on the shared table. */
export interface ReportedLevels { rate: Level; qber: Level; store: Level; supply: Level }

export function reportedLevels(r: LinkReading): ReportedLevels {
  return {
    rate: levelIn(r.rateBps, RATE_RANGE),
    qber: levelIn(r.qber, QBER_RANGE),
    store: levelIn(r.storedBits, STORE_RANGE),
    supply: levelIn(supplyBits(r), SUPPLY_RANGE),
  };
}

/** What each link reports: three levels whose weakest counts, or one level for what it can relay in the next minute. */
export type LevelTable = "three" | "supply";

export const LEVEL_TABLES: readonly { id: LevelTable; label: string }[] = [
  { id: "three", label: "Three levels: key rate, QBER and stored key; the weakest counts" },
  { id: "supply", label: "One level: the key it can relay in the next minute" },
];

/** A link's level for the controller. Upside down, a level l reads as 6 - l: the check that should do badly. */
export function linkLevel(rep: ReportedLevels, table: LevelTable, upsideDown = false): Level {
  const read = (l: Level) => (upsideDown ? 6 - l : l) as Level;
  if (table === "supply") return read(rep.supply);
  return Math.min(read(rep.rate), read(rep.qber), read(rep.store)) as Level;
}

/** A simple path, from the decision's first node. */
export interface Candidate { nodes: string[]; linkIds: string[] }

/**
 * The index of the route a controller takes, given what it sees of each link:
 * the route whose weakest link is strongest; then fewer hops; then the next
 * weakest link, and so on; then the route's node names.
 */
export function chooseRoute(routes: readonly Candidate[], valueOf: (linkId: string) => number): number {
  if (routes.length === 0) throw new Error("no route to choose from");
  const seen = routes.map((r) => r.linkIds.map(valueOf).sort((a, b) => a - b));
  let best = 0;
  for (let i = 1; i < routes.length; i++) {
    const [a, b] = [seen[i], seen[best]];
    let d = a[0] - b[0];
    if (d === 0) d = b.length - a.length;
    for (let k = 1; d === 0 && k < a.length; k++) d = a[k] - b[k];
    if (d === 0) d = routes[best].nodes.join("-").localeCompare(routes[i].nodes.join("-"));
    if (d > 0) best = i;
  }
  return best;
}

/** One controller's route, and what its weakest links are. */
export interface RouteTaken {
  nodes: string[];
  linkIds: string[];
  /** The route's lowest link level, as this controller's table gives it. */
  weakestLevel: Level;
  /** The first link on the route at that level. */
  weakestLevelLink: string;
  /** What the route can relay in the next minute: its weakest link's supply, bits. */
  weakestBits: number;
  /** The link that sets it. */
  weakestBitsLink: string;
}

export interface Decision {
  /** 0-based draw. */
  trial: number;
  from: string;
  to: string;
  byNumbers: RouteTaken;
  byLevels: RouteTaken;
  differ: boolean;
  /** byLevels.weakestBits over byNumbers.weakestBits: 1 where they agree. */
  share: number;
}

/** One link in one draw: its reading, the levels it reports, the level the controller reads and its supply. */
export interface DrawnLink { reading: LinkReading; reported: ReportedLevels; level: Level; supplyBits: number }

export interface Example { decision: Decision; links: Record<string, DrawnLink> }

/** One table to compare, as `compareRouting` takes it. */
export interface TableSpec { table: LevelTable; upsideDown?: boolean }

export interface Comparison {
  presetId: string;
  table: LevelTable;
  upsideDown: boolean;
  trials: number;
  seed: number;
  /** Node pairs, in the preset's node order, with more than one route. */
  pairs: { from: string; to: string; routes: Candidate[] }[];
  /** pairs x trials. */
  decisions: number;
  /** Decisions whose two routes differ. */
  differ: number;
  /** Mean share over every decision; null with none. */
  meanShare: number | null;
  /** The lowest share; null with none. */
  lowestShare: number | null;
  /** The median share over the decisions whose routes differ; null with none. */
  medianShareWhereDiffer: number | null;
  /** The first decisions whose routes differ, in draw order, with every link of that draw. */
  examples: Example[];
}

/** The routing graph: the preset's nodes and live-QKD links; a keystore hop is never routed (routing.ts). */
export function routingGraph(preset: TopologyPreset): RouteGraph {
  return { nodes: preset.nodes.map((n) => n.id), links: preset.links.filter((l) => l.kind === "qkd") };
}

/** Every pair of nodes, in the preset's order, that has more than one simple path. */
export function pairsWithAChoice(preset: TopologyPreset): Comparison["pairs"] {
  const g = routingGraph(preset);
  const out: Comparison["pairs"] = [];
  for (let i = 0; i < g.nodes.length; i++) {
    for (let j = i + 1; j < g.nodes.length; j++) {
      const routes = simplePaths(g, g.nodes[i], g.nodes[j]);
      if (routes.length > 1) out.push({ from: g.nodes[i], to: g.nodes[j], routes });
    }
  }
  return out;
}

const LOG_RATE = [Math.log10(RATE_RANGE.lo), Math.log10(RATE_RANGE.hi)] as const;
const LOG_STORE = [Math.log10(STORE_RANGE.lo), Math.log10(STORE_RANGE.hi)] as const;

/** A reading drawn from the ranges: rate and store uniform on a log scale, QBER uniform; three draws, in that order. */
export function drawReading(rnd: () => number): LinkReading {
  const rateBps = 10 ** (LOG_RATE[0] + rnd() * (LOG_RATE[1] - LOG_RATE[0]));
  const qber = QBER_RANGE.lo + rnd() * (QBER_RANGE.hi - QBER_RANGE.lo);
  const storedBits = 10 ** (LOG_STORE[0] + rnd() * (LOG_STORE[1] - LOG_STORE[0]));
  return { rateBps, qber, storedBits };
}

/** Draws per network: the same on every load, so the page's numbers can be cited and tested. */
export const LEVEL_ROUTING_TRIALS = 1000;
export const LEVEL_ROUTING_SEED = 20261211;
/** How many decisions the page replays. */
export const LEVEL_ROUTING_EXAMPLES = 8;

/**
 * `chooseRoute`'s rule over routes given as link indices into `v`, without its
 * allocations: the page compares every table on every draw when the network
 * changes, and the sorted lists are needed only on a tie. levelRouting.test.ts
 * holds the two to the same choice on every decision of a run.
 */
export function pickRoute(routes: readonly (readonly number[])[], names: readonly string[], v: ArrayLike<number>): number {
  let best = 0;
  let bestMin = Infinity;
  for (const k of routes[0]) if (v[k] < bestMin) bestMin = v[k];
  for (let i = 1; i < routes.length; i++) {
    const r = routes[i];
    let min = Infinity;
    for (const k of r) if (v[k] < min) min = v[k];
    let d = min - bestMin;
    if (d === 0) d = routes[best].length - r.length;
    if (d === 0) {
      const a = r.map((k) => v[k]).sort((x, y) => x - y);
      const b = routes[best].map((k) => v[k]).sort((x, y) => x - y);
      for (let j = 1; d === 0 && j < a.length; j++) d = a[j] - b[j];
    }
    if (d === 0) d = names[best].localeCompare(names[i]);
    if (d > 0) { best = i; bestMin = min; }
  }
  return best;
}

function taken(route: Candidate, idx: readonly number[], levels: ArrayLike<number>, supply: ArrayLike<number>): RouteTaken {
  let wl = 0;
  let wb = 0;
  for (let j = 1; j < idx.length; j++) {
    if (levels[idx[j]] < levels[idx[wl]]) wl = j;
    if (supply[idx[j]] < supply[idx[wb]]) wb = j;
  }
  return {
    nodes: route.nodes, linkIds: route.linkIds,
    weakestLevel: levels[idx[wl]] as Level, weakestLevelLink: route.linkIds[wl],
    weakestBits: supply[idx[wb]], weakestBitsLink: route.linkIds[wb],
  };
}

const median = (xs: number[]): number | null => {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

/**
 * Draw `trials` sets of readings for the preset's live-QKD links, in link order,
 * and let the numbers controller and each table's levels controller choose a
 * route for every pair with a choice in each. Every table is compared on the
 * same draws, in one pass.
 */
export function compareTables(preset: TopologyPreset, specs: readonly TableSpec[], opts: {
  trials?: number; seed?: number; examples?: number;
} = {}): Comparison[] {
  const { trials = LEVEL_ROUTING_TRIALS, seed = LEVEL_ROUTING_SEED, examples: wanted = LEVEL_ROUTING_EXAMPLES } = opts;
  const g = routingGraph(preset);
  const at = new Map(g.links.map((l, i) => [l.id, i]));
  const pairs = pairsWithAChoice(preset);
  const prepared = pairs.map((p) => ({
    idx: p.routes.map((r) => r.linkIds.map((id) => at.get(id)!)),
    names: p.routes.map((r) => r.nodes.join("-")),
  }));
  const n = g.links.length;
  const supply = new Float64Array(n);
  const levels = specs.map(() => new Uint8Array(n));
  const tally = specs.map(() => ({ decisions: 0, sum: 0, lowest: Infinity, differShares: [] as number[], examples: [] as Example[] }));
  const rnd = seededDraw(seed);
  for (let trial = 0; trial < trials; trial++) {
    const readings: LinkReading[] = [];
    const reported: ReportedLevels[] = [];
    for (let k = 0; k < n; k++) {
      const r = drawReading(rnd);
      readings.push(r);
      reported.push(reportedLevels(r));
      supply[k] = supplyBits(r);
      specs.forEach((s, t) => { levels[t][k] = linkLevel(reported[k], s.table, s.upsideDown); });
    }
    pairs.forEach((p, pi) => {
      const { idx, names } = prepared[pi];
      const ni = pickRoute(idx, names, supply);
      specs.forEach((s, t) => {
        const li = pickRoute(idx, names, levels[t]);
        const byNumbers = taken(p.routes[ni], idx[ni], levels[t], supply);
        const byLevels = taken(p.routes[li], idx[li], levels[t], supply);
        const share = byLevels.weakestBits / byNumbers.weakestBits;
        const c = tally[t];
        c.decisions += 1;
        c.sum += share;
        c.lowest = Math.min(c.lowest, share);
        if (li === ni) return;
        c.differShares.push(share);
        if (c.examples.length >= wanted) return;
        const links: Record<string, DrawnLink> = {};
        g.links.forEach((l, k) => {
          links[l.id] = { reading: readings[k], reported: reported[k], level: levels[t][k] as Level, supplyBits: supply[k] };
        });
        c.examples.push({ decision: { trial, from: p.from, to: p.to, byNumbers, byLevels, differ: true, share }, links });
      });
    });
  }
  return specs.map((s, t) => {
    const c = tally[t];
    return {
      presetId: preset.meta.id, table: s.table, upsideDown: s.upsideDown ?? false, trials, seed, pairs,
      decisions: c.decisions,
      differ: c.differShares.length,
      meanShare: c.decisions ? c.sum / c.decisions : null,
      lowestShare: c.decisions ? c.lowest : null,
      medianShareWhereDiffer: median(c.differShares),
      examples: c.examples,
    };
  });
}

/** One table's comparison. */
export function compareRouting(preset: TopologyPreset, opts: TableSpec & { trials?: number; seed?: number; examples?: number }): Comparison {
  return compareTables(preset, [{ table: opts.table, upsideDown: opts.upsideDown }], opts)[0];
}

/** What the page shows: the two tables and the check, on the same draws. */
export const PAGE_TABLES: readonly TableSpec[] = [
  { table: "three" }, { table: "supply" }, { table: "three", upsideDown: true },
];
