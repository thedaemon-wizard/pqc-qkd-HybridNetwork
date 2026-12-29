/**
 * Several demands for relayed key at once on a published network: who gets how much, over which route, by four rules,
 * and the best the network could give. /protocol-lab, "Many demands at once"; checklist rows 4.4c.38 to 4.4c.41.
 *
 * The published average rate of each link is taken as a constant capacity; a relayed key spends the same amount on
 * every hop of its route. Neither is a claim about the networks as they ran.
 *
 * Where the rules come from. ITU-T Y.3804 (04/2025) clause 8.1 has the two end key managers tell the controller the
 * amount of key they need and the controller provision a route, Y.3806 (09/2021) clause 8.4 asks for routing based on
 * quality of service, and ETSI GS QKD 015 V2.1.1 clause 4.6 gives an application a priority; none of them sets a
 * routing metric or a rule for sharing. So the rules are:
 *   hops      routing.ts's ranking, this project's own: fewest hops, then the widest bottleneck.
 *   widest    the widest bottleneck, then fewest hops.
 *   max-min   Laschet et al., arXiv:2608.17539v1, Eq. (3): each hop scores 3 KAV - 2 usage - hops, and the route whose
 *             worst hop scores highest wins.
 *   priority  Lopez et al., arXiv:2508.09735v2, Eq. (1): one route a demand, and the least sum of priority times the
 *             square of what is missing. The paper gives out whole keys; here a share may be any amount.
 * Taking demands one after another, each getting what is left on its route, is this page's choice for the first three.
 */
import { quantityValue, type TopologyPreset } from "./publishedNetworks";
import { selectRoute, type RouteChoice, type RouteGraph } from "./routing";

export type Rule = "hops" | "widest" | "max-min" | "priority";
export type RouteRule = Exclude<Rule, "priority">;
export const ROUTE_RULES: readonly RouteRule[] = ["hops", "widest", "max-min"];
export const MIN_DEMANDS = 2;
export const MAX_DEMANDS = 5;

/** A network of links whose rate its source gives, in whole bit/s, and the nodes they join. */
export interface RateNetwork extends RouteGraph {
  links: readonly { id: string; a: string; b: string; bps: number }[];
}
export interface Demand { from: string; to: string; bps: number; priority: number }
export type PerLink = Record<string, number>;

export function rateNetwork(preset: TopologyPreset): RateNetwork {
  const links = preset.links.flatMap((l) =>
    (l.kind === "qkd" && l.rate ? [{ id: l.id, a: l.a, b: l.b, bps: Math.round(quantityValue(l.rate)) }] : []));
  return { links, nodes: preset.nodes.map((n) => n.id).filter((n) => links.some((l) => l.a === n || l.b === n)) };
}

/** Every pair of the network's nodes, in the order its nodes are listed. */
export const pairsOf = (net: RateNetwork): [string, string][] =>
  net.nodes.flatMap((a, i) => net.nodes.slice(i + 1).map((b): [string, string] => [a, b]));

const rates = (net: RateNetwork): PerLink => Object.fromEntries(net.links.map((l) => [l.id, l.bps]));

/** The routes with key left on every hop, by routing.ts's ranking. */
const candidates = (net: RateNetwork, from: string, to: string, left: PerLink) =>
  selectRoute(net, from, to, (id) => ({ up: left[id] > 0, usable: true, availableBits: null, rateBps: left[id] })).ranked;

/** Why the page cannot use a network here, or null. */
export function cannotUse(preset: TopologyPreset): "no rate" | "no route" | "one route" | null {
  const net = rateNetwork(preset);
  if (!net.links.length) return "no rate";
  if (pairsOf(net).some(([a, b]) => candidates(net, a, b, rates(net)).length === 0)) return "no route";
  return pairsOf(net).some(([a, b]) => candidates(net, a, b, rates(net)).length > 1) ? null : "one route";
}

/** KAV as section V-A of arXiv:2608.17539 scales it: whole numbers, the least 1 and the most 10. All alike count as 10. */
export function scaleKav(left: PerLink): PerLink {
  const xs = Object.values(left).filter((x) => x > 0);
  const lo = Math.min(...xs), hi = Math.max(...xs);
  return Object.fromEntries(Object.entries(left).map(([id, x]) => [id, hi > lo ? Math.round(1 + (9 * (x - lo)) / (hi - lo)) : 10]));
}

/**
 * Eq. (3)'s choice among `routes`: compare the worst hops' scores, then the next worst, and so on. When one route's
 * scores run out first the longer one wins, as in the authors' released code, and a full tie keeps the given order.
 * shortcut: usage and hops are not scaled down, which the paper does above 10; add it when a run has more than 10 demands.
 */
export function maxMinRoute<R extends { linkIds: string[] }>(routes: readonly R[], kav: PerLink, usage: PerLink): R | undefined {
  const scored = routes.map((r) => ({
    r, s: r.linkIds.map((id) => 3 * kav[id] - 2 * (usage[id] ?? 0) - r.linkIds.length).sort((a, b) => a - b),
  }));
  return scored.sort((x, y) => {
    const at = x.s.findIndex((v, i) => i < y.s.length && v !== y.s[i]);
    return at >= 0 ? y.s[at] - x.s[at] : y.s.length - x.s.length;
  })[0]?.r;
}

function chooseRoute(rule: RouteRule, net: RateNetwork, from: string, to: string, left: PerLink, usage: PerLink): RouteChoice | undefined {
  const routes = candidates(net, from, to, left);
  if (rule === "max-min") return maxMinRoute(routes, scaleKav(left), usage);
  return rule === "widest" ? [...routes].sort((x, y) => y.bottleneckBps! - x.bottleneckBps!)[0] : routes[0];
}

/** What the demands placed so far have: a route and an amount each, and what is left on every link. */
export interface Placement { grants: { route: RouteChoice | null; bps: number }[]; left: PerLink }

/** A link counts as dry with less than 1 bit/s left: the priority rule's shares are not whole numbers. */
export const isDry = (left: number) => left < 1;

function placement(net: RateNetwork, grants: Placement["grants"]): Placement {
  const left = rates(net);
  for (const g of grants) for (const id of g.route?.linkIds ?? []) left[id] -= g.bps;
  return { grants, left };
}

/** The demands placed one by one: element k is the state after demand k. The priority rule shares out afresh each time. */
export function place(rule: Rule, net: RateNetwork, demands: readonly Demand[]): Placement[] {
  if (rule === "priority") return demands.map((_, k) => shareOut(net, demands.slice(0, k + 1)));
  const usage: PerLink = {};
  let now = placement(net, []);
  return demands.map((d) => {
    const route = (d.bps > 0 && chooseRoute(rule, net, d.from, d.to, now.left, usage)) || null;
    for (const id of route?.linkIds ?? []) usage[id] = (usage[id] ?? 0) + 1;
    now = placement(net, [...now.grants, { route, bps: route ? Math.min(d.bps, route.bottleneckBps!) : 0 }]);
    return now;
  });
}

function shareOut(net: RateNetwork, demands: readonly Demand[]): Placement {
  const options = demands.map((d) => candidates(net, d.from, d.to, rates(net)));
  const index = new Map(net.links.map((l, i) => [l.id, i]));
  const best = shareByPriority(net.links.map((l) => l.bps),
    options.map((rs) => rs.map((r) => r.linkIds.map((id) => index.get(id)!))), demands);
  return placement(net, demands.map((d, i) => ({ route: d.bps > 0 ? options[i][best.pick[i]] : null, bps: best.got[i] })));
}

/**
 * Eq. (1) of arXiv:2508.09735: every choice of one route a demand is tried, and for each the shares that cost least.
 * `options[i]` are demand i's routes, each a list of indices into `caps`; the first of equal choices is kept.
 */
export function shareByPriority(caps: readonly number[], options: readonly (readonly (readonly number[])[])[],
                                asks: readonly { bps: number; priority: number }[]): { pick: number[]; got: number[]; cost: number } {
  const picks = options.reduce<number[][]>((all, o) => all.flatMap((p) => o.map((_, i) => [...p, i])), [[]]);
  let best = { pick: [] as number[], got: [] as number[], cost: Infinity };
  for (const pick of picks) {
    const got = shares(caps, pick.map((p, i) => options[i][p]), asks);
    const cost = got.reduce((sum, g, i) => sum + asks[i].priority * (asks[i].bps - g) ** 2, 0);
    if (cost < best.cost * (1 - 1e-9)) best = { pick, got, cost };
  }
  return best;
}

/**
 * The shares over fixed routes that cost least. The cost is convex, so each link has a price: a demand gets what it
 * asks less the prices along its route over twice its priority. Each link's price is set in turn to where the demands
 * on it just fit, until no price moves (Hildreth's method for quadratic programs).
 * shortcut: 10,000 rounds at most, where asks up to 100 times a link's rate took 5,500; solve the tight links' equations
 * together if the page ever takes larger ones.
 */
function shares(caps: readonly number[], routes: readonly (readonly number[])[], asks: readonly { bps: number; priority: number }[]): number[] {
  const price = caps.map(() => 0);
  const share = (i: number, without = -1) =>
    asks[i].bps - routes[i].reduce((sum, l) => sum + (l === without ? 0 : price[l]), 0) / (2 * asks[i].priority);
  for (let moved = true, round = 0; moved && round < 10_000; round += 1) {
    moved = false;
    caps.forEach((cap, l) => {
      let on = routes.flatMap((r, i) => (r.includes(l) && share(i, l) > 0 ? [i] : []));
      let p = 0;
      for (let n = -1; on.length && n !== on.length;) {
        n = on.length;
        p = Math.max(0, (on.reduce((s, i) => s + share(i, l), 0) - cap) / on.reduce((s, i) => s + 1 / (2 * asks[i].priority), 0));
        on = on.filter((i) => share(i, l) > p / (2 * asks[i].priority));
      }
      moved ||= Math.abs(p - price[l]) > 1e-6 + 1e-12 * p;
      price[l] = p;
    });
  }
  return asks.map((_, i) => Math.max(0, share(i)));
}

/** One route for every pair of nodes, and the largest rate all of them can have at once over those routes. */
export function sameRate(rule: RouteRule, net: RateNetwork) {
  const usage: PerLink = {};
  const routes = pairsOf(net).map(([from, to]) => {
    const route = chooseRoute(rule, net, from, to, rates(net), usage)!;
    for (const id of route.linkIds) usage[id] = (usage[id] ?? 0) + 1;
    return { from, to, route };
  });
  const share = (l: { id: string; bps: number }) => l.bps / (usage[l.id] ?? 0);
  const bps = Math.min(...net.links.map(share));
  return { routes, usage, bps, tight: net.links.filter((l) => share(l) === bps).map((l) => l.id) };
}

/** Every route of every demand as a column: what the two optima below are computed over. */
function columns(net: RateNetwork, pairs: readonly (readonly [string, string])[]) {
  const cols = pairs.flatMap(([a, b], of) => candidates(net, a, b, rates(net)).map((r) => ({ of, on: new Set(r.linkIds) })));
  return { cols, perLink: net.links.map((l) => cols.map((c) => Number(c.on.has(l.id)))), caps: net.links.map((l) => l.bps) };
}

/** The largest rate every pair of nodes can have at once when each may split its key over all its routes. */
export function bestSameRate(net: RateNetwork): number {
  const pairs = pairsOf(net);
  const { cols, perLink, caps } = columns(net, pairs);
  return maximise([...cols.map(() => 0), 1],
    [...perLink.map((r) => [...r, 0]), ...pairs.map((_, i) => [...cols.map((c) => (c.of === i ? -1 : 0)), 1])],
    [...caps, ...pairs.map(() => 0)]).value;
}

/** The most key these demands can get together when each may split over all its routes, and one way to share it. */
export function bestTotal(net: RateNetwork, demands: readonly Demand[]): { total: number; got: number[] } {
  const { cols, perLink, caps } = columns(net, demands.map((d) => [d.from, d.to] as const));
  const { value, x } = maximise(cols.map(() => 1),
    [...perLink, ...demands.map((_, i) => cols.map((c) => Number(c.of === i)))], [...caps, ...demands.map((d) => d.bps)]);
  return { total: value, got: demands.map((_, i) => cols.reduce((s, c, j) => s + (c.of === i ? x[j] : 0), 0)) };
}

/** The largest c.x with A x <= b and x >= 0, for b >= 0: the simplex method on a dense table, with Bland's rule. */
export function maximise(c: readonly number[], A: readonly (readonly number[])[], b: readonly number[]): { value: number; x: number[] } {
  const EPS = 1e-9, n = c.length, width = n + A.length;
  const table = A.map((row, i) => [...row, ...A.map((_, j) => Number(i === j)), b[i]]);
  const goal = [...c.map((v) => -v), ...A.map(() => 0), 0];
  const basis = A.map((_, i) => n + i);
  for (;;) {
    const enter = goal.findIndex((v, j) => j < width && v < -EPS);
    if (enter < 0) break;
    let leave = -1;
    table.forEach((row, i) => {
      if (row[enter] <= EPS) return;
      const d = leave < 0 ? -1 : row[width] / row[enter] - table[leave][width] / table[leave][enter];
      if (d < 0 || (d === 0 && basis[i] < basis[leave])) leave = i;
    });
    if (leave < 0) throw new Error("the goal has no upper bound");
    const pivot = table[leave][enter];
    table[leave] = table[leave].map((v) => v / pivot);
    for (const row of [...table.filter((_, i) => i !== leave), goal]) {
      const f = row[enter];
      if (f) table[leave].forEach((v, j) => { row[j] -= f * v; });
    }
    basis[leave] = enter;
  }
  const x = c.map((_, j) => { const i = basis.indexOf(j); return i < 0 ? 0 : table[i][width]; });
  return { value: goal[width], x };
}
