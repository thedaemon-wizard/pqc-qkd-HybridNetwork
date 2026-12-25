/**
 * Who can compute a relayed key: trusted-node relay as linear algebra over GF(2).
 *
 * Every secret (a link's QKD key, a random string drawn at the source) is one variable; everything a party holds or
 * sees is an XOR of variables, kept as a bit mask. A party can compute the end-to-end key exactly when that key's
 * mask is in the span of its own. The variables are independent and uniform, so what is outside the span is not
 * partly known: it is unknown.
 *
 * The relay schemes are the four of ITU-T Y.3803 (12/2020) clause 9, Figures 5 to 8, and a key split by XOR over
 * node-disjoint routes, which Y.3803 does not describe (Salvail et al., arXiv:0904.4072). The model covers reading
 * only: a node that alters what it relays is not in it, and nor is anything a QKD module itself leaks.
 */
import { simplePaths, type RouteGraph } from "./routing";

export type RelayScheme = "key-hop" | "random-hop" | "destination" | "central" | "split";

export const RELAY_SCHEMES: { id: RelayScheme; name: string; source: string }[] = [
  { id: "key-hop", name: "Hop by hop, the first link's key", source: "Y.3803 Fig. 5" },
  { id: "random-hop", name: "Hop by hop, a random key from the source", source: "Y.3803 Fig. 6" },
  { id: "destination", name: "Each relay sends its XOR to the destination", source: "Y.3803 Fig. 7" },
  { id: "central", name: "Each relay sends its XOR to one central node", source: "Y.3803 Fig. 8" },
  { id: "split", name: "A random key split over node-disjoint routes", source: "arXiv:0904.4072" },
];

/** The central key manager of Fig. 8: not one of the network's nodes. */
export const CENTRAL = "the central key manager";

export interface Term { mask: number; text: string }
export interface Relay {
  /** Names of the variables, by bit. */
  variables: string[];
  /** The key the two ends share. */
  key: number;
  /** What each node other than the two ends holds, receives or sends. */
  knows: Map<string, Term[]>;
  /** The ciphertexts on the links between key managers. */
  sent: Term[];
}

/** The relay of one key from the first node of `routes` to the last. `split` uses every route, the others the first. */
export function relayOf(scheme: RelayScheme, routes: readonly (readonly string[])[]): Relay {
  const variables: string[] = [];
  const variable = (name: string) => { variables.push(name); return 1 << (variables.length - 1); };
  const knows = new Map<string, Term[]>();
  const sent: Term[] = [];
  const text = (mask: number) => variables.filter((_, i) => mask & (1 << i)).join(" \u2295 ");
  const give = (node: string, mask: number) => {
    const list = knows.get(node) ?? [];
    if (!list.some((t) => t.mask === mask)) list.push({ mask, text: text(mask) });
    knows.set(node, list);
  };
  const send = (from: string, to: string, mask: number) => {
    sent.push({ mask, text: text(mask) });
    give(from, mask);
    give(to, mask);
  };
  let key = 0;
  for (const [j, nodes] of (scheme === "split" ? routes : routes.slice(0, 1)).entries()) {
    const last = nodes.length - 1;
    const random = scheme === "split" || scheme === "random-hop";
    const share = random ? variable(scheme === "split" ? `R${j + 1}` : "R") : 0;
    const link = nodes.slice(1).map((n, i) => variable(`K(${nodes[i]}, ${n})`));
    link.forEach((k, i) => { give(nodes[i], k); give(nodes[i + 1], k); });
    if (random) give(nodes[0], share);
    key ^= random ? share : link[0];
    if (scheme === "destination" || scheme === "central") {
      const to = scheme === "central" ? CENTRAL : nodes[last];
      for (let i = 1; i < last; i++) send(nodes[i], to, link[i - 1] ^ link[i]);
      if (scheme === "central" && last > 1) send(CENTRAL, nodes[last], link[0] ^ link[last - 1]);
    } else {
      // Hop i carries the key under link i's key; the first link's own key needs no message on the first hop.
      for (let i = random ? 0 : 1; i < last; i++) send(nodes[i], nodes[i + 1], (random ? share : link[0]) ^ link[i]);
    }
  }
  for (const end of [routes[0][0], routes[0][routes[0].length - 1]]) knows.delete(end);
  return { variables, key, knows, sent };
}

/** The fewest-term way found to XOR `terms` into `target`, or null when no XOR of them gives it. */
export function combine(terms: readonly Term[], target: number): Term[] | null {
  // Gaussian elimination, each row carrying which terms made it.
  const rows: { mask: number; from: bigint }[] = [];
  const reduce = (mask: number, from: bigint) => {
    for (const r of rows) if ((mask ^ r.mask) >>> 0 < mask >>> 0) { mask ^= r.mask; from ^= r.from; }
    return { mask, from };
  };
  terms.forEach((t, i) => {
    const r = reduce(t.mask, 1n << BigInt(i));
    if (r.mask) { rows.push(r); rows.sort((a, b) => (b.mask >>> 0) - (a.mask >>> 0)); }
  });
  const end = reduce(target, 0n);
  return end.mask ? null : terms.filter((_, i) => end.from & (1n << BigInt(i)));
}

/** What the chosen nodes hold together, with the ciphertexts between key managers if those are read too. */
export function held(relay: Relay, nodes: readonly string[], ciphertexts: boolean): Term[] {
  const all = [...nodes.flatMap((n) => relay.knows.get(n) ?? []), ...(ciphertexts ? relay.sent : [])];
  return all.filter((t, i) => all.findIndex((u) => u.mask === t.mask) === i);
}

/** The nodes that can compute the key with nobody's help. */
export function readsAlone(relay: Relay, ciphertexts: boolean): string[] {
  return [...relay.knows.keys()].filter((n) => combine(held(relay, [n], ciphertexts), relay.key));
}

/** A largest set of routes between two nodes that share no node but the ends, shortest routes first. */
export function disjointRoutes(g: RouteGraph, from: string, to: string): string[][] {
  const paths = simplePaths(g, from, to).map((p) => p.nodes)
    .sort((a, b) => a.length - b.length || a.join().localeCompare(b.join()));
  let best: string[][] = [];
  const grow = (at: number, chosen: string[][], used: ReadonlySet<string>) => {
    if (chosen.length > best.length) best = chosen;
    for (let i = at; i < paths.length; i++) {
      const inner = paths[i].slice(1, -1);
      if (inner.some((n) => used.has(n)) || (inner.length === 0 && chosen.some((c) => c.length === 2))) continue;
      grow(i + 1, [...chosen, paths[i]], new Set([...used, ...inner]));
    }
  };
  grow(0, [], new Set());
  return best;
}

export interface PairRoutes { from: string; to: string; routes: string[][] }

/** Every pair of nodes with a route but no link of their own: the pairs that need a relay. */
export function relayedPairs(g: RouteGraph): PairRoutes[] {
  const linked = new Set(g.links.flatMap((l) => [`${l.a}|${l.b}`, `${l.b}|${l.a}`]));
  return g.nodes.flatMap((from, i) => g.nodes.slice(i + 1).filter((to) => !linked.has(`${from}|${to}`))
    .map((to) => ({ from, to, routes: disjointRoutes(g, from, to) })).filter((p) => p.routes.length > 0));
}
