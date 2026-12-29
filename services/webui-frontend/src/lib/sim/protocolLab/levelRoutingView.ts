/**
 * Where /protocol-lab's level-routing figure draws its two routes. Pure, so the
 * geometry is tested without a DOM.
 *
 * Both routes start at the same node and may share links, in the same direction
 * or not. Each hop is drawn on its own, beside the link and on a fixed side of
 * it: the numbers route on one side of the line from the link's `a` to its `b`,
 * the level route on the other, whichever way a route crosses it. A shared link
 * then shows both, and neither hides the other.
 */
import { exampleBand } from "../../replay/levelRoutingSteps";
import type { Comparison, Example } from "./levelRouting";
import type { TopologyPreset } from "./publishedNetworks";
import { COMPACT_LABEL_FONT_PX, EDGE_FONT_PX, LABEL_FONT_PX, linkEnds } from "./view";

export interface HopSegment {
  linkId: string;
  /** 0-based hop along the route. */
  hop: number;
  x1: number; y1: number; x2: number; y2: number;
  length: number;
}

/** The route's hops, from its first node, each drawn `offset` units to `side` of its link. */
export function hopSegments(preset: TopologyPreset, route: { nodes: readonly string[]; linkIds: readonly string[] },
                            side: -1 | 1, offset: number): HopSegment[] {
  const at = (id: string) => {
    const n = preset.nodes.find((x) => x.id === id);
    if (!n) throw new Error(`${preset.meta.id} has no node ${id}`);
    return n;
  };
  return route.linkIds.map((id, hop) => {
    const l = preset.links.find((x) => x.id === id);
    if (!l) throw new Error(`${preset.meta.id} has no link ${id}`);
    const [a, b] = [at(l.a), at(l.b)];
    const len = Math.hypot(b.x - a.x, b.y - a.y) || 1;
    // The link's own normal, from a to b: the same side for both directions of travel.
    const nx = (-(b.y - a.y) / len) * side * offset;
    const ny = ((b.x - a.x) / len) * side * offset;
    const [from, to] = [at(route.nodes[hop]), at(route.nodes[hop + 1])];
    return {
      linkId: id, hop,
      x1: from.x + nx, y1: from.y + ny, x2: to.x + nx, y2: to.y + ny,
      length: Math.hypot(to.x - from.x, to.y - from.y),
    };
  });
}

/** The circle around a demand's number, in viewBox units. */
export const DEMAND_NUMBER_R = { wide: 7.5, compact: 10 };
/** Where the first to the fifth demand's number stands on the part of a link that shows, counted from the link's own end `a`, whichever way the demand
 *  goes. Beside captions they keep to the ends; without them they use the whole link, and neighbours, whose lines are closest, stand far apart. */
const NUMBER_AT = { wide: [0, 1, 0.15, 0.85, 0.3], compact: [0, 0.75, 0.25, 1, 0.5] };
export function demandNumberAt(preset: TopologyPreset, linkId: string, demand: number, offset: number, compact: boolean): { x: number; y: number } {
  const form = compact ? "compact" : "wide", r = DEMAND_NUMBER_R[form];
  const e = linkEnds(preset, preset.links.find((l) => l.id === linkId)!, compact ? COMPACT_LABEL_FONT_PX : LABEL_FONT_PX);
  const [dx, dy] = [e.x2 - e.x1, e.y2 - e.y1], len = Math.hypot(dx, dy);
  const along = len > 2 * r ? r + NUMBER_AT[form][demand - 1] * (len - 2 * r) : len / 2;
  return { x: e.x1 + (dx * along - dy * offset) / len, y: e.y1 + (dy * along + dx * offset) / len };
}

/** The longest caption the figure writes, which every plate is sized for: a level and a supply (formatBits). */
export const CAPTION_TEMPLATE = "level 5 · 1.55 Mbit";
/** The first line under the network: what the drawing is, in the figure so that a capture of it says so. */
export const LEVEL_ROUTING_BAND = "Simulation in your browser: drawn readings on this layout, not any network's data.";
/** The section's table of comparisons as rows for a file: what each link reports, on the same draws. */
export function levelsCsvRows(comparisons: readonly Comparison[]): Record<string, unknown>[] {
  return comparisons.map((c) => ({
    network: c.presetId, levels_each_link_reports: c.table, upside_down: c.upsideDown, draws: c.trials, seed: c.seed,
    decisions: c.decisions, routes_differ: c.differ, mean_share: c.meanShare,
    median_share_where_they_differ: c.medianShareWhereDiffer, lowest_share: c.lowestShare,
  }));
}

/** How far each route is drawn beside its links, in viewBox units, so a link both routes take shows both. */
export const ROUTE_OFFSET = 3.5;
/** How long one hop takes to draw, in ms: a step's two routes are traced from their first node outwards. */
export const HOP_DRAW_MS = 420;
/**
 * Width of one band glyph, in em, for wrapping its lines: wider than the 0.56 em the captions are sized with
 * (view.ts), because the band writes routes in node ids, which are capitals.
 */
const BAND_GLYPH_EM = 0.66;

/** The band's lines: what the drawing is, then each controller's route, wrapped to the figure's width. */
export function levelRoutingBand(preset: TopologyPreset, ex: Example | undefined, compact: boolean): { text: string; tone: "note" | "numbers" | "levels" }[] {
  if (compact) return [{ text: LEVEL_ROUTING_BAND.split(":")[0], tone: "note" }];
  const maxChars = Math.floor(preset.viewBox[0] / (BAND_GLYPH_EM * EDGE_FONT_PX)) - 2;
  const b = ex ? exampleBand(ex, maxChars) : { numbers: [], levels: [] };
  return [
    { text: LEVEL_ROUTING_BAND, tone: "note" },
    ...b.numbers.map((text) => ({ text, tone: "numbers" as const })),
    ...b.levels.map((text) => ({ text, tone: "levels" as const })),
  ];
}
