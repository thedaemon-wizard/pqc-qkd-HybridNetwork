/**
 * The replay of /protocol-lab's "Routing on levels instead of numbers" (lib/sim/protocolLab/levelRouting.ts):
 * one step per decision whose two routes differ, in the order the draws made them, and the line each step reads
 * out. `src/components/LevelRoutingSvg.tsx` draws a step; `useReplay` steps through them (docs/lab-diagrams-design.md
 * section 2: the page computes first, the figure replays).
 */
import type { Comparison, Example } from "../sim/protocolLab/levelRouting";
import type { TopologyPreset } from "../sim/protocolLab/publishedNetworks";
import type { ReplayStep } from "./replay";

/**
 * Bits in the unit they read best in, to three significant figures: 2,810 bits is "2.81 kbit". Rounded before the
 * unit is chosen, so 999.7 bits reads "1 kbit", not "1000 bit".
 */
export function formatBits(bits: number): string {
  const r = Number(bits.toPrecision(3));
  const [v, unit] = r >= 1e6 ? [r / 1e6, "Mbit"] : r >= 1e3 ? [r / 1e3, "kbit"] : [r, "bit"];
  return `${Number(v.toPrecision(3))} ${unit}`;
}

/** A rate in the same way: 12.7 bit/s, 1.69 kbit/s, 2.58 Mbit/s. */
export function formatBitRate(bps: number): string {
  return `${formatBits(bps)}/s`;
}

/** A share as a percentage: two significant figures below 10 %, whole numbers above, so 0.0004 reads 0.04 %, not 0 %. */
export function formatShare(share: number): string {
  const pct = share * 100;
  return `${pct >= 10 ? Math.round(pct) : Number(pct.toPrecision(2))} %`;
}

/** A route as the page writes it, with the preset's node labels. */
export function routeText(preset: TopologyPreset, nodes: readonly string[]): string {
  return nodes.map((id) => preset.nodes.find((n) => n.id === id)?.label ?? id).join(" > ");
}

/** What each controller took and what it can relay, as the replay's line says it. */
export function exampleLines(preset: TopologyPreset, ex: Example): { numbers: string; levels: string } {
  const { byNumbers: n, byLevels: l, share } = ex.decision;
  return {
    numbers: `By the numbers: ${routeText(preset, n.nodes)}; its weakest link, ${n.weakestBitsLink}, can relay ${formatBits(n.weakestBits)} in the next minute.`,
    levels: `By the levels: ${routeText(preset, l.nodes)}; weakest level ${l.weakestLevel}, on ${l.weakestLevelLink}; it can relay ${formatBits(l.weakestBits)}, ${formatShare(share)} of that.`,
  };
}

/**
 * The same, shortened for the band under the figure, with node ids as the main drawing's band writes a route
 * ("Route: K1 > K2 > O2"), and wrapped to `maxChars` so no line runs past the figure's width.
 */
export function exampleBand(ex: Example, maxChars: number): { numbers: string[]; levels: string[] } {
  const { byNumbers: n, byLevels: l, share } = ex.decision;
  return {
    numbers: wrapWords(`Numbers: ${n.nodes.join(" > ")}: ${formatBits(n.weakestBits)} in the next minute`, maxChars),
    levels: wrapWords(`Levels: ${l.nodes.join(" > ")}: level ${l.weakestLevel}, ${formatBits(l.weakestBits)} (${formatShare(share)} of it)`, maxChars),
  };
}

/** Words into lines of at most `maxChars` characters; a word longer than that keeps a line of its own. */
export function wrapWords(text: string, maxChars: number): string[] {
  const lines: string[] = [];
  let line = "";
  for (const w of text.split(" ")) {
    if (line && line.length + 1 + w.length > maxChars) { lines.push(line); line = w; }
    else line = line ? `${line} ${w}` : w;
  }
  if (line) lines.push(line);
  return lines;
}

export function levelRoutingSteps(preset: TopologyPreset, c: Comparison): ReplayStep[] {
  const label = (id: string) => preset.nodes.find((n) => n.id === id)?.label ?? id;
  return c.examples.map((ex) => {
    const d = ex.decision;
    const lines = exampleLines(preset, ex);
    return {
      label: `Draw ${d.trial + 1}: ${label(d.from)} to ${label(d.to)}`,
      text: `Draw ${d.trial + 1}, ${label(d.from)} to ${label(d.to)}. ${lines.numbers} ${lines.levels}`,
      lights: [...new Set([...d.byNumbers.linkIds, ...d.byLevels.linkIds])],
    };
  });
}
