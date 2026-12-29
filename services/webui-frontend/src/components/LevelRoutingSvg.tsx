import { useEffect, useMemo, useRef } from "react";
import { colors } from "../lib/commonStyles";
import { formatBits } from "../lib/replay/levelRoutingSteps";
import { replayLine, shownUpTo, type ReplayStep } from "../lib/replay/replay";
import type { Example } from "../lib/sim/protocolLab/levelRouting";
import {
  CAPTION_TEMPLATE, HOP_DRAW_MS, ROUTE_OFFSET, hopSegments, levelRoutingBand, type HopSegment,
} from "../lib/sim/protocolLab/levelRoutingView";
import type { TopologyPreset } from "../lib/sim/protocolLab/publishedNetworks";
import {
  BAND_LINE_PX, COMPACT_BAND_LINE_PX, COMPACT_LABEL_FONT_PX, EDGE_FONT_PX, LABEL_FONT_PX, bandHeight, linkEnds,
  nodeBox, placeEdgeLabels,
} from "../lib/sim/protocolLab/view";

/**
 * /protocol-lab's level-routing figure: the network's layout, and one decision the page replays -- the route the
 * numbers controller took in green and the one the levels controller took in amber, each traced hop by hop from the
 * first node, beside the links so that a link both take shows both. Each link carries the level its controller read
 * and what it can relay in the next minute, for the draw shown. The page computed every decision before the figure
 * replays them (docs/lab-diagrams-design.md section 2).
 *
 * The tracing is the Web Animations API on the hop lines, started when the step changes and cancelled when it changes
 * again or the figure goes, so leaving the tab leaves nothing running; with "reduce motion" asked for, nothing is
 * traced and each step shows at once. Before the first step, or with no step, only the layout is drawn.
 *
 * Its text alternative is its title and the replay's line, so it changes with the step.
 */
export default function LevelRoutingSvg({ id, title, preset, steps, examples, cursor: asked, compact, reducedMotion, playing }: {
  playing?: boolean;
  id: string;
  title: string;
  preset: TopologyPreset;
  steps: readonly ReplayStep[];
  examples: readonly Example[];
  cursor: number;
  compact: boolean;
  reducedMotion: boolean;
}) {
  const cursor = shownUpTo(steps, asked);
  const ex = cursor >= 0 ? examples[cursor] : undefined;
  const [W, H] = preset.viewBox;
  const nodeFont = compact ? COMPACT_LABEL_FONT_PX : LABEL_FONT_PX;
  const places = useMemo(() => placeEdgeLabels(preset, () => CAPTION_TEMPLATE), [preset]);
  const routes = useMemo(() => (ex ? {
    numbers: hopSegments(preset, ex.decision.byNumbers, -1, compact ? ROUTE_OFFSET * 1.8 : ROUTE_OFFSET),
    levels: hopSegments(preset, ex.decision.byLevels, 1, compact ? ROUTE_OFFSET * 1.8 : ROUTE_OFFSET),
  } : null), [preset, ex, compact]);
  const band = levelRoutingBand(preset, ex, compact);
  // As tall as the longest band of the run, so the figure keeps its height from one step to the next.
  const bandRows = useMemo(() => Math.max(band.length, ...examples.map((e) => levelRoutingBand(preset, e, compact).length)),
    [preset, examples, compact, band.length]);
  const bandLine = compact ? COMPACT_BAND_LINE_PX : BAND_LINE_PX;
  const bandH = bandHeight(bandRows, compact);
  const ends = new Set(ex ? [ex.decision.from, ex.decision.to] : []);
  const label = `${title}. ${replayLine(steps, { count: steps.length, cursor: asked, playing: false })}`;

  // Trace the step's two routes hop by hop. Keyed on the step, so a change of step cancels the last one's tracing.
  const svg = useRef<SVGSVGElement>(null);
  useEffect(() => {
    const root = svg.current;
    if (!root || reducedMotion || !ex || typeof (root as unknown as { animate?: unknown }).animate !== "function") return undefined;
    const running: Animation[] = [];
    root.querySelectorAll<SVGLineElement>("line[data-hop]").forEach((el) => {
      const len = Number(el.dataset.length) || 1;
      const hop = Number(el.dataset.hop) || 0;
      running.push(el.animate(
        [{ strokeDasharray: `${len} ${len}`, strokeDashoffset: len }, { strokeDasharray: `${len} ${len}`, strokeDashoffset: 0 }],
        { duration: HOP_DRAW_MS, delay: hop * HOP_DRAW_MS, easing: "ease-in-out", fill: "backwards" },
      ));
    });
    return () => running.forEach((a) => a.cancel());
  }, [ex, reducedMotion, routes]);

  const route = (segs: HopSegment[], which: "numbers" | "levels") => (
    <g data-route={which}>
      {segs.map((s) => (
        <line key={`${which}-${s.hop}`} data-hop={s.hop} data-length={s.length.toFixed(1)} data-link={s.linkId}
              x1={s.x1} y1={s.y1} x2={s.x2} y2={s.y2}
              stroke={which === "numbers" ? colors.success : colors.warn} strokeWidth={compact ? 6 : 3.5} strokeLinecap="round" strokeDasharray={which === "levels" ? "7 8" : undefined} />
      ))}
    </g>
  );

  return (
    <svg ref={svg} id={id} viewBox={`0 0 ${W} ${H + bandH}`} role="img" aria-label={label} data-cursor={cursor}
         data-replay-what="the decisions whose routes differ" data-playing={playing ? "true" : "false"}
         style={{ width: "100%", height: "auto", display: "block", background: colors.panelDark, borderRadius: 8 }}>
      {preset.links.map((l) => {
        const e = linkEnds(preset, l, nodeFont);
        return <line key={l.id} x1={e.x1} y1={e.y1} x2={e.x2} y2={e.y2} stroke={colors.borderLt}
                     strokeWidth={compact ? 3 : 2} strokeDasharray={l.kind === "qkd" ? undefined : "6 4"} />;
      })}
      {routes && route(routes.numbers, "numbers")}
      {routes && route(routes.levels, "levels")}
      {!compact && ex && preset.links.filter((l) => l.kind === "qkd").map((l) => {
        const p = places.get(l.id)!;
        const drawn = ex.links[l.id];
        const onBoth = ex.decision.byNumbers.linkIds.includes(l.id) && ex.decision.byLevels.linkIds.includes(l.id);
        const on = ex.decision.byNumbers.linkIds.includes(l.id) ? colors.success
          : ex.decision.byLevels.linkIds.includes(l.id) ? colors.warn : colors.border;
        return (
          <g key={l.id} data-caption={l.id}>
            <rect x={p.x} y={p.y} width={p.w} height={p.h} rx={3} fill={colors.panelDark}
                  stroke={onBoth ? colors.textSec : on} strokeWidth={on === colors.border ? 0.75 : 1.5} />
            <text x={p.cx} y={p.cy + EDGE_FONT_PX / 3} textAnchor="middle" fontSize={EDGE_FONT_PX} fill={colors.textSec}>
              {drawn ? `level ${drawn.level} · ${formatBits(drawn.supplyBits)}` : ""}
            </text>
          </g>
        );
      })}
      {preset.nodes.map((n) => {
        const b = nodeBox(n, nodeFont);
        const end = ends.has(n.id);
        return (
          <g key={n.id}>
            <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={5} fill={colors.panelBg}
                  stroke={end ? colors.success : colors.accent} strokeWidth={end ? 2.5 : 1.5} />
            <text x={n.x} y={n.y + nodeFont / 3} textAnchor="middle" fontSize={nodeFont} fill={colors.textPri}>{n.label}</text>
          </g>
        );
      })}
      {band.map((line, i) => (
        <text key={i} x={W / 2} y={H + bandLine * (i + 1)} textAnchor="middle" fontSize={compact ? 18 : EDGE_FONT_PX}
              fontWeight={line.tone === "note" ? 600 : 400} data-band={line.tone}
              fill={line.tone === "note" ? colors.textPri : line.tone === "numbers" ? colors.success : colors.warn}>{line.text}</text>
      ))}
    </svg>
  );
}
