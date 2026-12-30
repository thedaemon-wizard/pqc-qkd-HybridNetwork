import type { JSX } from "react";

import { colors } from "../lib/commonStyles";
import { motionSpanMs, transitionFor, type FigureMotion } from "../lib/runMotion";
import { fmtShort, fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";
import { STAGE_BOX, stageAt, type TwoWayStage } from "../lib/sim/cvqkdTwoWayStages";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";
import type { TwoWayParams, twoWaySummary } from "../lib/sim/cvqkdTwoWay";

/** The figure's id, which the page's PNG export captures. */
export const CVQKD_TWO_WAY_SVG_ID = "cvqkd-two-way-svg";
/** What the figure's readout says before the first stage. */
export const TWO_WAY_WAITING = "No stage yet: press Run or Step to go through the protocol stage by stage.";

/**
 * Tab C's figure: the improved two-way CV-QKD protocol in continuous-mode form (Sun et al., Symmetry 18, 382, 2026).
 * Bob prepares a continuous-mode coherent state (ξ_B) and sends it to Alice; Alice interferes it with her own state
 * (ξ_A) through a beam splitter of transmittance T_A; Alice measures one output with homodyne detection and sends the
 * other back to Bob, who measures it with heterodyne detection (T_B = 1/2); the disclosed signals are then compared
 * and the key rate follows. The quantum layer is two-way: states go Bob to Alice and back Alice to Bob.
 *
 * The page's stage run (lib/sim/stageRunner.ts) lights one stage a tick, in the order of the protocol
 * (lib/sim/cvqkdTwoWayStages.ts): its box is outlined, the boxes before it in the cycle keep their icons lit, and the
 * readout under the figure gives the stage's values, the model's at the parameters set. A dot crosses the fibre in
 * the two legs' stages and runs to the key rate in its stage, by CSS transitions alone, while the run runs and once
 * after a Step; paused, stopped or with "reduce motion" asked for (`motion` "still") nothing moves. Arrows sit in the
 * gaps between boxes, never over a box or its text.
 */
export function cvqkdTwoWayLabel(summary: ReturnType<typeof twoWaySummary> | null, stage: TwoWayStage | null = null,
                                 count = 8): string {
  const head = "The improved two-way CV-QKD protocol: Bob sends a continuous-mode state to Alice, Alice interferes it "
    + "with her own through a beam splitter T_A, measures one output with homodyne detection and sends the other back "
    + "to Bob, who measures it with heterodyne detection";
  const values = summary ? `; T = ${fmtT(summary.T)}, ηm_AB = ${fmtT(summary.eta.ab)}, σ_SNU = ${fmtSnu(summary.sigmaSnu)}, I_AB = ${fmtT(summary.iab)} bits per symbol` : "";
  const at = stage ? `. Stage ${stage.n} of ${count}: ${stage.title}` : "";
  return `${head}${values}${at}`;
}

interface Box { id: string; icon: CvQkdIconKind; x: number; y: number; w: number; h: number; lines: string[] }
interface Lane { id: string; arrow: "right" | "left"; boxes: Box[]; dotStage: string }

function rows(summary: ReturnType<typeof twoWaySummary> | null, p: TwoWayParams) {
  // As the paper's Fig. 1 draws it: Alice on the left, Bob on the right; Bob's state goes to Alice along the top,
  // and the beam splitter's other output comes back to Bob along the bottom, Alice measuring her own output. Under
  // them, what Alice and Bob do over the classical channel after the quantum exchange.
  const rate = (x: number | null | undefined) => (x === null || x === undefined ? "not physical" : fmtT(x));
  return [
    { id: "forward", arrow: "left" as const, dotStage: "forward-leg", items: [
      { id: "alice-bs", icon: "beamSplitter" as const, lines: ["Alice interferes ξ_B with her ξ_A", `beam splitter T_A = ${fmtT(p.TA)}`] },
      { id: "fibre-ba", icon: "fibre" as const, lines: ["Fibre, Bob to Alice", `T = ${fmtT(summary?.T ?? 0)}`] },
      { id: "bob-prepare", icon: "laser" as const, lines: ["Bob prepares coherent state ξ_B", `V_B = ${fmtSnu(p.VB)} SNU`] },
    ] },
    { id: "return", arrow: "right" as const, dotStage: "return-leg", items: [
      { id: "alice-homodyne", icon: "detector" as const, lines: ["Alice: homodyne on one output", "the other goes back to Bob"] },
      { id: "fibre-ab", icon: "fibre" as const, lines: ["The other output returns, Alice to Bob", "same fibre"] },
      { id: "bob-heterodyne", icon: "heterodyne" as const, lines: ["Bob measures it: heterodyne", "a T_B = 1/2 splitter, two detectors"] },
    ] },
    { id: "classical", arrow: "right" as const, dotStage: "key-rate", items: [
      { id: "estimation", icon: "message" as const, lines: ["Parameter estimation, classical channel", `m = ${fmtShort(p.m)} of N = ${fmtShort(p.N)} disclosed`] },
      { id: "key-rate", icon: "key" as const, lines: ["The key rate (Eq. (16))", `ideal ${rate(summary?.idealRate)}, finite size ${rate(summary?.finiteRate)}`] },
    ] },
  ];
}

/** The readout's words, wrapped to lines of at most `perLine` characters. */
function wrap(text: string, perLine: number): string[] {
  const out: string[] = [];
  let line = "";
  for (const w of text.split(" ")) {
    if (line && (line + " " + w).length > perLine) { out.push(line); line = w; } else line = line ? `${line} ${w}` : w;
  }
  if (line) out.push(line);
  return out;
}

/** The readout for a stage: its title, then its values; before the first stage, what to press. */
export function stageReadout(stage: TwoWayStage | null, count: number, narrow: boolean): string[] {
  const per = narrow ? 46 : 118;
  if (!stage) return wrap(TWO_WAY_WAITING, per);
  return [...wrap(`Stage ${stage.n} of ${count}: ${stage.title}.`, per),
          ...wrap(stage.values.map((x) => `${x.name} = ${x.shown} (${x.source})`).join("; "), per)];
}

function layout(summary: ReturnType<typeof twoWaySummary> | null, p: TwoWayParams, stages: readonly TwoWayStage[], narrow: boolean) {
  const r = rows(summary, p);
  // The readout's height is the longest stage's, so the figure keeps its size as the stages go by.
  const readoutLines = Math.max(...[null, ...stages].map((s) => stageReadout(s, stages.length, narrow).length));
  const lineH = narrow ? 17 : 16;
  if (narrow) {
    const W = 360, boxH = 58, gap = 18, top = 44, x = 20, w = W - 40;
    const lanes: Lane[] = [];
    let y = top;
    for (const row of r) {
      const boxes: Box[] = [];
      for (const it of row.items) { boxes.push({ ...it, x, y, w, h: boxH }); y += boxH + gap; }
      lanes.push({ id: row.id, arrow: row.arrow, boxes, dotStage: row.dotStage });
    }
    return { W, H: y + 10 + readoutLines * lineH + 8, lanes, readoutY: y + 14, lineH };
  }
  const W = 880, boxH = 64, gapX = 18, gapY = 12, top = 44, margin = 12;
  const lanes: Lane[] = r.map((row, ri) => {
    const w = (W - 2 * margin - (row.items.length - 1) * gapX) / row.items.length;
    return { id: row.id, arrow: row.arrow, dotStage: row.dotStage,
             boxes: row.items.map((it, i) => ({ ...it, x: margin + i * (w + gapX), y: top + ri * (boxH + gapY), w, h: boxH })) };
  });
  const bottom = top + r.length * (boxH + gapY) + 6;
  return { W, H: bottom + 8 + readoutLines * lineH + 8, lanes, readoutY: bottom + 12, lineH };
}

function rail(lane: Lane, narrow: boolean): { from: { x: number; y: number }; to: { x: number; y: number } } {
  const first = lane.boxes[0], last = lane.boxes[lane.boxes.length - 1];
  if (narrow) {
    const x = first.x + first.w / 2;
    const a = { x, y: first.y + first.h + 8 }, b = { x, y: last.y + last.h + 8 };
    return lane.arrow === "right" ? { from: a, to: b } : { from: b, to: a };
  }
  const y = first.y + first.h + 8;
  const a = { x: first.x + first.w / 2, y }, b = { x: last.x + last.w / 2, y };
  return lane.arrow === "right" ? { from: a, to: b } : { from: b, to: a };
}

function arrowBetween(a: Box, b: Box, dir: "right" | "left", narrow: boolean, lit: boolean): JSX.Element {
  const opacity = lit ? 1 : 0.35;
  if (narrow) {
    const y0 = dir === "right" ? a.y + a.h + 3 : b.y - 3;
    const y1 = dir === "right" ? b.y - 3 : a.y + a.h + 3;
    const x = a.x + a.w / 2;
    return <line data-arrow x1={x} y1={y0} x2={x} y2={y1} stroke={colors.accent} strokeWidth={2} opacity={opacity}
                 markerEnd="url(#cvqkd-two-way-arrow)" />;
  }
  const y = a.y + a.h / 2;
  const x0 = dir === "right" ? a.x + a.w + 3 : b.x - 3;
  const x1 = dir === "right" ? b.x - 3 : a.x + a.w + 3;
  return <line data-arrow x1={x0} y1={y} x2={x1} y2={y} stroke={colors.accent} strokeWidth={2} opacity={opacity}
               markerEnd="url(#cvqkd-two-way-arrow)" />;
}

export default function CvQkdTwoWaySvg({ summary, params, stages, ticks, periodMs, motion, narrow }: {
  summary: ReturnType<typeof twoWaySummary> | null;
  params: TwoWayParams;
  /** The protocol's stages with their values (lib/sim/cvqkdTwoWayStages.ts). */
  stages: readonly TwoWayStage[];
  /** Stages lit since the stage run was last set or reset (lib/sim/stageRunner.ts). */
  ticks: number;
  /** The run's speed: the time a stage is lit (ms). */
  periodMs: number;
  /** Whether it may move: the page's one status (lib/runMotion.ts). */
  motion: FigureMotion;
  narrow: boolean;
}) {
  const v = layout(summary, params, stages, narrow);
  const at = stageAt(ticks, stages.length);
  const stage = at.index >= 0 ? stages[at.index] : null;
  const span = motionSpanMs(periodMs);
  const lit = ticks > 0;
  const label = cvqkdTwoWayLabel(summary, stage, stages.length);
  const currentBox = stage ? STAGE_BOX[stage.id] : null;
  const doneBoxes = new Set(stages.slice(0, Math.max(0, at.index)).map((s) => STAGE_BOX[s.id]));
  const font = narrow ? 13 : 12, title = narrow ? 14 : 13, line = narrow ? 17 : 16;
  const readout = stageReadout(stage, stages.length, narrow);
  return (
    <svg id={CVQKD_TWO_WAY_SVG_ID} data-two-way-svg data-layout={narrow ? "narrow" : "wide"} data-ticks={ticks}
         data-cycle={at.cycle} data-stage={at.stage} data-stage-id={stage ? stage.id : ""} data-motion={motion}
         data-lit={lit ? "true" : "false"} role="img" aria-label={label}
         viewBox={`0 -22 ${v.W} ${v.H + 22}`} width="100%" style={{ display: "block", maxWidth: v.W }}>
      <defs>
        <marker id="cvqkd-two-way-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L10,5 L0,10 z" fill={colors.accent} />
        </marker>
      </defs>
      <text x={v.W / 2} y={-5} textAnchor="middle" fontSize={narrow ? 12 : 15} fontWeight={600} fill={colors.warn}>A simulation in your browser, not a measurement</text>
      <text x={narrow ? 12 : 10} y={22} fontSize={title} fontWeight={700} fill={colors.textPri}>
        {stage ? `The improved two-way CV-QKD protocol, cycle ${at.cycle}, stage ${at.stage} of ${stages.length}`
          : "The improved two-way CV-QKD protocol"}
      </text>
      {v.lanes.map((lane) => {
        const r = rail(lane, narrow);
        const moving = stage !== null && stage.id === lane.dotStage;
        const dotAt = moving ? r.to : r.from;
        return (
          <g key={lane.id} data-lane={lane.id}>
            {lane.boxes.map((box) => {
              const current = box.id === currentBox;
              return (
                <g key={box.id} data-box={box.id} data-lit={current ? "true" : "false"} data-done={doneBoxes.has(box.id) ? "true" : "false"}>
                  <rect x={box.x} y={box.y} width={box.w} height={box.h} rx={6}
                        fill={colors.panelDark} stroke={colors.border} strokeWidth={1} />
                  <rect data-moves="stage" x={box.x} y={box.y} width={box.w} height={box.h} rx={6}
                        fill={colors.accent} fillOpacity={0.12} stroke={colors.accent} strokeWidth={2}
                        style={{ opacity: current ? 1 : 0, transition: transitionFor(motion, current ? "opacity 180ms ease-out" : "opacity 120ms ease-out") }} />
                  <CvQkdIcon kind={box.icon} x={box.x + 8} y={box.y + 10} size={narrow ? 16 : 20} lit={current || doneBoxes.has(box.id)} />
                  {box.lines.map((t, k) => (
                    <text key={k} x={box.x + (narrow ? 30 : 34)} y={box.y + 24 + k * line} fontSize={font}
                          fill={k === 0 ? colors.textPri : colors.textSec}>{t}</text>
                  ))}
                </g>
              );
            })}
            {lane.boxes.slice(0, -1).map((box, bi) => (
              <g key={`arrow-${bi}`} data-gap>
                {arrowBetween(box, lane.boxes[bi + 1], lane.arrow, narrow, lit)}
              </g>
            ))}
            <circle data-dot data-moves="dot" data-lane-dot={lane.id} r={4} cx={0} cy={0} fill={colors.accent}
                    style={{
                      transform: `translate(${dotAt.x}px, ${dotAt.y}px)`, transformBox: "view-box", transformOrigin: "0px 0px",
                      opacity: moving ? 1 : 0,
                      transition: moving ? transitionFor(motion, `transform ${Math.round(span)}ms linear`) : "none",
                    }} />
          </g>
        );
      })}
      {/* Last in the figure, so what changes with the stage is also where the figure ends. */}
      <g data-two-way-readout>
        {readout.map((t, k) => (
          <text key={k} x={narrow ? 12 : 10} y={v.readoutY + k * v.lineH} fontSize={font} fontWeight={k === 0 ? 700 : 400}
                fill={k === 0 ? colors.textPri : colors.textSec}>{t}</text>
        ))}
      </g>
    </svg>
  );
}
