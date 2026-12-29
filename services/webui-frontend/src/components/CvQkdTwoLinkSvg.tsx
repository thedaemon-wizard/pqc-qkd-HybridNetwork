import type { JSX } from "react";

import { colors } from "../lib/commonStyles";
import { motionSpanMs, transitionFor, type FigureMotion } from "../lib/runMotion";
import { fmtCount, fmtT } from "../lib/sim/cvqkdRunView";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";
import type { BlockResult, RunLink } from "../lib/sim/cvqkdRun";

/** The figure's id, which the page's PNG export captures. */
export const CVQKD_TWO_LINK_SVG_ID = "cvqkd-two-link-svg";

/**
 * Tab B's figure: two independent unidirectional CV-QKD links, Alice to Bob on fibre 1 (WDM band 1) and Bob to Alice
 * on fibre 2 (WDM band 2). Each lane is one direction only; no quantum state goes round a fibre. Arrows sit in the
 * gaps between boxes, never over a box or its text; while the page's run runs, and once after a Step, a dot runs
 * along each lane once per block by CSS transitions alone (two copies take turns); paused, stopped or with "reduce
 * motion" asked for (`motion` "still", lib/runMotion.ts) nothing moves.
 */
export function cvqkdTwoLinkLabel(ab: BlockResult | null, ba: BlockResult | null): string {
  const head = "Two independent unidirectional CV-QKD links: Alice to Bob on fibre 1, Bob to Alice on fibre 2";
  const one = (b: BlockResult | null, name: string) => b
    ? `${name}: block ${b.index + 1}, ${fmtT(b.estimates.transmittance)} transmittance, ${fmtCount(b.finalBits)} bits counted`
    : `${name}: no block yet`;
  return `${head}; ${one(ab, "Alice to Bob")}; ${one(ba, "Bob to Alice")}`;
}

interface Box { id: string; icon: CvQkdIconKind; x: number; y: number; w: number; h: number; lines: string[] }
interface Lane { id: string; arrow: "right" | "left"; boxes: Box[] }

function lanes(ab: BlockResult | null, ba: BlockResult | null, linkAB: RunLink, linkBA: RunLink, narrow: boolean): { W: number; H: number; lanes: Lane[] } {
  // Alice on the left and Bob on the right on both lanes, as in tab C's figure; fibre 1 runs left to right,
  // fibre 2 right to left.
  const rows: { id: string; arrow: "right" | "left"; items: { id: string; icon: CvQkdIconKind; lines: string[] }[] }[] = [
    { id: "ab", arrow: "right", items: [
      { id: "alice-ab", icon: "laser", lines: ["Alice sends on fibre 1", `Gaussian modulation, V_A = ${linkAB.vA} SNU`] },
      { id: "fibre-ab", icon: "fibre", lines: ["Fibre 1, WDM band 1, Alice to Bob", `T = ${fmtT(linkAB.transmittance)}`] },
      { id: "bob-ab", icon: "detector", lines: ["Bob measures, fibre 1", ab ? `${fmtCount(ab.finalBits)} bits counted` : "no block yet"] },
    ] },
    { id: "ba", arrow: "left", items: [
      { id: "alice-ba", icon: "detector", lines: ["Alice measures, fibre 2", ba ? `${fmtCount(ba.finalBits)} bits counted` : "no block yet"] },
      { id: "fibre-ba", icon: "fibre", lines: ["Fibre 2, WDM band 2, Bob to Alice", `T = ${fmtT(linkBA.transmittance)}`] },
      { id: "bob-ba", icon: "laser", lines: ["Bob sends on fibre 2", `Gaussian modulation, V_B = ${linkBA.vA} SNU`] },
    ] },
  ];
  if (narrow) {
    const W = 360, boxH = 58, gap = 18, top = 44, x = 20, w = W - 40;
    const out: Lane[] = [];
    let y = top;
    for (const row of rows) {
      const boxes: Box[] = [];
      for (const it of row.items) { boxes.push({ ...it, x, y, w, h: boxH }); y += boxH + gap; }
      out.push({ id: row.id, arrow: row.arrow, boxes });
    }
    return { W, H: y + 14, lanes: out };
  }
  const W = 880, boxH = 64, gapX = 18, gapY = 12, top = 44, margin = 12;
  const out: Lane[] = [];
  rows.forEach((row, r) => {
    const w = (W - 2 * margin - (row.items.length - 1) * gapX) / row.items.length;
    const boxes: Box[] = row.items.map((it, i) => ({ ...it, x: margin + i * (w + gapX), y: top + r * (boxH + gapY), w, h: boxH }));
    out.push({ id: row.id, arrow: row.arrow, boxes });
  });
  return { W, H: top + 2 * (boxH + gapY) + 16, lanes: out };
}

function rail(lane: Lane, narrow: boolean): { from: { x: number; y: number }; to: { x: number; y: number } } {
  const first = lane.boxes[0], last = lane.boxes[lane.boxes.length - 1];
  let a: { x: number; y: number }, b: { x: number; y: number };
  if (narrow) {
    const x = first.x + first.w / 2;
    a = { x, y: first.y + first.h + 8 }; b = { x, y: last.y + last.h + 8 };
  } else {
    const y = first.y + first.h + 8;
    a = { x: first.x + first.w / 2, y }; b = { x: last.x + last.w / 2, y };
  }
  return lane.arrow === "right" ? { from: a, to: b } : { from: b, to: a };
}

/** The arrow in the gap between two neighbouring boxes, pointing the lane's way. */
function arrowBetween(a: Box, b: Box, dir: "right" | "left", narrow: boolean, lit: boolean): JSX.Element {
  const opacity = lit ? 1 : 0.35;
  if (narrow) {
    const x = a.x + a.w / 2;
    const [y0, y1] = dir === "right" ? [a.y + a.h + 3, b.y - 3] : [b.y - 3, a.y + a.h + 3];
    return <line data-arrow x1={x} y1={y0} x2={x} y2={y1} stroke={colors.accent} strokeWidth={2} opacity={opacity}
                 markerEnd="url(#cvqkd-two-link-arrow)" />;
  }
  const y = a.y + a.h / 2;
  const [x0, x1] = dir === "right" ? [a.x + a.w + 3, b.x - 3] : [b.x - 3, a.x + a.w + 3];
  return <line data-arrow x1={x0} y1={y} x2={x1} y2={y} stroke={colors.accent} strokeWidth={2} opacity={opacity}
               markerEnd="url(#cvqkd-two-link-arrow)" />;
}

export default function CvQkdTwoLinkSvg({ ab, ba, linkAB, linkBA, blocks, periodMs, motion, narrow }: {
  ab: BlockResult | null;
  ba: BlockResult | null;
  linkAB: RunLink;
  linkBA: RunLink;
  blocks: number;
  periodMs: number;
  /** Whether it may move: the page's one status (lib/runMotion.ts). */
  motion: FigureMotion;
  narrow: boolean;
}) {
  const v = lanes(ab, ba, linkAB, linkBA, narrow);
  const turn = blocks % 2;
  const span = motionSpanMs(periodMs);
  const still = motion === "still";
  const lit = blocks > 0;
  const label = cvqkdTwoLinkLabel(ab, ba);
  const font = narrow ? 13 : 12, title = narrow ? 14 : 13, line = narrow ? 17 : 16;
  return (
    <svg id={CVQKD_TWO_LINK_SVG_ID} data-two-link-svg data-layout={narrow ? "narrow" : "wide"} data-block={blocks} data-motion={motion}
         data-lit={lit ? "true" : "false"} role="img" aria-label={label}
         viewBox={`0 -22 ${v.W} ${v.H + 22}`} width="100%" style={{ display: "block", maxWidth: v.W }}>
      <defs>
        <marker id="cvqkd-two-link-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L10,5 L0,10 z" fill={colors.accent} />
        </marker>
      </defs>
      <text x={v.W / 2} y={-5} textAnchor="middle" fontSize={narrow ? 12 : 15} fontWeight={600} fill={colors.warn}>A simulation in your browser, not a measurement</text>
      <text x={narrow ? 12 : 10} y={22} fontSize={title} fontWeight={700} fill={colors.textPri}>
        {ab || ba ? `Two independent unidirectional links, block ${Math.max(ab ? ab.index + 1 : 0, ba ? ba.index + 1 : 0)}` : "Two independent unidirectional links"}
      </text>
      {v.lanes.map((lane, li) => {
        const r = rail(lane, narrow);
        return (
          <g key={lane.id} data-lane={lane.id}>
            {lane.boxes.map((box, bi) => (
              <g key={box.id} data-box={box.id}>
                <rect x={box.x} y={box.y} width={box.w} height={box.h} rx={6}
                      fill={colors.panelDark} stroke={colors.border} strokeWidth={1} />
                <CvQkdIcon kind={box.icon} x={box.x + 8} y={box.y + 10} size={narrow ? 16 : 20} lit={lit} />
                {box.lines.map((t, k) => (
                  <text key={k} x={box.x + (narrow ? 30 : 34)} y={box.y + 24 + k * line} fontSize={font}
                        fill={k === 0 ? colors.textPri : colors.textSec}>{t}</text>
                ))}
              </g>
            ))}
            {lane.boxes.slice(0, -1).map((box, bi) => (
              <g key={`arrow-${bi}`} data-gap>
                {arrowBetween(box, lane.boxes[bi + 1], lane.arrow, narrow, lit)}
              </g>
            ))}
            {[0, 1].map((copy) => (
              <circle key={`dot-${copy}`} data-dot data-lane-dot={lane.id} data-copy={copy} r={4}
                      cx={copy === turn ? r.from.x : r.to.x} cy={copy === turn ? r.from.y : r.to.y}
                      fill={colors.accent} opacity={!still && lit && copy === turn ? 1 : 0}
                      style={{ transition: transitionFor(motion, `transform ${span}ms linear, opacity ${span}ms linear`) }}
                      transform={`translate(${(copy === turn ? r.to.x : r.from.x) - (copy === turn ? r.from.x : r.to.x)}, ${(copy === turn ? r.to.y : r.from.y) - (copy === turn ? r.from.y : r.to.y)})`} />
            ))}
            {li === 0 && narrow === false && (
              <text x={lane.boxes[0].x} y={lane.boxes[0].y + lane.boxes[0].h + 20} fontSize={11} fill={colors.textMute}>
                {lane.id === "ab" ? "One direction only: Alice → Bob" : "One direction only: Bob → Alice"}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}
