import { colors } from "../lib/commonStyles";
import { fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";
import type { TwoWayParams, twoWaySummary } from "../lib/sim/cvqkdTwoWay";

/** The figure's id, which the page's PNG export captures. */
export const CVQKD_TWO_WAY_SVG_ID = "cvqkd-two-way-svg";

/**
 * Tab C's figure: the improved two-way CV-QKD protocol in continuous-mode form (Sun et al., arXiv:2601.19348v1).
 * Bob prepares a continuous-mode coherent state (ξ_B) and sends it to Alice; Alice interferes it with her own state
 * (ξ_A) through a beam splitter of transmittance T_A; Alice measures one output with homodyne detection and sends the
 * other back to Bob, who measures it with heterodyne detection (T_B = 1/2). The quantum layer is two-way: states go
 * Bob to Alice and back Alice to Bob. Arrows sit in the gaps between boxes, never over a box or its text; with motion
 * allowed a dot runs along each lane once per block by CSS transitions alone, and with "reduce motion" asked for
 * nothing moves.
 */
export function cvqkdTwoWayLabel(summary: ReturnType<typeof twoWaySummary> | null): string {
  const head = "The improved two-way CV-QKD protocol: Bob sends a continuous-mode state to Alice, Alice interferes it "
    + "with her own through a beam splitter T_A, measures one output with homodyne detection and sends the other back "
    + "to Bob, who measures it with heterodyne detection";
  return summary ? `${head}; T = ${fmtT(summary.T)}, ηm_AB = ${fmtT(summary.eta.ab)}, σ_SNU = ${fmtSnu(summary.sigmaSnu)}, I_AB = ${fmtT(summary.iab)} bits per symbol` : head;
}

interface Box { id: string; icon: CvQkdIconKind; x: number; y: number; w: number; h: number; lines: string[] }
interface Lane { id: string; arrow: "right" | "left"; boxes: Box[] }

function lanes(summary: ReturnType<typeof twoWaySummary> | null, p: TwoWayParams, narrow: boolean): { W: number; H: number; lanes: Lane[] } {
  // As the paper's Fig. 1 draws it: Alice on the left, Bob on the right; Bob's state goes to Alice along the top,
  // and the beam splitter's other output comes back to Bob along the bottom, Alice measuring her own output.
  const rows: { id: string; arrow: "right" | "left"; items: { id: string; icon: CvQkdIconKind; lines: string[] }[] }[] = [
    { id: "forward", arrow: "left", items: [
      { id: "alice-bs", icon: "beamSplitter", lines: ["Alice interferes ξ_B with her ξ_A", `beam splitter T_A = ${fmtT(p.TA)}`] },
      { id: "fibre-ba", icon: "fibre", lines: ["Fibre, Bob to Alice", `T = ${fmtT(summary?.T ?? 0)}`] },
      { id: "bob-prepare", icon: "laser", lines: ["Bob prepares coherent state ξ_B", `V_B = ${fmtSnu(p.VB)} SNU`] },
    ] },
    { id: "return", arrow: "right", items: [
      { id: "alice-homodyne", icon: "detector", lines: ["Alice: homodyne on one output", "the other goes back to Bob"] },
      { id: "fibre-ab", icon: "fibre", lines: ["The other output returns, Alice to Bob", "same fibre"] },
      { id: "bob-heterodyne", icon: "heterodyne", lines: ["Bob measures it: heterodyne", "a T_B = 1/2 splitter, two detectors"] },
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

export default function CvQkdTwoWaySvg({ summary, params, blocks, periodMs, reducedMotion, narrow }: {
  summary: ReturnType<typeof twoWaySummary> | null;
  params: TwoWayParams;
  blocks: number;
  periodMs: number;
  reducedMotion: boolean;
  narrow: boolean;
}) {
  const v = lanes(summary, params, narrow);
  const turn = blocks % 2;
  const span = Math.max(200, Math.min(periodMs, 2400) * 0.8);
  const lit = blocks > 0;
  const label = cvqkdTwoWayLabel(summary);
  const font = narrow ? 13 : 12, title = narrow ? 14 : 13, line = narrow ? 17 : 16;
  return (
    <svg id={CVQKD_TWO_WAY_SVG_ID} data-two-way-svg data-layout={narrow ? "narrow" : "wide"} data-block={blocks}
         data-lit={lit ? "true" : "false"} role="img" aria-label={label}
         viewBox={`0 0 ${v.W} ${v.H}`} width="100%" style={{ display: "block", maxWidth: v.W }}>
      <defs>
        <marker id="cvqkd-two-way-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L10,5 L0,10 z" fill={colors.accent} />
        </marker>
      </defs>
      <text x={narrow ? 12 : 10} y={22} fontSize={title} fontWeight={700} fill={colors.textPri}>
        {blocks > 0 ? `The improved two-way CV-QKD protocol, block ${blocks}` : "The improved two-way CV-QKD protocol"}
      </text>
      {v.lanes.map((lane, li) => {
        const r = rail(lane, narrow);
        return (
          <g key={lane.id} data-lane={lane.id}>
            {lane.boxes.map((box) => (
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
                      fill={colors.accent} opacity={!reducedMotion && lit && copy === turn ? 1 : 0}
                      style={{ transition: reducedMotion ? "none" : `transform ${span}ms linear, opacity ${span}ms linear` }}
                      transform={`translate(${(copy === turn ? r.to.x : r.from.x) - (copy === turn ? r.from.x : r.to.x)}, ${(copy === turn ? r.to.y : r.from.y) - (copy === turn ? r.from.y : r.to.y)})`} />
            ))}
          </g>
        );
      })}
    </svg>
  );
}
