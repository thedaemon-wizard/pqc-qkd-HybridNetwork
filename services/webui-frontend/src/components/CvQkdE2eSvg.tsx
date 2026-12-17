import { colors } from "../lib/commonStyles";
import { fmtCount, fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";
import type { BlockResult, RunLink } from "../lib/sim/cvqkdRun";

/** The figure's id, which the page's PNG export captures. */
export const CVQKD_E2E_SVG_ID = "cvqkd-e2e-svg";

/**
 * /cv-qkd's second figure: one block of the run in both directions. The quantum signal goes Alice to Bob (modulation,
 * fibre, Bob's measurement); the classical messages go Bob to Alice (the disclosed symbols, the reconciliation
 * messages); and the keys the Key Lab can hand out sit at the right end, where /tls and /e2e take one by its ID.
 * This is not a two-way quantum channel: the page says so. Nothing here is measured.
 *
 * The arrows sit in the gaps between the boxes, never over a box or its text. With motion allowed a dot runs along
 * each lane once per block, by CSS transitions alone (two copies of every dot take turns, as the run figure does);
 * with "reduce motion" asked for nothing moves.
 */
export function cvqkdE2eLabel(block: BlockResult | null, keys: number): string {
  const head = "The CV-QKD block in both directions: the quantum signal Alice to Bob, the classical messages Bob to Alice, "
    + "and the keys the Key Lab can hand out";
  return block ? `${head}; block ${block.index + 1}: ${fmtT(block.estimates.transmittance)} transmittance, ${fmtSnu(block.estimates.xi)} SNU excess noise, ${fmtCount(block.finalBits)} bits counted, ${keys} key(s) in the Key Lab` : `${head}; no block yet`;
}

interface Box { id: string; icon: CvQkdIconKind; x: number; y: number; w: number; h: number; lines: string[] }
interface Lane { id: string; arrow: "right" | "left"; boxes: Box[] }

function lanes(block: BlockResult | null, link: RunLink, keys: number, narrow: boolean): { W: number; H: number; lanes: Lane[] } {
  const e = block?.estimates;
  const rows: { id: string; arrow: "right" | "left"; items: { id: string; icon: CvQkdIconKind; lines: string[] }[] }[] = [
    { id: "quantum", arrow: "right", items: [
      { id: "alice", icon: "laser", lines: ["Alice: Gaussian modulation", `V_A = ${fmtSnu(link.vA)} SNU`] },
      { id: "fibre", icon: "fibre", lines: ["Fibre, Alice to Bob", `T = ${fmtT(link.transmittance)}`] },
      { id: "bob", icon: "detector", lines: ["Bob measures", `eta = ${fmtT(link.eta)}`] },
    ] },
    { id: "classical", arrow: "left", items: [
      { id: "estimation", icon: "message", lines: ["Disclosed symbols, Bob to Alice", e ? `${fmtCount(block!.split.disclosed)} disclosed` : "no block yet"] },
      { id: "reconciliation", icon: "message", lines: ["Reconciliation messages, Bob to Alice", e ? `beta = ${fmtT(link.beta)}` : "no block yet"] },
    ] },
    { id: "keys", arrow: "right", items: [
      { id: "keylab", icon: "key", lines: ["Key Lab: keys the run can hand out", `${keys} key(s)`] },
      { id: "consumers", icon: "tunnel", lines: ["/tls and /e2e take one by its ID", "simulated keys; nothing sent"] },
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
  return { W, H: top + 3 * (boxH + gapY) + 16, lanes: out };
}

/** The dot's rail along a lane: below the boxes when wide, beside them when narrow; reversed for a left-going lane. */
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

/** The arrow between two adjacent boxes, drawn in the gap only: never over a box or its text. */
function arrowBetween(a: Box, b: Box, dir: "right" | "left", narrow: boolean, lit: boolean): JSX.Element {
  const opacity = lit ? 1 : 0.35;
  if (narrow) {
    // Stacked boxes: a right-going lane's arrow points down in the gap; a left-going lane's arrow points up.
    const y0 = dir === "right" ? a.y + a.h + 3 : b.y - 3;
    const y1 = dir === "right" ? b.y - 3 : a.y + a.h + 3;
    const x = a.x + a.w / 2;
    return <line data-arrow x1={x} y1={y0} x2={x} y2={y1} stroke={colors.accent} strokeWidth={2} opacity={opacity}
                 markerEnd="url(#cvqkd-e2e-arrow)" />;
  }
  const y = a.y + a.h / 2;
  const x0 = dir === "right" ? a.x + a.w + 3 : b.x - 3;
  const x1 = dir === "right" ? b.x - 3 : a.x + a.w + 3;
  return <line data-arrow x1={x0} y1={y} x2={x1} y2={y} stroke={colors.accent} strokeWidth={2} opacity={opacity}
               markerEnd="url(#cvqkd-e2e-arrow)" />;
}

export default function CvQkdE2eSvg({ block, link, keys, blocks, periodMs, narrow, reducedMotion }: {
  block: BlockResult | null; link: RunLink; keys: number;
  /** Blocks computed so far: its parity picks which copy of each moving dot shows this block. */
  blocks: number;
  /** The time the figure takes over one block (ms). */
  periodMs: number;
  narrow: boolean;
  reducedMotion: boolean;
}) {
  const v = lanes(block, link, keys, narrow);
  const label = cvqkdE2eLabel(block, keys);
  const turn = blocks % 2;
  const span = Math.max(200, Math.min(periodMs, 2400) * 0.8);
  const lit = block !== null;
  return (
    <svg id={CVQKD_E2E_SVG_ID} viewBox={`0 0 ${v.W} ${v.H}`} width="100%" role="img" aria-label={label}
         data-block={block ? String(block.index + 1) : "0"} data-keys={String(keys)}
         data-layout={narrow ? "narrow" : "wide"}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8, maxWidth: narrow ? 460 : undefined,
                  margin: narrow ? "0 auto" : undefined }}>
      <defs>
        <marker id="cvqkd-e2e-arrow" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">
          <path d="M0,0 L8,4 L0,8 z" fill={colors.accent} />
        </marker>
      </defs>
      <text x={v.W / 2} y={20} textAnchor="middle" fontSize={narrow ? 12 : 13} fontWeight={600} fill={colors.warn}>
        A simulation in your browser, not a measurement
      </text>
      <text x={v.W / 2} y={38} textAnchor="middle" fontSize={narrow ? 13 : 14} fontWeight={700} fill={colors.textPri}>
        CV-QKD block, both directions (simulation; not measured)
      </text>
      {v.lanes.map((lane) => {
        const r = rail(lane, narrow);
        return (
          <g key={lane.id} data-lane={lane.id} data-lit={lit ? "true" : "false"}>
            {lane.boxes.map((b) => (
              <g key={b.id} data-box={b.id}>
                <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={6} fill={lit ? colors.panelDark : "transparent"}
                      stroke={colors.border} strokeWidth={1} />
                <CvQkdIcon kind={b.icon} x={b.x + 8} y={b.y + 10} size={narrow ? 16 : 20} lit={lit} />
                {b.lines.map((line, i) => (
                  <text key={i} x={b.x + (narrow ? 30 : 34)} y={b.y + 24 + i * (narrow ? 17 : 16)}
                        fontSize={narrow ? 12 : 11} fill={lit ? colors.textPri : colors.textMute}>{line}</text>
                ))}
              </g>
            ))}
            {lane.boxes.slice(0, -1).map((a, i) => arrowBetween(a, lane.boxes[i + 1], lane.arrow, narrow, lit))}
            {[0, 1].map((copy) => {
              const on = !reducedMotion && lit && copy === turn;
              const at = on ? r.to : r.from;
              return (
                <circle key={`${lane.id}-${copy}`} data-moves="dot" data-dot={lane.id} cx={0} cy={0} r={narrow ? 5 : 4.5}
                        fill={colors.accent}
                        style={{
                          transform: `translate(${at.x}px, ${at.y}px)`, transformBox: "view-box", transformOrigin: "0px 0px",
                          opacity: on ? 1 : 0,
                          transition: on
                            ? `transform ${Math.round(span)}ms linear, opacity 80ms linear`
                            : "none",
                        }} />
              );
            })}
          </g>
        );
      })}
    </svg>
  );
}
