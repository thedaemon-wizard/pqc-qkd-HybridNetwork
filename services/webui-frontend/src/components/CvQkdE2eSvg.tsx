import { colors } from "../lib/commonStyles";
import { fmtCount, fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";
import type { BlockResult, RunLink } from "../lib/sim/cvqkdRun";

/** The figure's id, which the page's PNG export captures. */
export const CVQKD_E2E_SVG_ID = "cvqkd-e2e-svg";

/**
 * /cv-qkd's second figure: one block of the run in both directions. The quantum signal goes Alice to Bob (modulation,
 * fibre, Bob's measurement); the classical messages go Bob to Alice (the disclosed symbols, the reconciliation
 * messages); and the keys the Key Lab can hand out sit at the right end, where /tls and /e2e take one by its ID.
 * This is not a two-way quantum channel: the page says so. Nothing here is measured.
 */
export function cvqkdE2eLabel(block: BlockResult | null, keys: number): string {
  const head = "The CV-QKD block in both directions: the quantum signal Alice to Bob, the classical messages Bob to Alice, "
    + "and the keys the Key Lab can hand out";
  return block ? `${head}; block ${block.index + 1}: ${fmtT(block.estimates.transmittance)} transmittance, ${fmtSnu(block.estimates.xi)} SNU excess noise, ${fmtCount(block.finalBits)} bits counted, ${keys} key(s) in the Key Lab` : `${head}; no block yet`;
}

interface Lane { id: string; x: number; y: number; w: number; h: number; lit: boolean; lines: string[]; arrow: "right" | "left" }

function lanes(block: BlockResult | null, link: RunLink, keys: number, narrow: boolean): { W: number; H: number; lanes: Lane[] } {
  const e = block?.estimates;
  const quantum = [
    { id: "alice", lines: ["Alice: Gaussian modulation", `V_A = ${fmtSnu(link.vA)} SNU`], arrow: "right" as const },
    { id: "fibre", lines: ["Fibre, Alice to Bob", `T = ${fmtT(link.transmittance)}`], arrow: "right" as const },
    { id: "bob", lines: ["Bob measures", `eta = ${fmtT(link.eta)}`], arrow: "right" as const },
  ];
  const classical = [
    { id: "estimation", lines: ["Disclosed symbols, Bob to Alice", e ? `${fmtCount(block!.split.disclosed)} disclosed` : "no block yet"], arrow: "left" as const },
    { id: "reconciliation", lines: ["Reconciliation messages, Bob to Alice", e ? `beta = ${fmtT(link.beta)}` : "no block yet"], arrow: "left" as const },
  ];
  const keysLane = [
    { id: "keylab", lines: ["Key Lab: keys the run can hand out", `${keys} key(s)`], arrow: "right" as const },
    { id: "consumers", lines: ["/tls and /e2e take one by its ID", "simulated keys; nothing sent"], arrow: "right" as const },
  ];
  const rows = [quantum, classical, keysLane];
  if (narrow) {
    const W = 360, laneH = 52, gap = 6, top = 44;
    const out: Lane[] = [];
    let y = top;
    for (const row of rows) for (const b of row) { out.push({ ...b, x: 20, y, w: W - 40, h: laneH, lit: block !== null }); y += laneH + gap; }
    return { W, H: y + 18, lanes: out };
  }
  const W = 880, laneH = 56, gap = 10, top = 44;
  const out: Lane[] = [];
  rows.forEach((row, r) => {
    const w = (W - 2 * 12 - (row.length - 1) * gap) / row.length;
    row.forEach((b, i) => out.push({ ...b, x: 12 + i * (w + gap), y: top + r * (laneH + gap), w, h: laneH, lit: block !== null }));
  });
  return { W, H: top + 3 * (laneH + gap) + 18, lanes: out };
}

export default function CvQkdE2eSvg({ block, link, keys, narrow }: {
  block: BlockResult | null; link: RunLink; keys: number; narrow: boolean;
}) {
  const v = lanes(block, link, keys, narrow);
  const label = cvqkdE2eLabel(block, keys);
  const arrow = (l: Lane) => {
    const x0 = l.arrow === "right" ? l.x + l.w - 22 : l.x + 22;
    const x1 = l.arrow === "right" ? l.x + l.w - 6 : l.x + 6;
    return <line x1={x0} y1={l.y + l.h / 2} x2={x1} y2={l.y + l.h / 2} stroke={colors.accent} strokeWidth={2}
                 markerEnd="url(#cvqkd-e2e-arrow)" opacity={l.lit ? 1 : 0.35} />;
  };
  return (
    <svg id={CVQKD_E2E_SVG_ID} viewBox={`0 0 ${v.W} ${v.H}`} width="100%" role="img" aria-label={label}
         data-block={block ? String(block.index + 1) : "0"} data-keys={String(keys)}>
      <defs>
        <marker id="cvqkd-e2e-arrow" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">
          <path d="M0,0 L8,4 L0,8 z" fill={colors.accent} />
        </marker>
      </defs>
      <text x={12} y={24} fontSize={13} fill={colors.textPri}>CV-QKD block, both directions (simulation; not measured)</text>
      {v.lanes.map((l) => (
        <g key={l.id} data-lane={l.id} data-lit={l.lit ? "true" : "false"}>
          <rect x={l.x} y={l.y} width={l.w} height={l.h} rx={6}
                fill={l.lit ? colors.panelDark : "transparent"} stroke={colors.border} strokeWidth={1} />
          {l.lines.map((line, i) => (
            <text key={i} x={l.x + 10} y={l.y + 18 + i * 16} fontSize={narrow ? 12 : 11}
                  fill={l.lit ? colors.textPri : colors.textMute}>{line}</text>
          ))}
          {arrow(l)}
        </g>
      ))}
    </svg>
  );
}
