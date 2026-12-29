import { colors } from "../lib/commonStyles";
import { transitionFor, type FigureMotion } from "../lib/runMotion";
import { dotPositions, fmtDbm, fmtNoise } from "../lib/replay/ramanSteps";
import { CvQkdIcon } from "./CvQkdArchitectureIcons";

/** The figure's id stem; each tab's figure adds its tab (`-a`, `-b`, `-c`), so no id is used twice on the page. */
export const FIBRE_LAYER_SVG_ID = "cvqkd-fibre-layer-svg";
/** Dots per leg and direction at most. */
export const FIBRE_DOTS = 40;

export type End = "Alice" | "Bob";

/** One quantum leg in the fibre: where its signal starts and ends, and the noise referred to its input (SNU). */
export interface FibreLeg {
  from: End;
  to: End;
  /** Raman noise from the classical channels running with this leg, and from those running against it. */
  withNoise: number;
  againstNoise: number;
  /** The system's own excess noise on this leg. */
  own: number;
  /** The excess noise at which the key ends, for a one-leg row; null where there is none, and for tab C's legs, whose
   * key depends on both legs together. */
  nullKey: number | null;
  /** This block's estimated excess noise from the run, when the tab has a run with a block. */
  estimate?: number | null;
}

/** One fibre: its classical channels by direction, the quantum leg or legs in it, and the sentence under it. */
export interface FibreRow {
  key: string;
  title: string;
  lengthKm: number;
  alphaDbPerKm: number;
  channelsAB: number;
  channelsBA: number;
  powerDbm: number;
  /** One leg (tabs A and B), or two (tab C: the forward leg Bob to Alice, then the return leg Alice to Bob). */
  legs: FibreLeg[];
  readout: string;
}

const WIDE = { W: 880, left: 112, right: 768, font: 12, small: 11 } as const;
const NARROW = { W: 360, left: 34, right: 326, font: 13, small: 12 } as const;

/** Where ETSI GS QKD 012 (V1.1.1, 2019) places a classical channel of this power: its section 5.3.2 lets the QKD
 * operator set its own distillation channel well below 0 dBm (QKD-only multiplexed); its section 5.3.3 names external
 * WDM traffic at about 0 dBm or more (fully multiplexed). A reading of the power only: the standard sorts the
 * layouts by who runs the channels, and prescribes no direction. */
export function multiplexLine(powerDbm: number, channels: number): string {
  if (channels === 0) return "No classical channel in this fibre: the dedicated layouts of ETSI GS QKD 012 section 5.2.";
  return powerDbm >= 0
    ? "At 0 dBm or more per channel, as ETSI GS QKD 012 section 5.3.3 describes external WDM traffic (fully multiplexed)."
    : "Below 0 dBm per channel, as a QKD operator can set its own distillation channel (ETSI GS QKD 012 section 5.3.2, QKD-only multiplexed).";
}

/** How many of a leg's dots one source of its noise lights: all of them once that noise alone would use up what the
 * key can bear (a one-leg row), or once it equals the system's own noise (tab C's legs, which have no such limit). */
export function litFor(noise: number, leg: Pick<FibreLeg, "own" | "nullKey">, dots = FIBRE_DOTS): number {
  if (!(noise > 0)) return 0;
  const room = leg.nullKey !== null ? leg.nullKey - leg.own : leg.own;
  if (!(room > 0)) return dots;
  return Math.min(dots, Math.round((dots * noise) / room));
}

/** The text alternative of a row: its fibre, each leg's noise, and the readout. */
export function fibreRowLabel(r: FibreRow): string {
  const legs = r.legs.map((l) => `the leg ${l.from} to ${l.to}: Raman ${fmtNoise(l.withNoise)} SNU from the channels with it and `
    + `${fmtNoise(l.againstNoise)} SNU from those against it, ${fmtNoise(l.own + l.withNoise + l.againstNoise)} with the system's own`);
  return `${r.title}: ${r.channelsAB} classical channel(s) Alice to Bob and ${r.channelsBA} Bob to Alice, ${fmtDbm(r.powerDbm)} each; `
    + `${legs.join("; ")}. ${r.readout}`;
}

/** The lines under a row: the ETSI layout its power reads as, then its readout, each wrapped to the layout's width. */
export function rowLines(r: FibreRow, narrow: boolean): { etsi: string[]; readout: string[] } {
  return {
    etsi: wrap(multiplexLine(r.powerDbm, r.channelsAB + r.channelsBA), narrow ? 46 : 108),
    readout: wrap(r.readout, narrow ? 42 : 94),
  };
}

function rowHeight(r: FibreRow, narrow: boolean): number {
  const t = rowLines(r, narrow);
  return (narrow ? 216 : 186) + r.legs.length * (narrow ? 62 : 54) + (t.etsi.length + t.readout.length) * 17;
}

/**
 * /cv-qkd's physical layer: each fibre between Alice and Bob, the classical channels in it by direction (Alice to Bob
 * above, Bob to Alice below), the quantum leg or legs in it, the Raman noise each leg takes from the channels running
 * with it (spread along the fibre) and against it (gathered at that leg's receiver), and a gauge per leg against where
 * its key ends. It draws the classical power the page sets, or the what-if power the row's own control picks, never a
 * sweep over time. Dots and bars change by CSS transitions alone, so a tab that is left keeps no timer or frame, and
 * only while the page's run runs or once after a Step; paused, stopped, or with "reduce motion" asked for (`motion`
 * "still", lib/runMotion.ts) they change at once. Its export says inside itself that it is a simulation.
 */
export default function FibreLayerSvg({ svgId, rows, narrow, motion, whatIf }: {
  svgId: string;
  rows: readonly FibreRow[];
  narrow: boolean;
  /** Whether it may move: the page's one status (lib/runMotion.ts). */
  motion: FigureMotion;
  /** The what-if power, when the row's control picks one (dBm); null for the power the page sets. */
  whatIf: number | null;
}) {
  const v = narrow ? NARROW : WIDE;
  const span = v.right - v.left;
  const moves = (what: string) => transitionFor(motion, what);
  const heights = rows.map((r) => rowHeight(r, narrow));
  const H = 46 + heights.reduce((a, b) => a + b, 0);
  const label = `The physical layer, after ITU-T Y.3800 Appendix II: ${rows.map(fibreRowLabel).join(" ")}`
    + (whatIf !== null ? ` What if each classical channel were at ${fmtDbm(whatIf)}: not a time sequence.` : "");
  let y0 = 46;

  return (
    <svg id={svgId} viewBox={`0 0 ${v.W} ${H}`} width="100%" role="img" aria-label={label}
         data-fibre-layer data-layout={narrow ? "narrow" : "wide"} data-rows={rows.length} data-what-if={whatIf ?? ""}
         data-motion={motion}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8, maxWidth: narrow ? 460 : undefined,
                  margin: narrow ? "0 auto" : undefined }}>
      <text x={v.W / 2} y={18} textAnchor="middle" fontSize={v.small} fontWeight={600} fill={colors.warn}>
        A simulation in your browser, not a measurement
      </text>
      <text x={v.W / 2} y={36} textAnchor="middle" fontSize={v.font} fontWeight={700} fill={colors.textPri}>
        {whatIf !== null ? `What if each classical channel were at ${fmtDbm(whatIf)}` : "The physical layer: the fibre and what shares it"}
      </text>
      {rows.map((r, ri) => {
        const top = y0;
        y0 += heights[ri];
        const fibreY = top + (narrow ? 104 : 86);
        const xOf = (u: number) => v.left + u * span;
        const power = `${fmtDbm(r.powerDbm)} each`;
        const leg0 = r.legs[0];
        const relation = (dir: "AB" | "BA") => {
          if (r.legs.length !== 1) return dir === "AB" ? "with the return leg, against the forward leg" : "with the forward leg, against the return leg";
          const legDir = leg0.from === "Alice" ? "AB" : "BA";
          return dir === legDir ? "with the quantum signal" : "against it";
        };
        const chan = (n: number, dir: "AB" | "BA") => n > 0
          ? `${n} classical channel${n === 1 ? "" : "s"} ${dir === "AB" ? "Alice to Bob" : "Bob to Alice"}, ${power}${narrow ? "" : `: ${relation(dir)}`}`
          : `no classical channel ${dir === "AB" ? "Alice to Bob" : "Bob to Alice"}`;
        const width = Math.max(0.8, Math.min(6, 1 + (r.powerDbm + 20) / 6));
        const gaugeTop = fibreY + (narrow ? 94 : 82);
        return (
          <g key={r.key} data-fibre-row={r.key} data-legs={r.legs.length}>
            <text x={narrow ? v.left : 8} y={top + 16} fontSize={v.font} fontWeight={700} fill={colors.textPri}>{r.title}</text>
            {/* Alice and Bob at the two ends. */}
            {narrow ? (
              <>
                <CvQkdIcon kind="person" x={v.left} y={fibreY - 74} size={14} />
                <text x={v.left + 20} y={fibreY - 62} fontSize={v.font} fontWeight={600} fill={colors.textPri}>Alice</text>
                <CvQkdIcon kind="person" x={v.right - 14} y={fibreY - 74} size={14} />
                <text x={v.right - 20} y={fibreY - 62} textAnchor="end" fontSize={v.font} fontWeight={600} fill={colors.textPri}>Bob</text>
              </>
            ) : (
              <>
                <rect x={8} y={fibreY - 26} width={96} height={52} rx={6} fill={colors.panelBg} stroke={colors.accent} />
                <CvQkdIcon kind="person" x={14} y={fibreY - 18} size={16} />
                <text x={60} y={fibreY + 5} textAnchor="middle" fontSize={v.font} fontWeight={600} fill={colors.textPri}>Alice</text>
                <rect x={v.right + 8} y={fibreY - 26} width={96} height={52} rx={6} fill={colors.panelBg} stroke={colors.accent} />
                <CvQkdIcon kind="person" x={v.right + 14} y={fibreY - 18} size={16} />
                <text x={v.right + 60} y={fibreY + 5} textAnchor="middle" fontSize={v.font} fontWeight={600} fill={colors.textPri}>Bob</text>
              </>
            )}
            {/* The fibre, its kilometres, and the quantum leg or legs in it. */}
            <line x1={v.left} y1={fibreY} x2={v.right} y2={fibreY} stroke={colors.borderLt} strokeWidth={4} strokeLinecap="round" />
            {[0, 0.5, 1].map((f) => (
              <text key={f} x={xOf(f)} y={fibreY + 52} textAnchor={f === 0 ? "start" : f === 1 ? "end" : "middle"}
                    fontSize={v.small} fill={colors.textMute}>{`${+(f * r.lengthKm).toFixed(1)} km`}</text>
            ))}
            {r.legs.map((l, li) => {
              const dy = r.legs.length === 1 ? 0 : li === 0 ? -3 : 3;
              const toRight = l.from === "Alice";
              const tip = toRight ? v.right : v.left;
              return (
                <g key={li} data-quantum-leg={`${l.from}-${l.to}`}>
                  <line x1={v.left} y1={fibreY + dy} x2={v.right} y2={fibreY + dy} stroke={colors.accent} strokeWidth={1.6} />
                  <path data-arrow d={`M ${tip} ${fibreY + dy} l ${toRight ? -8 : 8} -4 v 8 Z`} fill={colors.accent} />
                </g>
              );
            })}
            {/* The classical channels by direction: Alice to Bob above the fibre, Bob to Alice below. */}
            {(["AB", "BA"] as const).map((dir) => {
              const n = dir === "AB" ? r.channelsAB : r.channelsBA;
              const y = fibreY + (dir === "AB" ? -16 : 16);
              const on = n > 0;
              const col = dir === "AB" ? colors.warn : colors.vpn;
              return (
                <g key={dir} data-direction={dir}>
                  <line x1={dir === "AB" ? v.left : v.left + 8} y1={y} x2={dir === "AB" ? v.right - 8 : v.right} y2={y} stroke={col}
                        strokeWidth={on ? width : 1} strokeDasharray={on ? undefined : "4 4"} opacity={on ? 0.9 : 0.35} />
                  <path data-arrow d={dir === "AB" ? `M ${v.right} ${y} l -9 -5 v 10 Z` : `M ${v.left} ${y} l 9 -5 v 10 Z`}
                        fill={col} opacity={on ? 0.9 : 0.35} />
                  <text x={v.left} y={dir === "AB" ? y - 12 : y + (narrow ? 22 : 19)} fontSize={v.small} fill={colors.textSec}>{chan(n, dir)}</text>
                </g>
              );
            })}
            {/* Each leg's Raman noise: from the channels with it, spread along the fibre; from those against it,
                gathered at its receiver. Dots for the forward leg of tab C sit above the fibre, the return leg's below. */}
            {r.legs.map((l, li) => {
              const toBob = l.to === "Bob";
              const flip = (u: number) => (toBob ? u : 1 - u);
              const spread = dotPositions("forward", FIBRE_DOTS, r.lengthKm, r.alphaDbPerKm).map(flip);
              const gathered = dotPositions("backward", FIBRE_DOTS, r.lengthKm, r.alphaDbPerKm).map(flip);
              const litW = litFor(l.withNoise, l), litA = litFor(l.againstNoise, l);
              const side = r.legs.length === 1 ? 1 : li === 0 ? -1 : 1;
              const base = fibreY + side * 6;
              // Each dot in the colour of the channels it comes from, whichever way the signal goes; hollow where those run against it.
              const [withCol, againstCol] = toBob ? [colors.warn, colors.vpn] : [colors.vpn, colors.warn];
              return (
                <g key={li} data-leg-noise={`${l.from}-${l.to}`}>
                  {spread.map((u, i) => (
                    <circle key={`w${i}`} data-moves="noise" data-lit={i < litW} cx={xOf(u)} cy={base + side * (((i * 7) % 4) - 1.5)}
                            r={narrow ? 2.4 : 2} fill={withCol}
                            style={{ opacity: i < litW ? 1 : 0, transition: moves("opacity 320ms ease-out") }} />
                  ))}
                  {gathered.map((u, i) => (
                    <circle key={`a${i}`} data-moves="noise" data-lit={i < litA} cx={xOf(u)} cy={base + side * (((i * 3) % 4) - 1.5)}
                            r={narrow ? 2.4 : 2} fill={colors.panelDark} stroke={againstCol} strokeWidth={1.1}
                            style={{ opacity: i < litA ? 1 : 0, transition: moves("opacity 320ms ease-out") }} />
                  ))}
                </g>
              );
            })}
            {/* A gauge per leg: the excess noise at its input, where the key ends, and this block's estimate. */}
            {r.legs.map((l, li) => {
              const gy = gaugeTop + li * (narrow ? 62 : 54);
              const total = l.own + l.withNoise + l.againstNoise;
              const scale = l.nullKey !== null && l.nullKey > 0 ? (0.75 * span) / l.nullKey : (0.75 * span) / Math.max(total, 1e-12);
              const wOf = (x: number) => Math.max(0, Math.min(span, x * scale));
              const w0 = wOf(l.own), wf = Math.min(span - w0, wOf(l.withNoise)), wb = Math.min(span - w0 - wf, wOf(l.againstNoise));
              const nullX = l.nullKey !== null && l.nullKey > 0 ? v.left + 0.75 * span : null;
              const est = l.estimate != null && Number.isFinite(l.estimate) ? v.left + wOf(l.estimate) : null;
              const [withCol, againstCol] = l.to === "Bob" ? [colors.warn, colors.vpn] : [colors.vpn, colors.warn];
              const parts = `own ${fmtNoise(l.own)}, channels with it ${fmtNoise(l.withNoise)}, against it ${fmtNoise(l.againstNoise)}`;
              const head = `${r.legs.length === 1 ? "Excess noise" : `${li === 0 ? "Forward" : "Return"} leg, ${l.from} to ${l.to}`}${narrow ? "" : r.legs.length === 1 ? " at the channel input (SNU)" : ": excess noise at its input (SNU)"}: ${narrow ? "" : "left to right, "}${parts}`;
              return (
                <g key={li} data-gauge={`${l.from}-${l.to}`}>
                  <text x={v.left} y={gy - 8} fontSize={v.small} fill={colors.textSec}>{head}</text>
                  <rect x={v.left} y={gy} width={span} height={14} rx={3} fill={colors.panelBg} stroke={colors.border} />
                  {([[v.left, w0, colors.textMute], [v.left + w0, wf, withCol], [v.left + w0 + wf, wb, againstCol]] as const).map(([from, w, fill]) => (
                    <rect key={fill} data-moves="gauge" x={0} y={gy + 2} width={1} height={10} fill={fill}
                          style={{ transform: `translate(${from}px, 0px) scaleX(${w})`, transformBox: "view-box", transformOrigin: "0px 0px",
                                   transition: moves("transform 320ms ease-out") }} />
                  ))}
                  {nullX !== null && (
                    <g>
                      <line x1={nullX} y1={gy - 3} x2={nullX} y2={gy + 17} stroke={colors.danger} strokeWidth={2} />
                      <text x={nullX} y={gy + 30} textAnchor="middle" fontSize={v.small} fill={colors.danger}>{`key ends at ${fmtNoise(l.nullKey!)}`}</text>
                    </g>
                  )}
                  {est !== null && (
                    <g data-estimate>
                      <path d={`M ${est} ${gy + 15} l -5 8 h 10 Z`} fill={colors.textPri}
                            style={{ transform: "translate(0px, 0px)", transition: moves("transform 320ms ease-out") }} />
                      <text x={nullX !== null && Math.abs(est - nullX) < 90 ? Math.min(est, nullX) - 6 : est + 8} y={gy + 30}
                            textAnchor={nullX !== null && Math.abs(est - nullX) < 90 ? "end" : "start"} fontSize={v.small} fill={colors.textPri}>
                        {narrow ? "estimate" : "this block's estimate"}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}
            {/* Last in the row: the ETSI layout the power reads as, and what the row leaves of the key. */}
            {(() => {
              const yy = gaugeTop + r.legs.length * (narrow ? 62 : 54) + 4;
              const t = rowLines(r, narrow);
              return (
                <g data-row-text>
                  {t.etsi.map((line, k) => (
                    <text key={`e${k}`} x={narrow ? v.left : 8} y={yy + k * 17} fontSize={v.small} fill={colors.textMute}>{line}</text>
                  ))}
                  {t.readout.map((line, k) => (
                    <text key={`r${k}`} x={narrow ? v.left : 8} y={yy + (t.etsi.length + k) * 17 + 2} fontSize={v.font} fontWeight={600}
                          fill={colors.textPri}>{line}</text>
                  ))}
                </g>
              );
            })()}
          </g>
        );
      })}
    </svg>
  );
}

/** Words to lines of at most `n` characters, for the narrow layout. */
export function wrap(text: string, n: number): string[] {
  const out: string[] = [];
  let line = "";
  for (const w of text.split(" ")) {
    if (line && (line + " " + w).length > n) { out.push(line); line = w; } else line = line ? `${line} ${w}` : w;
  }
  if (line) out.push(line);
  return out;
}
