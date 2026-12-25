import { colors } from "../lib/commonStyles";
import type { RoundOutcome } from "../lib/sim/bb84Run";
import { STAGES, stagesReached, type StageId, type StageText } from "../lib/sim/bb84RunView";

/** The figure's id, for the every-tab gate and the layout sweep to find it. */
export const BB84_RUN_SVG_ID = "bb84-run-svg";

interface Box { x: number; y: number; w: number; h: number }
interface View {
  W: number; H: number; font: number; title: number; line: number;
  box: Record<StageId, Box>;
  /** Where the two moving dots run: the pulses from the source to the detectors, the classical steps from estimation on. */
  rail: (id: StageId) => { x: number; y: number };
  readoutY: number;
}

const TOP: StageId[] = ["source", "fibre", "detectors", "sifting"];
const BOTTOM: StageId[] = ["estimation", "correction", "amplification", "store"];

function wide(): View {
  const W = 880;
  const margin = 10;
  const gap = 14;
  const w = (W - 2 * margin - 3 * gap) / 4;
  const box = {} as Record<StageId, Box>;
  TOP.forEach((id, i) => { box[id] = { x: margin + i * (w + gap), y: 52, w, h: 84 }; });
  BOTTOM.forEach((id, i) => { box[id] = { x: margin + i * (w + gap), y: 188, w, h: 84 }; });
  return {
    W, H: 332, font: 12, title: 13, line: 16, box, readoutY: 300,
    rail: (id) => ({ x: box[id].x + box[id].w / 2, y: box[id].y + box[id].h + 8 }),
  };
}

function narrow(): View {
  const W = 360;
  const box = {} as Record<StageId, Box>;
  STAGES.forEach((id, i) => { box[id] = { x: 22, y: 50 + i * 96, w: W - 34, h: 82 }; });
  return {
    W, H: 50 + 8 * 96 + 78, font: 13, title: 14, line: 17, box, readoutY: 50 + 8 * 96 + 8,
    rail: (id) => ({ x: 10, y: box[id].y + box[id].h / 2 }),
  };
}

/** When each stage lights after a round arrives, as a share of the time the figure takes over a round. */
const LIGHTS_AT: Record<StageId, number> = {
  source: 0, fibre: 0.1, detectors: 0.24, sifting: 0.36, estimation: 0.48, correction: 0.6, amplification: 0.72, store: 0.84,
};
const STAGE_COLOUR: Record<StageId, string> = {
  source: colors.accent, fibre: colors.accent, detectors: colors.accent, sifting: colors.warn, estimation: colors.warn,
  correction: colors.vpn, amplification: colors.vpn, store: colors.success,
};
/** The time the figure takes over a round that is stepped, and at most over one of a run (ms). */
export const STEPPED_ROUND_MS = 1000;

/** The readout's words, wrapped to lines of at most `perLine` characters. */
function wrapReadout(text: string, perLine: number): string[] {
  const words = text.split(" ");
  const out: string[] = [];
  let line = "";
  for (const w of words) {
    if (line && (line + " " + w).length > perLine) { out.push(line); line = w; } else line = line ? `${line} ${w}` : w;
  }
  if (line) out.push(line);
  return out;
}

/**
 * /bb84's run as a figure, in the style of /cv-qkd's (CvQkdRunSvg.tsx): the source, the
 * fibre and the detectors, then sifting, parameter estimation, error correction, privacy
 * amplification and the key store, each with the latest round's numbers. Only the stages
 * that round computed are lit (lib/sim/bb84RunView.ts, stagesReached): a round that
 * sifted nothing lights the four up to sifting, a round above the abort ceiling the five
 * up to parameter estimation, each ending in the colour of a stop, and the rest stay dim.
 * Error correction and privacy amplification give the block distilled at a round's QBER
 * (lib/sim/bb84Distil.ts), and the key store says that it is a count.
 *
 * With motion allowed a dot runs from the source to the detectors and another along the
 * stages after parameter estimation, and the stages light one after the other, by CSS
 * transitions alone: two copies of every moving part take turns, one per round, so each
 * round starts from the source again without a timer or a frame of the figure's own.
 * With "reduce motion" asked for nothing moves and each round shows at once. A saved
 * picture of the page has this element in it, so it says inside itself that it is a
 * simulation in the browser, not a measurement.
 */
export default function Bb84RunSvg({ stages, rounds, last, readout, periodMs, reducedMotion, narrow: isNarrow }: {
  stages: readonly StageText[];
  /** Rounds drawn so far: its parity picks which copy of the moving parts shows this round. */
  rounds: number;
  /** The latest round's number and outcome; null before any round. */
  last: { n: number; outcome: RoundOutcome } | null;
  /** The run's one line, drawn last in the figure. */
  readout: string;
  /** The time the figure takes over one round (ms). */
  periodMs: number;
  reducedMotion: boolean;
  narrow: boolean;
}) {
  const v = isNarrow ? narrow() : wide();
  const reached = stagesReached(last);
  const stopped = last !== null && last.outcome !== "kept";
  const turn = rounds % 2;
  const span = Math.max(200, Math.min(periodMs, 2400) * 0.8);
  const label = `The run from the source to the key store. ${readout}`;
  const lastReached: StageId | null = reached > 0 ? STAGES[reached - 1] : null;
  const from1 = v.rail("source");
  const to1 = v.rail("detectors");
  const from2 = v.rail("estimation");
  const classical = reached >= 5 && lastReached !== null;
  const to2 = classical ? v.rail(lastReached) : from2;
  const lines = wrapReadout(readout, isNarrow ? 46 : 118).slice(0, isNarrow ? 4 : 2);

  /** One of the two copies of a dot: on its turn it runs from one end to the other; off it, it waits at the start, unseen. */
  const dot = (copy: number, shown: boolean, from: { x: number; y: number }, to: { x: number; y: number }, start: number,
               takes: number, colour: string, name: string) => {
    const on = !reducedMotion && shown && copy === turn;
    const at = on ? to : from;
    return (
      <circle key={`${name}${copy}`} data-moves="dot" data-dot={name} cx={0} cy={0} r={isNarrow ? 5 : 4.5} fill={colour}
              style={{
                transform: `translate(${at.x}px, ${at.y}px)`, transformBox: "view-box", transformOrigin: "0px 0px",
                opacity: on ? 1 : 0,
                transition: on
                  ? `transform ${Math.round(takes * span)}ms linear ${Math.round(start * span)}ms, opacity 80ms linear ${Math.round(start * span)}ms`
                  : "none",
              }} />
    );
  };

  return (
    <svg id={BB84_RUN_SVG_ID} viewBox={`0 0 ${v.W} ${v.H}`} width="100%" role="img" aria-label={label}
         data-layout={isNarrow ? "narrow" : "wide"} data-round={last ? last.n : 0} data-reached={reached}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8, maxWidth: isNarrow ? 460 : undefined,
                  margin: isNarrow ? "0 auto" : undefined }}>
      <text x={v.W / 2} y={20} textAnchor="middle" fontSize={v.font - 1} fontWeight={600} fill={colors.warn}>
        A simulation in your browser, not a measurement
      </text>
      <text x={v.W / 2} y={38} textAnchor="middle" fontSize={v.title} fontWeight={700} fill={colors.textPri}>
        {last ? `The run, round ${last.n.toLocaleString("en-US")}: pulses to key` : "The run: pulses to key"}
      </text>

      {/* The rails the dots run on, and how the sifted bits reach parameter estimation. */}
      {isNarrow ? (
        <line x1={from1.x} y1={from1.y} x2={from1.x} y2={v.rail("store").y} stroke={colors.borderLt} strokeWidth={2} />
      ) : (
        <>
          <line x1={from1.x} y1={from1.y} x2={to1.x} y2={to1.y} stroke={colors.borderLt} strokeWidth={2} />
          <line x1={to1.x} y1={to1.y} x2={v.rail("sifting").x} y2={to1.y} stroke={colors.borderLt} strokeWidth={1.5}
                strokeDasharray="5 4" />
          <path d={`M ${v.rail("sifting").x} ${to1.y} V ${to1.y + 22} H ${from2.x} V ${v.box.estimation.y}`} fill="none"
                stroke={colors.borderLt} strokeWidth={1.5} strokeDasharray="5 4" />
          <text x={v.W / 2} y={to1.y + 17} textAnchor="middle" fontSize={v.font - 1} fill={colors.textMute}>
            the sifted bits, every one of them compared for the QBER
          </text>
          <line x1={from2.x} y1={from2.y} x2={v.rail("store").x} y2={from2.y} stroke={colors.borderLt} strokeWidth={2} />
        </>
      )}

      {stages.map((s, i) => {
        const b = v.box[s.id];
        const lit = i < reached;
        const colour = stopped && s.id === lastReached ? colors.danger : STAGE_COLOUR[s.id];
        return (
          <g key={s.id} data-stage={s.id} data-lit={lit}>
            <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={6} fill={colors.panelBg} stroke={colors.border} />
            {[0, 1].map((copy) => {
              const on = lit && copy === turn;
              return (
                <rect key={copy} data-moves="stage" x={b.x} y={b.y} width={b.w} height={b.h} rx={6} fill={colour}
                      fillOpacity={0.12} stroke={colour} strokeWidth={2}
                      style={{
                        opacity: on ? 1 : 0,
                        transition: reducedMotion ? "none"
                          : on ? `opacity 180ms ease-out ${Math.round(LIGHTS_AT[s.id] * span)}ms` : "opacity 120ms ease-out",
                      }} />
              );
            })}
            <text x={b.x + 10} y={b.y + 20} fontSize={v.title} fontWeight={700} fill={lit ? colors.textPri : colors.textSec}>
              {`${i + 1}. ${s.title}`}
            </text>
            {s.lines.map((line, k) => (
              <text key={k} x={b.x + 10} y={b.y + 20 + (k + 1) * v.line} fontSize={v.font}
                    fill={lit ? colors.textPri : colors.textMute}>{line}</text>
            ))}
          </g>
        );
      })}

      {[0, 1].map((copy) => dot(copy, reached > 0, from1, to1, LIGHTS_AT.source, LIGHTS_AT.detectors, colors.accent, "pulses"))}
      {[0, 1].map((copy) => dot(copy, classical, from2, to2, LIGHTS_AT.estimation, LIGHTS_AT.store - LIGHTS_AT.estimation,
        stopped ? colors.danger : colors.success, "classical"))}

      {/* Last in the figure, so what changes with the round is also where the figure ends. */}
      {lines.map((line, k) => (
        <text key={k} x={isNarrow ? 12 : 10} y={v.readoutY + k * (v.line + 1)} fontSize={v.font} fontWeight={600}
              fill={stopped ? colors.danger : colors.textPri}>{line}</text>
      ))}
    </svg>
  );
}
