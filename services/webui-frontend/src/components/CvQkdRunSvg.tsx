import { colors } from "../lib/commonStyles";
import { motionSpanMs, transitionFor, type FigureMotion } from "../lib/runMotion";
import { STAGES, stagesReached, type StageId, type StageText } from "../lib/sim/cvqkdRunView";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";

/** The figure's id, which the page's PNG export captures. */
export const CVQKD_RUN_SVG_ID = "cvqkd-run-svg";

interface Box { x: number; y: number; w: number; h: number }
interface View {
  W: number; H: number; font: number; title: number; line: number;
  box: Record<StageId, Box>;
  /** Where the two moving dots run: the symbols from Alice to Bob, the classical exchange from estimation on. */
  rail: (id: StageId) => { x: number; y: number };
  readoutY: number;
}

const TOP: StageId[] = ["alice", "channel", "bob"];
const BOTTOM: StageId[] = ["estimation", "reconciliation", "amplification", "store"];

function wide(): View {
  const W = 880;
  const margin = 10;
  const gap = 14;
  const topW = (W - 2 * margin - 2 * gap) / 3;
  const bottomW = (W - 2 * margin - 3 * gap) / 4;
  const box = {} as Record<StageId, Box>;
  TOP.forEach((id, i) => { box[id] = { x: margin + i * (topW + gap), y: 52, w: topW, h: 84 }; });
  BOTTOM.forEach((id, i) => { box[id] = { x: margin + i * (bottomW + gap), y: 188, w: bottomW, h: 84 }; });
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
    W, H: 50 + 7 * 96 + 78, font: 13, title: 14, line: 17, box, readoutY: 50 + 7 * 96 + 8,
    rail: (id) => ({ x: 10, y: box[id].y + box[id].h / 2 }),
  };
}

/** When each stage lights after a block arrives, as a share of the time the figure takes over a block. */
const LIGHTS_AT: Record<StageId, number> = {
  alice: 0, channel: 0.12, bob: 0.3, estimation: 0.42, reconciliation: 0.56, amplification: 0.7, store: 0.84,
};
const STAGE_ICON: Record<StageId, CvQkdIconKind> = {
  alice: "laser", channel: "fibre", bob: "detector", estimation: "message", reconciliation: "message",
  amplification: "key", store: "rack",
};
const STAGE_COLOUR: Record<StageId, string> = {
  alice: colors.accent, channel: colors.accent, bob: colors.accent, estimation: colors.warn,
  reconciliation: colors.vpn, amplification: colors.vpn, store: colors.success,
};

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
 * /cv-qkd's run as a figure: Alice, the fibre and Bob, then parameter estimation,
 * reconciliation, privacy amplification and the key store, each with the latest block's
 * numbers. Only the stages that block computed are lit (lib/sim/cvqkdRunView.ts,
 * stagesReached): a block whose worst case leaves no key lights the four up to parameter
 * estimation, in the colour of a stop, and leaves the other three dim.
 *
 * While the page's run runs, and once after a Step, a dot runs from Alice to Bob and
 * another along the stages after, and the stages light one after the other, by CSS
 * transitions alone: two copies of every moving part take turns, one per block, so each
 * block starts from Alice again without a timer or a frame of the figure's own. Paused,
 * stopped, or with "reduce motion" asked for (`motion` "still", lib/runMotion.ts), nothing
 * moves: a transition under way is cancelled and each block shows at once. An export is this element serialised, so it says inside itself
 * that it is a simulation in the browser, not a measurement.
 */
export default function CvQkdRunSvg({ stages, blocks, last, readout, periodMs, motion, narrow: isNarrow, svgId = CVQKD_RUN_SVG_ID,
                                      sender = "Alice" }: {
  stages: readonly StageText[];
  /** Blocks computed so far: its parity picks which copy of the moving parts shows this block. */
  blocks: number;
  /** The latest block's reach and outcome; null before any block. */
  last: { index: number; finalBits: number } | null;
  /** The run's one line, drawn last in the figure. */
  readout: string;
  /** The time the figure takes over one block (ms): the run's speed. */
  periodMs: number;
  /** Whether it may move: the page's one status (lib/runMotion.ts). */
  motion: FigureMotion;
  narrow: boolean;
  /** The figure's id: tab A's is CVQKD_RUN_SVG_ID; tab B's two figures take their own, so that no id is used twice. */
  svgId?: string;
  /** Who sends the run's symbols, for the text alternative (tab B's second run is Bob's). */
  sender?: string;
}) {
  const v = isNarrow ? narrow() : wide();
  const reached = stagesReached(last);
  const stopped = last !== null && last.finalBits === 0;
  const turn = blocks % 2;
  const span = motionSpanMs(periodMs);
  const still = motion === "still";
  const label = `The run from ${sender} to the key store. ${readout}`;
  const lastReached: StageId | null = reached > 0 ? STAGES[reached - 1] : null;
  const from1 = v.rail("alice");
  const to1 = v.rail("bob");
  const from2 = v.rail("estimation");
  const to2 = lastReached && reached >= 4 ? v.rail(lastReached) : from2;
  const lines = wrapReadout(readout, isNarrow ? 46 : 118).slice(0, isNarrow ? 4 : 2);

  /** One of the two copies of a dot: on its turn it runs from one end to the other; off it, it waits at the start, unseen. */
  const dot = (copy: number, from: { x: number; y: number }, to: { x: number; y: number }, start: number, takes: number,
               colour: string, name: string) => {
    const on = !still && reached > 0 && copy === turn;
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
    <svg id={svgId} viewBox={`0 0 ${v.W} ${v.H}`} width="100%" role="img" aria-label={label}
         data-layout={isNarrow ? "narrow" : "wide"} data-block={last ? last.index + 1 : 0} data-reached={reached} data-motion={motion}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8, maxWidth: isNarrow ? 460 : undefined,
                  margin: isNarrow ? "0 auto" : undefined }}>
      <text x={v.W / 2} y={20} textAnchor="middle" fontSize={v.font - 1} fontWeight={600} fill={colors.warn}>
        A simulation in your browser, not a measurement
      </text>
      <text x={v.W / 2} y={38} textAnchor="middle" fontSize={v.title} fontWeight={700} fill={colors.textPri}>
        {last ? `The run, block ${last.index + 1}: symbols to key` : "The run: symbols to key"}
      </text>

      {/* The rails the dots run on, and how Bob's disclosed symbols reach parameter estimation. */}
      {isNarrow ? (
        <line x1={from1.x} y1={from1.y} x2={from1.x} y2={v.rail("store").y} stroke={colors.borderLt} strokeWidth={2} />
      ) : (
        <>
          <line x1={from1.x} y1={from1.y} x2={to1.x} y2={to1.y} stroke={colors.borderLt} strokeWidth={2} />
          <path d={`M ${to1.x} ${to1.y} V ${to1.y + 22} H ${from2.x} V ${v.box.estimation.y}`} fill="none"
                stroke={colors.borderLt} strokeWidth={1.5} strokeDasharray="5 4" />
          <text x={v.W / 2} y={to1.y + 17} textAnchor="middle" fontSize={v.font - 1} fill={colors.textMute}>
            the disclosed symbols, over the classical channel
          </text>
          <line x1={from2.x} y1={from2.y} x2={v.rail("store").x} y2={from2.y} stroke={colors.borderLt} strokeWidth={2} />
        </>
      )}

      {stages.map((s, i) => {
        const b = v.box[s.id];
        const lit = i < reached;
        const colour = stopped && s.id === "estimation" ? colors.danger : STAGE_COLOUR[s.id];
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
                        transition: transitionFor(motion,
                          on ? `opacity 180ms ease-out ${Math.round(LIGHTS_AT[s.id] * span)}ms` : "opacity 120ms ease-out"),
                      }} />
              );
            })}
            <CvQkdIcon kind={STAGE_ICON[s.id]} x={b.x + 8} y={b.y + 8} size={isNarrow ? 16 : 20} lit={lit} />
            <text x={b.x + (isNarrow ? 30 : 34)} y={b.y + 24} fontSize={v.title} fontWeight={700} fill={lit ? colors.textPri : colors.textSec}>
              {`${i + 1}. ${s.title}`}
            </text>
            {s.lines.map((line, k) => (
              <text key={k} x={b.x + (isNarrow ? 30 : 34)} y={b.y + 24 + (k + 1) * v.line} fontSize={v.font}
                    fill={lit ? colors.textPri : colors.textMute}>{line}</text>
            ))}
          </g>
        );
      })}

      {[0, 1].map((copy) => dot(copy, from1, to1, LIGHTS_AT.alice, LIGHTS_AT.bob, colors.accent, "symbols"))}
      {[0, 1].map((copy) => dot(copy, from2, to2, LIGHTS_AT.estimation, LIGHTS_AT.store - LIGHTS_AT.estimation,
        stopped ? colors.danger : colors.success, "classical"))}

      {/* Last in the figure, so what changes with the block is also where the figure ends. */}
      {lines.map((line, k) => (
        <text key={k} x={isNarrow ? 12 : 10} y={v.readoutY + k * (v.line + 1)} fontSize={v.font} fontWeight={600}
              fill={stopped ? colors.danger : colors.textPri}>{line}</text>
      ))}
    </svg>
  );
}
