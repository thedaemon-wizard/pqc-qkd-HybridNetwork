import { LockIcon } from "../archParts";
import { colors } from "../../lib/commonStyles";
import { shownUpTo, type ReplayStep } from "../../lib/replay/replay";

/**
 * Two lanes and the messages between them, one row per step of a replay, with a panel of
 * cells beside them that the steps light, and a dashed box for what CI checks
 * (docs/lab-diagrams-design.md sections 2 and 7).
 *
 * Steps up to the cursor are drawn, the current one brighter; later steps are faint, so
 * the figure keeps its size as the replay advances. A step that stopped the run is red, and
 * so is the message it stopped at.
 */
export interface SequenceLane { id: string; label: string }
export interface SideRow { id: string; label: string }

export const SEQUENCE_WIDTH = 776;
const LANE_X = [130, 430] as const;
const HEAD_Y = 14;
const FIRST_ROW_Y = 84;
const ROW = 30;
const SIDE_X = 540;
const SIDE_W = 226;
const SIDE_ROW = 30;
const COLUMN_GAP = 40;
/** The first column's centre: far enough right of the longest row name, and the last column's name inside the panel. */
const COLUMN_X = SIDE_X + SIDE_W - 70;
/** The columns' names, one line each, staggered; then the first row. */
const COLUMN_NAME_Y = [HEAD_Y + 34, HEAD_Y + 49] as const;
const SIDE_FIRST_ROW = HEAD_Y + 62;
const CI_LINE = 15;

const SmallLock = ({ x, y, colour, filled }: { x: number; y: number; colour: string; filled: boolean }) => (
  <g transform={`translate(${x} ${y}) scale(0.38)`}><LockIcon x={0} y={0} colour={colour} on={filled} /></g>
);

export default function SequenceSvg({ id, title, lanes, steps, cursor: asked, sideTitle, sideRows, ci }: {
  id: string;
  title: string;
  lanes: readonly [SequenceLane, SequenceLane];
  steps: readonly ReplayStep[];
  cursor: number;
  sideTitle: string;
  sideRows: readonly SideRow[];
  /** What checks the same code in CI, said as what it is. */
  ci: { title: string; lines: readonly string[] };
}) {
  const cursor = shownUpTo(steps, asked);
  const laneX = (laneId: string | undefined) => LANE_X[Math.max(0, lanes.findIndex((l) => l.id === laneId))];
  const bodyEnd = FIRST_ROW_Y + steps.length * ROW;
  const sideH = 52 + sideRows.length * SIDE_ROW;
  const ciTop = HEAD_Y + sideH + 16;
  const ciH = 26 + ci.lines.length * CI_LINE;
  const locks = (["handshake", "application"] as const).filter((k) => steps.some((s) => s.message?.sealed === k));
  const height = Math.max(bodyEnd + 10, ciTop + ciH + (locks.length ? 34 + 34 * locks.length : 14));
  const lit = new Set(steps.slice(0, cursor + 1).flatMap((s) => s.lights));
  const stopAt = steps.findIndex((s) => s.failure);
  const failure = stopAt >= 0 ? steps[stopAt].failure : undefined;
  let stoppedMessage = -1;
  if (failure) {
    for (let i = stopAt - 1; i >= 0; i--) {
      if (steps[i].message?.name === failure.message && steps[i].message?.from === failure.from) { stoppedMessage = i; break; }
    }
  }
  const stopShown = stopAt >= 0 && cursor >= stopAt;

  return (
    <svg id={id} viewBox={`0 0 ${SEQUENCE_WIDTH} ${height}`} width="100%" role="img" aria-label={title}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}>
      {lanes.map((l, i) => (
        <g key={l.id}>
          <rect x={LANE_X[i] - 62} y={HEAD_Y} width={124} height={30} rx={6} fill={colors.active} stroke={colors.borderLt} />
          <text x={LANE_X[i]} y={HEAD_Y + 20} textAnchor="middle" fontSize={13} fontWeight={700} fill={colors.textPri}>{l.label}</text>
          <text x={LANE_X[i]} y={HEAD_Y + 46} textAnchor="middle" fontSize={10} fill={colors.textMute}>in this tab</text>
          <line x1={LANE_X[i]} y1={HEAD_Y + 52} x2={LANE_X[i]} y2={bodyEnd} stroke={colors.borderLt} strokeDasharray="4 4" />
        </g>
      ))}

      {steps.map((s, i) => {
        const y = FIRST_ROW_Y + i * ROW;
        const now = i === cursor;
        const opacity = i > cursor ? 0.18 : 1;
        const red = !!s.failure || (stopShown && i === stoppedMessage) || (!!s.check && !s.check.ok);
        const stroke = red ? colors.danger : now ? colors.accent : colors.textSec;
        if (s.message) {
          const x1 = laneX(s.message.from);
          const x2 = laneX(s.message.to);
          const dir = x2 > x1 ? 1 : -1;
          const mid = (x1 + x2) / 2;
          return (
            <g key={i} opacity={opacity} data-step={i}>
              <line x1={x1} y1={y} x2={x2 - dir * 9} y2={y} stroke={stroke} strokeWidth={now ? 2.4 : 1.4} />
              <path d={`M ${x2} ${y} L ${x2 - dir * 10} ${y - 5} L ${x2 - dir * 10} ${y + 5} Z`} fill={stroke} />
              {s.message.sealed && <SmallLock x={x1 + dir * 16} y={y - 11} colour={red || s.message.sealed === "handshake" ? stroke : colors.success} filled={s.message.sealed === "application"} />}
              {/* The name and its detail on one line above the arrow, so a row never reaches the next. */}
              <text x={mid} y={y - 6} textAnchor="middle" fontSize={12} fontWeight={now ? 700 : 400}
                    fill={red ? colors.danger : now ? colors.textPri : colors.textSec}>
                {s.message.name}{stopShown && i === stoppedMessage ? " ✕" : ""}
                {s.message.detail && <tspan fontSize={10} fontWeight={400} fill={colors.textMute}>{` · ${s.message.detail}`}</tspan>}
              </text>
            </g>
          );
        }
        const x = laneX(s.actor);
        return (
          <g key={i} opacity={opacity} data-step={i}>
            <rect x={x - 92} y={y - 11} width={184} height={21} rx={4} fill={colors.panelBg} stroke={stroke}
                  strokeWidth={now || red ? 1.8 : 1} />
            <text x={x} y={y + 4} textAnchor="middle" fontSize={11}
                  fill={red ? colors.danger : now ? colors.textPri : colors.textSec}>{s.label}</text>
          </g>
        );
      })}

      <rect x={SIDE_X} y={HEAD_Y} width={SIDE_W} height={sideH} rx={6} fill="none" stroke={colors.borderLt} />
      <text x={SIDE_X + 10} y={HEAD_Y + 18} fontSize={12} fontWeight={700} fill={colors.textPri}>{sideTitle}</text>
      {/* The columns' names on two lines, so that two long names do not run into each other or the title. */}
      {lanes.map((l, c) => (
        <text key={l.id} x={COLUMN_X + c * COLUMN_GAP} y={COLUMN_NAME_Y[c]} textAnchor="middle" fontSize={9}
              fill={colors.textMute}>{l.label}</text>
      ))}
      {sideRows.map((r, k) => {
        const y = SIDE_FIRST_ROW + k * SIDE_ROW;
        return (
          <g key={r.id}>
            <text x={SIDE_X + 10} y={y + 4} fontSize={10.5} fill={colors.textSec}>{r.label}</text>
            {lanes.map((l, c) => {
              const on = lit.has(`${r.id}:${l.id}`);
              return (
                <circle key={l.id} cx={COLUMN_X + c * COLUMN_GAP} cy={y} r={7} data-cell={`${r.id}:${l.id}`} data-lit={on}
                        fill={on ? colors.success : "none"} stroke={on ? colors.success : colors.borderLt} strokeWidth={1.4} />
              );
            })}
          </g>
        );
      })}

      <rect x={SIDE_X} y={ciTop} width={SIDE_W} height={ciH} rx={6} fill="none" stroke={colors.textMute} strokeDasharray="5 4" />
      <text x={SIDE_X + 10} y={ciTop + 17} fontSize={11} fontWeight={700} fill={colors.textSec}>{ci.title}</text>
      {ci.lines.map((line, k) => (
        <text key={k} x={SIDE_X + 10} y={ciTop + 34 + k * CI_LINE} fontSize={10} fill={colors.textMute}>{line}</text>
      ))}
      {locks.map((kind, i) => (
        <g key={kind} data-legend={kind} transform={`translate(0 ${ciTop + ciH + 24 + i * 34})`}>
          <SmallLock x={SIDE_X + 12} y={0} colour={kind === "handshake" ? colors.textSec : colors.success} filled={kind === "application"} />
          {[`encrypted with the ${kind}`, i ? "traffic keys" : "traffic keys; sizes are before that"].map((t, k) => (
            <text key={t} x={SIDE_X + 28} y={-3 + k * 14} fontSize={10.5} fill={colors.textSec}>{t}</text>
          ))}
        </g>
      ))}
    </svg>
  );
}
