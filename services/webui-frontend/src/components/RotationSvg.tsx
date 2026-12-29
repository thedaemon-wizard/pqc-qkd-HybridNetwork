import { useEffect, useRef } from "react";
import { colors } from "../lib/commonStyles";
import { usePrefersReducedMotion } from "../lib/layout";
import { ACTORS, atTime, newKeyAt, type Actor, type RotationStep } from "../lib/rotation/rotation";

const W = 760, TOP = 92, ROW = 34, TIME_X = 70;
const X: Record<Actor, number> = { ka: 150, a: 330, b: 540, kb: 700 };
const COLOUR: Record<Actor, string> = { ka: colors.success, a: colors.qkd, b: colors.qkd, kb: colors.success };

/** A key store (three discs) for a KME, a shield with a keyhole for a VPN node. */
function Icon({ actor, x }: { actor: Actor; x: number }) {
  const c = COLOUR[actor];
  return actor === "ka" || actor === "kb" ? (
    <g transform={`translate(${x},22)`} stroke={c} strokeWidth="1.5" fill="none">
      <ellipse cx="0" cy="-10" rx="13" ry="4.5" />
      <path d="M-13 -10V10A13 4.5 0 0 0 13 10V-10M-13 0A13 4.5 0 0 0 13 0" />
    </g>
  ) : (
    <g transform={`translate(${x},22)`} stroke={c} strokeWidth="1.5" fill="none">
      <path d="M0 -15L13 -10V0C13 8 7 13 0 16C-7 13 -13 8 -13 0V-10Z" />
      <circle cx="0" cy="-2" r="3.2" fill={c} /><path d="M0 0V7" strokeWidth="2.4" />
    </g>
  );
}

/**
 * The steps of one key rotation: four lifelines, one row per step, its time on the left. The two thick bars on Alice's and
 * Bob's lines are the key their end holds, grey before the new one is set and green after. Steps after the cursor are
 * faint, so the figure keeps its size.
 */
export default function RotationSvg({ id, title, steps, cursor, oneWayMs = 0 }: {
  id: string; title: string; steps: readonly RotationStep[]; cursor: number;
  /** The delay that the steps' times have in them. */
  oneWayMs?: number;
}) {
  const H = TOP + steps.length * ROW + 12;
  const y = (i: number) => TOP + i * ROW + ROW / 2;
  const token = useRef<SVGCircleElement>(null);
  const still = usePrefersReducedMotion();
  const now = steps[cursor];
  const [x1, x2] = now?.from ? [X[now.from], X[now.to!]] : [0, 0];
  useEffect(() => {
    if (x1 === x2 || still || !token.current?.animate) return;
    const run = token.current.animate([{ transform: `translateX(${x1 - x2}px)` }, { transform: "translateX(0)" }], { duration: 450, easing: "ease-out" });
    return () => run.cancel();
  }, [cursor, x1, x2, still]);

  return (
    <svg id={id} viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={title} style={{ display: "block", maxWidth: 1000 }}>
      {ACTORS.map(({ id: a, name }) => (
        <g key={a}>
          <Icon actor={a} x={X[a]} />
          <text x={X[a]} y={58} fontSize="13" fontWeight={700} textAnchor="middle" fill={colors.textPri}>{name}</text>
          <line x1={X[a]} x2={X[a]} y1={70} y2={H - 6} stroke={colors.borderLt} />
        </g>
      ))}
      {(["a", "b"] as const).map((a) => {
        const set = newKeyAt(steps, a), split = y(set);
        const dx = a === "a" ? -5 : 1;
        return (
          <g key={a}>
            <rect x={X[a] + dx} width={4} y={70} height={split - 70} fill={colors.textMute} />
            <rect x={X[a] + dx} width={4} y={split} height={H - 6 - split} fill={colors.success} opacity={cursor >= set ? 1 : 0.2} />
          </g>
        );
      })}
      {oneWayMs > 0
        ? <text x={8} y={82} fontSize="11" fill={colors.warn} stroke={colors.panelBg} strokeWidth={4} paintOrder="stroke">median, and {oneWayMs} ms for each message between Alice and Bob (calculated)</text>
        : <text x={TIME_X} y={76} fontSize="11" textAnchor="end" fill={colors.textSec}>median</text>}
      {steps.map((s, i) => {
        const lit = i === cursor, shown = i <= cursor;
        const colour = lit ? colors.textPri : colors.textSec;
        const label = s.bytes ? `${s.wire}, ${s.bytes.toLocaleString("en")} B` : s.wire;
        const [from, to] = s.from ? [X[s.from], X[s.to!]] : [0, 0];
        const dir = Math.sign(to - from);
        return (
          <g key={s.id} opacity={shown ? 1 : 0.28} data-step={s.id}>
            {lit && <rect x={0} width={W} y={y(i) - ROW / 2 + 1} height={ROW - 2} rx={4} fill={colors.active} opacity={0.75} />}
            <text x={TIME_X} y={y(i) + 4} fontSize="12" textAnchor="end" fontFamily="monospace" fill={colour}>{atTime(s.ms)}</text>
            {s.from ? (
              <>
                <line x1={from + dir * 8} x2={to - dir * 14} y1={y(i) + 5} y2={y(i) + 5} stroke={lit ? colors.accent : colors.textSec} strokeWidth={lit ? 2.5 : 1.3} />
                <path d={`M${to - dir * 7} ${y(i) + 5}l${-dir * 8} -4v8z`} fill={lit ? colors.accent : colors.textSec} />
                <text x={(from + to) / 2} y={y(i) - 3} fontSize="12" textAnchor="middle" fill={colour}>{label}</text>
              </>
            ) : (
              <>
                <circle cx={X[s.at!]} cy={y(i)} r={5} fill={lit ? colors.accent : colors.textSec} />
                <text x={X[s.at!] + (s.at === "a" ? -13 : 13)} y={y(i) + 4} fontSize="12" textAnchor={s.at === "a" ? "end" : "start"} fill={colour}>{label}</text>
              </>
            )}
          </g>
        );
      })}
      {now?.from && <circle ref={token} cx={x2 - Math.sign(x2 - x1) * 11} cy={y(cursor) + 5} r={5.5} fill={colors.warn} />}
    </svg>
  );
}
