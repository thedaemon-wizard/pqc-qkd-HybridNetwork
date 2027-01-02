import { colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import { shownUpTo } from "../lib/replay/replay";
import { time, type FlightStep, type Kind, type Packet } from "../lib/tls/bothEnds";

export const COLOUR: Record<Kind, string> = { tcp: colors.textMute, hello: colors.textSec, server: colors.pqc, client: colors.accent, command: colors.warn, answer: colors.warn };
const TOP = 54, BOTTOM = 66, WIDE = { W: 680, LEFT: 200, RIGHT: 530, SIDE: 122 }, NARROW = { W: 404, LEFT: 160, RIGHT: 290, SIDE: 100 };

/** /tls: the packets between two ends. Time runs down, to the last of `marks`; each packet is a line from the end that sends it to the other, and packets that leave at the same moment are drawn beside each other. */
export default function PacketLanes({ id, steps, cursor, ends, marks, label, what, H = 560 }: {
  id: string; steps: readonly FlightStep[]; cursor: number; ends: readonly [string, string]; marks: readonly (readonly [number, string])[]; label: (shown: string) => string; what: readonly [string, string]; H?: number;
}) {
  const { W, LEFT, RIGHT, SIDE } = useNarrowLayout() ? NARROW : WIDE, at = shownUpTo(steps, cursor), same = new Map<string, number>(), whole = marks[marks.length - 1][0], y = (t: number) => TOP + (t / (whole * 1.04)) * (H - TOP - BOTTOM);
  const place = (p: Packet) => { const key = `${p.from}${p.left.toFixed(2)}${p.arrived.toFixed(2)}`, n = same.get(key) ?? 0; same.set(key, n + 1); return n * 2.6; };
  const beat = [50, 100, 250, 500, 1000, 2000].find((b) => whole / b <= 9) ?? 5000;
  return (
    <svg id={id} viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }} aria-label={label(steps.slice(0, at + 1).map((s) => `${s.label}: ${s.packets.length}`).join(", "))}>
      {Array.from({ length: Math.floor(whole / beat) + 1 }, (_, i) => i * beat).map((t) => <g key={t}><line x1={LEFT} x2={RIGHT} y1={y(t)} y2={y(t)} stroke={colors.border} /><text x={LEFT - 12} y={y(t) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{time(t)}</text></g>)}
      {ends.map((name, i) => [[LEFT, RIGHT][i], name] as const).map(([x, name]) => <g key={name}><line x1={x} x2={x} y1={TOP - 12} y2={H - 48} stroke={colors.textSec} strokeWidth={2} /><text x={x} y={TOP - 22} textAnchor="middle" fontSize={15} fontWeight={600} fill={colors.textPri}>{name}</text></g>)}
      {steps.map((s, i) => {
        const lines = s.packets.map((p) => ({ p, up: place(p) }));
        if (i > at) return null;
        const { from, kind, round } = s.packets[0], x1 = from === "client" ? LEFT : RIGHT, x2 = from === "client" ? RIGHT : LEFT, top = y(s.packets[0].left);
        return (
          <g key={i} data-burst={`${from}:${kind}:${round}`}>
            {lines.map(({ p, up }, n) => <line key={n} data-packet={p.kind} data-command={p.command || p.kind === "command" ? "" : undefined} x1={x1} x2={x2} y1={y(p.left) + up} y2={y(p.arrived) + up} stroke={p.command ? COLOUR.command : COLOUR[p.kind]} strokeDasharray={p.command || p.kind === "command" || p.kind === "answer" ? "9 4" : undefined} strokeWidth={i === at ? 2.2 : 1.4} />)}
            {(kind === "server" || kind === "client" || kind === "command") && <text x={from === "client" ? SIDE : RIGHT + 12} y={top + (from === "client" ? 20 : 5)} textAnchor={from === "client" ? "end" : "start"} fontSize={13} fontWeight={600} fill={colors.textPri}>{round === 1 ? "" : "then "}{s.packets.length} packet{s.packets.length === 1 ? "" : "s"}</text>}
          </g>);
      })}
      {at === steps.length - 1 && marks.map(([t, name]) => <text key={name} x={SIDE} y={y(t) + 4} textAnchor="end" fontSize={13} fill={colors.success}>{name}</text>)}
      {what.map((t, i) => <text key={i} x={W / 2} y={H - 28 + 18 * i} textAnchor="middle" fontSize={13} fill={colors.textSec}>{t}</text>)}
    </svg>
  );
}
