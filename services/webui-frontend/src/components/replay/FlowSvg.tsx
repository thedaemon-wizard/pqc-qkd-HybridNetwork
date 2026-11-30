import { colors } from "../../lib/commonStyles";
import type { FlowEdge, FlowNode, FlowSlot } from "../../lib/replay/flow";
import { shownUpTo, type ReplayStep } from "../../lib/replay/replay";

/**
 * Boxes, the arrows between them and a result beside each, lit by the steps of a replay
 * (docs/lab-diagrams-design.md sections 4 and 7). The caller places everything; a step
 * lights `node:<id>` and `edge:<id>`, and a step with a check writes its label into the
 * result slot named by its `actor`. Parts no step has reached yet are faint, the current
 * step's parts are brighter, and the parts of a step whose check failed are red.
 */

export default function FlowSvg({ id, title, width, height, nodes, edges, slots, header, steps, cursor: asked, ci }: {
  id: string;
  title: string;
  width: number;
  height: number;
  nodes: readonly FlowNode[];
  edges: readonly FlowEdge[];
  slots: readonly FlowSlot[];
  header?: { x: number; y: number; text: string };
  steps: readonly ReplayStep[];
  cursor: number;
  ci: { x: number; y: number; w: number; title: string; lines: readonly string[] };
}) {
  const cursor = shownUpTo(steps, asked);
  /** The step that first lit an id, if it is shown. */
  const litBy = (key: string) => {
    for (let i = 0; i <= cursor; i++) if (steps[i].lights.includes(key)) return i;
    return -1;
  };
  const tone = (i: number) => {
    if (i < 0) return { opacity: 0.22, stroke: colors.borderLt, text: colors.textMute, width: 1 };
    const red = steps[i].check?.ok === false || !!steps[i].failure;
    const now = i === cursor;
    return { opacity: 1, stroke: red ? colors.danger : now ? colors.accent : colors.textSec,
      text: red ? colors.danger : now ? colors.textPri : colors.textSec, width: now || red ? 2.2 : 1.4 };
  };
  const ciH = 24 + ci.lines.length * 15;

  return (
    <svg id={id} viewBox={`0 0 ${width} ${height}`} width="100%" role="img" aria-label={title}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}>
      {header && <text x={header.x} y={header.y} fontSize={12} fontWeight={700} fill={colors.textPri}>{header.text}</text>}

      {edges.map((e) => {
        const t = tone(litBy(`edge:${e.id}`));
        const dx = e.x2 - e.x1;
        const dy = e.y2 - e.y1;
        const len = Math.hypot(dx, dy) || 1;
        const ux = dx / len;
        const uy = dy / len;
        const head = `M ${e.x2} ${e.y2} L ${e.x2 - ux * 9 - uy * 5} ${e.y2 - uy * 9 + ux * 5} L ${e.x2 - ux * 9 + uy * 5} ${e.y2 - uy * 9 - ux * 5} Z`;
        return (
          <g key={e.id} opacity={t.opacity} data-edge={e.id}>
            <line x1={e.x1} y1={e.y1} x2={e.x2 - ux * 8} y2={e.y2 - uy * 8} stroke={t.stroke} strokeWidth={t.width}
                  strokeDasharray={e.dashed ? "4 3" : undefined} />
            {!e.dashed && <path d={head} fill={t.stroke} />}
            {e.label && <text x={e.labelX ?? (e.x1 + e.x2) / 2} y={e.labelY ?? (e.y1 + e.y2) / 2} textAnchor={e.anchor ?? "middle"}
                              fontSize={10.5} fill={t.text}>{e.label}</text>}
          </g>
        );
      })}

      {nodes.map((n) => {
        const i = litBy(`node:${n.id}`);
        const t = tone(i);
        return (
          <g key={n.id} opacity={t.opacity} data-node={n.id} data-lit={i >= 0}>
            <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={6} fill={i >= 0 ? colors.active : colors.panelBg}
                  stroke={t.stroke} strokeWidth={t.width} />
            <text x={n.x + n.w / 2} y={n.y + (n.sub ? 18 : n.h / 2 + 4)} textAnchor="middle" fontSize={12} fontWeight={700}
                  fill={i >= 0 ? colors.textPri : colors.textMute}>{n.title}</text>
            {n.sub && <text x={n.x + n.w / 2} y={n.y + 34} textAnchor="middle" fontSize={10} fill={colors.textMute}>{n.sub}</text>}
          </g>
        );
      })}

      {slots.map((s) => {
        let at = -1;
        for (let i = 0; i <= cursor; i++) if (steps[i].actor === s.id && steps[i].check) at = i;
        if (at < 0) return null;
        const t = tone(at);
        const ok = steps[at].check!.ok;
        return (
          <g key={s.id} data-slot={s.id} data-ok={ok}>
            <rect x={s.x} y={s.y} width={s.w} height={24} rx={5} fill={colors.panelBg} stroke={ok ? (at === cursor ? colors.accent : colors.success) : colors.danger}
                  strokeWidth={t.width} />
            <text x={s.x + 8} y={s.y + 16} fontSize={11} fill={ok ? colors.textPri : colors.danger}>{steps[at].label}</text>
          </g>
        );
      })}

      <rect x={ci.x} y={ci.y} width={ci.w} height={ciH} rx={6} fill="none" stroke={colors.textMute} strokeDasharray="5 4" />
      <text x={ci.x + 10} y={ci.y + 16} fontSize={11} fontWeight={700} fill={colors.textSec}>{ci.title}</text>
      {ci.lines.map((line, k) => (
        <text key={k} x={ci.x + 10} y={ci.y + 32 + k * 15} fontSize={10} fill={colors.textMute}>{line}</text>
      ))}
    </svg>
  );
}
