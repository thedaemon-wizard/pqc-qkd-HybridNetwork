import type { ReactNode } from "react";
import { T, Way } from "./archParts";
import { Part } from "./CvExperimentSvg";
import { colors } from "../lib/commonStyles";
import type { FlowFigure, FlowLink, FlowPart } from "../lib/figures/flowFigures";
import type { SetupPart } from "../lib/sim/cvExperimentLayout";

const COLOUR = { step: colors.vpn, light: colors.accent, message: colors.success, key: colors.warn } as const;

/** Whether an end of the link is at the part: by place, since Alice and Bob have parts of the same name. */
const joins = (l: FlowLink, p: FlowPart) => [l.ps[0], l.ps[l.ps.length - 1]].some(([x, y]) => Math.abs(x - p.x) <= p.w / 2 + 8 && Math.abs(y - p.y) <= p.h / 2 + 8);

/** A box with its name and, under it, what the run or the paper says of it. */
function Box({ p, on, bad, line }: { p: FlowPart; on: boolean; bad: boolean; line?: string }) {
  const stroke = bad ? colors.danger : on ? colors.textPri : p.unused ? colors.textMute : colors.accent, two = p.name.length * 6.6 > p.w && p.kind === "box" ? p.name.split(/(?<=,) |(?<=control) /) : [p.name];
  if (p.kind === "oval") return <><ellipse cx={p.x} cy={p.y} rx={p.w / 2} ry={p.h / 2} fill={colors.panelBg} stroke={stroke} strokeWidth={1.6} strokeDasharray={p.unused ? "4 4" : undefined} /><T x={p.x} y={p.y + 4} size={12} colour={colors.textPri}>{p.name}</T></>;
  const texts: ReactNode[] = [...two.map((t, i) => <T key={t} x={p.x} y={p.y + (line ? -4 : 4) - (two.length - 1) * 7 + i * 14} size={p.name.length > 24 ? 11 : 12.5} bold colour={p.unused ? colors.textSec : colors.textPri}>{t}</T>)];
  return (
    <><rect x={p.x - p.w / 2} y={p.y - p.h / 2} width={p.w} height={p.h} rx={5} fill={colors.panelBg} stroke={stroke} strokeWidth={on ? 2.4 : 1.6} strokeDasharray={p.unused ? "4 4" : undefined} />
      {p.kind === "rack" && [-1, 1].map((s) => <path key={s} d={`M${p.x + s * 132 - 10} ${p.y - 9}h20m-20 9h20m-20 9h20`} stroke={colors.textMute} strokeWidth={3} />)}
      {texts}{line && <T x={p.x} y={p.y + 13 + (two.length - 1) * 7} size={11.5}>{line}</T>}</>
  );
}

/** A published flow chart from light to key, redrawn (lib/figures/flowFigures.ts), with the links and parts of one step lit. */
export default function FlowFigureSvg({ id, figure, lights, bad, playing, lines, label, caption, children, over }: {
  id: string; figure: FlowFigure; lights: readonly string[]; /** Parts at which the run stopped. */ bad?: readonly string[]; playing: boolean;
  /** What stands under a part's name, by `node:name`. */ lines: Readonly<Record<string, string>>; label: string;
  /** What the figure is, drawn over it, so that a saved picture says so. */ caption: string; /** Drawn under the links and the parts, and over them. */ children?: ReactNode; over?: ReactNode;
}) {
  return (
    <svg id={id} viewBox={`0 -22 ${figure.W} ${figure.H + 22}`} width="100%" role="img" aria-label={label} style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}>
      <T x={figure.W / 2} y={-5} size={15} bold colour={colors.warn}>{caption}</T>
      {figure.frames.map((f) => <g key={f.label} {...(f.quiet ? { "data-mark": f.label } : { "data-frame": f.label })}><rect x={f.x} y={f.y} width={f.w} height={f.h} rx={6} fill="none" stroke={colors.borderLt} strokeWidth={1.4} />{!f.quiet && <T x={f.x + f.w / 2} y={f.y - 7} size={f.w < 300 ? 12 : 14} bold colour={colors.textPri}>{f.label}</T>}</g>)}
      {children}
      {figure.links.map((l, i) => { const on = lights.includes(l.name); return (
        <g key={i} data-link={l.name} data-lit={on || undefined}><Way ps={l.ps} colour={l.unused ? colors.textMute : COLOUR[l.kind]} on={on} moving={playing} heads={l.heads} width={l.kind === "key" || l.kind === "light" ? 3.2 : 2} dash={l.unused || (l.kind === "message" && l.label) ? "5 4" : undefined} />
          {l.label && <T x={l.label.x} y={l.label.y} size={12} colour={on ? colors.textPri : colors.textSec}>{l.label.text}</T>}</g>); })}
      {figure.loops.map((l) => { const p = figure.parts.find((q) => q.name === l.part && q.node === l.node)!, s = l.side === "left" ? -1 : 1, x = p.x + (s * p.w) / 2, on = lights.includes(`${l.node}:${l.name}`), colour = on ? colors.textPri : colors.textMute; return (
        <g key={`${l.node}${l.name}`} data-mark={l.name} data-lit={on || undefined}><path d={`M${x} ${p.y - 13}h${s * 16}v26h${-s * 16}`} fill="none" stroke={colour} strokeWidth={1.6} strokeDasharray="4 3" /><path d="M-4.5 -4H4.5L0 5Z" transform={`translate(${x + s * 16} ${p.y})`} fill={colour} />
          {l.lines.map((t, i) => <T key={t} x={x + s * 62} y={p.y + 4 + (i - (l.lines.length - 1) / 2) * 13} size={11.5} colour={on ? colors.textPri : colors.textSec}>{t}</T>)}</g>); })}
      {figure.parts.map((p, i) => { const on = lights.includes(`${p.node}:${p.name}`) || figure.links.some((l) => lights.includes(l.name) && joins(l, p)); return (
        <g key={i} data-part={p.name} data-node={p.node} data-at={`${p.x},${p.y}`} data-size={`${p.w},${p.h}`} data-lit={on || undefined}>
          {p.kind === "box" || p.kind === "oval" || p.kind === "rack" ? <Box p={p} on={on} bad={bad?.includes(p.name) ?? false} line={lines[`${p.node}:${p.name}`]} /> : <Part p={{ ...p, node: "Rx" } as SetupPart} on={on} />}
        </g>); })}
      {over}
    </svg>
  );
}
