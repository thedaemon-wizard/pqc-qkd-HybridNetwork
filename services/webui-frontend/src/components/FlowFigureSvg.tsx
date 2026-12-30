import type { ReactNode } from "react";
import { T, Way } from "./archParts";
import { Part } from "./CvExperimentSvg";
import { colors } from "../lib/commonStyles";
import type { FlowFigure, FlowLink, FlowPart, GlyphKind } from "../lib/figures/flowFigures";
import type { SetupPart } from "../lib/sim/cvExperimentLayout";

const COLOUR = { step: colors.vpn, light: colors.accent, message: colors.success, key: colors.warn } as const;

/** Whether an end of the link is at the part: by place, since Alice and Bob have parts of the same name. */
const joins = (l: FlowLink, p: FlowPart) => [l.ps[0], l.ps[l.ps.length - 1]].some(([x, y]) => Math.abs(x - p.x) <= p.w / 2 + 8 && Math.abs(y - p.y) <= p.h / 2 + 8);

/** A box with its name and, under it, what the run or the paper says of it. */
function Box({ p, on, bad, line }: { p: FlowPart; on: boolean; bad: boolean; line?: string }) {
  const stroke = bad ? colors.danger : on ? colors.textPri : p.unused ? colors.textMute : colors.accent, two = p.name.length * 6.6 > p.w && p.kind === "box" ? p.name.split(/(?<=,) |(?<=control) |(?<=^\S+) (?=\S+$)/) : [p.name];
  if (p.kind === "oval") return <><ellipse cx={p.x} cy={p.y} rx={p.w / 2} ry={p.h / 2} fill={colors.panelBg} stroke={stroke} strokeWidth={1.6} strokeDasharray={p.unused ? "4 4" : undefined} /><T x={p.x} y={p.y + 4} size={12} colour={colors.textPri}>{p.name}</T></>;
  const texts: ReactNode[] = [...two.map((t, i) => <T key={t} x={p.x} y={p.y + (line ? -4 : 4) - (two.length - 1) * 7 + i * 14} size={p.name.length > 24 ? 11 : 12.5} bold colour={p.unused ? colors.textSec : colors.textPri}>{t}</T>)];
  return (
    <><rect x={p.x - p.w / 2} y={p.y - p.h / 2} width={p.w} height={p.h} rx={5} fill={colors.panelBg} stroke={stroke} strokeWidth={on ? 2.4 : 1.6} strokeDasharray={p.unused ? "4 4" : undefined} />
      {p.kind === "rack" && [-1, 1].map((s) => <path key={s} d={`M${p.x + s * 132 - 10} ${p.y - 9}h20m-20 9h20m-20 9h20`} stroke={colors.textMute} strokeWidth={3} />)}
      {texts}{line && <T x={p.x} y={p.y + 13 + (two.length - 1) * 7} size={11.5}>{line}</T>}</>
  );
}

const GLYPHS: Record<GlyphKind, ReactNode> = {
  car: <><path d="M-30 6V-2L-18 -5L-9 -14H9L18 -5L30 -1V6Z" /><circle cx={-16} cy={8} r={5.5} /><circle cx={17} cy={8} r={5.5} /></>,
  person: <><circle cx={2} cy={-20} r={5} /><path d="M2 -14L-1 3L9 12L7 24M-1 3L-7 13L-15 20M1 -10L-9 -4L-10 5M1 -10L10 -3L15 -8M12 -14h7v10h-7Z" fill="none" /></>,
  antenna: <path d="M0 -34L-14 46M0 -34L14 46M-4 -12H4M-7 6H7M-11 26H11M-4 -12L7 6L-11 26M-9 -44a12 12 0 0 0 0 20M9 -44a12 12 0 0 1 0 20M-15 -49a20 20 0 0 0 0 30M15 -49a20 20 0 0 1 0 30" fill="none" />,
  node: <circle r={8} />,
  originator: <><circle r={9} /><path d="M-6 -6L6 6M-6 6L6 -6" /></>,
  recipient: <><circle r={9} strokeWidth={3.4} /><path d="M-6 -6L6 6M-6 6L6 -6" /></>,
  // Optical parts: two colours into one fibre and out of it, a circulator (light leaves by the next way clockwise, or the other way round), an attenuator, a polarization controller, filters, fibre.
  joins: <path d="M-10 -46L10 -24V24L-10 46Z" />,
  parts: <path d="M10 -46L-10 -24V24L10 46Z" />,
  circulator: <><circle r={14} /><path d="M-6 4A7 7 0 1 1 6 4M2 1L6 5L10 0" fill="none" /></>,
  circulatorBack: <g transform="scale(-1 1)"><circle r={14} /><path d="M-6 4A7 7 0 1 1 6 4M2 1L6 5L10 0" fill="none" /></g>,
  attenuator: <><rect x={-15} y={-15} width={30} height={30} /><circle r={6} /><path d="M-10 10L10 -10M4 -10H10V-4" fill="none" /></>,
  controller: <><rect x={-28} y={-13} width={56} height={26} />{[-15, 0, 15].map((x) => <circle key={x} cx={x} r={6} />)}</>,
  filters: [-16, 0, 16].map((x) => <rect key={x} x={x - 4} y={-22} width={8} height={44} />),
  spool: [-16, -8, 0, 8, 16].map((x) => <ellipse key={x} cx={x} rx={13} ry={22} fill="none" />),
  delay: [-9, 0, 9].map((y) => <circle key={y} cx={6} cy={y} r={7} fill="none" />),
};
const isGlyph = (kind: string): kind is GlyphKind => kind in GLYPHS;

/** A published flow chart from light to key, redrawn (lib/figures/flowFigures.ts), with the links and parts of one step lit. */
export default function FlowFigureSvg({ id, figure, lights, bad, playing, lines, label, caption, children, over }: {
  id: string; figure: FlowFigure; lights: readonly string[]; /** Parts at which the run stopped. */ bad?: readonly string[]; playing: boolean;
  /** What stands under a part's name, by `node:name`. */ lines: Readonly<Record<string, string>>; label: string;
  /** What the figure is, drawn over it, so that a saved picture says so. */ caption: string; /** Drawn under the links and the parts, and over them. */ children?: ReactNode; over?: ReactNode;
}) {
  const lit = (l: FlowLink) => lights.includes(l.name);
  return (
    <svg id={id} viewBox={`0 -22 ${figure.W} ${figure.H + 22}`} width="100%" role="img" aria-label={label} style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}>
      <T x={figure.W / 2} y={-5} size={15} bold colour={colors.warn}>{caption}</T>
      {figure.frames.map((f) => <g key={f.label} {...(f.quiet ? { "data-mark": f.label } : { "data-frame": f.label })}><rect x={f.x} y={f.y} width={f.w} height={f.h} rx={6} fill="none" stroke={colors.borderLt} strokeWidth={1.4} />{!f.quiet && <T x={f.x + f.w / 2} y={f.y - 7} size={f.w < 300 ? 12 : 14} bold colour={colors.textPri}>{f.label}</T>}</g>)}
      {children}
      {figure.links.map((l, i) => { const on = lit(l); return (
        <g key={i} data-link={l.name} data-lit={on || undefined}><Way ps={l.ps} colour={l.unused ? colors.textMute : l.state ? (l.state === "open" ? colors.danger : colors.success) : COLOUR[l.kind]} on={on} moving={playing} heads={l.heads} width={l.kind === "key" || l.kind === "light" ? 3.2 : 2} dash={l.state === "open" ? "4 5" : l.unused || (l.kind === "message" && l.label) ? "5 4" : undefined} />
          {l.label && <T x={l.label.x} y={l.label.y} size={12} colour={on ? colors.textPri : colors.textSec}>{l.label.text}</T>}</g>); })}
      {figure.loops.map((l) => { const p = figure.parts.find((q) => q.name === l.part && q.node === l.node)!, s = l.side === "left" ? -1 : 1, x = p.x + (s * p.w) / 2, on = lights.includes(`${l.node}:${l.name}`), colour = on ? colors.textPri : colors.textMute; return (
        <g key={`${l.node}${l.name}`} data-mark={l.name} data-lit={on || undefined}><path d={`M${x} ${p.y - 13}h${s * 16}v26h${-s * 16}`} fill="none" stroke={colour} strokeWidth={1.6} strokeDasharray="4 3" /><path d="M-4.5 -4H4.5L0 5Z" transform={`translate(${x + s * 16} ${p.y})`} fill={colour} />
          {l.lines.map((t, i) => <T key={t} x={x + s * 62} y={p.y + 4 + (i - (l.lines.length - 1) / 2) * 13} size={11.5} colour={on ? colors.textPri : colors.textSec}>{t}</T>)}</g>); })}
      {figure.parts.map((p, i) => { const on = lights.includes(`${p.node}:${p.name}`) || figure.links.some((l) => lit(l) && joins(l, p)); return (
        <g key={i} data-part={p.name} data-node={p.node} data-at={`${p.x},${p.y}`} data-size={`${p.w},${p.h}`} data-lit={on || undefined}>
          {isGlyph(p.kind) ? <g transform={`translate(${p.x} ${p.y})`} fill={colors.panelBg} stroke={bad?.includes(p.name) ? colors.danger : on ? colors.textPri : p.kind === "node" ? colors.qkd : colors.accent} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round">{GLYPHS[p.kind]}</g>
            : p.kind === "box" || p.kind === "oval" || p.kind === "rack" ? <Box p={p} on={on} bad={bad?.includes(p.name) ?? false} line={lines[`${p.node}:${p.name}`]} /> : <Part p={{ ...p, node: "Rx" } as SetupPart} on={on} />}
        </g>); })}
      {over}
    </svg>
  );
}
