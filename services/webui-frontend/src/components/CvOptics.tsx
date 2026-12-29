import { DetectorIcon, SplitterIcon, T, Way } from "./archParts";
import { colors } from "../lib/commonStyles";
import type { Detection } from "../lib/sim/cvqkdWdm";
import { CV_FRAME, CV_FRAMES, CV_OPTICS, DIODE, type CvLink, type CvPart } from "../lib/sim/gg02Optics";

const ELECTRICAL = "#c79bff";

/**
 * One-way CV-QKD's optics as Laudenbach et al. draw them (lib/sim/gg02Optics.ts), for the figures of /qkd-protocols and /cv-qkd: lit
 * where the part `during` of a round has light or a signal, all of it for "all", none for null.
 */
export default function CvOptics({ detection, during, detected, moving, compact }: {
  detection: Detection; during: number | "all" | null; detected: boolean; moving: boolean; compact: boolean;
}) {
  const { parts, links } = CV_OPTICS[detection];
  const font = compact ? 15 : 12.5, smallFont = compact ? 15 : 12;
  const carries = (l: CvLink) => during === "all" || (during !== null && l.during.includes(during));
  const lit = (name: string) => links.some((l) => carries(l) && l.name.split(">").includes(name));
  const draw = (p: CvPart, i: number) => {
    const on = lit(p.name), stroke = on ? colors.textPri : colors.accent;
    return (
      <g key={`${p.name}-${i}`} data-part={p.name} data-node={p.node} data-at={`${p.x},${p.y}`} data-size={`${p.w},${p.h}`} data-lit={on || undefined}>
        {p.kind === "box" && <>
          <rect x={p.x - p.w / 2} y={p.y - p.h / 2} width={p.w} height={p.h} rx={6} fill={colors.panelBg} stroke={stroke} strokeWidth={1.4} />
          {p.lines!.map((words, k) => <T key={words} x={p.x} y={p.y + 5 + (k - (p.lines!.length - 1) / 2) * 16} size={font} colour={colors.textPri}>{words}</T>)}
        </>}
        {p.kind === "splitter" && <g transform={`translate(${p.x} ${p.y}) scale(0.45)`}><SplitterIcon x={0} y={0} turn={45} on={on} /></g>}
        {p.kind === "coupler" && <ellipse cx={p.x} cy={p.y} rx={11} ry={6} fill={colors.panelBg} stroke={on ? colors.textPri : colors.textSec} strokeWidth={2} />}
        {p.kind === "balanced" && <>
          <rect x={p.x - p.w / 2} y={p.y - p.h / 2} width={p.w} height={p.h} rx={6} fill={colors.panelBg} stroke={stroke} strokeWidth={1.4} />
          {[-1, 1].map((k) => <DetectorIcon key={k} x={p.x + DIODE.dx} y={p.y + k * DIODE.dy} turn={0} on={detected} />)}
          <path d={`M${p.x - 23} ${p.y - DIODE.dy}H${p.x - 9}V${p.y + DIODE.dy}H${p.x - 23}M${p.x - 2} ${p.y}H${p.x + 48}`} fill="none" stroke={ELECTRICAL} strokeWidth={1.4} />
          <circle cx={p.x - 9} cy={p.y} r={8} fill={colors.panelBg} stroke={colors.textSec} strokeWidth={1.6} /><path d={`M${p.x - 13} ${p.y}H${p.x - 5}`} stroke={colors.textPri} strokeWidth={2} />
          <path d={`M${p.x + 14} ${p.y - 8}V${p.y + 8}L${p.x + 28} ${p.y}Z`} fill={colors.panelBg} stroke={colors.textSec} strokeWidth={1.6} />
          <T x={p.x + 10} y={p.y - 26} size={compact ? 14 : 12}>Balanced</T><T x={p.x + 10} y={p.y + 35} size={compact ? 14 : 12}>detector</T>
        </>}
      </g>
    );
  };

  return (
    <>
      {CV_FRAMES.map((f) => (
        <g key={f.label} data-frame={f.label}>
          <rect x={f.x} y={CV_FRAME.y} width={f.w} height={CV_FRAME.h} rx={10} fill="none" stroke={colors.success} strokeWidth={1.4} />
          <T x={f.x + 58} y={CV_FRAME.y + 22} size={font + 1} colour={colors.textPri} bold>{f.label}</T>
        </g>
      ))}
      {links.map((l, i) => <g key={i} data-link={l.name}><Way ps={l.ps} colour={l.electrical ? ELECTRICAL : colors.accent} dash={l.electrical ? "5 3" : undefined} on={carries(l)} moving={moving && !l.electrical} heads="none" /></g>)}
      <g data-mark="fibre" fill="none" stroke={links.some((l) => l.name === "channel" && carries(l)) ? colors.accent : colors.borderLt} strokeWidth={2}>
        {[-10, -5, 0, 5, 10].map((dx) => <ellipse key={dx} cx={301 + dx} cy={117} rx={11} ry={15} />)}
      </g>
      <T x={301} y={154} size={smallFont}>Channel</T>
      {parts.map(draw)}
    </>
  );
}
