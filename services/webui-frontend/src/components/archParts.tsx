import { useEffect, useRef, type ReactNode } from "react";
import { colors } from "../lib/commonStyles";
import { usePrefersReducedMotion } from "../lib/layout";

/** What the architecture figures of /e2e and /paper-flow are drawn from. */
export type P = readonly [number, number];
export type Heads = "end" | "both" | "none";
const path = (ps: readonly P[]) => ps.map(([x, y], i) => `${i ? "L" : "M"}${x} ${y}`).join("");

/** A way that something takes, with an arrowhead at its end, at both or at none and, while it is lit and the run runs, a dot going along it. */
export function Way({ ps, colour, on, moving, dash, width = 2, heads = "end" }: {
  ps: readonly P[]; colour: string; on: boolean; moving: boolean; dash?: string; width?: number; heads?: Heads;
}) {
  const dot = useRef<SVGCircleElement>(null);
  const still = usePrefersReducedMotion();
  const d = path(ps);
  useEffect(() => {
    if (!on || !moving || still || !dot.current?.animate) return;
    const at = ps.map((p, i) => (i ? Math.hypot(p[0] - ps[i - 1][0], p[1] - ps[i - 1][1]) : 0));
    const whole = at.reduce((a, b) => a + b, 0);
    let run = 0;
    const frames = ps.map(([x, y], i) => ({ transform: `translate(${x}px,${y}px)`, offset: (run += at[i]) / whole }));
    const a = dot.current.animate(frames, { duration: 700, iterations: Infinity });
    return () => a.cancel();
  }, [d, on, moving, still]); // eslint-disable-line react-hooks/exhaustive-deps
  const arrow = ([x0, y0]: P, [x1, y1]: P) => <path d="M0 0L-9 -4.5V4.5Z" transform={`translate(${x1} ${y1}) rotate(${(Math.atan2(y1 - y0, x1 - x0) * 180) / Math.PI})`} fill={colour} />;
  return (
    <g opacity={on ? 1 : 0.45} data-heads={heads}>
      <path d={d} fill="none" stroke={colour} strokeWidth={on ? width + 1 : width} strokeDasharray={dash} strokeLinejoin="round" />
      {heads !== "none" && arrow(ps[ps.length - 2], ps[ps.length - 1])}{heads === "both" && arrow(ps[1], ps[0])}
      {on && moving && !still && <circle ref={dot} r={5} fill={colors.textPri} stroke={colour} strokeWidth={2} />}
    </g>
  );
}

export const T = ({ x, y, size = 14, colour = colors.textSec, bold, children }: { x: number; y: number; size?: number; colour?: string; bold?: boolean; children: ReactNode }) => (
  <text x={x} y={y} fontSize={size} fontWeight={bold ? 700 : 400} fill={colour} textAnchor="middle"
        stroke={colors.panelBg} strokeWidth={4} paintOrder="stroke">{children}</text>
);
/** A key: ring, shaft and two teeth, on a gap in the line it lies on, if it lies on one. */
export const KeyIcon = ({ x, y, colour, gap = true }: { x: number; y: number; colour: string; gap?: boolean }) => (
  <g data-icon="key" transform={`translate(${x} ${y})`} stroke={colour} strokeWidth={2.4} fill="none">
    {gap && <rect x={-19} y={-9} width={38} height={18} fill={colors.panelBg} stroke="none" />}
    <circle cx={-8} cy={0} r={5} /><path d="M-3 0H12M8 0V5M12 0V5" />
  </g>
);
/** A closed padlock in a circle, filled while what it stands for is in use. */
export const LockIcon = ({ x, y, colour, on }: { x: number; y: number; colour: string; on: boolean }) => (
  <g data-icon="lock" transform={`translate(${x} ${y})`}>
    <circle r={20} fill={on ? colour : colors.panelBg} stroke={colour} strokeWidth={2} />
    <rect x={-7} y={-2} width={14} height={11} rx={2} fill={on ? colors.bg : colour} />
    <path d="M-4.5 -2V-6A4.5 4.5 0 0 1 4.5 -6V-2" fill="none" stroke={on ? colors.bg : colour} strokeWidth={2} />
  </g>
);
/** A key's identifier: the badge with ribbons that arnika's figure gives it, on a gap in its line. */
export const BadgeIcon = ({ x, y, colour }: { x: number; y: number; colour: string }) => (
  <g data-icon="key_ID" transform={`translate(${x} ${y})`} stroke={colour} strokeWidth={1.8} fill="none">
    <rect x={-13} y={-11} width={26} height={22} fill={colors.panelBg} stroke="none" />
    <path d="M-5 5L-7 14L0 10L7 14L5 5" fill={colour} /><circle r={9} fill={colors.panelBg} />
    <circle cx={-3} r={2.4} strokeWidth={1.5} /><path d="M-0.6 0H5M3 0V2.6" strokeWidth={1.5} />
  </g>
);
/** The quantum channel's sign: polarizations as four double arrows through one point. */
export const PolarizationIcon = ({ x, y, colour }: { x: number; y: number; colour: string }) => (
  <g data-icon="polarizations" transform={`translate(${x} ${y})`} stroke={colour} strokeWidth={1.6} fill="none">
    <rect x={-14} y={-14} width={28} height={28} fill={colors.panelBg} stroke="none" />
    {[0, 45, 90, 135].map((t) => <path key={t} transform={`rotate(${t})`} d="M-12 0H12M-8.5 -3L-12 0L-8.5 3M8.5 -3L12 0L8.5 3" />)}
  </g>
);
/** A tunnel with data in it, in a circle, filled while the data goes through. */
export const PipeIcon = ({ x, y, colour, on }: { x: number; y: number; colour: string; on: boolean }) => (
  <g data-icon="pipe" transform={`translate(${x} ${y})`} stroke={on ? colors.bg : colour} strokeWidth={1.6}>
    <circle r={20} fill={on ? colour : colors.panelBg} stroke={colour} strokeWidth={2} />
    <path d="M-10 -6H10A3 6 0 0 1 10 6H-10" fill="none" /><ellipse cx={-10} rx={3} ry={6} fill="none" />
    <text x={2} y={4} fontSize={11.5} fontWeight={700} textAnchor="middle" stroke="none" fill={on ? colors.bg : colour}>01</text>
  </g>
);
/** A beam splitter: a square with its diagonal. */
export const SplitterIcon = ({ x, y, turn = 0, on }: { x: number; y: number; turn?: number; on: boolean }) => (
  <g transform={`translate(${x} ${y}) rotate(${turn})`} stroke={on ? colors.textPri : colors.textSec} strokeWidth={2}>
    <rect x={-19} y={-19} width={38} height={38} fill={colors.panelBg} /><path d="M-19 -19L19 19" />
  </g>
);
/** A detector: a half disc whose flat side takes the light, filled where it is in use. */
export const DetectorIcon = ({ x, y, turn, on }: { x: number; y: number; turn: number; on: boolean }) => (
  <path d="M-12 -14H0A14 14 0 0 1 0 14H-12Z" fill={on ? "#f2c14e" : colors.panelBg} stroke="#f2c14e" strokeWidth={2} transform={`translate(${x} ${y}) rotate(${turn})`} />
);
