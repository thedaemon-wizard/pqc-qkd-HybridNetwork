import { colors } from "../lib/commonStyles";
import { seen, type V3 } from "../lib/sim/polarisation";

/** Points and lines of the Poincaré sphere on the paper: middle at (cx, cy), radius r, turned by `turn` degrees (lib/sim/polarisation.ts, `seen`). */
export function sphereDrawing(cx: number, cy: number, r: number, turn: number, above?: number) {
  const xy = (v: V3) => { const p = seen(v, turn, above); return [cx + r * p.x, cy - r * p.y] as const; };
  const put = (v: V3) => xy(v).map((n) => n.toFixed(1)).join(" ");
  /** A line on the sphere in parts: solid in front of the middle, dashed behind it. */
  const curve = (points: readonly V3[], stroke: string, width: number, key: string) => {
    const parts: { behind: boolean; at: V3[] }[] = [];
    for (const v of points) {
      const behind = seen(v, turn, above).behind > 1e-9, last = parts[parts.length - 1];
      if (last && last.behind === behind) last.at.push(v);
      else parts.push({ behind, at: last ? [last.at[last.at.length - 1], v] : [v] });
    }
    return parts.map((p, i) => <path key={`${key}${i}`} d={`M${p.at.map(put).join("L")}`} fill="none" stroke={stroke} strokeWidth={p.behind ? width * 0.7 : width} strokeDasharray={p.behind ? "4 4" : undefined} />);
  };
  const line = (a: V3, b: V3, stroke: string, width: number, key: string, dash?: string) => {
    const [x1, y1] = xy(a), [x2, y2] = xy(b);
    return <line key={key} x1={x1} y1={y1} x2={x2} y2={y2} stroke={stroke} strokeWidth={width} strokeDasharray={dash} />;
  };
  const ball = <>
    <circle cx={cx} cy={cy} r={r} fill={colors.panelBg} stroke={colors.borderLt} strokeWidth={1.6} />
    {curve(Array.from({ length: 73 }, (_, i) => [Math.cos((i * Math.PI) / 36), Math.sin((i * Math.PI) / 36), 0] as V3), colors.accent, 2, "equator")}
    {line([1, 0, 0], [-1, 0, 0], colors.borderLt, 1, "HV")}{line([0, 1, 0], [0, -1, 0], colors.borderLt, 1, "DA")}{line([0, 0, 1], [0, 0, -1], colors.borderLt, 1, "RL")}
  </>;
  return { xy, curve, line, ball };
}
