import type { Ref } from "react";
import { colors } from "../lib/commonStyles";
import type { Detection } from "../lib/sim/cvqkdWdm";
import { quadratureText, type Gg02Round } from "../lib/sim/gg02Round";

export const GG02_SVG_ID = "gg02-round-svg";
/** The drawing's coordinates: Alice and Bob on a line at Y, and phase space in a square below it. */
export const GG02_VIEW = { W: 640, H: 274, LEFT: 90, RIGHT: 550, Y: 96, PS_X: 320, PS_Y: 190, PS_R: 56 } as const;

const NODE_W = 92;
const NODE_H = 44;
/**
 * What the round leaves out, said inside the drawing. On a phone the drawing is
 * scaled down and its text is set larger to stay legible, so the same words take
 * three lines there instead of two.
 */
const CAPTION = [
  "Idealised round: no loss, no excess noise, a perfect receiver, no eavesdropper.",
  "Shot noise only. Not a rate or a security test.",
];
const COMPACT_CAPTION = [
  "Idealised round: no loss, no excess noise,",
  "a perfect receiver, no eavesdropper. Shot noise only.",
  "Not a rate or a security test.",
];
/** The square shows this many standard deviations of what Bob can read, either side of the origin. */
const PHASE_SPACE_SIGMAS = 3.2;

/**
 * One round of GG02, drawn for the continuous-variable view of /qkd-protocols in the
 * style of QkdRoundSvg: Alice, the fibre and Bob on a line, and under it the phase
 * space the round happens in. The pulse is moved by the page's animation frame,
 * outside React, and hidden until then. An export is this element serialised, so it
 * says inside itself that it is an idealised round.
 *
 * In the square, the dot is the centre of the coherent state Alice sent and the
 * dashed circle around it has a radius of one shot-noise unit. Homodyne detection
 * gives one coordinate, drawn as a line across the square; heterodyne detection
 * gives both, drawn as a cross.
 */
export default function Gg02RoundSvg({ detection, round, partIndex, pulseRef, compact }: {
  detection: Detection;
  round: Gg02Round | null;
  /** The part of the round being shown, or null when it has played. */
  partIndex: number | null;
  pulseRef: Ref<SVGCircleElement>;
  compact: boolean;
}) {
  const { W, H, LEFT, RIGHT, Y, PS_X, PS_Y, PS_R } = GG02_VIEW;
  const font = compact ? 18 : 12;
  const smallFont = compact ? 15 : 10.5;
  const shown = (i: number) => round !== null && (partIndex === null || partIndex >= i);
  const box = (x: number, label: string, sub: string) => (
    <g>
      <rect x={x - NODE_W / 2} y={Y - NODE_H / 2} width={NODE_W} height={NODE_H} rx={6} fill={colors.panelBg} stroke={colors.accent} strokeWidth={1.5} />
      <text x={x} y={Y - 4} textAnchor="middle" fontSize={font} fill={colors.textPri}>{label}</text>
      <text x={x} y={Y + 13} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>{sub}</text>
    </g>
  );
  // Pixels per shot-noise unit: Bob's results spread by V_A plus his noise, at most 2.
  const scale = PS_R / (PHASE_SPACE_SIGMAS * Math.sqrt((round?.vA ?? 1) + 2));
  const clamp = (v: number) => Math.max(-PS_R, Math.min(PS_R, v));
  const px = (v: number) => PS_X + clamp(v * scale);
  const py = (v: number) => PS_Y - clamp(v * scale);
  const line1 = Y + NODE_H / 2 + (compact ? 22 : 16);
  const line2 = line1 + (compact ? 20 : 15);

  const aliceLines = round && shown(0)
    ? [`x = ${quadratureText(round.alice.x)}`, `p = ${quadratureText(round.alice.p)}`] : ["", ""];
  const bobLines = round && shown(2)
    ? (round.chosen
      ? [`measures ${round.chosen}`, `${round.chosen} = ${quadratureText(round.bob[round.chosen]!)}`]
      : [`x = ${quadratureText(round.bob.x!)}`, `p = ${quadratureText(round.bob.p!)}`])
    : ["", ""];
  const verdict = round && partIndex === null ? `Kept: ${round.kept.join(" and ")}. ${round.why}.` : "";

  return (
    <svg id={GG02_SVG_ID} viewBox={`0 0 ${W} ${H}`} role="img"
         aria-label={`GG02 with ${detection} detection, one idealised round. ${verdict}`}
         style={{ width: "100%", height: "auto", display: "block", background: colors.panelDark, borderRadius: 8 }}>
      {(compact ? COMPACT_CAPTION : CAPTION).map((words, i) => (
        <text key={words} x={W / 2} y={(compact ? 18 : 15) + i * (compact ? 18 : 14)} textAnchor="middle"
              fontSize={smallFont} fontWeight={600} fill={colors.warn}>{words}</text>
      ))}
      <line x1={LEFT + NODE_W / 2} y1={Y} x2={RIGHT - NODE_W / 2} y2={Y} stroke={colors.borderLt} strokeWidth={2} />
      {box(LEFT, "Alice", "modulates")}
      {box(RIGHT, "Bob", detection)}
      <circle ref={pulseRef} cy={Y} r={compact ? 10 : 6} visibility="hidden" fill={colors.qkd} stroke={colors.textPri} strokeWidth={1} />
      <text x={LEFT} y={line1} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>{aliceLines[0]}</text>
      <text x={LEFT} y={line2} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>{aliceLines[1]}</text>
      <text x={RIGHT} y={line1} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>{bobLines[0]}</text>
      <text x={RIGHT} y={line2} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>{bobLines[1]}</text>

      {/* Phase space: the x quadrature across, the p quadrature up, the origin in the middle. */}
      <rect x={PS_X - PS_R} y={PS_Y - PS_R} width={2 * PS_R} height={2 * PS_R} rx={4} fill={colors.panelBg} stroke={colors.border} strokeWidth={1} />
      <line x1={PS_X - PS_R} y1={PS_Y} x2={PS_X + PS_R} y2={PS_Y} stroke={colors.borderLt} strokeWidth={1} />
      <line x1={PS_X} y1={PS_Y - PS_R} x2={PS_X} y2={PS_Y + PS_R} stroke={colors.borderLt} strokeWidth={1} />
      <text x={PS_X + PS_R + 8} y={PS_Y + (compact ? 6 : 4)} fontSize={smallFont} fill={colors.textSec}>x</text>
      <text x={PS_X} y={PS_Y - PS_R - (compact ? 8 : 6)} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>p</text>
      {round && shown(0) && (
        <g>
          <circle cx={px(round.alice.x)} cy={py(round.alice.p)} r={Math.max(2, scale)} fill="none"
                  stroke={colors.accent} strokeWidth={1} strokeDasharray="3 2" />
          <circle cx={px(round.alice.x)} cy={py(round.alice.p)} r={compact ? 4.5 : 3} fill={colors.accent} />
        </g>
      )}
      {round && shown(2) && round.chosen === "x" && (
        <line x1={px(round.bob.x!)} y1={PS_Y - PS_R} x2={px(round.bob.x!)} y2={PS_Y + PS_R} stroke={colors.qkd} strokeWidth={compact ? 3 : 2} />
      )}
      {round && shown(2) && round.chosen === "p" && (
        <line x1={PS_X - PS_R} y1={py(round.bob.p!)} x2={PS_X + PS_R} y2={py(round.bob.p!)} stroke={colors.qkd} strokeWidth={compact ? 3 : 2} />
      )}
      {round && shown(2) && round.chosen === null && (
        <g stroke={colors.qkd} strokeWidth={compact ? 3 : 2}>
          <line x1={px(round.bob.x!) - 5} y1={py(round.bob.p!) - 5} x2={px(round.bob.x!) + 5} y2={py(round.bob.p!) + 5} />
          <line x1={px(round.bob.x!) - 5} y1={py(round.bob.p!) + 5} x2={px(round.bob.x!) + 5} y2={py(round.bob.p!) - 5} />
        </g>
      )}

      <text x={W / 2} y={H - (compact ? 8 : 10)} textAnchor="middle" fontSize={compact ? 15 : 12} fontWeight={600}
            fill={round ? colors.success : colors.textSec}>{verdict}</text>
    </svg>
  );
}
