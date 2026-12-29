import type { Ref } from "react";
import { T } from "./archParts";
import CvOptics from "./CvOptics";
import { colors } from "../lib/commonStyles";
import type { Detection } from "../lib/sim/cvqkdWdm";
import { CV_FRAME, oscillatorPhases, waveform, type CvPulse } from "../lib/sim/gg02Optics";
import { quadratureText, type Gg02Round } from "../lib/sim/gg02Round";

export const GG02_SVG_ID = "gg02-round-svg";
/** The drawing's coordinates: the optics above, and phase space in a square below them. */
const W = 900, H = 456, PS_X = 450, PS_Y = 342, PS_R = 74;
/** More pulses than are ever under way at once: heterodyne detection splits signal and oscillator in two. */
const PULSES = 4;
const COLOUR: Record<CvPulse["of"], string> = { signal: colors.qkd, oscillator: "#ff7a7a", both: "#f2c14e" };
/** What the round leaves out, said inside the drawing. */
const CAPTION = [
  "Idealised round: no loss, no excess noise, a perfect receiver, no eavesdropper.",
  "Shot noise only. Not a rate or a security test.",
];
/** The square shows this many standard deviations of what Bob can read, either side of the origin. */
const PHASE_SPACE_SIGMAS = 3.2;

/** Puts the pulses' drawings where they are, each with its field's strength and phase, and hides the others. The page's frame loop calls it, outside React. */
export function placePulses(g: SVGGElement | null, pulses: readonly CvPulse[]) {
  g?.querySelectorAll("[data-pulse]").forEach((e, i) => {
    const pulse = pulses[i];
    e.setAttribute("visibility", pulse ? "visible" : "hidden");
    if (!pulse) return;
    e.setAttribute("transform", `translate(${pulse.x.toFixed(1)} ${pulse.y.toFixed(1)})`);
    e.setAttribute("d", waveform(pulse.field));
    e.setAttribute("stroke", COLOUR[pulse.of]);
    e.setAttribute("data-pulse", pulse.of);
  });
}

/**
 * One round of GG02, drawn for the continuous-variable view of /qkd-protocols on the optics of a published figure
 * (lib/sim/gg02Optics.ts; held to it by lib/figures/figuresAreLikeTheirSources.test.ts), and under them the phase space the round
 * happens in. The pulses are moved by the page's animation frame, outside React, and hidden until then. An export is this element
 * serialised, so it says inside itself that it is an idealised round.
 *
 * In the square, the dot is the centre of the coherent state Alice sent and the
 * dashed circle around it has a radius of one shot-noise unit. Homodyne detection
 * gives one coordinate, drawn as a line across the square; heterodyne detection
 * gives both, drawn as a cross.
 */
export default function Gg02RoundSvg({ detection, round, partIndex, pulsesRef, compact }: {
  detection: Detection;
  round: Gg02Round | null;
  /** The part of the round being shown, or null when it has played. */
  partIndex: number | null;
  pulsesRef: Ref<SVGGElement>;
  compact: boolean;
}) {
  const smallFont = compact ? 15 : 12;
  const shown = (i: number) => round !== null && (partIndex === null || partIndex >= i);
  // Pixels per shot-noise unit: Bob's results spread by V_A plus his noise, at most 2.
  const scale = PS_R / (PHASE_SPACE_SIGMAS * Math.sqrt((round?.vA ?? 1) + 2));
  const clamp = (v: number) => Math.max(-PS_R, Math.min(PS_R, v));
  const px = (v: number) => PS_X + clamp(v * scale);
  const py = (v: number) => PS_Y - clamp(v * scale);

  const aliceLines = round && shown(0)
    ? ["Alice sends", `x = ${quadratureText(round.alice.x)}`, `p = ${quadratureText(round.alice.p)}`] : [];
  const bobLines = round && shown(3)
    ? (round.chosen
      ? [`Bob measures ${round.chosen}`, `${round.chosen} = ${quadratureText(round.bob[round.chosen]!)}`]
      : ["Bob measures both", `x = ${quadratureText(round.bob.x!)}`, `p = ${quadratureText(round.bob.p!)}`])
    : [];
  const verdict = round && partIndex === null ? `Kept: ${round.kept.join(" and ")}. ${round.why}.` : "";
  const phase = round && detection === "homodyne" && shown(2) ? `\u03b8 = ${oscillatorPhases(round)[0] ? "\u03c0/2" : "0"}` : "";

  return (
    <svg id={GG02_SVG_ID} viewBox={`0 0 ${W} ${H}`} role="img"
         aria-label={`GG02 with ${detection} detection, one idealised round. ${verdict}`}
         style={{ width: "100%", height: "auto", display: "block", background: colors.panelDark, borderRadius: 8 }}>
      <text x={W / 2} y={18} textAnchor="middle" fontSize={smallFont} fontWeight={600} fill={colors.warn}>{CAPTION[0]}</text>
      <text x={W / 2} y={35} textAnchor="middle" fontSize={smallFont} fontWeight={600} fill={colors.warn}>{CAPTION[1]}</text>
      <CvOptics detection={detection} during={partIndex} detected={shown(3)} moving={false} compact={compact} />
      {phase && <T x={468} y={CV_FRAME.y + 116} size={smallFont} colour={COLOUR.oscillator} bold>{phase}</T>}
      <g ref={pulsesRef}>{Array.from({ length: PULSES }, (_, i) => <path key={i} data-pulse="" fill="none" strokeWidth={2.2} visibility="hidden" />)}</g>

      {aliceLines.map((words, i) => <text key={i} x={190} y={PS_Y - 16 + i * 20} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>{words}</text>)}
      {bobLines.map((words, i) => <text key={i} x={710} y={PS_Y - 16 + i * 20} textAnchor="middle" fontSize={smallFont} fill={colors.textSec}>{words}</text>)}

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
      {round && shown(3) && round.chosen === "x" && (
        <line x1={px(round.bob.x!)} y1={PS_Y - PS_R} x2={px(round.bob.x!)} y2={PS_Y + PS_R} stroke={colors.qkd} strokeWidth={compact ? 3 : 2} />
      )}
      {round && shown(3) && round.chosen === "p" && (
        <line x1={PS_X - PS_R} y1={py(round.bob.p!)} x2={PS_X + PS_R} y2={py(round.bob.p!)} stroke={colors.qkd} strokeWidth={compact ? 3 : 2} />
      )}
      {round && shown(3) && round.chosen === null && (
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
