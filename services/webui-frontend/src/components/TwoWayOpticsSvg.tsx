import { useId, type ReactNode } from "react";
import { T, Way, type Heads, type P } from "./archParts";
import { colors } from "../lib/commonStyles";
import type { FigureMotion } from "../lib/runMotion";
import type { TwoWayParams } from "../lib/sim/cvqkdTwoWay";
import { fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";
import type { TwoWayStage, TwoWayStageId } from "../lib/sim/cvqkdTwoWayStages";

/** The figure's id, for the checks that look at it. */
export const TWO_WAY_OPTICS_SVG_ID = "cvqkd-two-way-optics-svg";
/**
 * Tab C's optical layout, after Fig. 1 of Sun et al., arXiv:2601.19348v1: each side's laser and spectrum reshaping, Alice's
 * beam splitter with the two mirrors, her detector, and Bob's splitter with his two. It is lit by the same stage as the boxes
 * under it; in the two classical stages no light is under way. ξ_A is drawn red and ξ_B blue, as there.
 */
const W = 880, H = 356, FORWARD = 92, MID = 176, RETURN = 262, SPLIT = 350, BOB = 790;
const RED = "#ff7a7a", BLUE = "#6fa8ff", BEAM = colors.textSec;
const LIT: Readonly<Record<string, readonly TwoWayStageId[]>> = {
  "laser B>mode B": ["bob-prepares"], "mode B>mirror 1": ["forward-leg"], "mirror 1>splitter A": ["forward-leg"],
  "laser A>mode A": ["alice-interferes"], "mode A>splitter A": ["alice-interferes"], "splitter A>detector A": ["alice-homodyne"],
  "splitter A>mirror 2": ["return-leg"], "mirror 2>splitter B": ["return-leg"],
  "splitter B>detector B1": ["bob-heterodyne"], "splitter B>detector B2": ["bob-heterodyne"],
};

export default function TwoWayOpticsSvg({ params, transmittance, stage, motion }: {
  params: TwoWayParams; transmittance: number; stage: TwoWayStage | null; motion: FigureMotion;
}) {
  const shade = useId();
  const on = (link: string) => stage !== null && LIT[link].includes(stage.id);
  const used = (name: string) => Object.keys(LIT).some((link) => link.split(">").includes(name) && on(link));
  /** The paper has arrowheads after the mirror and the splitters only. */
  const beam = (link: string, ps: readonly P[], colour: string = BEAM, heads: Heads = "end") => (
    <g key={link} data-link={link} data-lit={on(link) || undefined}><Way ps={ps} colour={colour} on={on(link)} moving={motion === "run"} width={2.4} heads={heads} /></g>
  );
  const part = (name: string, node: string, x: number, y: number, drawing: ReactNode, size = "38,38") => (
    <g data-part={name} data-node={node} data-at={`${x},${y}`} data-size={size} data-lit={used(name) || undefined}>{drawing}</g>
  );
  const box = (name: string, node: string, x: number, y: number, a: string, b: string) => part(name, node, x, y, <>
    <rect x={x - 48} y={y - 25} width={96} height={50} rx={6} fill={colors.panelBg} stroke={used(name) ? colors.textPri : colors.borderLt} strokeWidth={used(name) ? 2.2 : 1.4} />
    <T x={x} y={y - 3} size={13} colour={colors.textPri} bold>{a}</T><T x={x} y={y + 14} size={13} colour={colors.textPri} bold>{b}</T>
  </>, "96,50");
  const splitter = (name: string, node: string, x: number, y: number) => part(name, node, x, y,
    <g transform={`translate(${x} ${y})`} stroke={used(name) ? colors.textPri : colors.textSec} strokeWidth={2}>
      <rect x={-19} y={-19} width={38} height={38} fill={colors.panelBg} /><path d="M-19 -19L19 19" />
    </g>);
  const mirror = (name: string, y: number, turn: number) => part(name, "Alice", SPLIT, y,
    <rect x={-22} y={-5} width={44} height={10} rx={2} fill={colors.textSec} transform={`translate(${SPLIT} ${y}) rotate(${turn})`} />);
  const detector = (name: string, node: string, x: number, y: number, turn: number) => part(name, node, x, y,
    <path d="M-12 -14H0A14 14 0 0 1 0 14H-12Z" fill={used(name) ? "#f2c14e" : colors.panelBg} stroke="#f2c14e" strokeWidth={2} transform={`translate(${x} ${y}) rotate(${turn})`} />);
  /** A wavepacket's spectrum on its axis. */
  const spectrum = (name: string, x: number, y: number, colour: string, says: string) => (
    <g data-mark={name} transform={`translate(${x} ${y})`}>
      <path d="M-30 14H30M26 11L30 14L26 17" stroke={colors.textMute} fill="none" strokeWidth={1.3} />
      <path d="M-13 14C-5 14 -5 -12 0 -12C5 -12 5 14 13 14Z" fill={colour} fillOpacity={0.8} />
      <T x={-26} y={4} size={14} colour={colour}>{name}</T><T x={38} y={18} size={12}>f</T><T x={0} y={29} size={12}>f_{name.slice(-1)}</T><T x={0} y={48} size={12}>{says}</T>
    </g>
  );
  /** Which wavepackets are on the beam here. */
  const packets = (x: number, y: number) => (
    <g>
      {([["ξ_A", RED, -30], ["ξ_B", BLUE, 30]] as const).map(([name, colour, dy]) => (
        <g key={name} data-mark={`${name} on the beam`} transform={`translate(${x} ${y + dy})`}>
          <path d="M-16 -4H4V-9L16 0L4 9V4H-16Z" fill={colour} /><T x={0} y={dy < 0 ? -13 : 24} size={13} colour={colour}>{name}</T>
        </g>
      ))}
    </g>
  );
  return (
    <svg id={TWO_WAY_OPTICS_SVG_ID} viewBox={`0 0 ${W} ${H}`} width="100%" style={{ display: "block", maxWidth: W }} role="img" data-stage-id={stage?.id ?? ""}
         aria-label={"Optical layout after Sun et al., Fig. 1: Bob's laser and spectrum reshaping send ξ_B over the fibre to Alice's beam splitter, where it meets "
           + "ξ_A from her own laser; one output goes to her detector, the other back over the fibre to Bob's splitter and his two detectors"
           + (stage ? `. Lit: ${stage.title}` : "")}>
      <defs><linearGradient id={shade} x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor="#0f1830" /><stop offset="1" stopColor="#0d1320" /></linearGradient></defs>
      {([["Alice", 8, 484], ["Bob", 622, 250]] as const).map(([name, x, w]) => (
        <g key={name} data-frame={name}>
          <rect x={x} y={26} width={w} height={H - 34} rx={14} fill={`url(#${shade})`} stroke={colors.accent} strokeWidth={1.4} />
          <T x={x + 38} y={H - 24} size={16} colour={colors.textPri} bold>{name}</T>
        </g>
      ))}
      {beam("laser B>mode B", [[BOB + 22 - 48, FORWARD], [688 + 48, FORWARD]], BLUE, "none")}
      {beam("mode B>mirror 1", [[688 - 48, FORWARD], [SPLIT + 8, FORWARD]], BLUE, "none")}
      {beam("mirror 1>splitter A", [[SPLIT, FORWARD + 8], [SPLIT, MID - 20]], BLUE)}
      {beam("laser A>mode A", [[66 + 48, MID], [196 - 48, MID]], RED, "none")}
      {beam("mode A>splitter A", [[196 + 48, MID], [SPLIT - 20, MID]], RED, "none")}
      {beam("splitter A>detector A", [[SPLIT + 20, MID], [438, MID]])}
      {beam("splitter A>mirror 2", [[SPLIT, MID + 20], [SPLIT, RETURN - 8]])}
      {beam("mirror 2>splitter B", [[SPLIT + 8, RETURN], [BOB - 20, RETURN]], BEAM, "none")}
      {beam("splitter B>detector B1", [[BOB + 20, RETURN], [838, RETURN]])}
      {beam("splitter B>detector B2", [[BOB, RETURN + 20], [BOB, 304]])}
      {box("laser A", "Alice", 66, MID, "Laser", "source")}{box("mode A", "Alice", 196, MID, "Mode-", "affecting")}
      {box("mode B", "Bob", 688, FORWARD, "Mode-", "affecting")}{box("laser B", "Bob", 812, FORWARD, "Laser", "source")}
      <T x={66} y={MID - 36} colour={RED}>ξ_A0</T><T x={812} y={FORWARD - 36} colour={BLUE}>ξ_B0</T>
      <T x={196} y={MID - 36} size={12}>Spectrum reshaping</T><T x={690} y={FORWARD - 36} size={12}>Spectrum reshaping</T>
      {splitter("splitter A", "Alice", SPLIT, MID)}{splitter("splitter B", "Bob", BOB, RETURN)}
      {mirror("mirror 1", FORWARD, -45)}{mirror("mirror 2", RETURN, 45)}
      {detector("detector A", "Alice", 452, MID, 0)}{detector("detector B1", "Bob", 850, RETURN, 0)}{detector("detector B2", "Bob", BOB, 316, 90)}
      {spectrum("ξ_A", 196, 232, RED, `V_A = ${fmtSnu(params.VA)} SNU`)}{spectrum("ξ_B", 688, 148, BLUE, `V_B = ${fmtSnu(params.VB)} SNU`)}
      {packets(404, MID)}{packets(716, RETURN)}
      <T x={296} y={126} size={13} colour={colors.textPri}>T_A = {fmtT(params.TA)}</T>
      <T x={BOB + 4} y={RETURN - 28} size={13} colour={colors.textPri}>T_B = 1/2</T>
      <T x={454} y={MID + 58} size={12}>homodyne</T><T x={834} y={RETURN + 34} size={12}>heterodyne</T>
      <T x={554} y={FORWARD - 12} size={13}>fibre, {params.lengthKm} km</T><T x={554} y={FORWARD + 22} size={12}>T = {fmtT(transmittance)}</T>
      <T x={554} y={RETURN + 24} size={13}>back, {params.lengthKm} km</T>
    </svg>
  );
}
