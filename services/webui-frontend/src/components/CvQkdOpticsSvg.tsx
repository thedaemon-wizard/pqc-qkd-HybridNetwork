import { T } from "./archParts";
import CvOptics from "./CvOptics";
import { colors } from "../lib/commonStyles";
import type { FigureMotion } from "../lib/runMotion";
import { fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";
import type { RunLink } from "../lib/sim/cvqkdRun";
import { CV_OPTICS, GG02_OPTICS_SOURCE } from "../lib/sim/gg02Optics";

/** The figure's id, for its export and the checks that look at it. */
export const CVQKD_OPTICS_SVG_ID = "cvqkd-optics-svg";

/**
 * Tab A's optics with the run's parameters where they act: the modulation, the fibre, the receiver. It is lit once a block has run, and
 * the light moves while the page's run does (`motion`, lib/runMotion.ts).
 */
export default function CvQkdOpticsSvg({ link, lengthKm, ran, motion, narrow }: {
  link: Pick<RunLink, "detection" | "vA" | "transmittance" | "eta" | "vEl" | "xi">;
  lengthKm: number; ran: boolean; motion: FigureMotion; narrow: boolean;
}) {
  const size = narrow ? 15 : 12.5;
  return (
    <svg id={CVQKD_OPTICS_SVG_ID} viewBox="0 0 900 300" width="100%" role="img" data-motion={motion} data-lit={ran}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`The optics of one-way CV-QKD with ${link.detection} detection, after ${GG02_OPTICS_SOURCE}(${CV_OPTICS[link.detection].fig}), with the run's parameters`}>
      <text x={450} y={24} textAnchor="middle" fontSize={size} fontWeight={600} fill={colors.warn}>A simulation in your browser, not a measurement</text>
      <CvOptics detection={link.detection} during={ran ? "all" : null} detected={ran} moving={motion === "run"} compact={narrow} />
      <T x={137} y={270} size={size}>{`modulation variance V_A = ${fmtSnu(link.vA)} SNU`}</T>
      <T x={301} y={290} size={size}>{`${lengthKm} km, T = ${fmtT(link.transmittance)}, excess noise \u03be = ${fmtSnu(link.xi)} SNU`}</T>
      <T x={650} y={270} size={size}>{`efficiency \u03b7 = ${link.eta}, electronic noise v_el = ${fmtSnu(link.vEl)} SNU`}</T>
    </svg>
  );
}
