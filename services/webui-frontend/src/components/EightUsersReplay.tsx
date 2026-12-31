import { useEffect, useRef, useState } from "react";
import { T } from "./archParts";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { EIGHT_USERS_FIGURE, EIGHT_USERS_STEPS } from "../lib/figures/eightUsersFigure";
import { FIGURE_MIN_PX, latestIntersection, usePrefersReducedMotion } from "../lib/layout";
import { canUseWebGl2 } from "../lib/webgl";

type View3d = typeof import("./EightUsers3dView").default;
export const EIGHT_USERS_SVG_ID = "eight-users-svg", EIGHT_USERS_3D_ID = "eight-users-3d-figure";
export const EIGHT_USERS_LABEL = "The set-up of a published experiment with eight users: the provider's laser and modulator, 10 km of fibre, a splitter, 1 km more to each user, a second laser shared by all, and one user's receiver";
export const EIGHT_USERS_CAPTION = "The set-up of Hajomer et al., Light: Sci. Appl. 13, 291 (2024); an illustration, nothing is measured here";
/** Six short arrows: a splitter's outputs to the users who are not drawn. */
const Outputs = ({ x, y, up }: { x: number; y: number; up: boolean }) => (
  <g data-mark="six more outputs" fill="none" stroke={colors.accent} strokeWidth={1.4}>
    {[0, 1, 2, 3, 4, 5].map((i) => <path key={i} d={up ? `M${x + 7 * i} ${y}v-9m-2.5 3.5l2.5 -3.5l2.5 3.5` : `M${x + 7 * i} ${y}v9m-2.5 -3.5l2.5 3.5l2.5 -3.5`} />)}
  </g>
);

export function EightUsersFigure({ lights, playing }: { lights: readonly string[]; playing: boolean }) {
  return (
    <FlowFigureSvg id={EIGHT_USERS_SVG_ID} figure={EIGHT_USERS_FIGURE} lights={lights} playing={playing} lines={{}} caption={EIGHT_USERS_CAPTION}
                   label={EIGHT_USERS_LABEL}
                   over={<><g data-mark="10 km"><T x={560} y={100} size={12}>10 km</T></g><g data-mark="1 km"><T x={692} y={184} size={12}>1 km</T></g><T x={624} y={242} size={12}>PC</T>
                     <Outputs x={660} y={102} up={false} /><Outputs x={856} y={276} up /><T x={756} y={126} size={11}>users 2 to 7</T><T x={840} y={258} size={11}>users 2 to 7</T></>} />
  );
}

/** `/qkd-protocols`, one sender and many users: the paper's experiment, one step at a time (checklist row 4.4e.24). */
export default function EightUsersReplay() {
  const { state, dispatch, stepMs, setStepMs } = useReplay(EIGHT_USERS_STEPS);
  // The article's figure is an isometric drawing, so the view in three dimensions is nearer to it; the flat one stands in where there is no WebGL 2, and until three.js is here.
  const [can] = useState(() => typeof document !== "undefined" && canUseWebGl2()), [flat, setFlat] = useState(!can), [near, setNear] = useState(false), reduced = usePrefersReducedMotion(), host = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!can || !host.current) return undefined;
    const io = new IntersectionObserver((e) => { if (latestIntersection(e)) { setNear(true); io.disconnect(); } }, { rootMargin: "400px" });
    io.observe(host.current);
    return () => io.disconnect();
  }, [can]);
  // three.js comes when the section is near the screen. Fetched here and not by React.lazy: a file that cannot be had leaves the flat figure, and not the page's error box (main.tsx).
  const [View, setView] = useState<View3d | null>(null);
  useEffect(() => {
    if (!near || flat || View) return undefined;
    let here = true;
    import("./EightUsers3dView").then((m) => { if (here) setView(() => m.default); }, () => { if (here) setFlat(true); });
    return () => { here = false; };
  }, [near, flat, View]);
  const drawn = (
    <ScrollRegion aria-label="The experiment with eight users, drawn">
      <div style={{ minWidth: FIGURE_MIN_PX, maxWidth: 1000 }}><EightUsersFigure lights={EIGHT_USERS_STEPS[state.cursor]?.lights ?? []} playing={state.playing} /></div>
    </ScrollRegion>);
  return (
    <>
      <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" }}>
        The set-up is drawn after the paper&apos;s Fig. 4. One of the eight users is shown whole. Broad lines are light, thin ones are cables.
      </p>
      {can && <label style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", fontSize: 12, color: colors.textSec, margin: "0 0 8px" }}>Drawn
        <select value={flat ? "flat" : "3d"} onChange={(e) => setFlat(e.target.value === "flat")} style={{ minWidth: 0, maxWidth: "100%" }}><option value="3d">in three dimensions, as in the article</option><option value="flat">flat</option></select>
      </label>}
      <ReplayControls steps={EIGHT_USERS_STEPS} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the experiment with eight users" />
      <div ref={host} style={{ marginBottom: 8 }}>
        {flat || !View ? drawn
          : <View motion={reduced ? "still" : state.playing ? "run" : "step"} periodMs={stepMs} stageId={state.cursor < 0 ? null : String(state.cursor)} ticks={state.cursor + 1} onFail={() => setFlat(true)} />}
      </div>
      <ExportToolbar name="qkd-eight-users" pngTargetSelector={`#${flat || !View ? EIGHT_USERS_SVG_ID : EIGHT_USERS_3D_ID}`} />
    </>
  );
}
