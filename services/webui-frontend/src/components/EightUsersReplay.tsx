import { lazy, Suspense, useState } from "react";
import { T } from "./archParts";
import Button from "./Button";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { EIGHT_USERS_FIGURE, EIGHT_USERS_STEPS } from "../lib/figures/eightUsersFigure";
import { FIGURE_MIN_PX, usePrefersReducedMotion } from "../lib/layout";

// three.js is loaded only when the reader asks for the 3D view.
const EightUsers3dView = lazy(() => import("./EightUsers3dView"));
export const EIGHT_USERS_SVG_ID = "eight-users-svg";
/** Six short arrows: a splitter's outputs to the users who are not drawn. */
const Outputs = ({ x, y, up }: { x: number; y: number; up: boolean }) => (
  <g data-mark="six more outputs" fill="none" stroke={colors.accent} strokeWidth={1.4}>
    {[0, 1, 2, 3, 4, 5].map((i) => <path key={i} d={up ? `M${x + 7 * i} ${y}v-9m-2.5 3.5l2.5 -3.5l2.5 3.5` : `M${x + 7 * i} ${y}v9m-2.5 -3.5l2.5 3.5l2.5 -3.5`} />)}
  </g>
);

export function EightUsersFigure({ lights, playing }: { lights: readonly string[]; playing: boolean }) {
  return (
    <FlowFigureSvg id={EIGHT_USERS_SVG_ID} figure={EIGHT_USERS_FIGURE} lights={lights} playing={playing} lines={{}} caption="The set-up of Hajomer et al., Light: Sci. Appl. 13, 291 (2024); an illustration, nothing is measured here"
                   label="The set-up of a published experiment with eight users: the provider's laser and modulator, 10 km of fibre, a splitter, 1 km more to each user, a second laser shared by all, and one user's receiver"
                   over={<><g data-mark="10 km"><T x={560} y={100} size={12}>10 km</T></g><g data-mark="1 km"><T x={692} y={184} size={12}>1 km</T></g><T x={624} y={242} size={12}>PC</T>
                     <Outputs x={660} y={102} up={false} /><Outputs x={856} y={276} up /><T x={756} y={126} size={11}>users 2 to 7</T><T x={840} y={258} size={11}>users 2 to 7</T></>} />
  );
}

/** `/qkd-protocols`, one sender and many users: the paper's experiment, one step at a time (checklist row 4.4e.24). */
export default function EightUsersReplay() {
  const { state, dispatch, stepMs, setStepMs } = useReplay(EIGHT_USERS_STEPS);
  const [show3d, setShow3d] = useState(false), reduced = usePrefersReducedMotion();
  return (
    <>
      <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" }}>
        The set-up is drawn after the paper&apos;s Fig. 4. One of the eight users is shown whole. Broad lines are light, thin ones are cables.
      </p>
      <ReplayControls steps={EIGHT_USERS_STEPS} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the experiment with eight users" />
      <ScrollRegion aria-label="The experiment with eight users, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX, maxWidth: 1000 }}><EightUsersFigure lights={EIGHT_USERS_STEPS[state.cursor]?.lights ?? []} playing={state.playing} /></div>
      </ScrollRegion>
      <div style={{ margin: "8px 0" }}>
        <Button variant="secondary" size="sm" expanded={show3d} onClick={() => setShow3d(!show3d)}>{show3d ? "Hide the 3D view" : "Show it in 3D, as the article draws it"}</Button>
        {show3d && <Suspense fallback={<div style={{ fontSize: 12, color: colors.textSec }}>Loading three.js…</div>}>
          <div style={{ marginTop: 6 }}><EightUsers3dView motion={reduced ? "still" : state.playing ? "run" : "step"} periodMs={stepMs} stageId={state.cursor < 0 ? null : String(state.cursor)} ticks={state.cursor + 1} /></div>
        </Suspense>}
      </div>
      <ExportToolbar name="qkd-eight-users" pngTargetSelector={`#${EIGHT_USERS_SVG_ID}`} />
    </>
  );
}
