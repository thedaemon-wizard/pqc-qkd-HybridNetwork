import { useState } from "react";
import * as THREE from "three";
import Scene3dView, { type Scene3d } from "./Scene3dView";
import { EIGHT_USERS_3D_ID, EIGHT_USERS_CAPTION, EIGHT_USERS_LABEL } from "./EightUsersReplay";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { EIGHT_USERS_STEPS } from "../lib/figures/eightUsersFigure";
import { FIGURE_MIN_PX } from "../lib/layout";
import type { FigureMotion } from "../lib/runMotion";
import { sign } from "../lib/three/sign";
import { buildEightUsersScene, frameCamera, lightLinks, placed, SHAPE, TURN, turnCamera } from "../lib/three/eightUsersScene";

function make(): Scene3d {
  const eight = buildEightUsersScene({ part: "#7089c9", light: colors.warn, wire: colors.textSec, floor: "#23345f", coil: "#d98a1f" }), camera = new THREE.OrthographicCamera();
  // The coils carry their length; the two computers and the coupler are told by their shape, as in the figure. The second splitter's name stands on the side without its outputs.
  const lengths: Record<string, string> = { line: "10 km", "user 1": "1 km", "user 8": "1 km" };
  for (const p of eight.parts) if (!["computer", "coupler"].includes(p.name)) eight.scene.add(sign(p.name === "fibre" ? lengths[p.node] : p.name, p.top.clone().add(p.node === "local oscillator" && p.name !== "CW laser" ? new THREE.Vector3(0.9, 0, 0) : new THREE.Vector3(0, 0.3, 0))));
  eight.scene.add(sign("Provider", placed([420, 660]), 0.6), sign("User 1", placed([1235, 840]), 0.6));
  return {
    scene: eight.scene, camera, resized: (w, h) => frameCamera(camera, w, h),
    place: (_moved, progress, stage, turn) => { turnCamera(camera, turn); lightLinks(eight, stage === null ? [] : EIGHT_USERS_STEPS[Number(stage)].lights, progress); },
  };
}

/** `/qkd-protocols`: the figure of the experiment with eight users, an isometric drawing in its article, to be turned by the reader (checklist row 4.4e.25). */
export default function EightUsers3dView(run: { motion: FigureMotion; periodMs: number; stageId: string | null; ticks: number; onFail: () => void }) {
  const [turn, setTurn] = useState(0);
  const seen = turn ? `seen from ${Math.abs(turn)}° further ${turn < 0 ? "left" : "right"}` : "seen as in the article's figure";
  const view = <Scene3dView name="eight-users" shape={SHAPE} make={make} turn={turn} {...run}
    label={`${EIGHT_USERS_LABEL}. Drawn in three dimensions, in simple shapes, ${seen}. The light and the signals of the current step move along their fibres and cables. A sketch drawn with three.js, not a model of any device.`} />;
  return (
    <>
      <ScrollRegion aria-label="The experiment with eight users in 3D"><div id={EIGHT_USERS_3D_ID} style={{ minWidth: FIGURE_MIN_PX, maxWidth: 880, background: colors.panelDark, borderRadius: 8 }}>
        <div style={{ textAlign: "center", fontSize: 14, fontWeight: 600, color: colors.warn, padding: "6px 8px 0" }}>{EIGHT_USERS_CAPTION}</div>{view}</div></ScrollRegion>
      <label style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", fontSize: 12, color: colors.textSec, marginTop: 6 }}>Turn it
        <input type="range" min={-TURN} max={TURN} step={5} value={turn} onChange={(e) => setTurn(Number(e.target.value))} style={{ flex: "0 1 260px", minWidth: 0 }} />
        <span data-testid="eight-users-turn">{seen}</span>
      </label>
      <p style={{ fontSize: 11, color: colors.textMute, margin: "4px 0 0" }}>The six small arrows at each splitter are its outputs to users 2 to 7. The figure&apos;s fibre connectors and dots are left out.</p>
    </>
  );
}
