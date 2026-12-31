import * as THREE from "three";
import type { Scene3d } from "./Scene3dView";
import { EIGHT_USERS_3D_ID, EIGHT_USERS_CAPTION, EIGHT_USERS_LABEL } from "./EightUsersReplay";
import TurnedView from "./TurnedView";
import { colors } from "../lib/commonStyles";
import { EIGHT_USERS_STEPS } from "../lib/figures/eightUsersFigure";
import type { View3dRun } from "../lib/useDrawn3d";
import { sign } from "../lib/three/sign";
import { buildEightUsersScene, frameCamera, placed, SHAPE } from "../lib/three/eightUsersScene";
import { lightLinks, turnCamera } from "../lib/three/isometric";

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

/** `/qkd-protocols`: the figure of the experiment with eight users, an isometric drawing in its article (checklist row 4.4e.25). */
export default function EightUsers3dView(run: View3dRun) {
  return <TurnedView name="eight-users" id={EIGHT_USERS_3D_ID} shape={SHAPE} make={make} label={EIGHT_USERS_LABEL} caption={EIGHT_USERS_CAPTION} region="The experiment with eight users in 3D" turnIt="Turn it" run={run}
                     note="The six small arrows at each splitter are its outputs to users 2 to 7. The figure's fibre connectors and dots are left out." />;
}
