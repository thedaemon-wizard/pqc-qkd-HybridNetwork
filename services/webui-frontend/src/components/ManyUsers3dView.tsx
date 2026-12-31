import * as THREE from "three";
import { MANY_USERS_3D_ID, MANY_USERS_CAPTION, MANY_USERS_LABEL } from "./ManyUsersPanel";
import type { Scene3d } from "./Scene3dView";
import TurnedView from "./TurnedView";
import { colors } from "../lib/commonStyles";
import { MANY_USERS_LIGHTS } from "../lib/figures/manyUsersFigure";
import type { View3dRun } from "../lib/useDrawn3d";
import { buildManyUsersScene, frameCamera, placed, SHAPE } from "../lib/three/manyUsersScene";
import { lightLinks, turnCamera } from "../lib/three/isometric";
import { sign } from "../lib/three/sign";

function make(): Scene3d {
  const many = buildManyUsersScene({ part: "#7089c9", light: colors.warn, wire: colors.textSec, floor: "#33467c", eve: "#ff6fb5" }), camera = new THREE.OrthographicCamera();
  const names: Record<string, string> = { laser: "laser", Modulation: "modulation", "Splitter 1:N": "splitter 1:N", Heterodyne: "detector", Eavesdropper: "eavesdropper" };
  for (const p of many.parts) if (names[p.name]) many.scene.add(sign(names[p.name], p.top.clone().add(new THREE.Vector3(0, 0.3, 0)), 0.36));
  for (const [text, x, y] of [["Provider", 330, 560], ["user 1", 1150, 98], ["user 2", 1350, 212], ["user N", 1650, 455], ["…", 1420, 330], ["ordinary, authenticated channel", 400, -20]] as const) many.scene.add(sign(text, placed([x, y]), 0.5, text.startsWith("ordinary") ? colors.textSec : undefined));
  return {
    scene: many.scene, camera, resized: (w, h) => frameCamera(camera, w, h),
    place: (_moved, progress, stage, turn) => { turnCamera(camera, turn); lightLinks(many, stage === null ? [] : MANY_USERS_LIGHTS[Number(stage)], progress); },
  };
}

/** `/qkd-protocols`: one provider and many users, an isometric drawing in its article (checklist row 4.4e.26). */
export default function ManyUsers3dView(run: View3dRun) {
  return <TurnedView name="many-users" id={MANY_USERS_3D_ID} shape={SHAPE} make={make} label={MANY_USERS_LABEL} caption={MANY_USERS_CAPTION} region="The network of one provider and many users in 3D" turnIt="Turn the network" run={run}
                     note="Three users stand for all. The dashed lines are the ordinary channel, and the lines from the eavesdropper show where she may tap." />;
}
