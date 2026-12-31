import * as THREE from "three";
import Scene3dView, { type Scene3d } from "./Scene3dView";
import { colors } from "../lib/commonStyles";
import type { FigureMotion } from "../lib/runMotion";
import { buildTwoWayScene, cameraAt, placePulses, pulsesAtStage } from "../lib/three/twoWayScene";

export const TWO_WAY_3D_LABEL = "Tab C's layout in simple shapes: Bob's laser on the right sends along the fibre to Alice's beam splitter on the left; Alice keeps one output for her homodyne detector and returns the other to Bob's splitter and two detectors. A sketch drawn with three.js, not a model of any device.";

/** The pulses stand where the stage puts them (pulsesAtStage), the forward one crossing the fibre in the forward leg and the return one in the return
 * leg, and the camera sways about the front view, so Alice stays on the left and Bob on the right, as in the figure above. */
function make(): Scene3d {
  const { scene, parts, curve } = buildTwoWayScene(colors.accent), camera = new THREE.PerspectiveCamera(34, 1, 0.1, 100);
  return {
    scene, camera,
    resized: (w, h) => { camera.aspect = w / h; camera.updateProjectionMatrix(); },
    place: (moved, progress, stage) => { cameraAt(camera, moved); placePulses(parts, curve, pulsesAtStage(stage, progress)); },
  };
}

/** Tab C's 3D sketch (src/lib/three/twoWayScene.ts). 0.42 as high as it is wide: the shape twoWayScene.test.ts frames the scene for. */
export default function TwoWay3dView(run: { motion: FigureMotion; periodMs: number; stageId: string | null; ticks: number }) {
  return <Scene3dView name="two-way" label={TWO_WAY_3D_LABEL} shape={0.42} make={make} {...run} />;
}
