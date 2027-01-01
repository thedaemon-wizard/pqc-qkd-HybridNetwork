import * as THREE from "three";
import type { Scene3d } from "./Scene3dView";
import TurnedView from "./TurnedView";
import { colors } from "../lib/commonStyles";
import type { View3dRun } from "../lib/useDrawn3d";
import { buildSpanScene, frameCamera, HALF, HIGH, placeSpan, REACH, SHAPE } from "../lib/three/spanScene";
import { turnCamera } from "../lib/three/isometric";
import { sign } from "../lib/three/sign";

/** `/bb84`: a span of the line that sways at one of the measured paces (checklist row 4.4d.19). Mounted anew for another pace. */
export default function Span3dView({ sag, hz, state, turned, label, caption, ...run }: View3dRun & { sag: number; hz: number; state: (s: number) => number; turned: number; label: string; caption: string }) {
  const make = (): Scene3d => {
    const span = buildSpanScene(sag, { pole: "#7089c9", fibre: colors.warn, light: colors.qkd, floor: "#33467c", past: colors.textPri }), camera = new THREE.OrthographicCamera();
    for (const [words, x, y] of [["sent", -HALF - REACH, HIGH - 1.4], ["arrives", HALF + REACH, HIGH - 1.4]] as const) span.scene.add(sign(words, new THREE.Vector3(x, y, 0), 0.5));
    return {
      scene: span.scene, camera, resized: (w, h) => frameCamera(camera, w, h),
      // A step is a second of the minute: it ends where the sphere and the line beside it stand.
      place: (_moved, progress, stage, turn) => { turnCamera(camera, turn); placeSpan(span, state, hz, stage === null ? 0 : Math.max(0, Number(stage) - 1 + Math.min(1, progress)), turned); },
    };
  };
  return <TurnedView name="span" id="span-3d-figure" shape={SHAPE} make={make} label={label} caption={caption} region="The swinging span in 3D" turnIt="Turn the span" front="seen from its corner" run={run}
                     note="Simple shapes; the dot runs far slower than light." />;
}
