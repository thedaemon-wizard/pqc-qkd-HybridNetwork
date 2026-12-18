import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { colors } from "../lib/commonStyles";
import { latestIntersection } from "../lib/layout";
import { BROWSER_FRAMES, GatedLoop, motionSpanMs, type FigureMotion } from "../lib/runMotion";
import { buildTwoWayScene, cameraAt, disposeScene, placePulses, pulsesAtStage } from "../lib/three/twoWayScene";

export const TWO_WAY_3D_LABEL = "Tab C's layout in simple shapes: Bob's laser on the right sends along the fibre to Alice's beam splitter on the left; Alice keeps one output for her homodyne detector and returns the other to Bob's splitter and two detectors. A sketch drawn with three.js, not a model of any device.";
export const NO_WEBGL_TEXT = "This browser could not start WebGL 2, so there is no 3D sketch; the figure above is the same layout.";

/** Whether this browser can make a WebGL 2 context (three.js needs WebGL 2). Asked before three.js is, so a browser
 * without it gets one line on the page and no errors in its console (three.js logs two when it cannot make one). The
 * probe's canvas is left to the garbage collector: losing its context on purpose makes Chrome log a warning. */
export function canUseWebGl2(doc: Pick<Document, "createElement"> = document): boolean {
  try {
    return !!doc.createElement("canvas").getContext("webgl2");
  } catch {
    return false;
  }
}

/**
 * Draws src/lib/three/twoWayScene.ts in WebGL. Loaded only when the reader asks for it (React.lazy in
 * CvQkdTwoWayPanel.tsx), so three.js is not in the page's first download. With no WebGL 2 the view says so and the
 * SVG figure above stays the figure.
 *
 * It follows the page's stage run: the pulses stand where the stage puts them (pulsesAtStage), the forward one
 * crossing the fibre in the forward leg and the return one in the return leg, and the camera sways about the front
 * view, so Alice stays on the left and Bob on the right, as in the figure above. It moves only while the page's run
 * runs, and for one stage after a Step (lib/runMotion.ts, GatedLoop); paused, stopped, or with "reduce motion" asked
 * for it draws one still frame and no more, and off screen it draws nothing. Its frames are counted in data-frames.
 * Leaving the view stops its loop and frees its GPU resources.
 */
export default function TwoWay3dView({ motion, periodMs, stageId, ticks }: {
  motion: FigureMotion;
  periodMs: number;
  /** The stage lit (lib/sim/cvqkdTwoWayStages.ts), null before the first. */
  stageId: string | null;
  /** Stages lit since the run was reset: a change is a new stage. */
  ticks: number;
}) {
  const host = useRef<HTMLDivElement | null>(null);
  const [failed, setFailed] = useState<boolean>(() => typeof document !== "undefined" && !canUseWebGl2());
  // Read by the loop, which outlives a render: the latest motion and stage.
  const live = useRef({ motion, periodMs, stageId, ticks });
  const view = useRef<{ loop: GatedLoop; stageChanged: (still: boolean, ticks: number) => void } | null>(null);

  useEffect(() => {
    const el = host.current;
    if (!el || failed) return;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch {
      setFailed(true);
      return;
    }
    // As wide as its column (so it never overflows a narrow screen), and always 0.42 as high as it is wide, the
    // shape src/lib/three/twoWayScene.test.ts frames the scene for.
    const size = () => {
      const width = Math.max(1, el.clientWidth);
      return [width, Math.max(1, Math.round(width * 0.42))] as const;
    };
    let [width, height] = size();
    renderer.setPixelRatio(Math.min(2, window.devicePixelRatio || 1));
    renderer.setSize(width, height);
    renderer.domElement.setAttribute("data-two-way-3d-canvas", "");
    el.appendChild(renderer.domElement);
    const { scene, parts, curve } = buildTwoWayScene(colors.accent);
    const camera = new THREE.PerspectiveCamera(34, width / height, 0.1, 100);
    // Seconds of motion so far, and when the current stage's began: nothing advances while the view may not move.
    let moved = 0, stageFrom = 0;
    const draw = (dt: number) => {
      moved += dt;
      const span = motionSpanMs(live.current.periodMs) / 1000;
      cameraAt(camera, moved);
      placePulses(parts, curve, pulsesAtStage(live.current.stageId, (moved - stageFrom) / span));
      renderer.render(scene, camera);
    };
    const loop = new GatedLoop(BROWSER_FRAMES, draw, (frames, moving) => {
      if (!moving || frames % 10 === 0) el.setAttribute("data-frames", String(frames));
    });
    // A new stage starts its motion now; one that comes while nothing may move is drawn where its motion ends. Reset
    // (no stage) puts the camera back at the front view too.
    const stageChanged = (still: boolean, ticks: number) => {
      if (ticks === 0) moved = 0;
      stageFrom = still ? moved - motionSpanMs(live.current.periodMs) / 1000 : moved;
      if (still) loop.still();
    };
    view.current = { loop, stageChanged };
    loop.setMotion(live.current.motion, live.current.periodMs);
    loop.still();
    const io = typeof IntersectionObserver === "function" ? new IntersectionObserver((e) => loop.setVisible(latestIntersection(e))) : null;
    io?.observe(el);
    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(() => {
      const [w, h] = size();
      if (w === width && h === height) return;
      [width, height] = [w, h];
      renderer.setSize(w, h);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      if (!loop.moving()) loop.still();
    }) : null;
    ro?.observe(el);
    return () => {
      io?.disconnect();
      ro?.disconnect();
      loop.dispose();
      view.current = null;
      disposeScene(scene);
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, [failed]);

  useEffect(() => {
    const was = live.current;
    live.current = { motion, periodMs, stageId, ticks };
    const v = view.current;
    if (!v) return;
    const changed = ticks !== was.ticks;
    if (changed) v.stageChanged(motion === "still", ticks);
    v.loop.setMotion(motion, periodMs, changed);
  }, [motion, periodMs, stageId, ticks]);

  if (failed) {
    return <div style={{ fontSize: 12, color: colors.warn }} data-two-way-3d-failed>{NO_WEBGL_TEXT}</div>;
  }
  return <div ref={host} role="img" aria-label={TWO_WAY_3D_LABEL} data-two-way-3d data-frames="0" data-motion={motion}
              style={{ width: "100%", maxWidth: 880 }} />;
}
