import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { colors } from "../lib/commonStyles";
import { latestIntersection } from "../lib/layout";
import { BROWSER_FRAMES, GatedLoop, motionSpanMs, type FigureMotion } from "../lib/runMotion";
import { disposeScene } from "../lib/three/disposeScene";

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

/** What a view draws: made once, when the reader asks for it. */
export interface Scene3d {
  scene: THREE.Scene;
  camera: THREE.Camera;
  /** Tells the camera the size of the drawing. */
  resized: (width: number, height: number) => void;
  /** Puts everything in its place: `moved` seconds of motion so far, `progress` (0 to 1 and on) of the stage's own motion, the stage, and the reader's `turn`. */
  place: (moved: number, progress: number, stageId: string | null, turn: number) => void;
}

/**
 * Draws a scene in WebGL. Its users load it only when the reader asks (React.lazy), so three.js is not in the page's
 * first download. With no WebGL 2 the view says so, and the SVG figure above stays the figure.
 *
 * It follows the page's stage run. It moves only while the page's run runs, and for one stage after a Step
 * (lib/runMotion.ts, GatedLoop); paused, stopped, or with "reduce motion" asked for it draws one still frame and no
 * more, and off screen it draws nothing. Its frames are counted in data-frames. Leaving the view stops its loop and
 * frees its GPU resources.
 */
export default function Scene3dView({ name, label, shape, make, motion, periodMs, stageId, ticks, turn = 0 }: {
  /** Marks the element: data-NAME-3d. */
  name: string;
  label: string;
  /** Height over width. */
  shape: number;
  make: () => Scene3d;
  motion: FigureMotion;
  periodMs: number;
  /** The stage lit, null before the first. */
  stageId: string | null;
  /** Stages lit since the run was reset: a change is a new stage. */
  ticks: number;
  /** What the reader has set beside the view; a change draws it again. */
  turn?: number;
}) {
  const host = useRef<HTMLDivElement | null>(null);
  const [failed, setFailed] = useState<boolean>(() => typeof document !== "undefined" && !canUseWebGl2());
  // Read by the loop, which outlives a render: the latest motion and stage.
  const live = useRef({ motion, periodMs, stageId, ticks, turn });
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
    // As wide as its column, so it never overflows a narrow screen, and always of the same shape.
    const size = () => {
      const width = Math.max(1, el.clientWidth);
      return [width, Math.max(1, Math.round(width * shape))] as const;
    };
    let [width, height] = size();
    renderer.setPixelRatio(Math.min(2, window.devicePixelRatio || 1));
    renderer.setSize(width, height);
    renderer.domElement.setAttribute(`data-${name}-3d-canvas`, "");
    el.appendChild(renderer.domElement);
    const { scene, camera, place, resized } = make();
    resized(width, height);
    // Seconds of motion so far, and when the current stage's began: nothing advances while the view may not move.
    let moved = 0, stageFrom = 0;
    const draw = (dt: number) => {
      moved += dt;
      const span = motionSpanMs(live.current.periodMs) / 1000;
      place(moved, (moved - stageFrom) / span, live.current.stageId, live.current.turn);
      renderer.render(scene, camera);
    };
    const loop = new GatedLoop(BROWSER_FRAMES, draw, (frames, moving) => {
      if (!moving || frames % 10 === 0) el.setAttribute("data-frames", String(frames));
    });
    // A new stage starts its motion now; one that comes while nothing may move is drawn where its motion ends, and one
    // that comes while the view is off screen when the view is back. Reset (no stage) puts the motion back at its start too.
    let onScreen = true, missed = false;
    const drawEnd = () => {
      stageFrom = moved - motionSpanMs(live.current.periodMs) / 1000;
      missed = false;
      loop.still();
    };
    const stageChanged = (still: boolean, ticks: number) => {
      if (ticks === 0) moved = 0;
      stageFrom = moved;
      missed = !onScreen;
      if (still) drawEnd();
    };
    view.current = { loop, stageChanged };
    loop.setMotion(live.current.motion, live.current.periodMs);
    loop.still();
    const io = typeof IntersectionObserver === "function" ? new IntersectionObserver((e) => {
      onScreen = latestIntersection(e);
      loop.setVisible(onScreen);
      if (onScreen && missed && !loop.moving()) drawEnd();
    }) : null;
    io?.observe(el);
    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(() => {
      const [w, h] = size();
      if (w === width && h === height) return;
      [width, height] = [w, h];
      renderer.setSize(w, h);
      resized(w, h);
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
  // The scene is made once; what changes reaches it through `live` and the effects below.
  }, [failed]);

  useEffect(() => {
    const was = live.current;
    live.current = { motion, periodMs, stageId, ticks, turn: was.turn };
    const v = view.current;
    if (!v) return;
    const changed = ticks !== was.ticks;
    if (changed) v.stageChanged(motion === "still", ticks);
    v.loop.setMotion(motion, periodMs, changed);
  }, [motion, periodMs, stageId, ticks]);

  // The reader turned the scene: draw it again where it stands, unless a frame is coming anyway.
  useEffect(() => {
    live.current.turn = turn;
    if (view.current && !view.current.loop.moving()) view.current.loop.still();
  }, [turn]);

  if (failed) return <div style={{ fontSize: 12, color: colors.warn }} {...{ [`data-${name}-3d-failed`]: "" }}>{NO_WEBGL_TEXT}</div>;
  return <div ref={host} role="img" aria-label={label} {...{ [`data-${name}-3d`]: "" }} data-frames="0" data-motion={motion} style={{ width: "100%", maxWidth: 880 }} />;
}
