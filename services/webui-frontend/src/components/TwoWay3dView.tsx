import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { colors } from "../lib/commonStyles";
import { latestIntersection } from "../lib/layout";
import { buildTwoWayScene, cameraAt, disposeScene, movePulses } from "../lib/three/twoWayScene";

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
 * SVG figure above stays the figure; with "reduce motion" asked for, the camera and the pulses stand still; off
 * screen nothing is drawn. The camera sways about the front view, so Alice stays on the left and Bob on the right,
 * as in the figure above. Leaving the view stops its animation and frees its GPU resources.
 */
export default function TwoWay3dView({ reducedMotion }: { reducedMotion: boolean }) {
  const host = useRef<HTMLDivElement | null>(null);
  const [failed, setFailed] = useState<boolean>(() => typeof document !== "undefined" && !canUseWebGl2());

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
    let frames = 0, raf = 0, visible = true;
    const start = performance.now();
    const draw = (now: number) => {
      raf = 0;
      const t = (now - start) / 1000;
      cameraAt(camera, reducedMotion ? 0 : t);
      movePulses(parts, curve, reducedMotion ? 0.3 : (t * 0.25) % 1);
      renderer.render(scene, camera);
      frames++;
      if (frames % 10 === 0 || frames === 1) el.setAttribute("data-frames", String(frames));
      if (!reducedMotion && visible) raf = requestAnimationFrame(draw);
    };
    raf = requestAnimationFrame(draw);
    const io = typeof IntersectionObserver === "function" ? new IntersectionObserver((e) => {
      visible = latestIntersection(e);
      if (visible && !raf) raf = requestAnimationFrame(draw);
    }) : null;
    io?.observe(el);
    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(() => {
      const [w, h] = size();
      if (w === width && h === height) return;
      [width, height] = [w, h];
      renderer.setSize(w, h);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      if (!raf) raf = requestAnimationFrame(draw);
    }) : null;
    ro?.observe(el);
    return () => {
      io?.disconnect();
      ro?.disconnect();
      if (raf) cancelAnimationFrame(raf);
      disposeScene(scene);
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, [reducedMotion, failed]);

  if (failed) {
    return <div style={{ fontSize: 12, color: colors.warn }} data-two-way-3d-failed>{NO_WEBGL_TEXT}</div>;
  }
  return <div ref={host} role="img" aria-label={TWO_WAY_3D_LABEL} data-two-way-3d data-frames="0" style={{ width: "100%", maxWidth: 880 }} />;
}
