import { useEffect, useRef, useState, type ReactElement, type RefObject } from "react";
import { colors } from "./commonStyles";
import { latestIntersection } from "./layout";
import type { FigureMotion } from "./runMotion";
import { canUseWebGl2 } from "./webgl";

/** What a 3D view follows: the page's replay, and whom to tell where it cannot be drawn. */
export interface View3dRun { motion: FigureMotion; periodMs: number; stageId: string | null; ticks: number; onFail: () => void }
type View3d<P> = (run: View3dRun & P) => ReactElement;

/**
 * For a figure that its article draws in perspective, so that the view in three dimensions is nearer to it: that view first, and the
 * flat one by choice, where there is no WebGL 2, and until three.js is here. `load` fetches the view's own file and stays the same function.
 */
export function useDrawn3d<P = object>(load: () => Promise<View3d<P>>, choiceName: string, as = ", as in the article"): { host: RefObject<HTMLDivElement | null>; View: View3d<P> | null; fail: () => void; choice: ReactElement | null } {
  const [can] = useState(() => typeof document !== "undefined" && canUseWebGl2()), [flat, setFlat] = useState(!can), [near, setNear] = useState(false), host = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!can || !host.current) return undefined;
    const io = new IntersectionObserver((e) => { if (latestIntersection(e)) { setNear(true); io.disconnect(); } }, { rootMargin: "400px" });
    io.observe(host.current);
    return () => io.disconnect();
  }, [can]);
  // three.js comes when the section is near the screen. Fetched here and not by React.lazy: a file that cannot be had leaves the flat figure, and not the page's error box (main.tsx).
  const [View, setView] = useState<View3d<P> | null>(null);
  useEffect(() => {
    if (!near || flat || View) return undefined;
    let here = true;
    load().then((v) => { if (here) setView(() => v); }, () => { if (here) setFlat(true); });
    return () => { here = false; };
  }, [near, flat, View, load]);
  const choice = can ? (
    <label style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", fontSize: 12, color: colors.textSec, margin: "0 0 8px" }}>{choiceName}
      <select aria-label={choiceName} value={flat ? "flat" : "3d"} onChange={(e) => setFlat(e.target.value === "flat")} style={{ minWidth: 0, maxWidth: "100%" }}><option value="3d">in three dimensions{as}</option><option value="flat">flat</option></select>
    </label>) : null;
  return { host, View: flat ? null : View, fail: () => setFlat(true), choice };
}
