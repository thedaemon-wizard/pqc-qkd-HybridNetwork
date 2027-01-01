import { useState } from "react";
import Scene3dView, { type Scene3d } from "./Scene3dView";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import type { View3dRun } from "../lib/useDrawn3d";
import { TURN } from "../lib/three/isometric";

/** An article's isometric figure in three dimensions, to be turned by the reader. `name` marks the drawing (data-NAME-3d) and the line that says from where it is seen. */
export default function TurnedView({ name, id, shape, make, label, caption, region, turnIt, note, run, front = "seen as in the article's figure" }: {
  name: string; id: string; shape: number; make: () => Scene3d; label: string; caption: string; region: string; turnIt: string; note: string; run: View3dRun; /** how it stands before the reader turns it */ front?: string;
}) {
  const [turn, setTurn] = useState(0);
  const seen = turn ? `seen from ${Math.abs(turn)}° further ${turn < 0 ? "left" : "right"}` : front;
  return (
    <>
      <ScrollRegion aria-label={region}><div id={id} style={{ minWidth: FIGURE_MIN_PX, maxWidth: 880, background: colors.panelDark, borderRadius: 8 }}>
        <div style={{ textAlign: "center", fontSize: 14, fontWeight: 600, color: colors.warn, padding: "6px 8px 0" }}>{caption}</div>
        <Scene3dView name={name} shape={shape} make={make} turn={turn} {...run}
                     label={`${label}. Drawn in three dimensions, in simple shapes, ${seen}. The light and the signals of the current step move along their fibres and cables. A sketch drawn with three.js, not a model of any device.`} /></div></ScrollRegion>
      <label style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", fontSize: 12, color: colors.textSec, marginTop: 6 }}>{turnIt}
        <input type="range" min={-TURN} max={TURN} step={5} value={turn} onChange={(e) => setTurn(Number(e.target.value))} style={{ flex: "0 1 260px", minWidth: 0 }} />
        <span data-testid={`${name}-turn`}>{seen}</span>
      </label>
      <p style={{ fontSize: 11, color: colors.textMute, margin: "4px 0 0" }}>{note}</p>
    </>
  );
}
