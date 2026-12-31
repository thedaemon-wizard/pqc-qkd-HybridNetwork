import { useLayoutEffect, useMemo, useRef, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import QkdRoundSvg, { placePhoton } from "./QkdRoundSvg";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { usePrefersReducedMotion, FIGURE_MIN_PX } from "../lib/layout";
import { clickSteps, roundAt } from "../lib/sim/bb84Clicks";
import type { Bb84Frame } from "../lib/sim/bb84Sim";
import { partAt, ROUND_PARTS } from "../lib/sim/qkdRounds";
import { OPTICS, photonsAt } from "../lib/sim/roundOptics";

/** The figure's id, for its export and the checks that look at it. */
export const BB84_OPTICS_SVG_ID = "bb84-optics-svg";
const NONE: readonly Bb84Frame[] = [];
/** The light travels in a round's first three parts; the share of a step's time given to them. */
const TRAVEL_SHARE = 0.7, TRAVEL_PARTS = 3 / ROUND_PARTS.bb84.length;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;

/** /bb84's latest round on the optics: the clicks its photon table lists, replayed one by one (checklist row 4.4d.12). */
export default function Bb84ClickReplay({ frames: latest, rounds, running, narrow }: {
  frames: readonly Bb84Frame[]; rounds: number; running: boolean; narrow: boolean;
}) {
  // A run brings four rounds a second, and each would end the replay of the last.
  const frames = running ? NONE : latest;
  const steps = useMemo(() => clickSteps(frames), [frames]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const reduced = usePrefersReducedMotion();
  const photon = useRef<SVGGElement>(null);
  const [partIndex, setPartIndex] = useState<number | null>(null);
  const loaded = useRef(steps);
  const round = useMemo(() => roundAt(frames, state.cursor), [frames, state.cursor]);

  // A step sends its pulse over the figure; new steps show their last click at once, as every replay does. Before the browser paints, so
  // that no result shows ahead of its light.
  useLayoutEffect(() => {
    const fresh = loaded.current !== steps;
    loaded.current = steps;
    if (!round || reduced || fresh) { setPartIndex(null); return undefined; }
    setPartIndex(0);
    const started = performance.now(), takes = stepMs * TRAVEL_SHARE;
    let frame = requestAnimationFrame(function step(t: number) {
      const p = Math.min(1, Math.max(0, (t - started) / takes)) * TRAVEL_PARTS;
      if (p >= TRAVEL_PARTS) { placePhoton(photon.current, undefined); setPartIndex(null); return; }
      setPartIndex(partAt("bb84", p));
      placePhoton(photon.current, photonsAt(round, p)[0]);
      frame = requestAnimationFrame(step);
    });
    return () => { cancelAnimationFrame(frame); placePhoton(photon.current, undefined); };
  }, [round, reduced, steps]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Panel title="The latest round's clicks on the optics, one by one" style={{ marginTop: 16 }}>
      {!steps.length ? <p style={{ ...text, margin: 0 }}>{running ? "Pause the run to replay its latest round." : rounds ? "The engine lists no click of the latest round." : "No round yet: press Run or Step."}</p>
        : <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the clicks" />}
      <ScrollRegion aria-label="A click on the optics, drawn">
        <div style={{ maxWidth: 900, minWidth: FIGURE_MIN_PX, margin: "0 auto" }}>
          <QkdRoundSvg protocol="bb84" round={round} partIndex={partIndex} photonRefs={[photon]} compact={narrow} svgId={BB84_OPTICS_SVG_ID}
                       caption="A simulation in your browser, not a measurement" verdict={round && partIndex === null ? round.why : ""} wrong={round !== null && round.why.includes("an error")} />
        </div>
      </ScrollRegion>
      <p style={{ ...text, margin: "6px 0 8px" }}>
        The clicks are those of the table of sample frames below; the optics are those of {OPTICS.bb84.source}, redrawn. Most pulses give no click and are
        not shown. The engine reports what Alice sent and which detector clicked, and the light is drawn with Alice&apos;s state all the way. It does
        not say which clicks were background counts, without light of hers, or, when Eve is on, which pulses Eve had measured and sent again in a
        state of her own. An error is drawn as light at the wrong detector, whatever caused it.
      </p>
      <ExportToolbar name="bb84-optics" logProvider={() => replayLog("the clicks", steps, state)} pngTargetSelector={`#${BB84_OPTICS_SVG_ID}`} />
    </Panel>
  );
}
