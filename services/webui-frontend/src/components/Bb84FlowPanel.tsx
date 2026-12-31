import { useMemo } from "react";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { BB84_FLOW } from "../lib/figures/flowFigures";
import { FIGURE_MIN_PX } from "../lib/layout";
import { bb84Flow } from "../lib/sim/bb84Flow";
import type { BlockReply } from "../lib/sim/bb84Distil.worker";
import type { RoundRecord } from "../lib/sim/bb84Run";
import type { Bb84Channel } from "../lib/sim/bb84RunView";

export const BB84_FLOW_SVG_ID = "bb84-flow-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;

/** /bb84's latest round and its block on a published flow chart of QKD post-processing (checklist row 4.4d.13). */
export default function Bb84FlowPanel({ last: latest, reply, channel, running }: { last: RoundRecord | null; reply: BlockReply | null; channel: Bb84Channel; running: boolean }) {
  const last = running ? null : latest;
  const flow = useMemo(() => bb84Flow(last, reply, channel), [last, reply, channel]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(flow.steps);
  const at = Math.min(state.cursor, flow.steps.length - 1);
  return (
    <div style={{ margin: "14px 0" }}>
      <h4 style={{ fontSize: 13, color: colors.textPri, fontWeight: 600, margin: "0 0 6px" }}>From clicks to key, on a published flow chart</h4>
      <p style={{ ...text, margin: "0 0 8px" }}>
        The chart is Fig. 1 of Fung, Ma and Chau, <a href="https://arxiv.org/abs/0910.0312" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:0910.0312</a>,
        redrawn. The numbers in it are the latest round&apos;s and its block&apos;s.
      </p>
      {flow.steps.length ? <ReplayControls steps={flow.steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the distillation" />
        : <p data-flow-line style={{ ...text, margin: "0 0 8px" }}>{running ? "Pause the run to follow its latest round." : "No round yet: press Run or Step."}</p>}
      <ScrollRegion aria-label="From clicks to key, drawn">
        <div style={{ maxWidth: 900, minWidth: FIGURE_MIN_PX, margin: "0 auto" }}>
          <FlowFigureSvg id={BB84_FLOW_SVG_ID} figure={BB84_FLOW} lights={at < 0 ? [] : flow.steps[at].lights} bad={at === flow.steps.length - 1 ? flow.bad : []} playing={state.playing} lines={flow.lines} caption="A simulation in your browser, not a measurement"
                         label="A flow chart from the detectors' clicks to the key pool, with the latest round's numbers. A simulation, not a measurement." />
        </div>
      </ScrollRegion>
      <p style={{ ...text, margin: "6px 0 8px" }}>
        The broad arrows are key taken from the pool. The block is not made of the round&apos;s own bits, and the pool&apos;s count at the top of the page does not use it. Dashed is what the chart has and this page does not do. The
        authors encrypt the messages of error correction and verification with key from the pool; here the parities and the hash go in the clear, and privacy amplification takes them
        off, as Lim et al. do. The two tags cover the parities too, which the chart does not have, and not the messages of sifting, which it does. Cascade never gives up here, and a block
        whose hashes differ is not corrected again. The authors also estimate the phase error rate, which needs no message and is not in their chart.
      </p>
      <ExportToolbar name="bb84-flow" logProvider={() => replayLog("the distillation", flow.steps, state)} pngTargetSelector={`#${BB84_FLOW_SVG_ID}`} />
    </div>
  );
}
