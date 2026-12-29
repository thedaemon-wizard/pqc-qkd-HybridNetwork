import { useMemo } from "react";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import ScrollRegion from "./ScrollRegion";
import { T } from "./archParts";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { colors } from "../lib/commonStyles";
import { CV_FLOW } from "../lib/figures/flowFigures";
import { FIGURE_MIN_PX } from "../lib/layout";
import { CV_FLOW_LINES, cvFlowSteps, JAIN_KEY, leakFromRate, symbolsLeft } from "../lib/sim/cvExperimentFlow";

export const CV_FLOW_SVG_ID = "cv-flow-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;

/** Fig. 1 of Jain et al. with the light of one step on it. */
export function CvFlowSvg({ lights, playing }: { lights: readonly string[]; playing: boolean }) {
  const eve = lights.includes("Eve"), told = lights.some((l) => CV_FLOW.links.some((k) => k.name === l && k.kind === "message"));
  return (
    <FlowFigureSvg id={CV_FLOW_SVG_ID} figure={CV_FLOW} lights={lights} playing={playing} lines={CV_FLOW_LINES}
                   caption="The numbers are those Jain et al. report (arXiv:2110.09262); none is computed here"
                   label="Alice and Bob of a published CV-QKD experiment: from the light through reconciliation, parameter estimation and privacy amplification to the key, with the numbers the paper reports">
      <path data-mark="Eve" d="M372 150C352 108 392 84 412 100C424 62 474 60 486 96C520 82 546 118 528 150C566 190 556 250 540 300C560 380 540 460 512 492C484 526 418 526 392 492C356 460 344 380 360 300C342 250 336 190 372 150Z" fill={eve ? "#3a2c55" : "#231c38"} />
      <g data-mark="RLO"><T x={650} y={116} size={11}>RLO</T></g><g data-mark="Sig"><T x={640} y={202} size={11}>Sig</T></g>
      <T x={450} y={122} size={15} colour={colors.textPri}>Eve</T>
      <g data-mark="quantum channel"><rect x={342} y={164} width={216} height={38} fill={colors.warn} opacity={eve ? 0.55 : 0.25} /><T x={450} y={187} size={13} bold colour={colors.textPri}>quantum channel</T></g>
      <g data-mark="authenticated channel"><rect x={342} y={252} width={216} height={222} fill={colors.success} opacity={told ? 0.3 : 0.14} /><T x={450} y={272} size={13} bold colour={colors.textPri}>authenticated channel</T></g>
      {([["s_A", "Alice", 268], ["s_B", "Bob", 726]] as const).map(([s, node, x]) => <g key={s} data-mark={s} data-lit={lights.includes(`${node}:${s}`) || undefined}><T x={x} y={508} size={14} bold colour={lights.includes(`${node}:${s}`) ? colors.textPri : colors.textSec}>{s.replace("_", " ")}</T></g>)}
    </FlowFigureSvg>
  );
}

/** `/cv-qkd`, "Reported results": the same experiment from its symbols to a key (checklist row 4.4e.20). */
export default function CvFlowPanel() {
  const steps = useMemo(cvFlowSteps, []);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const million = (n: number) => `${Math.round(n / 1e6).toLocaleString("en-US")} million`;
  return (
    <div style={{ margin: "14px 0" }}>
      <h4 style={{ fontSize: 13, color: colors.textPri, fontWeight: 600, margin: "0 0 6px" }}>From those symbols to a key</h4>
      <p style={{ ...text, margin: "0 0 8px" }}>
        Fig. 1 of the same paper, redrawn, with the numbers the authors report for each step. Nothing in it is computed from their data.
      </p>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the way to the key" />
      <ScrollRegion aria-label="From symbols to a key, drawn">
        <div style={{ maxWidth: 900, minWidth: FIGURE_MIN_PX, margin: "0 auto" }}><CvFlowSvg lights={state.cursor < 0 ? [] : steps[state.cursor].lights} playing={state.playing} /></div>
      </ScrollRegion>
      <p style={{ ...text, margin: "6px 0 8px" }}>
        Broad lines are light, dashed arrows between the two are messages, and a dashed loop is work done at one end. Two of the numbers follow from others: a code of rate {JAIN_KEY.codeRate} on two quadratures leaks {million(leakFromRate())} bits (reported: 1.60 × 10⁹), and without the frames
        that failed {million(symbolsLeft())} symbols are left (reported: 9.84 × 10⁸). The authors reconcile before they estimate, and so estimate from every symbol; the run of tab A
        discloses symbols for the estimate and then takes reconciliation as an efficiency, without running it. That is the order in which Laudenbach et al. (<a href="https://arxiv.org/abs/1703.09278" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:1703.09278</a>) list
        the steps. The authors took their classical channel to be authenticated already.
      </p>
      <ExportToolbar name="cv-flow" pngTargetSelector={`#${CV_FLOW_SVG_ID}`} />
    </div>
  );
}
