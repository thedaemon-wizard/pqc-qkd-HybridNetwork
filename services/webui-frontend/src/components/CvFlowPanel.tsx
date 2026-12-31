import { useMemo } from "react";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import ScrollRegion from "./ScrollRegion";
import { DetectorIcon, T } from "./archParts";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { CV_FLOW } from "../lib/figures/flowFigures";
import { FIGURE_MIN_PX } from "../lib/layout";
import { JAIN } from "../lib/sim/cvExperiment";
import { CV_FLOW_LINES, cvFlowSteps, efficiencyFromRate, JAIN_KEY, puncturedRate, symbolsLeft } from "../lib/sim/cvExperimentFlow";

export const CV_FLOW_SVG_ID = "cv-flow-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;

/** What the figure prints in its two upper boxes: a modulator, and a splitter, the receiver's own light and two detectors. */
function Optics({ alice, bob }: { alice: boolean; bob: boolean }) {
  const way = (on: boolean) => ({ stroke: on ? colors.textPri : colors.accent, strokeWidth: 2.4, fill: "none" });
  const name = (mark: string, x: number, y: number, letter: string, index: string) => <g data-mark={mark}><T x={x} y={y} size={13} colour={colors.textPri}>{letter}<tspan fontSize={11} dy={3}>{index}</tspan></T></g>;
  return (
    <>
      <path d="M204 84H325" {...way(alice)} /><g data-mark="MOD"><rect x={218} y={73} width={44} height={22} rx={3} fill={colors.panelBg} stroke={colors.warn} strokeWidth={1.8} /><path d="M222 84C230 72 250 72 258 84C250 96 230 96 222 84Z" fill="none" stroke={colors.warn} strokeWidth={1.8} /><T x={240} y={64} size={12} colour={colors.textPri}>MOD</T></g>
      {name("a_sig", 294, 70, "â", "sig")}
      <path d="M575 84H650M624 104V64" {...way(bob)} /><path d="M615 93L633 75" stroke={colors.textSec} strokeWidth={3} />
      <g data-mark="HD"><path d="M670 84H680V52H638" fill="none" stroke={colors.textSec} strokeWidth={1.6} /><DetectorIcon x={658} y={84} turn={0} on={bob} /><DetectorIcon x={624} y={54} turn={-90} on={bob} /><circle cx={680} cy={66} r={8} fill={colors.panelBg} stroke={colors.textSec} strokeWidth={1.6} /><path d="M676 66h8" stroke={colors.textPri} strokeWidth={2} /><T x={702} y={70} size={12} colour={colors.textPri}>HD</T></g>
      {name("b_sig", 594, 70, "b̂", "sig")}{name("beta_LO", 600, 99, "β", "LO")}
    </>
  );
}

/** Fig. 1 of Jain et al. with the light of one step on it. */
export function CvFlowSvg({ lights, playing }: { lights: readonly string[]; playing: boolean }) {
  const eve = lights.includes("Eve"), sent = (kind: (name: string) => boolean) => lights.some((l) => kind(l) && CV_FLOW.links.some((k) => k.name === l && k.kind === "message")), cipher = (l: string) => l.startsWith("ciphertext");
  const channel = (name: string, x: number, y: number, w: number, h: number, colour: string, on: boolean, at: number) => <g data-mark={name}><rect x={x} y={y} width={w} height={h} fill={colour} opacity={on ? 0.36 : 0.16} /><T x={450} y={at} size={13} bold colour={colors.textPri}>{name}</T></g>;
  return (
    <FlowFigureSvg id={CV_FLOW_SVG_ID} figure={CV_FLOW} lights={lights} playing={playing} lines={CV_FLOW_LINES}
                   caption="The numbers are those Jain et al. report, Nat. Commun. 13, 4740 (2022); none is computed here"
                   label="Alice and Bob of a published CV-QKD experiment: from the light through reconciliation, parameter estimation and privacy amplification to the key and its use, with the numbers the paper reports"
                   over={<Optics alice={lights.includes("Alice:State preparation")} bob={lights.includes("Bob:State measurement")} />}>
      <path data-mark="Eve" transform="translate(0 -64) scale(1 1.1)" d="M372 150C352 108 392 84 412 100C424 62 474 60 486 96C520 82 546 118 528 150C566 190 556 250 540 300C560 380 540 460 512 492C484 526 418 526 392 492C356 460 344 380 360 300C342 250 336 190 372 150Z" fill={eve ? "#3a2c55" : "#231c38"} />
      <T x={450} y={38} size={15} colour={colors.textPri}>Eve</T>
      {channel("quantum channel", 325, 50, 250, 46, colors.warn, eve, 68)}{channel("authenticated channel", 330, 138, 240, 212, colors.success, sent((l) => !cipher(l)), 292)}{channel("communication channel", 310, 414, 266, 76, colors.textSec, sent(cipher), 460)}
      {([["s_A", "Alice", 236], ["s_B", "Bob", 702]] as const).map(([s, node, x]) => <g key={s} data-mark={s} data-lit={lights.includes(`${node}:${s}`) || undefined}><T x={x} y={394} size={14} bold colour={lights.includes(`${node}:${s}`) ? colors.textPri : colors.textSec}>{s.replace("_", " ")}</T></g>)}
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
        Broad lines are light, dashed arrows between the two are messages, and a dashed loop is work done at one end. Three of the numbers follow from others. A code of rate {JAIN_KEY.codeRate} whose
        words of {JAIN_KEY.codeLength.toLocaleString("en-US")} are shortened by {JAIN_KEY.punctured.toLocaleString("en-US")} has the rate {puncturedRate().toFixed(3)}, which at their signal-to-noise ratio of {JAIN.reportedSnr} is {(100 * efficiencyFromRate(puncturedRate())).toFixed(1)} % of what a
        quadrature can carry (reported: 94.3 %). Without the frames that failed {million(symbolsLeft())} symbols are left (reported: 8.69 × 10⁸). And the key is the worst case at N = 10⁹ of
        the data that the authors published, on this tab. The authors reconcile before they estimate, and so estimate from every symbol; the run of tab A
        discloses symbols for the estimate and then takes reconciliation as an efficiency, without running it. That is the order in which Laudenbach et al. (<a href="https://arxiv.org/abs/1703.09278" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:1703.09278</a>) list
        the steps. The authors took their classical channel to be authenticated already. All this is
        read from the published version, on 2026-12-31: its preprint, <a href="https://arxiv.org/abs/2110.09262" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2110.09262v1</a>, has another figure and other numbers, a key of 53,452,436 bits among them.
      </p>
      <ExportToolbar name="cv-flow" logProvider={() => replayLog("the way to the key", steps, state)} pngTargetSelector={`#${CV_FLOW_SVG_ID}`} />
    </div>
  );
}
