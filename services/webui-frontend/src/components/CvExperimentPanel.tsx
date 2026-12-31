import { useMemo, useState } from "react";
import Button from "./Button";
import CvExperimentSvg, { CV_EXPERIMENT_SVG_ID } from "./CvExperimentSvg";
import ExportToolbar from "./ExportToolbar";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { experimentSteps, JAIN, runExperiment, snrFromNumbers, spectrum } from "../lib/sim/cvExperiment";
import { FIGURE_MIN_PX } from "../lib/layout";

const SYMBOLS = 16_000;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;

/** `/cv-qkd`, "Reported results": the experiment behind the first data set, with its signals computed (checklist row 4.4e.19). */
export default function CvExperimentPanel({ narrow }: { narrow: boolean }) {
  const [seed, setSeed] = useState(1);
  const run = useMemo(() => runExperiment(SYMBOLS, seed), [seed]);
  const steps = useMemo(() => experimentSteps(run), [run]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const curves = () => { const adc = spectrum({ re: run.adc }); return spectrum(run.awg).map((p, i) => ({ mhz: p.mhz, awg_dB: p.dB, adc_dB: adc[i].dB, seed, symbols: SYMBOLS })); };
  return (
    <div style={{ margin: "14px 0" }}>
      <h4 style={{ fontSize: 13, color: colors.textPri, fontWeight: 600, margin: "0 0 6px" }}>How Jain et al.&apos;s experiment was built, and its signals computed</h4>
      <p style={{ ...text, margin: "0 0 8px" }}>
        The set-up is that of <a href="https://doi.org/10.1038/s41467-022-32161-y" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Jain et al. (Nature Communications, 2022)</a>, Fig. 2, redrawn: solid lines are light, dashed ones electrical. The signals
        in it are computed here from the numbers of their text and the recipe of their supplement, with {SYMBOLS.toLocaleString("en-US")} symbols; none of their samples are used.
      </p>
      <div style={{ marginBottom: 8 }}><Button size="sm" variant="secondary" onClick={() => setSeed((s) => s + 1)} title="Draw other symbols, noise, delay and phase">New symbols</Button></div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the experiment" />
      <ScrollRegion aria-label="The experiment, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX }}><CvExperimentSvg run={run} lights={state.cursor < 0 ? [] : steps[state.cursor].lights} playing={state.playing} /></div>
      </ScrollRegion>
      <p style={{ ...text, margin: "8px 0" }}>
        Their numbers give a signal-to-noise ratio of {snrFromNumbers().toFixed(3)}; the authors estimated {JAIN.reportedSnr}, and the paper does not say what makes the difference. Left
        out: the search for the lasers&apos; exact difference in frequency, which the receiver is given here; the wander of the phase between them, which they follow with a Kalman
        filter; the electronics&apos; frequency response; the rounding of the random numbers to 6 bits; and in the spectrum the pilot&apos;s faint mirror image at 345 MHz and a
        spur of their digitizer at 250 MHz. The pilot is as strong here as all symbols together, where they say of the same order; what is left of the carrier is read off their
        figure.
      </p>
      <ExportToolbar name="cv-experiment" logProvider={() => replayLog("the experiment", steps, state)} pngTargetSelector={`#${CV_EXPERIMENT_SVG_ID}`} csvProvider={curves}
                     jsonProvider={() => ({ simulation: `spectra computed in the browser from the numbers that go with ${JAIN.source}; none of the authors' samples are in this file`,
                       parameters: JAIN, symbols: SYMBOLS, seed, delay_ns: run.delay, snr: run.snr, snr_from_the_papers_numbers: snrFromNumbers(), spectra: curves() })} />
    </div>
  );
}
