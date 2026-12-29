import type { ChangeEvent } from "react";
import { colors } from "../lib/commonStyles";
import type { FigureMotion } from "../lib/runMotion";
import { REPLAY_POWERS_DBM, type CvParams } from "../lib/sim/cvqkdWdm";
import { fmtDbm } from "../lib/replay/ramanSteps";
import FibreLayerSvg, { FIBRE_LAYER_SVG_ID, type FibreRow } from "./FibreLayerSvg";
import ScrollRegion from "./ScrollRegion";
import { FIGURE_MIN_PX } from "../lib/layout";

export const WHAT_IF_LABEL = "What if each classical channel were at";
export const WHAT_IF_NOTE = "A what-if at this length, not a time sequence: the run above keeps the power set in the section below.";
export const DIRECTION_NOTE = "Same direction is what the ITU-T Focus Group QIT4N's technical report D2.4 (2021) prefers; "
  + "ETSI GS QKD 012 prescribes no direction. Each fibre's channels are counted relative to its own quantum signal.";

/** The channel layouts a reader can set with one press: the page's default, a paper's other direction, and both. */
export const DIRECTION_PRESETS: readonly { id: string; label: string; forward: number; backward: number }[] = [
  { id: "qi2010", label: "Qi et al. 2010, Fig. 4: one channel with the signal (the default)", forward: 1, backward: 0 },
  { id: "kumar2015", label: "Kumar et al. 2015, backward: one channel against it", forward: 0, backward: 1 },
  { id: "both", label: "One channel each way", forward: 1, backward: 1 },
];

/**
 * A tab's physical layer (components/FibreLayerSvg.tsx) with its own controls: the what-if power, which redraws the
 * fibre at another power per channel without changing the run, and the direction presets, which set the shared
 * section's channel counts (and so the run's Raman noise). Neither is driven by the Run/Pause/Step/Reset bar; the bar
 * only says whether the figure may move (`motion`): its dots and gauges change smoothly while the run runs and once
 * after a Step, and at once otherwise.
 */
export default function FibreLayerPanel({ tab, rows, params, onParams, whatIf, onWhatIf, narrow, motion }: {
  tab: "a" | "b" | "c";
  rows: readonly FibreRow[];
  params: CvParams;
  onParams: (p: CvParams) => void;
  whatIf: number | null;
  onWhatIf: (p: number | null) => void;
  narrow: boolean;
  /** Whether the fibre's figure may move: the page's one status (lib/runMotion.ts). */
  motion: FigureMotion;
}) {
  const pick = (e: ChangeEvent<HTMLSelectElement>) => onWhatIf(e.target.value === "" ? null : Number(e.target.value));
  const button = (on: boolean) => ({
    background: on ? colors.active : "transparent", color: on ? colors.textPri : colors.accent,
    border: `1px solid ${on ? colors.accent : colors.border}`, borderRadius: 4, padding: "3px 8px", fontSize: 12, cursor: "pointer",
  });
  return (
    <div data-fibre-layer-panel={tab} style={{ marginTop: 10 }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", marginBottom: 6, fontSize: 12, color: colors.textSec }}>
        <label style={{ display: "flex", gap: 6, alignItems: "center" }}>
          {WHAT_IF_LABEL}
          <select aria-label={WHAT_IF_LABEL} value={whatIf === null ? "" : String(whatIf)} onChange={pick}>
            <option value="">{`the power set below (${fmtDbm(params.powerDbm)})`}</option>
            {REPLAY_POWERS_DBM.map((p) => <option key={p} value={String(p)}>{fmtDbm(p)}</option>)}
          </select>
        </label>
        {DIRECTION_PRESETS.map((d) => {
          const on = params.forwardChannels === d.forward && params.backwardChannels === d.backward;
          return (
            <button key={d.id} type="button" aria-pressed={on} data-preset={d.id} style={button(on)}
                    onClick={() => onParams({ ...params, forwardChannels: d.forward, backwardChannels: d.backward })}>
              {d.label}
            </button>
          );
        })}
      </div>
      <div style={{ fontSize: 11, color: colors.textMute, marginBottom: 6 }}>{WHAT_IF_NOTE} {DIRECTION_NOTE}</div>
      <ScrollRegion aria-label="The physical layer: the fibre and what shares it">
        <div style={{ minWidth: narrow ? 360 : FIGURE_MIN_PX }}>
          <FibreLayerSvg svgId={`${FIBRE_LAYER_SVG_ID}-${tab}`} rows={rows} narrow={narrow} motion={motion} whatIf={whatIf} />
        </div>
      </ScrollRegion>
      <div style={{ fontSize: 11, color: colors.textMute }}>Dots at the fibre: Raman noise that reaches the receiver, filled from channels that run with the signal, hollow from those against it.</div>
    </div>
  );
}
