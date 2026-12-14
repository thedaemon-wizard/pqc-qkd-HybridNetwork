import { type ChangeEvent } from "react";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { type BlockResult, type RunLink, type RunSettings } from "../lib/sim/cvqkdRun";
import {
  LINEWIDTH_MAX, LINEWIDTH_MIN, phaseOf, PILOT_INTERVAL_MAX, PILOT_INTERVAL_MIN, PILOT_PHOTONS_MAX, PILOT_PHOTONS_MIN,
  PILOTS_AVERAGED_MAX, PILOTS_AVERAGED_MIN, SYMBOL_RATE_MAX, SYMBOL_RATE_MIN, type PhaseModel,
} from "../lib/sim/cvqkdPhase";
import { phaseComparison } from "../lib/sim/cvqkdRunView";

export const PHASE_LABEL = "Generate Bob's local oscillator locally, its phase tracked from reference pulses (after Marie and Alléaume 2017)";
export const LINEWIDTH_LABEL = "Combined linewidth of the two lasers, Δν_A + Δν_B (Hz)";
export const SYMBOL_RATE_LABEL = "Symbol rate (Hz)";
export const PILOT_INTERVAL_LABEL = "Symbols between a reference pulse and its signal";
export const PILOT_PHOTONS_LABEL = "Mean photons per reference pulse";
export const PILOTS_AVERAGED_LABEL = "Reference pulses averaged per phase estimate";
/** What the page calls the model wherever it shows it. */
export const PHASE_NOTE = "a model of the page's own simulation, after Marie and Alléaume (2017); not a test of any device";

const MARIE = "https://arxiv.org/abs/1605.03642";
const LAUDENBACH = "https://arxiv.org/abs/1703.09278";

/**
 * The phase model's controls (cvqkdPhase.ts): off by default, when the run is the one it was.
 * They change the run's settings, so a change starts the run over at block 1.
 */
export function PhaseControls({ link, settings, onSettings }: {
  link: RunLink;
  settings: RunSettings;
  onSettings: (s: RunSettings) => void;
}) {
  const model = phaseOf(settings.phase);
  const set = (m: Partial<PhaseModel>) => onSettings({ ...settings, phase: { ...model, ...m } });
  const take = (key: "linewidthHz" | "symbolRateHz" | "pilotInterval" | "pilotPhotons" | "pilotsAveraged",
                min: number, max: number) => (e: ChangeEvent<HTMLInputElement>) => {
    const v = Number(e.target.value);
    if (e.target.value === "" || !Number.isFinite(v) || v < min || v > max) return;
    set({ [key]: v } as Partial<PhaseModel>);
  };
  const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
  const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 };
  const note = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };
  return (
    <>
      <div style={{ ...note, marginBottom: 6 }} data-phase-note>
        <b>Bob's local oscillator and the phase of the quantum signal</b> ({PHASE_NOTE}). With a local oscillator
        generated at the receiver, the two lasers' relative phase drifts;{" "}
        <a href={MARIE} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Marie and Alléaume (2017)</a>{" "}
        model the drift as a Gaussian process whose variance grows with the linewidth and the time since the reference
        (their Eq. (6) and Eq. (18)), the reference's own measurement adds an estimation variance (their Eq. (14),
        divided by the number of references averaged, as{" "}
        <a href={LAUDENBACH} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Laudenbach et al. (2018)</a>{" "}
        Eqs. (9.49) to (9.54) put it), and the residual phase adds excess noise of 2 V_A (1 - exp(-V_est/2)) at the
        channel's input (their Eq. (8)). The page adds that excess noise to the channel and the run's estimates see it;
        the difference of optical path lengths (their Eq. (17)) is not modelled. The inputs take effect with the option on.
      </div>
      <div style={grid}>
        <label style={{ ...fieldStyle, flexDirection: "row", alignItems: "center", gap: 6 }}>
          <input type="checkbox" aria-label={PHASE_LABEL} checked={model.on} onChange={(e) => set({ on: e.target.checked })} />
          {PHASE_LABEL}
        </label>
        <label style={fieldStyle}>
          {LINEWIDTH_LABEL}
          <input aria-label={LINEWIDTH_LABEL} type="number" min={LINEWIDTH_MIN} max={LINEWIDTH_MAX} step={1}
                 value={model.linewidthHz} onChange={take("linewidthHz", LINEWIDTH_MIN, LINEWIDTH_MAX)} />
        </label>
        <label style={fieldStyle}>
          {SYMBOL_RATE_LABEL}
          <input aria-label={SYMBOL_RATE_LABEL} type="number" min={SYMBOL_RATE_MIN} max={SYMBOL_RATE_MAX} step={1}
                 value={model.symbolRateHz} onChange={take("symbolRateHz", SYMBOL_RATE_MIN, SYMBOL_RATE_MAX)} />
        </label>
        <label style={fieldStyle}>
          {PILOT_INTERVAL_LABEL}
          <input aria-label={PILOT_INTERVAL_LABEL} type="number" min={PILOT_INTERVAL_MIN} max={PILOT_INTERVAL_MAX} step={1}
                 value={model.pilotInterval} onChange={take("pilotInterval", PILOT_INTERVAL_MIN, PILOT_INTERVAL_MAX)} />
        </label>
        <label style={fieldStyle}>
          {PILOT_PHOTONS_LABEL}
          <input aria-label={PILOT_PHOTONS_LABEL} type="number" min={PILOT_PHOTONS_MIN} max={PILOT_PHOTONS_MAX} step={1}
                 value={model.pilotPhotons} onChange={take("pilotPhotons", PILOT_PHOTONS_MIN, PILOT_PHOTONS_MAX)} />
        </label>
        <label style={fieldStyle}>
          {PILOTS_AVERAGED_LABEL}
          <input aria-label={PILOTS_AVERAGED_LABEL} type="number" min={PILOTS_AVERAGED_MIN} max={PILOTS_AVERAGED_MAX} step={1}
                 value={model.pilotsAveraged} onChange={take("pilotsAveraged", PILOTS_AVERAGED_MIN, PILOTS_AVERAGED_MAX)} />
        </label>
      </div>
    </>
  );
}

/** What the latest block's estimates and the phase model's channel say, read from the block. */
export function PhaseReadout({ last, link, narrow }: { last: BlockResult | null; link: RunLink; narrow: boolean }) {
  if (!last) return null;
  const comparison = phaseComparison(last, link);
  if (!comparison) return null;
  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  return (
    <div style={{ margin: "0 0 12px" }} data-phase-readout>
      <p data-phase-line style={{ fontSize: 12, lineHeight: 1.5, margin: "0 0 6px", color: colors.textSec }}>
        {comparison.sentence}
      </p>
      <ScrollRegion aria-label="The phase model's terms for the latest block">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? 420 : undefined }}>
          <tbody>
            {comparison.rows.map((r) => (
              <tr key={r.what}><th style={head}>{r.what}</th><td style={cell}>{r.value}</td></tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
    </div>
  );
}
