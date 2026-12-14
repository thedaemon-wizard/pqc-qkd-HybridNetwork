import { useMemo, type ChangeEvent } from "react";
import Button from "./Button";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { hidingOffset, type BlockResult, type RunLink, type RunSettings } from "../lib/sim/cvqkdRun";
import {
  ADDED_NOISE_MAX, ADDED_NOISE_MIN, CHECK_MARGIN, LINEAR_RANGE_MAX, LINEAR_RANGE_MIN, OFFSET_MAX, OFFSET_MIN,
  PAGE_DEFAULT_OFFSET, receiverOf, type ReceiverModel,
} from "../lib/sim/cvqkdReceiver";
import { checkText, receiverComparison } from "../lib/sim/cvqkdRunView";

export const RECEIVER_LABEL = "Drive Bob's simulated receiver outside its linear range (after Qin et al. 2018)";
export const RANGE_LABEL = "Bob's linear range, ±α (√SNU)";
export const OFFSET_LABEL = "Offset pushing his values toward +α (√SNU)";
export const ADDED_LABEL = "Excess noise added in the channel (SNU at its input)";
export const HIDE_LABEL = "Set the offset that hides the added noise at this link";
/** What the page calls the model wherever it shows it. */
export const MODEL_NOTE = "a model of the page's own simulated receiver, after Qin et al. (2018); not a test of any device";

const QIN_2018 = "https://arxiv.org/abs/1805.01620";
const QIN_2016 = "https://arxiv.org/abs/1511.01007";

/**
 * The receiver model's controls (cvqkdReceiver.ts): off by default, when the run is the one
 * it was. They change the run's settings, so a change starts the run over at block 1.
 */
export function ReceiverControls({ link, settings, onSettings }: {
  link: RunLink;
  settings: RunSettings;
  onSettings: (s: RunSettings) => void;
}) {
  const model = receiverOf(settings.receiver);
  const set = (m: Partial<ReceiverModel>) => onSettings({ ...settings, receiver: { ...model, ...m } });
  const take = (key: "linearRange" | "offset" | "addedNoise", min: number, max: number) => (e: ChangeEvent<HTMLInputElement>) => {
    const v = Number(e.target.value);
    if (e.target.value === "" || !Number.isFinite(v) || v < min || v > max) return;
    if (key === "linearRange" && !(v > CHECK_MARGIN)) return;
    set({ [key]: v });
  };
  // The offset that hides the added noise at this link and block, by bisection on the closed form: only with the model on.
  const hide = useMemo(() => (model.on ? hidingOffset(link, settings, model) : null),
    [model.on, link, settings]); // eslint-disable-line react-hooks/exhaustive-deps
  const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
  const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 };
  const note = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };
  return (
    <>
      <div style={{ ...note, marginBottom: 6 }} data-receiver-note>
        <b>Bob's receiver and its linear range</b> ({MODEL_NOTE}). A real receiver is linear only over a range of its
        output; <a href={QIN_2018} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Qin, Kumar, Makarov
        and Alléaume (2018)</a> show that values pushed against its limit make the excess noise look smaller than it
        is. With this option on, the channel carries the excess noise added below (2 SNU is what an intercept and resend
        adds at the least, their Sec. V B), Bob's values are offset and cut at ±α (their Eq. (9)), and Alice and Bob
        estimate from central moments (their Eqs. (1) to (4)). The page then runs the check of <a href={QIN_2016}
        target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Qin, Kumar and Alléaume (2016)</a>, Sec. VIII b:
        a block with any of Bob's values outside ±(α − {CHECK_MARGIN}) is discarded. The inputs take effect with the option
        on; the offset starts at {PAGE_DEFAULT_OFFSET}, the least at which this model's estimate hides the added noise at
        the page's defaults.
      </div>
      <div style={grid}>
        <label style={{ ...fieldStyle, flexDirection: "row", alignItems: "center", gap: 6 }}>
          <input type="checkbox" aria-label={RECEIVER_LABEL} checked={model.on} onChange={(e) => set({ on: e.target.checked })} />
          {RECEIVER_LABEL}
        </label>
        <label style={fieldStyle}>
          {RANGE_LABEL}
          <input aria-label={RANGE_LABEL} type="number" min={LINEAR_RANGE_MIN} max={LINEAR_RANGE_MAX} step={0.01}
                 value={model.linearRange} onChange={take("linearRange", LINEAR_RANGE_MIN, LINEAR_RANGE_MAX)} />
        </label>
        <label style={fieldStyle}>
          {OFFSET_LABEL}
          <input aria-label={OFFSET_LABEL} type="number" min={OFFSET_MIN} max={OFFSET_MAX} step={0.01}
                 value={model.offset} onChange={take("offset", OFFSET_MIN, OFFSET_MAX)} />
        </label>
        <label style={fieldStyle}>
          {ADDED_LABEL}
          <input aria-label={ADDED_LABEL} type="number" min={ADDED_NOISE_MIN} max={ADDED_NOISE_MAX} step={0.01}
                 value={model.addedNoise} onChange={take("addedNoise", ADDED_NOISE_MIN, ADDED_NOISE_MAX)} />
        </label>
        <div style={{ display: "flex", alignItems: "center", minWidth: 0 }}>
          <Button variant="ghost" size="sm" disabled={hide === null || hide === model.offset} onClick={() => hide !== null && set({ offset: hide })}
                  title={model.on ? (hide === null ? "No offset hides it at this link" : `Sets ${hide}`) : "With the option on"}>
            {HIDE_LABEL}
          </Button>
        </div>
      </div>
    </>
  );
}

/**
 * What the latest block's check found and, with the model on, its estimates beside the
 * channel as simulated: a table and a sentence, read from the block (cvqkdRunView.ts).
 */
export function ReceiverReadout({ last, link, narrow }: { last: BlockResult | null; link: RunLink; narrow: boolean }) {
  if (!last) return null;
  const comparison = receiverComparison(last, link);
  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const flagged = last.check.flagged;
  return (
    <div style={{ margin: "0 0 12px" }} data-receiver-readout data-check-flagged={flagged ? "true" : "false"}>
      <p data-check-line style={{ fontSize: 12, lineHeight: 1.5, margin: "0 0 6px",
                                  color: flagged ? colors.warn : colors.textSec }}>
        {flagged && <b>Discarded by the check. </b>}{checkText(last)}
      </p>
      {comparison && (
        <>
          <div style={{ fontSize: 12, color: colors.textPri, margin: "0 0 4px" }}>
            <b>Block {last.index + 1}: what Alice and Bob estimate, and what the simulated channel is</b> ({MODEL_NOTE})
          </div>
          <ScrollRegion aria-label="The latest block, estimated and as simulated">
            <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                            minWidth: narrow ? 520 : undefined }}>
              <thead>
                <tr>{["", "Alice and Bob estimate", "The simulated channel"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
              </thead>
              <tbody>
                {comparison.rows.map((r) => (
                  <tr key={r.what}>
                    <td style={{ ...cell, color: colors.textPri }}>{r.what}</td>
                    <td style={cell}>{r.estimate}</td>
                    <td style={cell}>{r.simulated}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          <p data-receiver-sentence style={{ fontSize: 12, lineHeight: 1.5, margin: "6px 0 0", color: colors.textSec }}>
            {comparison.sentence}
            {flagged ? " The check discards the block, so none of those bits is counted." : ""}
          </p>
        </>
      )}
    </div>
  );
}
