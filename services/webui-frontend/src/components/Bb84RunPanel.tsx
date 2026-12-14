import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import Bb84RunSvg, { STEPPED_ROUND_MS } from "./Bb84RunSvg";
import KPI from "./KPI";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { narrowColumns } from "../lib/layout";
import { KEY_POOL_CAPACITY, KEY_POOL_DRAIN_PER_ROUND, KEY_POOL_YIELD } from "../lib/sim/bb84Channel";
import type { Bb84RunState, EveSetting } from "../lib/sim/bb84Run";
import {
  figureLine, fmtCeiling, fmtCount, fmtPct, roundsLabel, runLine, seedLine, stageTexts, type Bb84Channel,
} from "../lib/sim/bb84RunView";

/** How often the engines run a round while the run is running (bb84Sim.ts and bb84.worker.ts: 250 ms). */
export const ROUND_PERIOD_MS = 250;
/** The least width the wide figure is drawn at: its smallest text is then 8.8 px, as /cv-qkd's. */
const FIGURE_MIN_PX = 704;

/**
 * /bb84's run, in the frame of /cv-qkd's (CvQkdRunPanel.tsx): its controls, the line that
 * says where it is, its figure and what the latest round gave. The run itself is the
 * page's, so that the page's exports carry it; everything drawn here is read from its
 * state. The page's own charts, its photon table and its engine's numbers stay on the
 * page, under this panel, as they were.
 */
export default function Bb84RunPanel({ channel, eve, run, running, seed, pinned, controls, settings, narrow, reducedMotion }: {
  /** The channel the engine is configured with. */
  channel: Bb84Channel;
  /** The Eve setting the controls hold, which the next round is run under. */
  eve: EveSetting;
  run: Bb84RunState;
  running: boolean;
  /** The run's seed, and whether the address pinned it (?seed=) or it was drawn for the visit. */
  seed: number;
  pinned: boolean;
  /** The page's Run, Pause, Step and Reset buttons: the page has them, as every page with a Run button does. */
  controls: ReactNode;
  /** The page's Eve controls, its engine badge and its record of the accelerators tried. */
  settings: ReactNode;
  narrow: boolean;
  reducedMotion: boolean;
}) {
  const last = run.last;
  const stages = stageTexts(channel, eve, run);
  const stopped = last !== null && last.outcome !== "kept";
  const note = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };

  return (
    <Panel title="The run: pulses to key, round by round (simulated)" style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        {controls}
      </div>
      {/* Read out when a round is stepped or the run stops, not four times a second while it runs. */}
      <p aria-live={running ? "off" : "polite"} data-run-line style={{ fontSize: 12, color: stopped ? colors.danger : colors.textSec,
                                                               margin: "0 0 8px", lineHeight: 1.5 }}>
        {runLine(run, running, channel.qberAbort)}
      </p>
      <p data-run-seed style={{ fontSize: 12, color: colors.textSec, margin: "0 0 8px", lineHeight: 1.5 }}>
        {seedLine(seed, pinned)}
      </p>

      {/* The wide figure is not drawn under FIGURE_MIN_PX, where its text would be too small to read: on a tablet
          it scrolls in its own box, as /cv-qkd's does. A phone gets the narrow figure, which fits. */}
      <ScrollRegion aria-label="The run's figure">
        <div style={{ minWidth: narrow ? undefined : FIGURE_MIN_PX }}>
          <Bb84RunSvg stages={stages} rounds={run.rounds} last={last ? { n: last.n, outcome: last.outcome } : null}
                      readout={figureLine(run, channel.qberAbort)} periodMs={running ? ROUND_PERIOD_MS : STEPPED_ROUND_MS}
                      reducedMotion={reducedMotion} narrow={narrow} />
        </div>
      </ScrollRegion>

      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(4, minmax(0, 1fr))"), gap: 12, margin: "12px 0" }}>
        <KPI value={fmtCount(run.rounds)} label={roundsLabel(run)} />
        <KPI value={last ? (last.qber === null ? "none" : fmtPct(last.qber)) : "no round yet"}
             label="QBER of the latest round, simulated" />
        <KPI value={fmtCount(run.aborted + run.empty)}
             label={`Rounds that added nothing: above ${fmtCeiling(channel.qberAbort)}, or nothing sifted`} />
        <KPI value={fmtCount(last ? last.pool : 0)}
             label={`Bits the key pool counts, of ${fmtCount(KEY_POOL_CAPACITY)} (a count: no key is held)`} />
      </div>

      {settings}

      <div style={{ ...note, marginTop: 12 }}>
        <div><b>What a round runs.</b> Its pulses, its clicks and its sifting, pulse by pulse, as the note above the
          run gives them, and the QBER: the share of the round&apos;s sifted bits on which Alice and Bob differ. Every
          sifted bit is compared, where a real exchange discloses a sample and keeps the rest. A round whose QBER is
          above the ceiling of {fmtCeiling(channel.qberAbort)} is aborted there.</div>
        <div><b>What is not run.</b> Error correction and privacy amplification: no syndrome is exchanged, and no bit
          is corrected or hashed. A round at or under the ceiling adds the whole part of sifted bits ×
          (1 − 2·QBER) × {KEY_POOL_YIELD} to the pool&apos;s count, an illustration and not a bound on any key; a
          round above it, or with nothing sifted, adds none. Each round {KEY_POOL_DRAIN_PER_ROUND} bits are drawn from
          the count, which holds {fmtCount(KEY_POOL_CAPACITY)} at most. No key is made, held or delivered: what a key
          manager and a tunnel do with keys is simulated on <Link to="/e2e">/e2e</Link>, and the decoy-state key rate
          of this channel is on <Link to="/physics">/physics</Link>.</div>
        <div><b>Run, Pause, Step and Reset.</b> Run asks the engine in use for round after round, about four a second;
          Pause stops asking and keeps the pool&apos;s count; Step asks for one round; Reset goes back to before the
          first round, the count at nothing. A change of Eve&apos;s setting takes effect from the next round and starts
          nothing over.</div>
        <div><b>The seed.</b> Every engine draws a round&apos;s pulses from the run&apos;s seed and the round&apos;s place
          in the run, and from nothing else, so Reset and the same seed give the same rounds again. The CPU worker and the
          WASM kernel run the same generator and give the same round for a seed; a GPU shader runs another, and gives
          another sample of the same channel from it. Which engine runs the rounds after Run is pressed is measured on
          your device.</div>
      </div>
    </Panel>
  );
}
