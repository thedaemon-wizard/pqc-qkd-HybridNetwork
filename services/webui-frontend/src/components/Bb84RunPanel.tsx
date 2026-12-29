import type { ReactNode } from "react";
import { Link } from "react-router";
import Bb84BlockTable from "./Bb84BlockTable";
import Bb84FlowPanel from "./Bb84FlowPanel";
import Bb84RunSvg, { STEPPED_ROUND_MS } from "./Bb84RunSvg";
import KPI from "./KPI";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { narrowColumns, FIGURE_MIN_PX } from "../lib/layout";
import { KEY_POOL_CAPACITY, KEY_POOL_DRAIN_PER_ROUND, KEY_POOL_YIELD } from "../lib/sim/bb84Channel";
import { BLOCK_BITS, CASCADE_PASSES, TAG_KEY_BITS } from "../lib/sim/bb84Distil";
import type { BlockReply } from "../lib/sim/bb84Distil.worker";
import type { Bb84RunState, EveSetting } from "../lib/sim/bb84Run";
import {
  blockLine, figureLine, fmtCeiling, fmtCount, fmtPct, roundsLabel, runLine, seedLine, stageTexts, type Bb84Channel,
} from "../lib/sim/bb84RunView";
import { BUNDLED_PARAMS } from "../lib/sim/keyrate";

/** How often the engines run a round while the run is running (bb84Sim.ts and bb84.worker.ts: 250 ms). */
export const ROUND_PERIOD_MS = 250;
/** The least width the wide figure is drawn at: its smallest text is then 8.8 px, as /cv-qkd's. */

/**
 * /bb84's run, in the frame of /cv-qkd's (CvQkdRunPanel.tsx): its controls, the line that
 * says where it is, its figure and what the latest round gave. The run itself is the
 * page's, so that the page's exports carry it; everything drawn here is read from its
 * state. The page's own charts, its photon table and its engine's numbers stay on the
 * page, under this panel, as they were.
 */
export default function Bb84RunPanel({ channel, eve, run, block, running, seed, pinned, controls, settings, narrow, reducedMotion }: {
  /** The channel the engine is configured with. */
  channel: Bb84Channel;
  /** The Eve setting the controls hold, which the next round is run under. */
  eve: EveSetting;
  run: Bb84RunState;
  /** The block distilled for the latest round (useBb84Block.ts), or why it could not be; null while there is none. */
  block: BlockReply | null;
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
  const stages = stageTexts(channel, eve, run, block);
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

      <Bb84BlockTable block={block?.ok ? block.block : null} line={blockLine(run, block, channel.qberAbort)} />

      <Bb84FlowPanel last={last} reply={block} channel={channel} running={running} />

      <div style={{ ...note, marginTop: 12 }}>
        <div><b>What a round runs.</b> Its pulses, its clicks and its sifting, pulse by pulse, as the note above the
          run gives them, and the QBER: the share of the round&apos;s sifted bits on which Alice and Bob differ. Every
          sifted bit is compared, where a real exchange discloses a sample and keeps the rest. A round whose QBER is
          above the ceiling of {fmtCeiling(channel.qberAbort)} is aborted there.</div>
        <div><b>What is distilled.</b> One block of {fmtCount(BLOCK_BITS)} bits for each round at or under the ceiling. It
          is made for this: random bits, and a copy for Bob with each bit wrong with probability equal to the round&apos;s
          QBER. The round&apos;s own bits are not used: an engine reports how many bits it sifted and how many were
          wrong, not the bits, and a round on a long link sifts too few to fill a block, about 4,900 at 50 km. Cascade
          corrects Bob&apos;s copy in{" "}
          {CASCADE_PASSES} passes, by version (8) of{" "}
          <a href="https://arxiv.org/abs/1407.3257" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:1407.3257</a>.
          Its f_EC is 1 at Shannon&apos;s limit, and the paper&apos;s mean is 1.04 to 1.06 at error rates of 1 to 10 %.
          One block&apos;s depends on how many errors it drew: at an error rate of 1.5 % its standard deviation is about
          0.05, so it can be under 1. A round above the ceiling, or with nothing sifted, has no block.</div>
        <div><b>How many bits are kept.</b> n·[1 − h(Q)] − parities − 6·log₂(21/ε_sec) − log₂(2/ε_cor), rounded down and never
          below 0, with ε_sec = {BUNDLED_PARAMS.securityEpsilon} and ε_cor = {BUNDLED_PARAMS.correctnessEpsilon}: Eq. (1)
          of Lim et al. (<a href="https://arxiv.org/abs/1311.7129" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:1311.7129</a>),
          as docs/keyrate.md gives it. It assumes what a real exchange must bound: that every bit came from a single photon,
          and that the phase error rate is the QBER. This run sends no decoys and sets no sample aside, so it bounds neither,
          and the length illustrates the bookkeeping: it is not a secure length.</div>
        <div><b>What the tags cost.</b> The messages must be authenticated, or Eve can answer in Bob&apos;s place. Here each
          side&apos;s messages about the block get one Poly1305 tag (RFC 8439) under a key used once, {TAG_KEY_BITS} bits
          that the two must already share. The messages of sifting are not among them.</div>
        <div><b>What is only counted.</b> The key pool, which does not use the block&apos;s length. A round at or under the
          ceiling adds the whole part of sifted bits × (1 − 2·QBER) × {KEY_POOL_YIELD} to its count, an illustration and
          not a bound on any key; a round above it, or with nothing sifted, adds none. Each round{" "}
          {KEY_POOL_DRAIN_PER_ROUND} bits are drawn from the count, which holds {fmtCount(KEY_POOL_CAPACITY)} at most. No
          key is held or delivered, and the block&apos;s bits are dropped once they are compared: what a key manager and a
          tunnel do with keys is simulated on <Link to="/e2e">/e2e</Link>, and the decoy-state key rate of this channel is
          on <Link to="/physics">/physics</Link>.</div>
        <div><b>Run, Pause, Step and Reset.</b> Run asks the engine in use for round after round, about four a second;
          Pause stops asking and keeps the pool&apos;s count; Step asks for one round; Reset goes back to before the
          first round, the count at nothing. A change of Eve&apos;s setting takes effect from the next round and starts
          nothing over.</div>
        <div><b>The seed.</b> Every engine draws a round&apos;s pulses from the run&apos;s seed and the round&apos;s place
          in the run, and from nothing else, so Reset and the same seed give the same rounds again, and each round&apos;s block is
          made from the round&apos;s seed and its QBER. The CPU worker and the
          WASM kernel run the same generator and give the same round for a seed; a GPU shader runs another, and gives
          another sample of the same channel from it. Which engine runs the rounds after Run is pressed is measured on
          your device.</div>
      </div>
    </Panel>
  );
}
