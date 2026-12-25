/**
 * What /bb84's run says of itself: the eight stages of its figure with their lines, how
 * far a round got, the run's one-line readout and the words on its cards. Text only,
 * computed from the run's state (bb84Run.ts), so the figure and the page say the same
 * thing and the tests can read it without a browser.
 *
 * The counterpart of cvqkdRunView.ts for the discrete-variable page. Error correction and
 * privacy amplification are run on one block made at the round's QBER (bb84Distil.ts), and
 * their stages name that block and its round; the pool is still filled by the engines' fixed
 * factor, which the amplification stage gives as an illustration, and the key store says it
 * is a count. Every number a stage gives of a round is one the engine reported for it; the
 * channel's numbers are the ones the engines are configured with, through the same
 * functions (clickThresholds, channelFromParams).
 */
import { clickThresholds, KEY_POOL_CAPACITY, KEY_POOL_DRAIN_PER_ROUND, KEY_POOL_YIELD, PULSES_PER_ROUND } from "./bb84Channel";
import { BLOCK_BITS } from "./bb84Distil";
import type { BlockReply } from "./bb84Distil.worker";
import { framesKept, framesShown, pulsesInRound, type Bb84RunState, type EveSetting, type RoundRecord } from "./bb84Run";
import { channelFromParams, transmittanceFromLossDb } from "./keyrate";

export type StageId = "source" | "fibre" | "detectors" | "sifting" | "estimation" | "correction" | "amplification" | "store";

/** The stages in the order a round passes them. */
export const STAGES: readonly StageId[] = ["source", "fibre", "detectors", "sifting", "estimation", "correction",
                                           "amplification", "store"];
/** A round that sifted nothing stops at sifting, the fourth; one above the abort ceiling at parameter estimation, the fifth. */
export const STAGES_WHEN_NOTHING_SIFTED = 4;
export const STAGES_WHEN_ABORTED = 5;

/**
 * How many stages the latest round computed: none before a round, the four up to sifting
 * for a round that sifted nothing, the five up to parameter estimation for a round whose
 * QBER is above the abort ceiling, and all eight for a round under it. The figure lights
 * these and no others.
 */
export function stagesReached(last: Pick<RoundRecord, "outcome"> | null): number {
  if (!last) return 0;
  return last.outcome === "kept" ? STAGES.length : last.outcome === "aborted" ? STAGES_WHEN_ABORTED : STAGES_WHEN_NOTHING_SIFTED;
}

/** The channel a round is drawn through, as the page configures its engine. */
export interface Bb84Channel {
  linkLengthKm: number;
  fiberAttenuationDbPerKm: number;
  detectorEfficiency: number;
  /** Detector efficiency times the fibre's transmittance. */
  etaTotal: number;
  /** Background yield per pulse. */
  Y0: number;
  /** Mean photon number of a pulse. */
  mu: number;
  /** Misalignment error probability. */
  eD: number;
  /** protocol.qber_threshold_abort: a round above it is aborted. */
  qberAbort: number;
}

/** The channel from the page's parameters, by the function the page configures its engine with. */
export function channelOf(p: {
  detectorEfficiency: number; fiberAttenuationDbPerKm: number; linkLengthKm: number; darkCountRateHz: number;
  pulseRateHz: number; intensitySignalMu: number; misalignmentErrorEd: number; qberThresholdAbort: number;
}): Bb84Channel {
  const { etaTotal, Y0 } = channelFromParams(p);
  return {
    linkLengthKm: p.linkLengthKm, fiberAttenuationDbPerKm: p.fiberAttenuationDbPerKm, detectorEfficiency: p.detectorEfficiency,
    etaTotal, Y0, mu: p.intensitySignalMu, eD: p.misalignmentErrorEd, qberAbort: p.qberThresholdAbort,
  };
}

/** A count in full, with separators. */
export const fmtCount = (n: number): string => Math.round(n).toLocaleString("en-US");

/** A probability or an error rate as a percentage with two decimals. */
export const fmtPct = (x: number): string => `${(x * 100).toFixed(2)} %`;

/** The abort ceiling as the page's chart writes it: one decimal. */
export const fmtCeiling = (x: number): string => `${(x * 100).toFixed(1)} %`;

/** A number of the channel: up to four significant figures, powers of ten below a thousandth. */
export function fmtNum(x: number): string {
  if (x === 0) return "0";
  if (Math.abs(x) < 1e-3) return x.toExponential(2).replace(/\.?0+e/, "e");
  return String(Number(x.toPrecision(4)));
}

const eveLine = (eve: EveSetting): string => (eve.on ? `Eve on ${eve.prob.toFixed(2)} of signal clicks` : "no eavesdropper");

export interface StageText {
  id: StageId;
  title: string;
  /** Up to three lines under the title. */
  lines: string[];
}

/**
 * The figure's eight boxes. Before any round each says what it will do, with the Eve
 * setting the controls hold; after one, the round's own numbers and the Eve setting it
 * was run under. A stage the round did not reach says so. `reply` is the distilled block,
 * null until the first one is back; it names the round it was made for, which while the run
 * runs can be the one before the latest.
 */
export function stageTexts(channel: Bb84Channel, eve: EveSetting, state: Bb84RunState, reply: BlockReply | null): StageText[] {
  const last = state.last;
  const reached = stagesReached(last);
  const notReached = "not reached in this round";
  const { click } = clickThresholds(channel);
  // The clicks the page's table lists of the round, so the figure and the table under it count the same rows. "of 14",
  // not "of the 14": with ten or more of them kept, which about one round in eleven has, that line was 30 characters,
  // one more than a box holds.
  const shown = last ? framesShown(last.frames) : [];
  const sifting = !last ? ["bases compared: matches kept", "about half the clicks match"]
    : last.outcome === "empty" ? ["bases compared: matches kept", "nothing kept in this round"]
      : ["bases compared: matches kept", `kept ${framesKept(shown)} of ${shown.length} clicks shown`];
  const estimation = !last ? ["QBER of every sifted bit", `aborts above ${fmtCeiling(channel.qberAbort)}`]
    : last.qber === null ? [notReached, "no sifted bit, so no QBER"]
      : [`QBER ${fmtPct(last.qber)}, all sifted bits`,
         last.outcome === "aborted" ? `above ${fmtCeiling(channel.qberAbort)}: round aborted` : `ceiling ${fmtCeiling(channel.qberAbort)}: under it`];
  const block = reply?.ok ? reply.block : null;
  const correction = !last ? ["Cascade, on one made block", `of ${fmtCount(BLOCK_BITS)} bits`]
    : reached < 6 ? ["no block is distilled", notReached]
      : !block ? [`a block of ${fmtCount(BLOCK_BITS)} bits`, reply ? "could not be computed" : "being corrected"]
        : [`block at round ${fmtCount(reply!.round)}'s QBER`,
           `${fmtCount(block.parities)} parities${block.fEC === null ? "" : `, f_EC ${block.fEC.toFixed(3)}`}`,
           `hashes ${block.verified ? "agree" : "differ"}, ${block.errorsLeft} errors left`];
  const amplification = !last ? ["a Toeplitz hash of the block", "the pool counts by a factor,", "an illustration, not a bound"]
    : reached < 7 || last.qber === null ? ["no block is distilled", notReached]
      : [block ? `block: ${fmtCount(BLOCK_BITS)} to ${fmtCount(block.finalBits)} bits` : "waits for the block",
         `the pool's factor: ${fmtNum(KEY_POOL_YIELD * (1 - 2 * last.qber))}`, "an illustration, not a bound"];
  return [
    { id: "source", title: "Source", lines: [
      `coherent pulses, μ = ${fmtNum(channel.mu)}`,
      "no decoy pulses are sent",
      last ? `${fmtCount(pulsesInRound(last.engine))} pulses this round` : `rounds of about ${fmtCount(PULSES_PER_ROUND)}`,
    ] },
    { id: "fibre", title: `Fibre, ${fmtNum(channel.linkLengthKm)} km`, lines: [
      `transmittance ${fmtNum(transmittanceFromLossDb(channel.fiberAttenuationDbPerKm * channel.linkLengthKm))}`,
      eveLine(last ? last.eve : eve),
    ] },
    { id: "detectors", title: "Detectors", lines: [
      `efficiency ${fmtNum(channel.detectorEfficiency)}, η = ${fmtNum(channel.etaTotal)}`,
      `Q = ${fmtNum(click)} clicks per pulse`,
      `Y0 = ${fmtNum(channel.Y0)}, e_d = ${fmtNum(channel.eD)}`,
    ] },
    { id: "sifting", title: "Sifting", lines: sifting },
    { id: "estimation", title: "Parameter estimation", lines: estimation },
    { id: "correction", title: "Error correction", lines: correction },
    { id: "amplification", title: "Privacy amplification", lines: amplification },
    { id: "store", title: "Key store", lines: [
      "a count: no key is held",
      `${fmtCount(last ? last.pool : 0)} of ${fmtCount(KEY_POOL_CAPACITY)} bits`,
      `${KEY_POOL_DRAIN_PER_ROUND} bits drawn each round`,
    ] },
  ];
}

/** What the block's table says of itself: which block it is, or why there is none. */
export function blockLine(state: Bb84RunState, reply: BlockReply | null, qberAbort: number): string {
  const last = state.last;
  if (!last) return "no block yet: press Run or Step";
  if (last.outcome === "empty") return `no block: round ${fmtCount(last.n)} sifted nothing`;
  if (last.outcome === "aborted") return `no block: round ${fmtCount(last.n)}'s QBER is above the ceiling of ${fmtCeiling(qberAbort)}`;
  if (!reply) return `round ${fmtCount(last.n)}'s is being computed`;
  return reply.ok ? `at round ${fmtCount(reply.round)}'s QBER, ${fmtPct(reply.block.qber)}` : `it could not be computed: ${reply.error}`;
}

const poolText = (pool: number): string => `${fmtCount(pool)} bits of ${fmtCount(KEY_POOL_CAPACITY)}`;

/** The run in one line: what the latest round gave, or what to press. */
export function runLine(state: Bb84RunState, running: boolean, qberAbort: number): string {
  const r = state.last;
  if (!r) return running ? "The run is on its opening round." : "No round yet: press Run or Step.";
  if (r.qber === null) {
    return `Round ${fmtCount(r.n)}: nothing sifted, so no QBER was measured. No key from this round: it stops at sifting, `
      + `and the pool counts ${poolText(r.pool)}.`;
  }
  if (r.outcome === "aborted") {
    return `Round ${fmtCount(r.n)}: QBER ${fmtPct(r.qber)} over its sifted bits, above the ceiling of ${fmtCeiling(qberAbort)}. `
      + "No key from this round: it is aborted at parameter estimation, before error correction, and adds nothing to the "
      + `pool, which counts ${poolText(r.pool)}.`;
  }
  return `Round ${fmtCount(r.n)}: QBER ${fmtPct(r.qber)} over its sifted bits, under the ceiling of ${fmtCeiling(qberAbort)}; `
    + `the pool counts ${poolText(r.pool)} (a count: no key is held).`;
}

/** The same in the few words the figure has room for. */
export function figureLine(state: Bb84RunState, qberAbort: number): string {
  const r = state.last;
  if (!r) return "No round yet: press Run or Step.";
  if (r.qber === null) return `Round ${fmtCount(r.n)}: no key. Nothing was sifted, so no QBER was measured.`;
  if (r.outcome === "aborted") {
    return `Round ${fmtCount(r.n)}: no key. QBER ${fmtPct(r.qber)} is above the ceiling of ${fmtCeiling(qberAbort)}, so the round is aborted.`;
  }
  return `Round ${fmtCount(r.n)}: QBER ${fmtPct(r.qber)}, under the ceiling of ${fmtCeiling(qberAbort)}; the pool counts ${poolText(r.pool)}.`;
}

/**
 * What the page says of the run's seed. Every engine draws round i of the run from
 * `roundSeed(seed, i)` and from nothing else (bb84Sim.ts), so the seed and the engine
 * that ran a round give that round again: pinned by the address, on every visit; drawn
 * for the visit, by pinning it.
 */
export function seedLine(seed: number, pinned: boolean): string {
  return pinned
    ? `Seed ${seed}, pinned by ?seed= in the address: the same rounds on every visit, from the same engine.`
    : `Seed ${seed}, drawn for this visit: add ?seed=${seed} to the address to run the same rounds again.`;
}

/** What the run's first card says under its count of rounds. */
export function roundsLabel(state: Bb84RunState): string {
  return `Rounds run, ${fmtCount(state.kept)} of them under the abort ceiling`;
}
