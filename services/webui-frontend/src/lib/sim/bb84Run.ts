/**
 * The memory of /bb84's run: what the page keeps of the rounds its engine reports, for
 * the run's figure, its line and its cards.
 *
 * The clock is the engine's (bb84Sim.ts: Run, Pause, Step and Reset over whichever tier
 * is in use), and the numbers are the engine's: nothing here computes a QBER or a pool.
 * A round is read as the engine reports it, a QBER over the round's sifted bits (or none),
 * the pool's count after it and the round's leading detected pulses, and sorted by the
 * rule the engines' own pool update applies (advanceKeyPool in bb84Channel.ts): a round
 * that sifted nothing, a round above the abort ceiling, or a round under it.
 *
 * No React here and no DOM, so the tests read it without a browser.
 */
import { PULSES_PER_ROUND } from "./bb84Channel";
import type { BlockRequest } from "./bb84Distil.worker";
import { BB84_GPU_THREADS } from "./bb84Gpu";
import type { Bb84Frame, Bb84Update } from "./bb84Sim";

/** What a round came to: under the abort ceiling, above it, or with nothing sifted. */
export type RoundOutcome = "kept" | "aborted" | "empty";

/**
 * The outcome of a round with this QBER, by the gate of advanceKeyPool: no QBER (nothing
 * sifted) and a QBER above the ceiling both distil nothing; a QBER at or under it does.
 */
export function roundOutcome(qber: number | null, qberAbort: number): RoundOutcome {
  if (qber === null) return "empty";
  return qber > qberAbort ? "aborted" : "kept";
}

/** The Eve setting a round was run under, as the page held it when the round arrived. */
export interface EveSetting {
  on: boolean;
  /** The intercept-resend probability; it acts only while Eve is on. */
  prob: number;
}

/** The latest round, as the engine reported it. */
export interface RoundRecord {
  /** The round's number in the run, from 1. */
  n: number;
  /** Over the round's sifted bits; null when it sifted none. */
  qber: number | null;
  outcome: RoundOutcome;
  /** The pool's count after the round, and before it. */
  pool: number;
  poolBefore: number;
  /** The round's leading detected pulses, at most 16. */
  frames: Bb84Frame[];
  engine: string;
  pulsesPerSec: number;
  eve: EveSetting;
}

export interface Bb84RunState {
  /** Rounds since the page was opened or Reset was pressed. */
  rounds: number;
  /** Of them: under the ceiling, above it, and with nothing sifted. */
  kept: number;
  aborted: number;
  empty: number;
  /** Of them: run with Eve on. Her setting is not in the address, so a pinned seed alone does not give such a run again. */
  withEve: number;
  last: RoundRecord | null;
}

export const EMPTY_BB84_RUN: Bb84RunState = Object.freeze({ rounds: 0, kept: 0, aborted: 0, empty: 0, withEve: 0, last: null });

/** The probability a round was run with: 0 with Eve off, whatever the slider said. */
export const eveOfRound = (eve: EveSetting): number => (eve.on ? eve.prob : 0);

/** The rounds the page keeps, oldest first, as its CSV has them: `total` is the number of the last one. */
export function bb84CsvRows(h: { qber: (number | null)[]; pool: number[]; seeds: number[]; eve: number[] }, total: number): Record<string, unknown>[] {
  return h.qber.map((q, i) => ({
    round: total - h.qber.length + i + 1, qber: q, pool_size: h.pool[i] ?? null, round_seed: h.seeds[i] ?? null,
    eve_intercept_probability: h.eve[i] ?? null,
  }));
}

/** The run after one more round: `update` is the engine's, unchanged. */
export function takeRound(state: Bb84RunState, update: Pick<Bb84Update, "qber" | "pool_size" | "frames" | "engine" | "pulsesPerSec">,
                          qberAbort: number, eve: EveSetting): Bb84RunState {
  const outcome = roundOutcome(update.qber, qberAbort);
  return {
    rounds: state.rounds + 1,
    kept: state.kept + (outcome === "kept" ? 1 : 0),
    aborted: state.aborted + (outcome === "aborted" ? 1 : 0),
    empty: state.empty + (outcome === "empty" ? 1 : 0),
    withEve: state.withEve + (eveOfRound(eve) > 0 ? 1 : 0),
    last: {
      n: state.rounds + 1, qber: update.qber, outcome, pool: update.pool_size, poolBefore: state.last ? state.last.pool : 0,
      frames: update.frames, engine: update.engine, pulsesPerSec: update.pulsesPerSec, eve: { ...eve },
    },
  };
}

/**
 * The block to distil for a round: at its QBER, from the seed the round was drawn from. None
 * for a round above the abort ceiling or with nothing sifted: distillation stops there.
 */
export function blockRequest(last: RoundRecord | null, seed: number | undefined): BlockRequest | null {
  return last?.outcome === "kept" && last.qber !== null && seed !== undefined ? { round: last.n, qber: last.qber, seed } : null;
}

/** Rows of the page's photon table: the leading ones of the frames a round returns. */
export const FRAMES_SHOWN = 14;

/** The frames the page's table lists of a round: the leading FRAMES_SHOWN of those the engine returned. */
export function framesShown<F>(frames: readonly F[]): F[] {
  return frames.slice(0, FRAMES_SHOWN);
}

/** How many of these frames had matching bases: the ones sifting keeps. */
export function framesKept(frames: readonly Pick<Bb84Frame, "basis_match">[]): number {
  return frames.filter((f) => f.basis_match).length;
}

/**
 * Pulses in one round of the engine named, as that engine counts them: the worker, the
 * WASM kernel and the WebGL2 draw run PULSES_PER_ROUND, and a WebGPU dispatch runs the
 * whole number of pulses per invocation that fits, times its BB84_GPU_THREADS
 * invocations (bb84Gpu.ts, runRound).
 */
export function pulsesInRound(engine: string): number {
  return engine.startsWith("WebGPU") ? Math.max(1, Math.floor(PULSES_PER_ROUND / BB84_GPU_THREADS)) * BB84_GPU_THREADS
    : PULSES_PER_ROUND;
}
