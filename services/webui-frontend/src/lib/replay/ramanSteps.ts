/**
 * /cv-qkd's replay: the classical channels' power raised step by step at one length, and
 * what the Raman noise they scatter does to the key (docs/keyrate.md section 10). Each
 * step is computed whole by `lib/sim/cvqkdWdm.ts` before the figure shows it, as every
 * replay is (`lib/replay/replay.ts`); nothing here is drawn from chance, so the figure and
 * its PNG are the same on every load.
 */
import type { ReplayStep } from "./replay";
import {
  REPLAY_POWERS_DBM, nullKeyExcessNoise, ramanTerms, rateAt, type CvParams,
} from "../sim/cvqkdWdm";

/** What the figure shows at one step: the Raman noise at the channel input and what is left of the key. */
export interface RamanState {
  /** The power of each classical channel (dBm); null before the first step, with no classical light. */
  powerDbm: number | null;
  forward: number;
  backward: number;
  xi0: number;
  total: number;
  /** The excess noise at which the key ends at this length; null where there is no key even in the dark. */
  nullKey: number | null;
  /** Bits per symbol, 0 for no key. */
  rate: number;
}

/** A number of shot-noise units, as the page writes it: three significant figures, or one in powers of ten below 1e-3. */
export function fmtNoise(x: number): string {
  if (!Number.isFinite(x)) return "too large to compute";
  if (x === 0) return "0";
  return Math.abs(x) < 1e-3 ? x.toExponential(1) : x.toPrecision(3);
}

/** A key rate, as the page writes it. */
export function fmtRate(r: number): string {
  if (!(r > 0) || !Number.isFinite(r)) return "no key";
  return `${r < 1e-3 ? r.toExponential(2) : r.toPrecision(3)} bits per symbol`;
}

export function fmtDbm(dbm: number): string {
  return `${dbm > 0 ? "+" : ""}${dbm} dBm`;
}

function stateAt(p: CvParams, lengthKm: number, powerDbm: number | null, nullKey: number | null): RamanState {
  const q = powerDbm === null ? { ...p, forwardChannels: 0, backwardChannels: 0 } : { ...p, powerDbm };
  const [forward, backward] = ramanTerms(q, lengthKm);
  return { powerDbm, forward, backward, xi0: p.xi0, total: p.xi0 + forward + backward, nullKey, rate: rateAt(q, lengthKm) };
}

/** The state before the first step, in the dark, and one state per power of REPLAY_POWERS_DBM. */
export function ramanStates(p: CvParams, lengthKm: number): { dark: RamanState; states: RamanState[] } {
  const nullKey = nullKeyExcessNoise(p, lengthKm);
  return {
    dark: stateAt(p, lengthKm, null, nullKey),
    states: REPLAY_POWERS_DBM.map((dbm) => stateAt(p, lengthKm, dbm, nullKey)),
  };
}

/** One step per state: a few words for the figure, and the sentence the replay's line reads out. */
export function ramanSteps(p: CvParams, states: readonly RamanState[]): ReplayStep[] {
  const channels = p.forwardChannels + p.backwardChannels;
  return states.map((s) => {
    const at = fmtDbm(s.powerDbm ?? 0);
    if (channels === 0) {
      return { label: at, lights: [],
        text: `${at}, but no classical channel is set above, so no Raman noise reaches the receiver: ${fmtRate(s.rate)}.` };
    }
    const raman = s.forward + s.backward;
    const parts = s.forward > 0 && s.backward > 0
      ? ` (${fmtNoise(s.forward)} from the channels running with the signal, ${fmtNoise(s.backward)} from those against it)`
      : "";
    const budget = s.nullKey === null
      ? "there is no key at this length even without them"
      : `${s.total <= s.nullKey ? "within" : "over"} the ${fmtNoise(s.nullKey)} at which the key ends`;
    return {
      label: at, lights: [],
      text: `${at} per classical channel: the Raman noise is ${fmtNoise(raman)} SNU at the channel input${parts}, `
        + `${fmtNoise(s.total)} with the system's own, ${budget}; ${fmtRate(s.rate)}.`,
    };
  });
}

/** How many of a figure's dots a noise lights: all of them once it alone would use up what the key can bear. */
export function litDots(noise: number, s: RamanState, dots: number): number {
  if (!(noise > 0)) return 0;
  const margin = s.nullKey === null ? 0 : s.nullKey - s.xi0;
  if (!(margin > 0)) return dots;
  return Math.min(dots, Math.round((dots * noise) / margin));
}

const GOLDEN_RATIO = 0.6180339887498949;

/**
 * Where a figure's dots sit along the fibre, as shares of its length from Alice's end:
 * spread evenly for the forward noise, whose every kilometre reaches the receiver equally
 * (P e^(-alpha z) scattered at z, e^(-alpha (L - z)) left to go), and gathered at Bob's
 * end for the backward noise, which from a distance y of Bob falls as e^(-2 alpha y).
 * A golden-ratio sequence, so the dots fill the fibre without a random draw.
 */
export function dotPositions(direction: "forward" | "backward", dots: number, lengthKm: number,
                             alphaDbPerKm: number): number[] {
  const alpha = (alphaDbPerKm * Math.log(10)) / 10;
  return Array.from({ length: dots }, (_, i) => {
    const u = ((i + 1) * GOLDEN_RATIO) % 1;
    if (direction === "forward" || !(lengthKm > 0) || !(alpha > 0)) return u;
    const fromBob = -Math.log(1 - u * -Math.expm1(-2 * alpha * lengthKm)) / (2 * alpha);
    return Math.min(1, Math.max(0, 1 - fromBob / lengthKm));
  });
}
