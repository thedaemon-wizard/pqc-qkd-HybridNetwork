/**
 * The finite-key rate of BB84 with one decoy intensity: Rusca, Boaron, Grünenfelder, Martin, Zbinden, "Finite-key analysis for
 * the 1-decoy state QKD protocol", Appl. Phys. Lett. 112, 171104 (2018), arXiv:1801.03443. Equation numbers are the preprint's.
 *
 * Z is the basis the key comes from and X the one that bounds the phase error, as there. The three-state protocol sends one
 * state in X; the paper that uses this rate for it (arXiv:2609.24561v1) takes the same formulas.
 */
import { H2 as binaryEntropy } from "./keyrate";

export interface OneDecoySystem {
  pulseHz: number;
  /** Receiver efficiency, detectors included. The channel's loss comes on top of it. */
  etaReceiver: number;
  darkPerPulse: number;
  deadTimeS: number;
  /** Probability of an error in a detected pulse, without dark counts. */
  misalignment: number;
  ecEfficiency: number;
  epsSec: number;
  epsCor: number;
  /** Detections in Z that make one block, n_Z. */
  blockDetections: number;
  /** What a supplier takes off the calculated rate for processing and other overheads; 1 for nothing. */
  implementation?: number;
  /** Bound on the correlation of successive phases: the key is shortened by this fraction. */
  phaseCorrelation?: number;
}
/** What a sender may choose. `pZ` is each side's probability of the Z basis, `p1` that of the stronger intensity. */
export interface OneDecoySettings { mu1: number; mu2: number; p1: number; pZ: number }

const NO_KEY = { bps: 0, qber: 0 };

export function oneDecoyRate(s: OneDecoySystem, lossDb: number, { mu1, mu2, p1, pZ }: OneDecoySettings): { bps: number; qber: number } {
  if (!(0 < mu2 && mu2 < mu1 && 0 < p1 && p1 < 1 && 0 < pZ && pZ < 1)) return NO_KEY;
  const eta = s.etaReceiver * 10 ** (-lossDb / 10);
  const mu = [mu1, mu2], p = [p1, 1 - p1];
  // Eqs. (B2) and (B4) without the basis and the dead time, which are the same for every intensity.
  const det = mu.map((m, i) => p[i] * (-Math.expm1(-m * eta) + s.darkPerPulse));
  const err = mu.map((m, i) => p[i] * (-Math.expm1(-m * eta) * s.misalignment + s.darkPerPulse / 2));
  const D = det[0] + det[1], E = err[0] + err[1];
  const both = { z: pZ ** 2, x: (1 - pZ) ** 2 };
  const live = (basis: number) => 1 / (1 + s.pulseHz * basis * D * s.deadTimeS); // (B3)
  const nZ = s.blockDetections, pulses = nZ / (live(both.z) * both.z * D); // (B7)
  const nX = pulses * live(both.x) * both.x * D;

  const logEps = Math.log(19 / s.epsSec); // epsilon_1 = epsilon_2 = epsilon_sec / 19
  const delta = (n: number) => Math.sqrt((n * logEps) / 2);
  const tau = [0, 1].map((n) => p.reduce((t, pk, i) => t + pk * Math.exp(-mu[i]) * mu[i] ** n, 0));
  const weight = mu.map((m, i) => Math.exp(m) / p[i]);
  /** The single photons and, from below, the vacuum events among n detections: (A17), (A19), (A16). */
  const bounds = (n: number) => {
    const m = (n * E) / D;
    const plus1 = weight[0] * ((n * det[0]) / D + delta(n)), minus2 = weight[1] * ((n * det[1]) / D - delta(n));
    const vacuum = Math.max(0, (tau[0] / (mu1 - mu2)) * (mu1 * minus2 - mu2 * plus1));
    const vacuumMost = Math.min(...mu.map((_, i) => 2 * (tau[0] * weight[i] * ((n * err[i]) / D + delta(m)) + delta(n))));
    const single = ((tau[1] * mu1) / (mu2 * (mu1 - mu2)))
      * (minus2 - (mu2 ** 2 / mu1 ** 2) * plus1 - ((mu1 ** 2 - mu2 ** 2) / mu1 ** 2) * (vacuumMost / tau[0]));
    return { vacuum, single, errors: m };
  };
  const z = bounds(nZ), x = bounds(nX), qber = E / D;
  if (z.single <= 0 || x.single <= 0) return { bps: 0, qber };
  const wrong = (tau[1] / (mu1 - mu2)) // (A22)
    * (weight[0] * ((nX * err[0]) / D + delta(x.errors)) - weight[1] * ((nX * err[1]) / D - delta(x.errors)));
  const b = wrong / x.single, a = z.single, c = x.single;
  if (!(b > 0 && b < 0.5)) return { bps: 0, qber };
  const gamma = Math.sqrt((((a + c) * (1 - b) * b) / (a * c * Math.LN2)) // (A21)
    * Math.log2(((a + c) / (a * c * (1 - b) * b)) * (21 / s.epsSec) ** 2));
  const phase = b + gamma;
  if (phase >= 0.5) return { bps: 0, qber };
  const bits = z.vacuum + a * (1 - binaryEntropy(phase)) - nZ * s.ecEfficiency * binaryEntropy(qber) // (A25)
    - 6 * Math.log2(19 / s.epsSec) - Math.log2(2 / s.epsCor);
  return { bps: Math.max(0, ((s.implementation ?? 1) * (1 - (s.phaseCorrelation ?? 0)) * bits * s.pulseHz) / pulses), qber };
}

/** The settings that give the most key, by steps in one variable at a time. `vary` lists what may change. */
export function bestOneDecoy(s: OneDecoySystem, lossDb: number, start: OneDecoySettings, vary: readonly (keyof OneDecoySettings)[],
                             tie: (v: OneDecoySettings) => OneDecoySettings = (v) => v): { settings: OneDecoySettings; bps: number; qber: number } {
  let at = tie(start), best = oneDecoyRate(s, lossDb, at);
  for (let step = 0.1; step > 1e-4; step /= 2) {
    for (let moved = true; moved;) {
      moved = false;
      for (const k of vary) for (const d of [step, -step]) {
        const next = tie({ ...at, [k]: at[k] + d }), r = oneDecoyRate(s, lossDb, next);
        if (r.bps > best.bps) { at = next; best = r; moved = true; }
      }
    }
  }
  return { settings: at, ...best };
}
