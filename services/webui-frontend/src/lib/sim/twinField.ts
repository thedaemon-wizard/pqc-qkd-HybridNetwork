/**
 * Twin-field QKD: Alice and Bob each send a weak pulse to a station between them, and one photon there, from either of the two, is
 * enough. The protocol and its asymptotic rate are Curty, Azuma and Lo's (npj Quantum Information 5, 64, 2019; arXiv:1807.07667v3,
 * Protocol 3 and the appendix's channel model); the experiment is Zhong et al.'s (arXiv:1902.10209v1). docs/keyrate.md section 9.10.
 */
import { H2 } from "./keyrate";
import { plobBound } from "./protocolRates";

export interface TwinSystem { /** Dark counts of a detector, per pulse. */ dark: number; /** Share of the light that comes back in the wrong polarization, on each side. */ misalignment: number; ecEfficiency: number }

const factorial = (n: number): number => (n < 2 ? 1 : n * factorial(n - 1));
const choose = (n: number, k: number): number => factorial(n) / (factorial(k) * factorial(n - k));

/** The probability that one given detector clicks, and it alone, when Alice's pulse has n photons and Bob's m; `t` is what gets through on one side. */
export function yieldOf(n: number, m: number, t: number, { dark, misalignment }: TwinSystem): number {
  const a = -Math.asin(Math.sqrt(misalignment)), b = -a, lost = 1 - t;
  let q = 0;
  for (let k = 0; k <= n; k++) for (let l = 0; l <= m; l++) {
    let s = 0;
    for (let i = 0; i <= k; i++) for (let p = 0; p <= l; p++) for (let r = Math.max(0, i + p - l); r <= Math.min(k, i + p); r++) {
      s += choose(k, i) * choose(l, p) * choose(k, r) * choose(l, i + p - r) * factorial(i + p) * factorial(k + l - i - p)
        * Math.cos(a) ** (i + r) * Math.cos(b) ** (i + 2 * p - r) * Math.sin(a) ** (2 * k - i - r) * Math.sin(b) ** (2 * l - i - 2 * p + r);
    }
    q += (choose(n, k) * choose(m, l) * t ** (k + l) * lost ** (n + m - k - l) * s) / (2 ** (k + l) * factorial(k) * factorial(l));
  }
  return (1 - dark) * (dark * lost ** (n + m) + q - lost ** (n + m));
}

/** Photon numbers of Alice's and Bob's pulse whose yields are taken as known exactly, as in the article's Fig. 1; every other yield is taken as 1, the worst it can be. */
export const KNOWN_YIELDS = [[0, 0], [0, 2], [2, 0], [2, 2], [1, 1], [1, 3], [3, 1]] as const;
/** The most the phase error can be, from the yields of `known` and the clicks `p` of one detector. */
export function phaseError(intensity: number, p: number, known: readonly (readonly [number, number, number])[]): number {
  const c = (n: number) => Math.exp(-intensity / 2) * Math.sqrt(intensity ** n / factorial(n));
  const sum = (odd: number) => {
    const all = Array.from({ length: 12 }, (_, i) => c(2 * i + odd)).reduce((x, y) => x + y, 0) ** 2;
    return known.filter(([n]) => n % 2 === odd).reduce((s, [n, m, y]) => s + c(n) * c(m) * (Math.sqrt(y) - 1), all) ** 2;
  };
  return Math.min(0.5, (sum(0) + sum(1)) / p);
}

export interface TwinPoint { /** Clicks of one detector alone, per pulse pair. */ clicks: number; qber: number; phaseError: number; /** Key per pair of pulses, one from each side; both detectors. */ rate: number }
/** `lossDb` is the whole loss between Alice and Bob, the detectors' included; half of it is on each side. */
export function twinPoint(lossDb: number, intensity: number, system: TwinSystem): TwinPoint {
  const t = 10 ** (-lossDb / 20), g = t * intensity, w = g * Math.cos(2 * Math.asin(Math.sqrt(system.misalignment))), seen = 1 - system.dark;
  const clicks = 0.5 * seen * (Math.exp(-w) + Math.exp(w)) * Math.exp(-g) - seen ** 2 * Math.exp(-2 * g);
  const qber = (Math.exp(-w) - seen * Math.exp(-g)) / (Math.exp(-w) + Math.exp(w) - 2 * seen * Math.exp(-g));
  const phase = phaseError(intensity, clicks, KNOWN_YIELDS.map(([n, m]) => [n, m, yieldOf(n, m, t, system)]));
  return { clicks, qber, phaseError: phase, rate: Math.max(0, 2 * clicks * (1 - system.ecEfficiency * H2(qber) - H2(phase))) };
}
/** The same with the signal's intensity that gives the most key, found on a grid 5 % apart. */
export function bestTwinPoint(lossDb: number, system: TwinSystem): TwinPoint & { intensity: number } {
  let best = { ...twinPoint(lossDb, 0.001, system), intensity: 0.001 };
  for (let intensity = 0.001; intensity < 0.1; intensity *= 1.05) { const p = twinPoint(lossDb, intensity, system); if (p.rate > best.rate) best = { ...p, intensity }; }
  return best;
}
/** The most key per pulse that any scheme with nothing between Alice and Bob can give over the same loss. */
export const withoutMiddle = (lossDb: number): number => plobBound(10 ** (-lossDb / 10));

/** arXiv:1902.10209v1: 750 dark counts a second in a window of 900 ps; interference visibility 99.8 %, so 0.1 % goes the wrong way (99.7 % with the 5 km spools: `system`); f of the supplement. */
export const TORONTO: TwinSystem = Object.freeze({ dark: 750 * 900e-12, misalignment: (1 - 0.998) / 2, ecEfficiency: 1.16 });
/** What its detectors catch. The measured clicks fit when this is part of the loss of each side. */
export const TORONTO_DETECTORS = 0.117;
/** Its Tables I and II, and the clicks and wrong bits of the supplement (the mean of the two detectors), with the least and the most key that the fluctuations of the intensities allow. */
export const TORONTO_REPORTED = Object.freeze([
  { lossDb: 38.0, fibre: false, intensity: 0.0256, clicks: 3.1644e-4, qber: 3.399e-3, rate: 2.6484e-4, least: 1.9917e-4, most: 3.4765e-4 },
  { lossDb: 46.7, fibre: false, intensity: 0.02495, clicks: 1.16195e-4, qber: 4.4905e-3, rate: 7.8389e-5, least: 6.9058e-5, most: 8.8458e-5 },
  { lossDb: 49.4, fibre: true, intensity: 0.0183, clicks: 6.29945e-5, qber: 5.768e-3, rate: 3.6306e-5, least: 2.4061e-5, most: 5.413e-5 },
  { lossDb: 55.1, fibre: false, intensity: 0.0175, clicks: 3.1388e-5, qber: 1.1177e-2, rate: 1.7542e-5, least: 1.0516e-5, most: 2.5652e-5 },
] as const);
/** The settings at one of its losses: the visibility was 99.7 % with the spools of 5 km in the loop. */
export const torontoAt = (r: { fibre: boolean }): TwinSystem => (r.fibre ? { ...TORONTO, misalignment: (1 - 0.997) / 2 } : TORONTO);
