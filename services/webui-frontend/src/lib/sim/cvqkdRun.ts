/**
 * /cv-qkd's run: blocks of Gaussian-modulated coherent states drawn from a seeded
 * generator, the channel estimated from the symbols each block discloses, and a
 * finite-size key rate under collective attacks. A simulation in the browser: no light,
 * no reconciliation and no privacy amplification are run, and no key is made.
 *
 * The symbols follow the normal linear model of Leverrier, Grosshans and Grangier (2010),
 * arXiv:1005.0339, Eq. (17), y = t x + z, with a trusted receiver as Jouguet et al. (2012),
 * arXiv:1206.6357, Eq. (20), have it: t^2 = eta T for homodyne detection and eta T / 2 for
 * each quadrature of heterodyne detection, and z of variance 1 + v_el + t^2 xi, in
 * shot-noise units, the conventions of cvqkdWdm.ts. The estimators are the first
 * source's Eq. (20) and the second's Eqs. (22) and (23), their bounds Eq. (22) and
 * Eqs. (28) and (29), and the rate Eq. (10) and Eq. (33), with the correction of the first
 * source's Eq. (4). docs/keyrate.md section 10.6 derives each step, and says where this
 * file departs from the first source: the Holevo bound is the largest over the whole
 * interval of t, not its value at the lower end alone. tools/cvqkd_run.py is the
 * reference; both reproduce cvqkdRunGolden.json.
 *
 * Every function here is pure and takes its seed, so a block is the same on every
 * machine: cvqkdRun.worker.ts runs them off the page's thread and vitest runs them as
 * they are.
 */
import {
  checkThreshold, cholesky, drawOutside, drawPairSums, flagChance, outsideShare, pairModel, pairMoments,
  trueAsymptoticRate, type ReceiverModel,
} from "./cvqkdReceiver";
import { excessNoise, fibreTransmittance, gg02Terms, type CvParams, type Detection } from "./cvqkdWdm";
import { phaseExcess, phaseOf, phaseVariances, type PhaseModel } from "./cvqkdPhase";

/** The link one block is drawn through, as the model has it. */
export interface RunLink {
  detection: Detection;
  /** Alice's modulation variance (SNU). */
  vA: number;
  /** The receiver's efficiency, trusted. */
  eta: number;
  /** The receiver's electronic noise (SNU), trusted; per homodyne arm for heterodyne. */
  vEl: number;
  /** The reconciliation efficiency: an input, since no reconciliation is run. */
  beta: number;
  /** The channel's transmittance. */
  transmittance: number;
  /** The channel's excess noise referred to its input (SNU): the system's own and any Raman noise. */
  xi: number;
}

/** How a block is cut, and the failure probabilities its key is computed for. */
export interface RunSettings {
  /** Symbols in a block. */
  blockSymbols: number;
  /** The share of a block's symbols disclosed for parameter estimation. */
  disclosedFraction: number;
  /** The chance that a confidence bound of the parameter estimation fails. */
  epsPe: number;
  /** The smoothing parameter of the correction term. */
  epsSmooth: number;
  /** The failure probability of privacy amplification. */
  epsPa: number;
  /**
   * Bob's receiver driven outside its linear range (cvqkdReceiver.ts). Absent, or off, the run
   * is the one this file drew before the option existed, number for number.
   */
  receiver?: ReceiverModel;
  /**
   * Bob's local oscillator generated at the receiver, its phase tracked from reference pulses
   * (cvqkdPhase.ts). Absent, or off, the run is the one this file drew without it, number for number.
   */
  phase?: PhaseModel;
}

/** The link at one fibre length for the page's parameters, with the classical channels' Raman noise or without. */
export function linkAt(p: CvParams, lengthKm: number, withClassical: boolean): RunLink {
  return {
    detection: p.detection, vA: p.vA, eta: p.eta, vEl: p.vEl, beta: p.beta,
    transmittance: fibreTransmittance(p.alphaDbPerKm, lengthKm), xi: excessNoise(p, lengthKm, withClassical),
  };
}

export const BLOCK_SYMBOLS_MIN = 1e4;
export const BLOCK_SYMBOLS_MAX = 1e12;
export const DISCLOSED_FRACTION_MIN = 0.01;
export const DISCLOSED_FRACTION_MAX = 0.99;
/** The failure probabilities the page offers, as it writes them. */
export const EPSILONS: readonly string[] = ["1e-2", "1e-4", "1e-6", "1e-8", "1e-10", "1e-12"];

/**
 * Leverrier et al.'s choice for their figures (Eq. (33)): half of the block disclosed and
 * every failure probability 1e-10. The block is 1e8 symbols, the shortest of their figures'.
 */
export const RUN_DEFAULTS: Readonly<RunSettings> = Object.freeze({
  blockSymbols: 1e8, disclosedFraction: 0.5, epsPe: 1e-10, epsSmooth: 1e-10, epsPa: 1e-10,
});

/** Disclosed symbols up to this many are each drawn; above it, the block's sums are drawn from their own distributions. */
export const PER_SYMBOL_MAX = 1_000_000;
/** The symbols of a block kept for the phase-space figure: its first ones, always drawn one by one. */
export const SHOWN_SYMBOLS = 400;
/** dim H_X of Leverrier et al.'s Eq. (4): 2 for a raw key encoded on bits, which gives the 7 of their Eq. (32). */
export const KEY_DIMENSION = 2;
/** The Holevo bound is evaluated at this many equal steps across the interval of t, ends included. */
export const WORST_CASE_STEPS = 64;
/** The size of the keys the store counts (bits). */
export const KEY_BITS = 256;

/** Real values Bob keeps per symbol: one quadrature (homodyne) or both (heterodyne). */
export const quadraturesPerSymbol = (d: Detection): 1 | 2 => (d === "heterodyne" ? 2 : 1);

/** y = t x + z for one measured quadrature: the slope t and the variance of z (SNU). */
export function linearModel(link: RunLink): { slope: number; noiseVar: number } {
  const slope = Math.sqrt((link.eta * link.transmittance) / quadraturesPerSymbol(link.detection));
  return { slope, noiseVar: 1 + link.vEl + slope * slope * link.xi };
}

export interface BlockSplit {
  symbols: number;
  /** Symbols disclosed for parameter estimation, m. */
  disclosed: number;
  /** Symbols kept for the key, n. */
  kept: number;
  /** Pairs (x, y) the estimation has: one per disclosed symbol, two with heterodyne detection. */
  disclosedPairs: number;
  /** Raw-key values the kept symbols give. */
  keptPairs: number;
}

/** At least one symbol on each side, whatever the share rounds to. */
export function blockSplit(s: RunSettings, detection: Detection): BlockSplit {
  const symbols = Math.round(s.blockSymbols);
  const disclosed = Math.min(symbols - 1, Math.max(1, Math.round(s.disclosedFraction * symbols)));
  const k = quadraturesPerSymbol(detection);
  return { symbols, disclosed, kept: symbols - disclosed, disclosedPairs: k * disclosed, keptPairs: k * (symbols - disclosed) };
}

// ---- the normal quantile: Wichura (1988), Algorithm AS 241, PPND16 ----

/** The p-quantile of the standard normal distribution, 0 < p < 1, to about 1e-16 relative. */
export function normalQuantile(p: number): number {
  if (!(p > 0 && p < 1)) return Number.NaN;
  const q = p - 0.5;
  if (Math.abs(q) <= 0.425) {
    const r = 0.180625 - q * q;
    const num = (((((((2.5090809287301226727e3 * r + 3.3430575583588128105e4) * r + 6.7265770927008700853e4) * r
      + 4.5921953931549871457e4) * r + 1.3731693765509461125e4) * r + 1.9715909503065514427e3) * r
      + 1.3314166789178437745e2) * r + 3.387132872796366608) * q;
    const den = ((((((5.2264952788528545610e3 * r + 2.8729085735721942674e4) * r + 3.9307895800092710610e4) * r
      + 2.1213794301586595867e4) * r + 5.3941960214247511077e3) * r + 6.8718700749205790830e2) * r
      + 4.2313330701600911252e1) * r + 1;
    return num / den;
  }
  let r = Math.sqrt(-Math.log(q <= 0 ? p : 1 - p));
  let num: number;
  let den: number;
  if (r <= 5) {
    r -= 1.6;
    num = ((((((7.74545014278341407640e-4 * r + 2.27238449892691845833e-2) * r + 2.41780725177450611770e-1) * r
      + 1.27045825245236838258) * r + 3.64784832476320460504) * r + 5.76949722146069140550) * r
      + 4.63033784615654529590) * r + 1.42343711074968357734;
    den = ((((((1.05075007164441684324e-9 * r + 5.47593808499534494600e-4) * r + 1.51986665636164571966e-2) * r
      + 1.48103976427480074590e-1) * r + 6.89767334985100004550e-1) * r + 1.67638483018380384940) * r
      + 2.05319162663775882187) * r + 1;
  } else {
    r -= 5;
    num = ((((((2.01033439929228813265e-7 * r + 2.71155556874348757815e-5) * r + 1.24266094738807843860e-3) * r
      + 2.65321895265761230930e-2) * r + 2.96560571828504891230e-1) * r + 1.78482653991729133580) * r
      + 5.46378491116411436990) * r + 6.65790464350110377720;
    den = ((((((2.04426310338993978564e-15 * r + 1.42151175831644588870e-7) * r + 1.84631831751005468180e-5) * r
      + 7.86869131145613259100e-4) * r + 1.48753612908506148525e-2) * r + 1.36929880922735805310e-1) * r
      + 5.99832206555887937690e-1) * r + 1;
  }
  const x = num / den;
  return q < 0 ? -x : x;
}

/** z with an upper tail of p: (1 - erf(z / sqrt 2)) / 2 = p. Taken from the lower tail, which keeps its digits at p = 5e-11. */
export const normalUpperQuantile = (p: number): number => -normalQuantile(p);

// ---- parameter estimation: Leverrier et al. Eqs. (20)-(22); Jouguet et al. Eqs. (22)-(23), (28)-(29) ----

/** The sums parameter estimation needs from the disclosed pairs. */
export interface BlockStats {
  pairs: number;
  sxx: number;
  sxy: number;
  syy: number;
  /**
   * sum(x) and sum(y), kept only with the receiver model on: the estimators then use central
   * moments, as Qin et al.'s Eqs. (1) to (4) do, and an offset of Bob's values does not count
   * as noise. Without them the sums are the zero-mean ones of the linear model, as before.
   */
  sx?: number;
  sy?: number;
}

export const addStats = (a: BlockStats, b: BlockStats): BlockStats => {
  const sum: BlockStats = { pairs: a.pairs + b.pairs, sxx: a.sxx + b.sxx, sxy: a.sxy + b.sxy, syy: a.syy + b.syy };
  if (a.sx !== undefined || b.sx !== undefined) {
    sum.sx = (a.sx ?? 0) + (b.sx ?? 0);
    sum.sy = (a.sy ?? 0) + (b.sy ?? 0);
  }
  return sum;
};

export interface Estimates {
  pairs: number;
  /** t-hat = sum(x y) / sum(x^2). */
  slope: number;
  /** sigma-hat^2 = sum((y - t-hat x)^2) / m, the maximum-likelihood estimator, low by sigma^2 / m. */
  noiseVar: number;
  /** sum(x^2) / m, which a real system would compare with the variance it set. */
  vA: number;
  /** T-hat, from t-hat and the receiver's calibrated efficiency. */
  transmittance: number;
  /** xi-hat = (sigma-hat^2 - 1 - v_el) / t-hat^2, the shot noise and the electronic noise taken as calibrated. */
  xi: number;
  /** z of an upper tail of eps_PE / 2. */
  z: number;
  slopeMin: number;
  slopeMax: number;
  noiseVarMin: number;
  noiseVarMax: number;
  /** 0 where the lower bound of t is not above zero. */
  transmittanceMin: number;
  transmittanceMax: number;
  /** The largest excess noise in the confidence region; null where t is not bounded above zero. */
  xiMax: number | null;
  /** The smallest; null where it is not bounded. */
  xiMin: number | null;
}

/**
 * The estimates and their bounds from a block's sums. Each of slopeMin, slopeMax and
 * noiseVarMax (and noiseVarMin, which only the figure uses) holds except with probability
 * eps_PE / 2 in the limit of many pairs, by the normal approximations of the sources.
 */
export function estimate(stats: BlockStats, link: RunLink, epsPe: number): Estimates {
  const k = quadraturesPerSymbol(link.detection);
  const { pairs } = stats;
  // With the receiver model on, the sums are centred on their own means: the papers' central moments.
  const centred = stats.sx !== undefined && stats.sy !== undefined;
  const sxx = centred ? stats.sxx - (stats.sx as number) ** 2 / pairs : stats.sxx;
  const sxy = centred ? stats.sxy - ((stats.sx as number) * (stats.sy as number)) / pairs : stats.sxy;
  const syy = centred ? stats.syy - (stats.sy as number) ** 2 / pairs : stats.syy;
  const slope = sxy / sxx;
  const noiseVar = (syy - (sxy * sxy) / sxx) / pairs;
  const z = normalUpperQuantile(epsPe / 2);
  const dSlope = z * Math.sqrt(noiseVar / (pairs * link.vA));
  const dNoise = (z * noiseVar * Math.SQRT2) / Math.sqrt(pairs);
  const slopeMin = slope - dSlope;
  const slopeMax = slope + dSlope;
  const noiseVarMin = noiseVar - dNoise;
  const noiseVarMax = noiseVar + dNoise;
  const calibrated = 1 + link.vEl;
  const tOf = (t: number) => (k * t * t) / link.eta;
  // (sigma^2 - 1 - v_el) / t^2 over the rectangle: the excess of the noise over its
  // calibrated part divided by the smallest t^2 if it is positive, by the largest if not.
  const xiMax = slopeMin > 0
    ? (noiseVarMax - calibrated) / (noiseVarMax >= calibrated ? slopeMin * slopeMin : slopeMax * slopeMax)
    : null;
  const xiMin = noiseVarMin >= calibrated
    ? (noiseVarMin - calibrated) / (slopeMax * slopeMax)
    : slopeMin > 0 ? (noiseVarMin - calibrated) / (slopeMin * slopeMin) : null;
  return {
    pairs, slope, noiseVar, vA: sxx / pairs,
    transmittance: tOf(slope), xi: (noiseVar - calibrated) / (slope * slope),
    z, slopeMin, slopeMax, noiseVarMin, noiseVarMax,
    transmittanceMin: slopeMin > 0 ? tOf(slopeMin) : 0, transmittanceMax: tOf(slopeMax), xiMax, xiMin,
  };
}

/** The sums a block's disclosed pairs have on average: the estimators at their expected values (Leverrier et al., Eq. (24)). */
export function expectedStats(link: RunLink, pairs: number): BlockStats {
  const { slope, noiseVar } = linearModel(link);
  return { pairs, sxx: pairs * link.vA, sxy: pairs * slope * link.vA, syy: pairs * (slope * slope * link.vA + noiseVar) };
}

// ---- the rate: Leverrier et al. Eqs. (4) and (10); Jouguet et al. Eq. (33) ----

/** Delta(n) of Leverrier et al.'s Eq. (4) for n raw-key values, in bits per value. */
export function finiteSizeDelta(keptPairs: number, epsSmooth: number, epsPa: number): number {
  return (2 * KEY_DIMENSION + 3) * Math.sqrt(Math.log2(2 / epsSmooth) / keptPairs)
    + (2 / keptPairs) * Math.log2(1 / epsPa);
}

/**
 * Why a block gives no key: t could not be bounded above zero, the rate at the worst case is
 * not positive, or (with the receiver model on) the linear-range check discarded the block.
 */
export type NoKeyReason = "slope" | "rate" | "check";

export interface RateTerms {
  /** I(A:B) at the estimates, in bits per symbol. */
  iAb: number;
  /** The Holevo bound at Leverrier et al.'s corner, the lower end of t with the largest noise; null without a positive lower end. */
  chiCorner: number | null;
  /** The largest Holevo bound across the interval of t at the largest noise, which the rate uses; null as above. */
  chiWorst: number | null;
  /** Where along the interval of t that is, from 0 (its lower end) to 1 (its upper end). */
  worstAt: number | null;
  /** The correction, in bits per symbol: Delta of the kept values, once per quadrature. */
  delta: number;
  /** n / N. */
  keptShare: number;
  /** beta I(A:B) - chi - Delta before the share kept: the key per kept symbol, negative where there is none. */
  perKept: number | null;
  /** The rate with the corner's bound instead, for comparison: the first source's recipe as it stands. */
  cornerRate: number | null;
  /** Bits per symbol sent, 0 where there is no key. */
  rate: number;
  reason: NoKeyReason | null;
}

/** The Holevo bound for a slope and a noise variance of the linear model, the transmittance held to 1 and the excess noise to 0. */
export function holevoAt(link: RunLink, slope: number, noiseVar: number): number {
  const k = quadraturesPerSymbol(link.detection);
  const t = Math.min(1, (k * slope * slope) / link.eta);
  const xi = Math.max(0, (noiseVar - 1 - link.vEl) / (slope * slope));
  return gg02Terms(link.vA, t, xi, link.eta, link.vEl, link.beta, link.detection).chiBe;
}

/**
 * The finite-size rate from a block's estimates: (n/N) [beta I(x:y) - S(y:E) - Delta(n)],
 * with I(x:y) at the estimates and S(y:E) the largest Holevo bound in the confidence
 * region. The bound rises with the noise at every t (checked on a grid by the tests), so
 * the region's largest is at noiseVarMax; across t it is at neither end as a rule, so it
 * is taken over WORST_CASE_STEPS equal steps from slopeMin to slopeMax.
 */
export function finiteRate(e: Estimates, link: RunLink, split: BlockSplit, s: RunSettings): RateTerms {
  const k = quadraturesPerSymbol(link.detection);
  const iAb = (k / 2) * Math.log2(1 + (e.slope * e.slope * link.vA) / e.noiseVar);
  const delta = k * finiteSizeDelta(split.keptPairs, s.epsSmooth, s.epsPa);
  const keptShare = split.kept / split.symbols;
  if (!(e.slopeMin > 0)) {
    return { iAb, chiCorner: null, chiWorst: null, worstAt: null, delta, keptShare, perKept: null, cornerRate: null,
             rate: 0, reason: "slope" };
  }
  let chiWorst = -Infinity;
  let at = 0;
  let chiCorner = 0;
  for (let i = 0; i <= WORST_CASE_STEPS; i++) {
    const chi = holevoAt(link, e.slopeMin + (i * (e.slopeMax - e.slopeMin)) / WORST_CASE_STEPS, e.noiseVarMax);
    if (i === 0) chiCorner = chi;
    if (chi > chiWorst) { chiWorst = chi; at = i; }
  }
  const perKept = link.beta * iAb - chiWorst - delta;
  const positive = perKept > 0 && Number.isFinite(perKept);
  return {
    iAb, chiCorner, chiWorst, worstAt: at / WORST_CASE_STEPS, delta, keptShare, perKept,
    cornerRate: keptShare * (link.beta * iAb - chiCorner - delta),
    rate: positive ? keptShare * perKept : 0, reason: positive ? null : "rate",
  };
}

/** The link as a run simulates it: with the phase model on, the excess noise that adds is in the channel's. */
export function simulatedLink(link: RunLink, s: RunSettings): RunLink {
  const ph = phaseOf(s.phase);
  return ph.on ? { ...link, xi: link.xi + phaseExcess(link, ph) } : link;
}

/** The rate a block of this size gives when its estimators take their expected values: k_1 of Leverrier et al.'s Eq. (30). */
export function expectedFiniteRate(link: RunLink, s: RunSettings): RateTerms {
  const linkEff = simulatedLink(link, s);
  const split = blockSplit(s, linkEff.detection);
  return finiteRate(estimate(expectedStats(linkEff, split.disclosedPairs), linkEff, s.epsPe), linkEff, split, s);
}

/** beta I(A:B) - chi(B:E) at the link's own parameters: the asymptotic rate, as cvqkdWdm.ts computes it. */
export const asymptoticRate = (link: RunLink): number =>
  gg02Terms(link.vA, link.transmittance, link.xi, link.eta, link.vEl, link.beta, link.detection).rate;

// ---- the draws ----

/** The seed of one block: a splitmix32 finaliser over the run's seed and the block's number, as lib/sim/runSeed.ts derives a round's. */
export function blockSeed(base: number, index: number): number {
  let x = ((base >>> 0) + Math.imul(index, 0x9e3779b9)) >>> 0;
  x = Math.imul(x ^ (x >>> 16), 0x21f0aaad) >>> 0;
  x = Math.imul(x ^ (x >>> 15), 0x735a2d97) >>> 0;
  return (x ^ (x >>> 15)) >>> 0;
}

/** mulberry32, the generator of the other pages' seeded draws, with the normal and chi-squared draws a block needs. */
export class Rng {
  private a: number;
  private spare: number | null = null;

  constructor(seed: number) { this.a = seed >>> 0; }

  u32(): number {
    this.a = (this.a + 0x6d2b79f5) >>> 0;
    let t = this.a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  }

  /** Uniform on [0, 1), 53 bits from two draws. */
  uniform(): number {
    const hi = this.u32() >>> 5;
    const lo = this.u32() >>> 6;
    return (hi * 67108864 + lo) / 9007199254740992;
  }

  /** Standard normal, by Box and Muller's transform; both of its values are used. */
  normal(): number {
    if (this.spare !== null) {
      const s = this.spare;
      this.spare = null;
      return s;
    }
    const r = Math.sqrt(-2 * Math.log(1 - this.uniform()));
    const a = 2 * Math.PI * this.uniform();
    this.spare = r * Math.sin(a);
    return r * Math.cos(a);
  }

  /** Gamma of this shape and scale 1, by Marsaglia and Tsang's method (2000); a shape under 1 by their boost. */
  gamma(shape: number): number {
    if (shape < 1) return this.gamma(shape + 1) * (1 - this.uniform()) ** (1 / shape);
    const d = shape - 1 / 3;
    const c = 1 / Math.sqrt(9 * d);
    for (;;) {
      const x = this.normal();
      const v = (1 + c * x) ** 3;
      if (v <= 0) continue;
      const u = 1 - this.uniform();
      if (u < 1 - 0.0331 * x ** 4 || Math.log(u) < 0.5 * x * x + d * (1 - v + Math.log(v))) return d * v;
    }
  }

  /** Chi-squared of this many degrees of freedom; none gives 0. */
  chiSquared(dof: number): number {
    return dof > 0 ? 2 * this.gamma(dof / 2) : 0;
  }
}

/**
 * The sums of `pairs` pairs drawn at once: with x normal of variance V_A and z normal of
 * variance sigma^2, sum(x^2) is V_A chi^2(pairs); given x, sum(x z) is normal of variance
 * sigma^2 sum(x^2), and sum(z^2) is sigma^2 times its square, standardised, plus a
 * chi^2(pairs - 1) independent of both. Three draws, and the same distribution as
 * drawing every pair (cvqkdRun.test.ts compares the two).
 */
export function drawStats(rng: Rng, pairs: number, vA: number, slope: number, noiseVar: number): BlockStats {
  if (!(pairs > 0)) return { pairs: 0, sxx: 0, sxy: 0, syy: 0 };
  const sxx = vA * rng.chiSquared(pairs);
  const u = rng.normal();
  const sxz = Math.sqrt(sxx * noiseVar) * u;
  const szz = noiseVar * (u * u + rng.chiSquared(pairs - 1));
  return { pairs, sxx, sxy: slope * sxx + sxz, syy: slope * slope * sxx + 2 * slope * sxz + szz };
}

/** The first symbols of a block, for the phase-space figure. */
export interface SymbolSample {
  /** Alice's two quadratures of each symbol (SNU). */
  xA: number[];
  pA: number[];
  /** Homodyne detection: the quadrature Bob measured, 0 for x and 1 for p, and his value. */
  quadrature: number[];
  y: number[];
  /** Heterodyne detection: his two values. */
  yX: number[];
  yP: number[];
}

/** How a block's sums were drawn: every disclosed symbol, or its first ones and the rest at once. */
export type DrawPath = "every symbol" | "block sums";

/**
 * The linear-range check, the 2016 paper's "radical post-selection": a block is discarded if
 * any of Bob's values in it is outside +-(alpha - CHECK_MARGIN). With the receiver model off
 * the receiver is linear over every value, there is no range to leave, and it passes.
 */
export interface CheckResult {
  /** Whether the receiver has a limit to check against (the option is on). */
  modelled: boolean;
  /** The interval's half-width (sqrt SNU); null with the option off. */
  threshold: number | null;
  /** Bob's values in the block the check reads: every symbol's, kept and disclosed. */
  values: number;
  /** Of them, the values outside the interval. */
  outside: number;
  flagged: boolean;
  /** The model's chance that a block like this one is discarded (closed form). */
  chance: number;
}

/** With the receiver model on: the channel as simulated beside what Alice and Bob estimate of it. */
export interface ReceiverOutcome {
  model: ReceiverModel;
  /** The channel as simulated: the link's transmittance and its excess noise with the added noise. */
  trueTransmittance: number;
  trueXi: number;
  /** beta I(A:B) - chi(B:E) at those values, bits per symbol: what the channel allows, negative where nothing. */
  trueAsymptotic: number;
  /** Its kept share, or 0: no block of this size can rightly count more. */
  trueAllowed: number;
  /** The rate Alice and Bob would compute from this block's estimates without the check. */
  unchecked: RateTerms;
  /** floor(unchecked rate x symbols): the bits they would count without the check. */
  uncheckedBits: number;
  /** Bob's values inside his linear range, as a share (the model's, closed form). */
  insideShare: number;
}

/** With the phase model on: the residual phase noise's terms and the excess noise it adds. */
export interface PhaseOutcome {
  model: PhaseModel;
  /** The drift's variance over the interval between a reference and its signal (rad^2). */
  vDrift: number;
  /** The reference measurement's estimation variance, averaged over the pilots (rad^2). */
  vError: number;
  /** Their sum, V_est. */
  vEst: number;
  /** The excess noise it adds, at the channel's input (SNU): the first source's Eq. (8). */
  xiPhase: number;
  /** The channel's own excess noise with it. */
  trueXi: number;
}

export interface BlockResult {
  index: number;
  seed: number;
  path: DrawPath;
  split: BlockSplit;
  /** Disclosed symbols drawn one by one; the rest of the disclosed symbols are in the sums drawn at once. */
  drawnSymbols: number;
  stats: BlockStats;
  estimates: Estimates;
  rate: RateTerms;
  /** floor(rate x symbols): what privacy amplification would leave of the block. */
  finalBits: number;
  sample: SymbolSample;
  check: CheckResult;
  /** Null with the receiver model off. */
  receiver: ReceiverOutcome | null;
  /** Null with the phase model off. */
  phase: PhaseOutcome | null;
}

export interface BlockOptions {
  /** "auto" draws every disclosed symbol up to PER_SYMBOL_MAX and the block's sums above; the tests force either. */
  path?: "auto" | DrawPath;
  /** Symbols kept for the figure; they are drawn one by one on either path. */
  shown?: number;
}

/** The phase model's terms and the excess noise it adds, from the link as it is (cvqkdPhase.ts). */
export function phaseOutcomeOf(link: RunLink, m: PhaseModel): PhaseOutcome {
  const v = phaseVariances(link, m);
  return { model: { ...m }, vDrift: v.vDrift, vError: v.vError, vEst: v.vEst,
                   xiPhase: phaseExcess(link, m), trueXi: link.xi + phaseExcess(link, m) };
}

/** One block, whole: its symbols or sums drawn, its channel estimated, its key counted. */
export function runBlock(link: RunLink, s: RunSettings, baseSeed: number, index: number, o: BlockOptions = {}): BlockResult {
  const ph = phaseOf(s.phase);
  const outcome = ph.on ? phaseOutcomeOf(link, ph) : null;
  const linkEff: RunLink = ph.on ? { ...link, xi: link.xi + outcome!.xiPhase } : link;
  if (s.receiver?.on) {
    const r = runReceiverBlock(linkEff, s, s.receiver, baseSeed, index, o);
    r.phase = outcome;
    return r;
  }
  const split = blockSplit(s, linkEff.detection);
  const { slope, noiseVar } = linearModel(linkEff);
  const seed = blockSeed(baseSeed, index);
  const rng = new Rng(seed);
  const sdA = Math.sqrt(linkEff.vA);
  const sdZ = Math.sqrt(noiseVar);
  const homodyne = linkEff.detection === "homodyne";
  const shown = Math.min(split.disclosed, o.shown ?? SHOWN_SYMBOLS);
  const every = o.path === "every symbol" || (o.path !== "block sums" && split.disclosed <= PER_SYMBOL_MAX);
  const drawn = every ? split.disclosed : shown;
  const sample: SymbolSample = { xA: [], pA: [], quadrature: [], y: [], yX: [], yP: [] };
  let sxx = 0;
  let sxy = 0;
  let syy = 0;
  for (let i = 0; i < drawn; i++) {
    const xA = sdA * rng.normal();
    const pA = sdA * rng.normal();
    if (homodyne) {
      // Bob picks a quadrature at random, and Alice keeps hers of that quadrature.
      const q = rng.u32() & 1;
      const kept = q ? pA : xA;
      const y = slope * kept + sdZ * rng.normal();
      sxx += kept * kept;
      sxy += kept * y;
      syy += y * y;
      if (i < shown) { sample.xA.push(xA); sample.pA.push(pA); sample.quadrature.push(q); sample.y.push(y); }
    } else {
      const yX = slope * xA + sdZ * rng.normal();
      const yP = slope * pA + sdZ * rng.normal();
      sxx += xA * xA + pA * pA;
      sxy += xA * yX + pA * yP;
      syy += yX * yX + yP * yP;
      if (i < shown) { sample.xA.push(xA); sample.pA.push(pA); sample.yX.push(yX); sample.yP.push(yP); }
    }
  }
  const perSymbol: BlockStats = { pairs: quadraturesPerSymbol(linkEff.detection) * drawn, sxx, sxy, syy };
  const stats = every ? perSymbol
    : addStats(perSymbol, drawStats(rng, split.disclosedPairs - perSymbol.pairs, linkEff.vA, slope, noiseVar));
  const estimates = estimate(stats, linkEff, s.epsPe);
  const rate = finiteRate(estimates, linkEff, split, s);
  return {
    index, seed, path: every ? "every symbol" : "block sums", split, drawnSymbols: drawn, stats, estimates, rate,
    finalBits: Math.floor(rate.rate * split.symbols), sample,
    check: { modelled: false, threshold: null, values: quadraturesPerSymbol(linkEff.detection) * split.symbols, outside: 0,
             flagged: false, chance: 0 },
    receiver: null,
    phase: outcome,
  };
}

/**
 * The seed of the stream the linear-range check draws its counts from: the block's own seed
 * through the same finaliser with another number, so that the block's own stream is drawn as
 * it would be without the check.
 */
export const checkSeed = (blockSeedValue: number): number => blockSeed(blockSeedValue ^ 0x5bd1e995, 0x2545f491);

/**
 * A block with Bob's receiver driven outside its linear range (cvqkdReceiver.ts): the link's
 * channel with the added noise, the offset and the limit applied to every value of Bob's,
 * the channel estimated from central moments, the check run on all of the block's values,
 * and the key counted only if the check passes.
 */
function runReceiverBlock(link: RunLink, s: RunSettings, model: ReceiverModel, baseSeed: number, index: number,
                          o: BlockOptions): BlockResult {
  const split = blockSplit(s, link.detection);
  const pm = pairModel(link, model);
  const { slope, noiseVar } = pm;
  const seed = blockSeed(baseSeed, index);
  const rng = new Rng(seed);
  const counts = new Rng(checkSeed(seed));
  const sdA = Math.sqrt(link.vA);
  const sdZ = Math.sqrt(noiseVar);
  const lim = model.linearRange;
  const clip = (y: number) => (y > lim ? lim : y < -lim ? -lim : y);
  const threshold = checkThreshold(model);
  const homodyne = link.detection === "homodyne";
  const k = quadraturesPerSymbol(link.detection);
  const shown = Math.min(split.disclosed, o.shown ?? SHOWN_SYMBOLS);
  const every = o.path === "every symbol" || (o.path !== "block sums" && split.disclosed <= PER_SYMBOL_MAX);
  const drawn = every ? split.disclosed : shown;
  const sample: SymbolSample = { xA: [], pA: [], quadrature: [], y: [], yX: [], yP: [] };
  let sx = 0;
  let sy = 0;
  let sxx = 0;
  let sxy = 0;
  let syy = 0;
  let outside = 0;
  const take = (x: number, y: number) => {
    sx += x;
    sy += y;
    sxx += x * x;
    sxy += x * y;
    syy += y * y;
    if (y > threshold || y < -threshold) outside += 1;
  };
  for (let i = 0; i < drawn; i++) {
    const xA = sdA * rng.normal();
    const pA = sdA * rng.normal();
    if (homodyne) {
      const q = rng.u32() & 1;
      const kept = q ? pA : xA;
      const y = clip(slope * kept + model.offset + sdZ * rng.normal());
      take(kept, y);
      if (i < shown) { sample.xA.push(xA); sample.pA.push(pA); sample.quadrature.push(q); sample.y.push(y); }
    } else {
      const yX = clip(slope * xA + model.offset + sdZ * rng.normal());
      const yP = clip(slope * pA + model.offset + sdZ * rng.normal());
      take(xA, yX);
      take(pA, yP);
      if (i < shown) { sample.xA.push(xA); sample.pA.push(pA); sample.yX.push(yX); sample.yP.push(yP); }
    }
  }
  const moments = pairMoments(pm);
  const q = outsideShare(pm, threshold);
  let stats: BlockStats = { pairs: k * drawn, sxx, sxy, syy, sx, sy };
  const rest = split.disclosedPairs - stats.pairs;
  if (rest > 0) {
    stats = addStats(stats, drawPairSums(rng, moments, cholesky(moments.cov), rest));
    outside += drawOutside(counts, rest, q);
  }
  // The values of the kept symbols are never drawn: the check's count of them is.
  outside += drawOutside(counts, split.keptPairs, q);
  const values = k * split.symbols;
  const check: CheckResult = {
    modelled: true, threshold, values, outside, flagged: outside > 0, chance: flagChance(q, values),
  };
  const estimates = estimate(stats, link, s.epsPe);
  const unchecked = finiteRate(estimates, link, split, s);
  const rate: RateTerms = check.flagged ? { ...unchecked, rate: 0, reason: "check" } : unchecked;
  const trueAsymptotic = trueAsymptoticRate(link, model);
  const keptShare = split.kept / split.symbols;
  const receiver: ReceiverOutcome = {
    model: { ...model }, trueTransmittance: link.transmittance, trueXi: link.xi + model.addedNoise, trueAsymptotic,
    trueAllowed: trueAsymptotic > 0 && Number.isFinite(trueAsymptotic) ? keptShare * trueAsymptotic : 0,
    unchecked, uncheckedBits: Math.floor(unchecked.rate * split.symbols), insideShare: moments.inside,
  };
  return {
    index, seed, path: every ? "every symbol" : "block sums", split, drawnSymbols: drawn, stats, estimates, rate,
    finalBits: Math.floor(rate.rate * split.symbols), sample, check, receiver, phase: null,
  };
}

/**
 * The sums a block's disclosed pairs have on average with the receiver model on, and the
 * estimates and rate they give: the model's expectation, which the tests hold drawn blocks to.
 */
export function expectedReceiverBlock(link: RunLink, s: RunSettings, model: ReceiverModel) {
  const split = blockSplit(s, link.detection);
  const pm = pairModel(link, model);
  const m = pairMoments(pm);
  const mu = m.mean;
  const pairs = split.disclosedPairs;
  const stats: BlockStats = {
    pairs, sxx: pairs * m.means[2], sxy: pairs * m.covariance, syy: pairs * (m.variance + mu * mu), sx: 0, sy: pairs * mu,
  };
  const estimates = estimate(stats, link, s.epsPe);
  const unchecked = finiteRate(estimates, link, split, s);
  const q = outsideShare(pm, checkThreshold(model));
  const trueAsymptotic = trueAsymptoticRate(link, model);
  const keptShare = split.kept / split.symbols;
  return {
    moments: m, estimates, unchecked, outsideShare: q,
    flagChance: flagChance(q, quadraturesPerSymbol(link.detection) * split.symbols),
    trueAsymptotic, trueAllowed: trueAsymptotic > 0 ? keptShare * trueAsymptotic : 0,
  };
}

/**
 * The least offset, to a hundredth, at which the expected estimate of the excess noise is no
 * more than the link's own: the push that hides the added noise in this model. Null where no
 * offset up to the linear range plus four standard deviations of Bob's values (where all but
 * about one in 30,000 of them are at the limit) does.
 */
export function hidingOffset(link: RunLink, s: RunSettings, model: ReceiverModel): number | null {
  const at = (offset: number) => expectedReceiverBlock(link, s, { ...model, on: true, offset }).estimates.xi;
  if (at(0) <= link.xi) return 0;
  const m = pairMoments(pairModel(link, { ...model, offset: 0 }));
  let lo = 0;
  let hi = model.linearRange + 4 * Math.sqrt(m.yVar);
  if (!(at(hi) <= link.xi)) return null;
  for (let i = 0; i < 200 && hi - lo > 1e-9; i++) {
    const mid = (lo + hi) / 2;
    if (at(mid) <= link.xi) hi = mid; else lo = mid;
  }
  let d = Math.ceil(hi * 100 - 1e-6) / 100;
  while (!(at(d) <= link.xi)) d = Math.round(d * 100 + 1) / 100;
  while (d > 0 && at(Math.round(d * 100 - 1) / 100) <= link.xi) d = Math.round(d * 100 - 1) / 100;
  return d;
}
