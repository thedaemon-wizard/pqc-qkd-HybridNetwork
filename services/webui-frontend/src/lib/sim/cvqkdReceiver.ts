/**
 * /cv-qkd's run with Bob's receiver driven outside its linear range: a model of the page's
 * own simulated receiver, after Qin, Kumar, Makarov and Alléaume (2018), arXiv:1805.01620v2,
 * and Qin, Kumar and Alléaume (2016), arXiv:1511.01007v1, its reference [29]. Not a test
 * of any device: nothing here is measured, and it says nothing of real equipment.
 *
 * The model, per quadrature Bob measures (docs/keyrate.md section 10.8):
 *
 *   y = t x + D + z,  z ~ N(0, 1 + v_el + t^2 (xi + xi_E)),  y_c = clip(y, -alpha, alpha)
 *
 * with t^2 = eta T / k as in cvqkdRun.ts. alpha is the receiver's linear range (the 2018
 * paper's Eq. (9) with alpha_1 = -alpha_2 = alpha, the 2016 paper's Eq. (8)), D the offset
 * that pushes Bob's values against it, and xi_E excess noise the estimate is to hide: 2 for
 * an intercept and resend, the 2018 paper's xi_IR (Sec. V B). Alice and Bob estimate from
 * central moments, as both papers' Eqs. (1) to (4) and (2) to (7) do. The check is the
 * 2016 paper's "radical post-selection" (Sec. VIII b): a block is discarded if any of Bob's
 * values falls outside [-(alpha - beta), alpha - beta], with the margin beta = CHECK_MARGIN.
 *
 * Everything here is pure arithmetic with no import from the run's engine, so that both the
 * engine and the tests can use it: the closed-form moments of a clipped Gaussian pair, the
 * means and covariance a block's five sums have, their draw by the central limit theorem,
 * the count of values outside the check's interval, and the delta-method spread of the
 * estimators. tools/cvqkd_run.py is the reference; both reproduce cvqkdReceiverGolden.json.
 */
import { gg02Terms, type Detection } from "./cvqkdWdm";

/** The option: off by default, when the run is exactly the one cvqkdRun.ts draws without it. */
export interface ReceiverModel {
  on: boolean;
  /** Bob's linear range, +-alpha, in square roots of shot-noise units at his output. */
  linearRange: number;
  /** The offset of his values before the limit (sqrt SNU); positive pushes them toward +alpha. */
  offset: number;
  /** Excess noise in the channel that the estimate should show, at its input (SNU). */
  addedNoise: number;
}

/** beta of the 2016 paper's Sec. VIII b: the check's interval is +-(alpha - CHECK_MARGIN). This value is the page's choice. */
export const CHECK_MARGIN = 3;
/** The 2018 paper's Sec. V A: alpha_1 = -alpha_2 = 20 sqrt(N0). */
export const PAPER_LINEAR_RANGE = 20;
/** The least excess noise an intercept and resend adds, the 2018 paper's xi_IR (Sec. V B). */
export const INTERCEPT_RESEND_NOISE = 2;
/**
 * The page's default offset: at its default link (20 km, homodyne, Qi et al.'s receiver, the
 * classical channel counted), a block of 1e8 symbols, alpha = 20 and xi_E = 2, the least offset
 * to a hundredth at which the expected estimate of the excess noise is no more than the link's
 * own, so that the 2 SNU added are hidden (hidingOffset in cvqkdRun.ts; cvqkdReceiver.test.ts
 * recomputes it and tools/cvqkd_run.py writes it into the golden file).
 */
export const PAGE_DEFAULT_OFFSET = 18.57;

export const LINEAR_RANGE_MIN = 4;
export const LINEAR_RANGE_MAX = 1000;
export const OFFSET_MIN = -1000;
export const OFFSET_MAX = 1000;
export const ADDED_NOISE_MIN = 0;
export const ADDED_NOISE_MAX = 10;

export const RECEIVER_DEFAULTS: Readonly<ReceiverModel> = Object.freeze({
  on: false, linearRange: PAPER_LINEAR_RANGE, offset: PAGE_DEFAULT_OFFSET, addedNoise: INTERCEPT_RESEND_NOISE,
});

/** The receiver model of a run's settings: the defaults where none is set, so that a run without one is the run as it was. */
export const receiverOf = (r: ReceiverModel | undefined): ReceiverModel => r ?? RECEIVER_DEFAULTS;

// ---- the normal distribution ----

const SQRT_PI = Math.sqrt(Math.PI);
const SQRT_2PI = Math.sqrt(2 * Math.PI);

/**
 * erfc(x), to about 1e-14 relative: for |x| < 2 one minus erf from its series of positive
 * terms, erf(x) = (2/sqrt pi) e^{-x^2} sum 2^n x^{2n+1} / (1 3 5 ... (2n+1)), and for x >= 2
 * the continued fraction erfc(x) = e^{-x^2} / sqrt(pi) / (x + (1/2) / (x + 1 / (x + (3/2) / ...))),
 * by Lentz's method. Python's math.erfc is the reference's.
 */
export function erfc(x: number): number {
  if (Number.isNaN(x)) return Number.NaN;
  if (x < 0) return 2 - erfc(-x);
  if (x < 2) {
    let term = x;
    let sum = x;
    const x2 = 2 * x * x;
    for (let n = 1; n < 200; n++) {
      term *= x2 / (2 * n + 1);
      sum += term;
      if (term < sum * 1e-17) break;
    }
    return 1 - (2 / SQRT_PI) * Math.exp(-x * x) * sum;
  }
  if (x > 27.3) return 0; // e^{-x^2} is below the smallest double
  // Modified Lentz: f = x + a_1 / (x + a_2 / (x + ...)), a_n = n / 2.
  const tiny = 1e-300;
  let f = x;
  let c = x;
  let d = 0;
  for (let n = 1; n < 5000; n++) {
    const a = n / 2;
    d = x + a * d;
    d = Math.abs(d) < tiny ? tiny : d;
    c = x + a / c;
    c = Math.abs(c) < tiny ? tiny : c;
    d = 1 / d;
    const delta = c * d;
    f *= delta;
    if (Math.abs(delta - 1) < 1e-16) break;
  }
  return Math.exp(-x * x) / (SQRT_PI * f);
}

/** Phi(x), the standard normal distribution function. */
export const normalCdf = (x: number): number => (x === -Infinity ? 0 : x === Infinity ? 1 : 0.5 * erfc(-x / Math.SQRT2));
/** Its upper tail, 1 - Phi(x), with its digits kept where it is small. */
export const normalTail = (x: number): number => normalCdf(-x);
/** phi(x), the standard normal density; 0 at the infinities. */
export const normalPdf = (x: number): number => (Number.isFinite(x) ? Math.exp(-0.5 * x * x) / SQRT_2PI : 0);

/** P(a < U < b) for a standard normal U, from whichever tails keep the digits. */
export function normalInterval(a: number, b: number): number {
  if (!(b > a)) return 0;
  if (a >= 0) return normalTail(a) - normalTail(b);
  if (b <= 0) return normalCdf(b) - normalCdf(a);
  return 1 - normalCdf(a) - normalTail(b);
}

/** x^n phi(x), 0 at the infinities and where phi underflows. */
function powPdf(x: number, n: number): number {
  if (!Number.isFinite(x)) return 0;
  const p = normalPdf(x);
  return p === 0 ? 0 : (n === 0 ? 1 : x ** n) * p;
}

/**
 * M_j(a, b) = integral from a to b of u^j phi(u) du for j = 0 .. jMax, a and b possibly
 * infinite: M_0 the interval's probability, M_1 = phi(a) - phi(b), and by parts
 * M_j = (j - 1) M_{j-2} + a^{j-1} phi(a) - b^{j-1} phi(b).
 */
export function partialMoments(a: number, b: number, jMax: number): number[] {
  const m = [normalInterval(a, b), normalPdf(a) - normalPdf(b)];
  for (let j = 2; j <= jMax; j++) m.push((j - 1) * m[j - 2] + powPdf(a, j - 1) - powPdf(b, j - 1));
  return m;
}

const choose = (n: number, k: number): number => {
  let c = 1;
  for (let i = 1; i <= k; i++) c = (c * (n - k + i)) / i;
  return c;
};

// ---- one pair (x, y_c) ----

/** What the model does to one measured quadrature: the linear model before the limit, and the limit. */
export interface PairModel {
  /** Alice's modulation variance. */
  vA: number;
  /** t of y = t x + D + z. */
  slope: number;
  /** The variance of z: 1 + v_el + t^2 (xi + xi_E). */
  noiseVar: number;
  /** D. */
  offset: number;
  /** alpha; Infinity for a receiver without a limit. */
  linearRange: number;
}

/** The pair model of a link and the option: k = 1 quadrature per symbol for homodyne detection, 2 for heterodyne. */
export function pairModel(link: { detection: Detection; vA: number; eta: number; vEl: number; transmittance: number; xi: number },
                          model: ReceiverModel): PairModel {
  const k = link.detection === "heterodyne" ? 2 : 1;
  const slope = Math.sqrt((link.eta * link.transmittance) / k);
  return {
    vA: link.vA, slope, noiseVar: 1 + link.vEl + slope * slope * (link.xi + model.addedNoise),
    offset: model.offset, linearRange: model.linearRange,
  };
}

/** The closed-form moments of one pair, and the mean and covariance of the five per-pair terms a block sums. */
export interface PairMoments {
  /** s^2 = t^2 V_A + sigma^2, the variance of y before the limit. */
  yVar: number;
  /** P(-alpha < y < alpha): the share of values inside the linear range. */
  inside: number;
  /** E[y_c]. */
  mean: number;
  /** Var(y_c). */
  variance: number;
  /** Cov(x, y_c) = t V_A P(inside), by Stein's identity. */
  covariance: number;
  /** E of (x, w, x^2, x w, w^2) with w = y_c - E[y_c]. */
  means: number[];
  /** Their covariance, 5 x 5. */
  cov: number[][];
}

/**
 * The moments, from the joint normality of x and y: x = beta (y - D) + r with beta = t V_A / s^2
 * and r ~ N(0, V_A sigma^2 / s^2) independent of y, so that E[x^a w^c] is a sum over
 * E[(y - D)^j w^c], each an integral of a polynomial against the normal density over the three
 * parts of the line the limit makes: below -alpha, where y_c = -alpha; between, where
 * y_c = y; above +alpha, where y_c = +alpha. All are partial moments of the normal density
 * (partialMoments), so the whole is in closed form. This file's derivation; docs/keyrate.md
 * section 10.8 writes it out and checks it against the 2016 paper's Eqs. (A5) and (B14).
 */
export function pairMoments(p: PairModel): PairMoments {
  const s2 = p.slope * p.slope * p.vA + p.noiseVar;
  const s = Math.sqrt(s2);
  const L = -p.linearRange;
  const H = p.linearRange;
  const a = (L - p.offset) / s;
  const b = (H - p.offset) / s;
  const low = partialMoments(-Infinity, a, 8);
  const mid = partialMoments(a, b, 8);
  const high = partialMoments(b, Infinity, 8);
  const lowShare = low[0];
  const highShare = high[0];
  const mu = (lowShare > 0 ? L * lowShare : 0) + (highShare > 0 ? H * highShare : 0) + p.offset * mid[0] + s * mid[1];
  const dL = L - mu;
  const dH = H - mu;
  const dMid = p.offset - mu;
  // G(j, c) = E[(y - D)^j w^c].
  const g = (j: number, c: number): number => {
    let inner = 0;
    for (let i = 0; i <= c; i++) inner += choose(c, i) * dMid ** (c - i) * s ** i * mid[j + i];
    const tails = (lowShare > 0 ? dL ** c * low[j] : 0) + (highShare > 0 ? dH ** c * high[j] : 0);
    return s ** j * (tails + inner);
  };
  const beta = (p.slope * p.vA) / s2;
  const r2 = (p.vA * p.noiseVar) / s2;
  const rMoment = [1, 0, r2, 0, 3 * r2 * r2];
  // E[x^a w^c].
  const e = (aa: number, c: number): number => {
    let sum = 0;
    for (let j = 0; j <= aa; j++) {
      const rm = rMoment[aa - j];
      if (rm !== 0) sum += choose(aa, j) * beta ** j * rm * g(j, c);
    }
    return sum;
  };
  const vA = p.vA;
  const ew2 = e(0, 2);
  const exw = e(1, 1);
  const means = [0, 0, vA, exw, ew2];
  const ex2w = e(2, 1);
  const exw2 = e(1, 2);
  const ew3 = e(0, 3);
  const ex3w = e(3, 1);
  const ex2w2 = e(2, 2);
  const exw3 = e(1, 3);
  const ew4 = e(0, 4);
  // E[v_i v_j] for v = (x, w, x^2, x w, w^2), less E[v_i] E[v_j].
  const second = [
    [vA, exw, 0, ex2w, exw2],
    [exw, ew2, ex2w, exw2, ew3],
    [0, ex2w, 3 * vA * vA, ex3w, ex2w2],
    [ex2w, exw2, ex3w, ex2w2, exw3],
    [exw2, ew3, ex2w2, exw3, ew4],
  ];
  const cov = second.map((row, i) => row.map((v, j) => v - means[i] * means[j]));
  return { yVar: s2, inside: mid[0], mean: mu, variance: ew2, covariance: exw, means, cov };
}

/** The share of Bob's values outside [-S, S]: P(y > S) + P(y < -S), the limit, at alpha > S, moving none across it. */
export function outsideShare(p: PairModel, threshold: number): number {
  const s = Math.sqrt(p.slope * p.slope * p.vA + p.noiseVar);
  return normalTail((threshold - p.offset) / s) + normalCdf((-threshold - p.offset) / s);
}

/** The chance that at least one of n values is outside, which is the chance the check discards the block. */
export const flagChance = (q: number, n: number): number => (q >= 1 ? 1 : -Math.expm1(n * Math.log1p(-q)));

/** The check's interval, +-(alpha - CHECK_MARGIN). */
export const checkThreshold = (model: ReceiverModel): number => model.linearRange - CHECK_MARGIN;

// ---- a block's sums: the central moments the estimators use ----

/** The sums a block's pairs have on average under the model: raw sums, as the engine keeps them. */
export function expectedPairSums(m: PairMoments, pairs: number) {
  const mu = m.mean;
  return {
    pairs, sx: 0, sy: pairs * mu, sxx: pairs * m.means[2], sxy: pairs * m.covariance,
    syy: pairs * (m.variance + mu * mu),
  };
}

/** Anything that draws a standard normal and a uniform on [0, 1): the engine's mulberry32 generator. */
export interface Draws {
  normal(): number;
  uniform(): number;
}

/**
 * The lower-triangular Cholesky factor of a covariance; a pivot at or below 1e-13 of its
 * diagonal entry (a term that does not vary, as w does when every value is at the limit)
 * leaves its column at zero.
 */
export function cholesky(c: number[][]): number[][] {
  const n = c.length;
  const l = Array.from({ length: n }, () => new Array<number>(n).fill(0));
  for (let j = 0; j < n; j++) {
    let d = c[j][j];
    for (let k = 0; k < j; k++) d -= l[j][k] * l[j][k];
    if (!(d > 1e-13 * Math.abs(c[j][j])) || !(d > 0)) continue;
    const root = Math.sqrt(d);
    l[j][j] = root;
    for (let i = j + 1; i < n; i++) {
      let v = c[i][j];
      for (let k = 0; k < j; k++) v -= l[i][k] * l[j][k];
      l[i][j] = v / root;
    }
  }
  return l;
}

/**
 * The five sums of `pairs` pairs drawn at once: normal, with mean pairs times the per-pair
 * means and covariance pairs times the per-pair covariance, by the central limit theorem;
 * five draws. Given back as the raw sums the engine keeps: sum x, sum y_c, sum x^2,
 * sum x y_c and sum y_c^2. The engine draws this way only above PER_SYMBOL_MAX disclosed
 * symbols, where the normal approximation is far inside the estimators' own spread
 * (cvqkdReceiver.test.ts compares it with drawing every symbol at 1e5 symbols).
 */
export function drawPairSums(rng: Draws, m: PairMoments, factor: number[][], pairs: number) {
  if (!(pairs > 0)) return { pairs: 0, sx: 0, sy: 0, sxx: 0, sxy: 0, syy: 0 };
  const g = [rng.normal(), rng.normal(), rng.normal(), rng.normal(), rng.normal()];
  const root = Math.sqrt(pairs);
  const v = m.means.map((mean, i) => {
    let dev = 0;
    for (let j = 0; j <= i; j++) dev += factor[i][j] * g[j];
    return pairs * mean + root * dev;
  });
  const [sx, sw, sxx, sxw, sww] = v;
  const mu = m.mean;
  return { pairs, sx, sy: pairs * mu + sw, sxx, sxy: sxw + mu * sx, syy: sww + 2 * mu * sw + pairs * mu * mu };
}

/**
 * The number of n values outside the check's interval, each outside with probability q,
 * drawn from the stream given: Poisson of mean -n log(1 - q), whose chance of none is
 * (1 - q)^n exactly, where that mean is under 50, and the binomial's normal approximation,
 * rounded, where it is not.
 */
export function drawOutside(rng: Draws, n: number, q: number): number {
  if (!(n > 0) || !(q > 0)) return 0;
  if (q >= 1) return n;
  const lambda = -n * Math.log1p(-q);
  if (lambda < 50) {
    let k = 0;
    let p = Math.exp(-lambda);
    let u = rng.uniform();
    while (u > p && k < n) {
      u -= p;
      k += 1;
      p *= lambda / k;
    }
    return k;
  }
  const draw = Math.round(n * q + Math.sqrt(n * q * (1 - q)) * rng.normal());
  return Math.min(n, Math.max(0, draw));
}

// ---- the estimators' spread, for the tests and the paper's comparison ----

/** The estimators of a block as functions of its per-pair means: T-hat, xi-hat, the variance of y_c and its covariance with x. */
export interface EstimatorSpread {
  transmittance: number;
  xi: number;
  variance: number;
  covariance: number;
  /** Their standard deviations for a block of `pairs` pairs, by the delta method. */
  sd: { transmittance: number; xi: number; variance: number; covariance: number };
}

/**
 * The estimators at the expected sums and their delta-method spread: with A = sum x^2 / m,
 * B = sum x w / m and C = sum w^2 / m (the centring's own terms have no first-order part at
 * the expectation), T-hat = k B^2 / (eta A^2) and xi-hat = (C - 1 - v_el) A^2 / B^2 - A, each
 * standard deviation sqrt(g' Sigma g / m) with g the gradient in (A, B, C) and Sigma the
 * per-pair covariance of (x^2, x w, w^2).
 */
export function estimatorSpread(m: PairMoments, pairs: number, eta: number, vEl: number, k: 1 | 2): EstimatorSpread {
  const A = m.means[2];
  const B = m.covariance;
  const C = m.variance;
  const c = C - 1 - vEl;
  const grads = {
    transmittance: [(-2 * k * B * B) / (eta * A ** 3), (2 * k * B) / (eta * A * A), 0],
    xi: [(2 * A * c) / (B * B) - 1, (-2 * c * A * A) / B ** 3, (A * A) / (B * B)],
    variance: [0, 0, 1],
    covariance: [0, 1, 0],
  };
  const sigma = [2, 3, 4].map((i) => [2, 3, 4].map((j) => m.cov[i][j]));
  const sdOf = (gr: number[]) => {
    let v = 0;
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) v += gr[i] * sigma[i][j] * gr[j];
    return Math.sqrt(Math.max(v, 0) / pairs);
  };
  return {
    transmittance: (k * B * B) / (eta * A * A), xi: (c * A * A) / (B * B) - A, variance: C, covariance: B,
    sd: { transmittance: sdOf(grads.transmittance), xi: sdOf(grads.xi), variance: sdOf(grads.variance),
          covariance: sdOf(grads.covariance) },
  };
}

/** beta I(A:B) - chi(B:E) of the channel as simulated: what it allows, negative where it allows nothing. */
export function trueAsymptoticRate(link: { detection: Detection; vA: number; eta: number; vEl: number; beta: number;
                                           transmittance: number; xi: number }, model: ReceiverModel): number {
  return gg02Terms(link.vA, link.transmittance, link.xi + model.addedNoise, link.eta, link.vEl, link.beta,
    link.detection).rate;
}
