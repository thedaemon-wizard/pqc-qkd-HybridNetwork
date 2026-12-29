/**
 * TNO-Quantum's `tno-qkd-key-rate` v2.0.5 asymptotic decoy-state BB84 key rate, as a cubic tensor-product B-spline,
 * evaluated in the browser.
 *
 * What it copies: `BB84AsymptoticKeyRateEstimate(detector, number_of_decoy=2).compute_rate(mu=[mu, 0.1, 0.01],
 * attenuation)` of TNO's model (Apache-2.0), with the detector values of the testbed's configuration, over attenuation
 * 0 to 60 dB, detector efficiency 0.05 to 0.9, dark counts 1 to 1e4 per second, misalignment error 0.001 to 0.05 and
 * signal intensity 0.3 to 0.95, decoys fixed at 0.1 and 0.01. TNO's rate depends on attenuation and efficiency only
 * through the transmittance T = eta * 10^(-A/10), and on the dark-count rate only through the per-window probability
 * p_dc = rate / 1e7. The spline interpolates G = R / Q_mu, the rate per unit of the signal's gain
 * Q_mu = 1 - (1 - p_dc)^2 exp(-mu T) (TNO's own gain), over log10 T, log10 p_dc, e_d and mu; the rate is G times Q_mu.
 * A classifier says where there is no key (TNO returns a negative rate there). It is a model of TNO's asymptotic model:
 * no finite-key effects, no optimisation of the intensities, and not a measured rate.
 *
 * The coefficients are a file the page fetches; this module only evaluates them. Every operation is float64, so the
 * values match SciPy's NdBSpline, which made them, to within rounding.
 */

export const DECOYS = [0.1, 0.01] as const;
/** The input box the spline was made for (outside it, it would extrapolate, so it answers null instead). */
export const RANGES = {
  attenuationDb: [0, 60],
  efficiency: [0.05, 0.9],
  darkCountsPerSecond: [1, 1e4],
  misalignment: [0.001, 0.05],
  mu: [0.3, 0.95],
} as const;
/** Detection windows per second in the testbed's detector configuration (config/qkd_params.yaml). */
export const DETECTION_FREQUENCY = 1e7;
export const NO_KEY = 1e-12;
const K = 3;

export interface Layer {
  nIn: number;
  nOut: number;
  /** Row-major nIn x nOut, as NumPy's `h @ W` uses it. */
  w: Float64Array;
  b: Float64Array;
}

export type Classifier =
  | { kind: "C1"; theta: number }
  | { kind: "C2"; mean: Float64Array; std: Float64Array; layers: Layer[]; threshold: number };

export interface TnoSplineModel {
  /** Knot vectors of the four axes: log10 T, log10 p_dc, e_d, mu. */
  knots: Float64Array[];
  /** Number of coefficients on each axis. */
  shape: [number, number, number, number];
  /** C-order coefficients, shape[0] * shape[1] * shape[2] * shape[3] of them. */
  coef: Float64Array;
  classifier: Classifier;
}

export interface RawInput {
  attenuationDb: number;
  efficiency: number;
  darkCountsPerSecond: number;
  misalignment: number;
  mu: number;
}

export interface RateEstimate {
  /** The rate per pulse, or null when the classifier says there is no key. */
  rate: number | null;
  noKey: boolean;
  /** The spline's rate, whatever the classifier says (negative where TNO's is). */
  rateFromSpline: number;
  gain: number;
}

export function inRange(x: RawInput): boolean {
  const within = (v: number, [lo, hi]: readonly [number, number]) => Number.isFinite(v) && v >= lo && v <= hi;
  return within(x.attenuationDb, RANGES.attenuationDb) && within(x.efficiency, RANGES.efficiency)
    && within(x.darkCountsPerSecond, RANGES.darkCountsPerSecond) && within(x.misalignment, RANGES.misalignment)
    && within(x.mu, RANGES.mu);
}

/** The five inputs the classifier takes: log10 T, log10 p_dc, e_d, mu and log10(mu T / p_dc). */
export function features(x: RawInput): [number, number, number, number, number] {
  const logT = Math.log10(x.efficiency) - x.attenuationDb / 10;
  const logP = Math.log10(x.darkCountsPerSecond) - Math.log10(DETECTION_FREQUENCY);
  return [logT, logP, x.misalignment, x.mu, Math.log10(x.mu) + logT - logP];
}

/** TNO's gain of the signal intensity: 1 - (1 - p_dc)^2 exp(-mu T). */
export function gain(x: RawInput): number {
  const t = x.efficiency * Math.pow(10, -x.attenuationDb / 10);
  const p = x.darkCountsPerSecond / DETECTION_FREQUENCY;
  return 1 - (1 - p) * (1 - p) * Math.exp(-x.mu * t);
}

/** The knot span l with t[l] <= x < t[l+1], within [k, n - 1] (n coefficients), as SciPy's find_interval. */
export function span(t: Float64Array, n: number, x: number): number {
  if (x >= t[n]) return n - 1;
  if (x <= t[K]) return K;
  let lo = K;
  let hi = n - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (t[mid] <= x) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/** The four non-zero cubic B-spline basis values at x in span l (Cox-de Boor, "The NURBS Book" algorithm A2.2). */
export function basis(t: Float64Array, l: number, x: number, out: Float64Array): void {
  const left = [0, 0, 0, 0];
  const right = [0, 0, 0, 0];
  out[0] = 1;
  for (let j = 1; j <= K; j++) {
    left[j] = x - t[l + 1 - j];
    right[j] = t[l + j] - x;
    let saved = 0;
    for (let r = 0; r < j; r++) {
      const temp = out[r] / (right[r + 1] + left[j - r]);
      out[r] = saved + right[r + 1] * temp;
      saved = left[j - r] * temp;
    }
    out[j] = saved;
  }
}

const B = [new Float64Array(4), new Float64Array(4), new Float64Array(4), new Float64Array(4)];

/** G at the point (log10 T, log10 p_dc, e_d, mu). */
export function splineG(m: TnoSplineModel, p: readonly [number, number, number, number]): number {
  const [n0, n1, n2, n3] = m.shape;
  const l = [0, 0, 0, 0];
  for (let d = 0; d < 4; d++) {
    l[d] = span(m.knots[d], m.shape[d], p[d]);
    basis(m.knots[d], l[d], p[d], B[d]);
  }
  const c = m.coef;
  let sum = 0;
  for (let a = 0; a <= K; a++) {
    const ia = (l[0] - K + a) * n1;
    for (let b = 0; b <= K; b++) {
      const ib = (ia + l[1] - K + b) * n2;
      const wab = B[0][a] * B[1][b];
      for (let cc = 0; cc <= K; cc++) {
        const ic = (ib + l[2] - K + cc) * n3;
        const wabc = wab * B[2][cc];
        for (let d = 0; d <= K; d++) sum += wabc * B[3][d] * c[ic + l[3] - K + d];
      }
    }
  }
  void n0;
  return sum;
}

/** The C2 network's probability of no key (ReLU hidden layers, logistic output). */
export function pNoKey(clf: Extract<Classifier, { kind: "C2" }>, f: readonly number[]): number {
  let h = Float64Array.from(f, (v, i) => (v - clf.mean[i]) / clf.std[i]);
  clf.layers.forEach((layer, li) => {
    const out = new Float64Array(layer.nOut);
    for (let o = 0; o < layer.nOut; o++) {
      let s = layer.b[o];
      for (let i = 0; i < layer.nIn; i++) s += h[i] * layer.w[i * layer.nOut + o];
      out[o] = li < clf.layers.length - 1 ? Math.max(s, 0) : s;
    }
    h = out;
  });
  return 1 / (1 + Math.exp(-h[0]));
}

/** The rate for an input inside RANGES, or null outside it (no extrapolation). */
export function estimate(m: TnoSplineModel, x: RawInput): RateEstimate | null {
  if (!inRange(x)) return null;
  const f = features(x);
  const q = gain(x);
  const r = splineG(m, [f[0], f[1], f[2], f[3]]) * q;
  const noKey = m.classifier.kind === "C1" ? r <= m.classifier.theta : pNoKey(m.classifier, f) > m.classifier.threshold;
  // Where TNO gives no key its program returns a rate below zero, and the spline follows it there.
  return { rate: noKey || r <= 0 ? null : r, noKey, rateFromSpline: r, gain: q };
}

/** The file the page fetches: a JSON header and the coefficients as little-endian float64. */
export interface TnoSplineHeader {
  shape: [number, number, number, number];
  knots: number[][];
  classifier:
    | { kind: "C1"; theta: number }
    | { kind: "C2"; mean: number[]; std: number[]; layers: { nIn: number; nOut: number; w: number[]; b: number[] }[]; threshold: number };
}

export function modelFrom(header: TnoSplineHeader, coef: ArrayBuffer): TnoSplineModel {
  const n = header.shape.reduce((a, b) => a * b, 1);
  if (coef.byteLength !== n * 8) throw new Error(`expected ${n * 8} bytes of coefficients, got ${coef.byteLength}`);
  header.knots.forEach((t, d) => {
    if (t.length !== header.shape[d] + K + 1) throw new Error(`axis ${d}: ${t.length} knots for ${header.shape[d]} coefficients`);
  });
  const c = header.classifier;
  return {
    shape: header.shape,
    knots: header.knots.map((t) => Float64Array.from(t)),
    coef: new Float64Array(coef.slice(0)),
    classifier: c.kind === "C1" ? c : {
      kind: "C2", threshold: c.threshold, mean: Float64Array.from(c.mean), std: Float64Array.from(c.std),
      layers: c.layers.map((l) => ({ nIn: l.nIn, nOut: l.nOut, w: Float64Array.from(l.w), b: Float64Array.from(l.b) })),
    },
  };
}
