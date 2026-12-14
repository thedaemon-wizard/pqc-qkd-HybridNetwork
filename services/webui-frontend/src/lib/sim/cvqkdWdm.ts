/**
 * GG02 next to classical channels in the same fibre, for /cv-qkd. A teaching model in
 * the browser: nothing here feeds the running stack, and no key comes from it.
 *
 * The asymptotic key rate of Gaussian-modulated coherent states with reverse
 * reconciliation under collective attacks, the receiver's efficiency and electronic
 * noise trusted (Fossier et al. 2009, section II; Qi et al. 2010, Eqs. (21)-(24)), and
 * the excess noise that spontaneous Raman scattering from the classical channels adds,
 * counted as the eavesdropper's (Kumar et al. 2015, Eqs. (5)-(7)). docs/keyrate.md
 * section 10 derives each formula and says what is left out. tools/cvqkd_wdm.py is the
 * reference; both reproduce cvqkdWdmGolden.json.
 *
 * Units: variances and excess noise in shot-noise units (SNU), the excess noise referred
 * to the channel input; powers in watts in the functions and dBm in the parameters;
 * lengths in km; the Raman coefficient in 1/(km nm).
 */

export const PLANCK_J_S = 6.62607015e-34;
export const LIGHT_M_PER_S = 299792458;

export type Detection = "homodyne" | "heterodyne";
export type PowerReference = "launch" | "received";

export interface CvParams {
  detection: Detection;
  /** Alice's modulation variance (SNU). */
  vA: number;
  /** The receiver's efficiency, trusted. */
  eta: number;
  /** The receiver's electronic noise (SNU), trusted; per homodyne arm for heterodyne. */
  vEl: number;
  /** The system's own excess noise, referred to the channel input (SNU). */
  xi0: number;
  /** The reconciliation efficiency. */
  beta: number;
  alphaDbPerKm: number;
  /** The quantum channel's wavelength (nm). */
  lambdaNm: number;
  /** The Raman scattering coefficient, one for every classical channel, 1/(km nm). */
  ramanCoefficient: number;
  /** Classical channels that run with the quantum signal, from Alice's end. */
  forwardChannels: number;
  /** Classical channels that run against it, from Bob's end. */
  backwardChannels: number;
  /** The power of each classical channel (dBm), at its launch or at its receiving end. */
  powerDbm: number;
  powerReference: PowerReference;
}

/**
 * Qi, Zhu, Qian and Lo (2010), Table 2, as their Fig. 4 uses it: one non-adjacent
 * classical channel at 0 dBm, set at the fibre's output. The receiver's efficiency is
 * the DEMUX's transmittance times Bob's, 0.71 x 0.6. Their simulation's wavelength is
 * not stated; 1550 nm here.
 */
export const QI2010_FIG4: Readonly<CvParams> = Object.freeze({
  detection: "homodyne", vA: 10, eta: 0.426, vEl: 0.01, xi0: 0.01, beta: 0.9,
  alphaDbPerKm: 0.21, lambdaNm: 1550, ramanCoefficient: 4e-9,
  forwardChannels: 1, backwardChannels: 0, powerDbm: 0, powerReference: "received",
});
export const PAGE_DEFAULTS: Readonly<CvParams> = QI2010_FIG4;
/** The length at which the page draws the rate against power and plays the replay (km). */
export const PAGE_LENGTH_KM = 20;
/** The replay's steps: the power per classical channel (dBm). */
export const REPLAY_POWERS_DBM: readonly number[] = [-20, -15, -10, -5, 0, 5, 10];
export const CURVE_MAX_KM = 120;
export const CURVE_STEP_KM = 1;
export const POWER_MIN_DBM = -30;
export const POWER_MAX_DBM = 20;
export const POWER_STEP_DBM = 0.5;
/** The longest fibre with key is given to a hundredth of a kilometre. */
const STEPS_PER_KM = 100;

/** Entropy of a thermal state with symplectic eigenvalue nu, in bits: G((nu - 1)/2) in the sources. */
export function g(nu: number): number {
  if (!(nu > 1)) return 0;
  const hi = (nu + 1) / 2;
  const lo = (nu - 1) / 2;
  return hi * Math.log2(hi) - (lo > 0 ? lo * Math.log2(lo) : 0);
}

/** The noise the receiver adds, referred to its input (Fossier et al., section II A). */
export function detectionNoise(detection: Detection, eta: number, vEl: number): number {
  return detection === "homodyne" ? ((1 - eta) + vEl) / eta : (1 + (1 - eta) + 2 * vEl) / eta;
}

/** The two roots of x^2 - a x + b = 0, largest first; the smaller as b over the larger, which keeps its digits. */
function pair(a: number, b: number): [number, number] {
  const big = (a + Math.sqrt(Math.max(a * a - 4 * b, 0))) / 2;
  return [big, big > 0 ? b / big : 0];
}

/** Below this share of C^2, C^2 - 4D is taken to be at a double root (docs/keyrate.md section 10.1). */
export const CLOSE_ROOTS = 1e-8;

/**
 * The squares of two symplectic eigenvalues from their difference and their product, largest first. Near a double root
 * x^2 - C x + D = 0 cannot give them: C^2 - 4D is the difference of two nearly equal numbers, and its square root carries
 * its rounding error as a part in 1e8. From lambda_3 - lambda_4 and lambda_3 lambda_4, each computed without that
 * cancellation, they keep their digits, and at a double root they are equal: both 1 for a pure state, whose entropy is 0.
 */
function closePair(diff: number, product: number): [number, number] {
  const big = (Math.sqrt(diff * diff + 4 * product) + diff) / 2;
  const small = product / big;
  return [big * big, small * small];
}

export interface Gg02Terms { iAb: number; chiBe: number; rate: number }

/** I(A:B), the Holevo bound chi(B:E) and beta I(A:B) - chi(B:E), in bits per symbol; the rate negative where there is no key. */
export function gg02Terms(vA: number, t: number, xi: number, eta: number, vEl: number, beta: number,
                          detection: Detection = "homodyne"): Gg02Terms {
  const v = vA + 1;
  const chiLine = 1 / t - 1 + xi;
  const chiDet = detectionNoise(detection, eta, vEl);
  const chiTot = chiLine + chiDet / t;
  const ratio = (v + chiTot) / (1 + chiTot);
  const iAb = detection === "heterodyne" ? Math.log2(ratio) : 0.5 * Math.log2(ratio);

  const a = v * v * (1 - 2 * t) + 2 * t + t * t * (v + chiLine) ** 2;
  const b = t * t * (v * chiLine + 1) ** 2;
  const [l1, l2] = pair(a, b);
  const sb = Math.sqrt(b);
  const den = t * (v + chiTot);
  let c: number;
  let d: number;
  if (detection === "homodyne") {
    c = (v * sb + t * (v + chiLine) + a * chiDet) / den;
    d = sb * (v + sb * chiDet) / den;
  } else {
    c = (a * chiDet * chiDet + b + 1 + 2 * chiDet * (v * sb + t * (v + chiLine))
         + 2 * t * (v * v - 1)) / (den * den);
    d = ((v + sb * chiDet) / den) ** 2;
  }
  let [l3, l4] = pair(c, d);
  if (detection === "heterodyne" && c * c - 4 * d < CLOSE_ROOTS * c * c) {
    // C - 2 sqrt(D) is a square, ((V - T(V + chi_line)) chi_het + sqrt(B) - 1)^2 / (T(V + chi_tot))^2, so lambda_3 -
    // lambda_4 needs no square root of C^2 - 4D; lambda_3 lambda_4 is sqrt(D). At T = 1 and xi = 0 both are 1 exactly,
    // where the earlier form put lambda_3 a part in 1e8 above 1 and chi(B:E) up to 1.52e-7 bit below 0.
    [l3, l4] = closePair(Math.abs((v - t * (v + chiLine)) * chiDet + (sb - 1)) / den, (v + sb * chiDet) / den);
  }
  const chiBe = (g(Math.sqrt(l1)) + g(Math.sqrt(l2))) - (g(Math.sqrt(l3)) + g(Math.sqrt(l4)));
  return { iAb, chiBe, rate: beta * iAb - chiBe };
}

export const gg02Rate = (vA: number, t: number, xi: number, eta: number, vEl: number, beta: number,
                         detection: Detection = "homodyne"): number =>
  gg02Terms(vA, t, xi, eta, vEl, beta, detection).rate;

export const fibreTransmittance = (alphaDbPerKm: number, lengthKm: number): number =>
  10 ** (-alphaDbPerKm * lengthKm / 10);

/** lambda^3 / (h c^2): photons per mode at the receiver from 1 W per metre of Raman spectral density per wavelength. */
export function photonsPerModePerWattM(lambdaNm: number): number {
  const lam = lambdaNm * 1e-9;
  return lam ** 3 / (PLANCK_J_S * LIGHT_M_PER_S ** 2);
}

/**
 * Raman photons per mode reaching the receiver, both polarisations, [forward, backward]:
 * K beta P_f L e^(-alpha L) and K beta P_b (1 - e^(-2 alpha L)) / (2 alpha) for the summed
 * launch powers of the channels that run with the quantum signal and against it. This is
 * also the excess noise at the receiver's input (Kumar et al., Eqs. (5) and (6)).
 */
export function ramanAtReceiver(lengthKm: number, alphaDbPerKm: number, lambdaNm: number, coefficientPerKmNm: number,
                                forwardW: number, backwardW: number): [number, number] {
  const k = photonsPerModePerWattM(lambdaNm);
  const betaSi = coefficientPerKmNm * 1e-3 * 1e9;
  const lengthM = lengthKm * 1e3;
  const alpha = alphaDbPerKm * Math.log(10) / 10 / 1e3;
  const forward = k * betaSi * forwardW * lengthM * Math.exp(-alpha * lengthM);
  const backward = alpha > 0
    ? k * betaSi * backwardW * (-Math.expm1(-2 * alpha * lengthM)) / (2 * alpha)
    : k * betaSi * backwardW * lengthM;
  return [forward, backward];
}

/** The same noise referred to the channel input, as xi is: over the fibre's transmittance (Kumar et al., Eq. (7)). */
export function ramanExcessNoise(lengthKm: number, alphaDbPerKm: number, lambdaNm: number, coefficientPerKmNm: number,
                                 forwardW: number, backwardW: number): [number, number] {
  const t = fibreTransmittance(alphaDbPerKm, lengthKm);
  const [f, b] = ramanAtReceiver(lengthKm, alphaDbPerKm, lambdaNm, coefficientPerKmNm, forwardW, backwardW);
  return [f / t, b / t];
}

export const dbmToW = (dbm: number): number => 1e-3 * 10 ** (dbm / 10);

/** Each channel's launch power: as set, or, when set at the receiving end, that over the fibre. */
export function launchPowerW(p: CvParams, lengthKm: number): number {
  const w = dbmToW(p.powerDbm);
  return p.powerReference === "launch" ? w : w / fibreTransmittance(p.alphaDbPerKm, lengthKm);
}

/** [forward, backward] Raman excess noise at the channel input for the page's parameters. */
export function ramanTerms(p: CvParams, lengthKm: number): [number, number] {
  const w = launchPowerW(p, lengthKm);
  return ramanExcessNoise(lengthKm, p.alphaDbPerKm, p.lambdaNm, p.ramanCoefficient,
    p.forwardChannels * w, p.backwardChannels * w);
}

export function excessNoise(p: CvParams, lengthKm: number, withClassical = true): number {
  if (!withClassical) return p.xi0;
  const [f, b] = ramanTerms(p, lengthKm);
  return p.xi0 + f + b;
}

/** The key rate in bits per symbol at this length, 0 where there is none (and where the inputs leave none to compute). */
export function rateAt(p: CvParams, lengthKm: number, withClassical = true): number {
  const t = fibreTransmittance(p.alphaDbPerKm, lengthKm);
  const r = gg02Rate(p.vA, t, excessNoise(p, lengthKm, withClassical), p.eta, p.vEl, p.beta, p.detection);
  return r > 0 && Number.isFinite(r) ? r : 0;
}

/** The end of the first stretch of fibre that gives key, from 0 km, to a hundredth of a km. Every loop is bounded. */
export function maxDistanceKm(p: CvParams, withClassical = true, topKm = 1000): number {
  if (rateAt(p, 0, withClassical) <= 0) return 0;
  let lo = 0;
  let none: number | null = null;
  for (let x = 1; x <= topKm; x += 1) {
    if (rateAt(p, x, withClassical) <= 0) { none = x; break; }
    lo = x;
  }
  if (none === null) return topKm;
  let hi: number = none;
  while ((hi - lo) * STEPS_PER_KM > 0.25) {
    const mid: number = (lo + hi) / 2;
    if (rateAt(p, mid, withClassical) > 0) lo = mid; else hi = mid;
  }
  // A whole number of hundredths over 100, the same double the reference computes.
  return Math.floor(lo * STEPS_PER_KM + 1e-9) / STEPS_PER_KM;
}

const NULL_KEY_REL_TOL = 1e-12;

/** The excess noise at the channel input at which the key ends at this length; null where there is no key at all. */
export function nullKeyExcessNoise(p: CvParams, lengthKm: number): number | null {
  const t = fibreTransmittance(p.alphaDbPerKm, lengthKm);
  const rate = (xi: number) => gg02Rate(p.vA, t, xi, p.eta, p.vEl, p.beta, p.detection);
  if (!(rate(0) > 0)) return null;
  let lo = 0;
  let hi = 1e-3;
  while (rate(hi) > 0) {
    lo = hi;
    hi *= 2;
    if (hi > 1e6) return null;
  }
  for (let i = 0; i < 200; i++) {
    if (hi - lo <= NULL_KEY_REL_TOL * hi) break;
    const mid = (lo + hi) / 2;
    if (rate(mid) > 0) lo = mid; else hi = mid;
  }
  return lo;
}

/** The power per classical channel, at the reference point, at which the key ends at this length (dBm); null if none. */
export function maxPowerDbm(p: CvParams, lengthKm: number): number | null {
  if (p.forwardChannels + p.backwardChannels <= 0) return null;
  const xiMax = nullKeyExcessNoise(p, lengthKm);
  if (xiMax === null || xiMax <= p.xi0) return null;
  const [f, b] = ramanTerms({ ...p, powerDbm: 30 }, lengthKm);
  if (!(f + b > 0)) return null;
  return 10 * Math.log10((xiMax - p.xi0) / (f + b) / 1e-3);
}

/** The repeaterless bound, -log2(1 - t) bits per channel use (Pirandola et al. 2017, Eq. (19)). */
export const plobBound = (t: number): number => (t > 0 && t < 1 ? -Math.log2(1 - t) : Infinity);

export const curveLengths = (): number[] =>
  Array.from({ length: Math.round(CURVE_MAX_KM / CURVE_STEP_KM) + 1 }, (_, i) => i * CURVE_STEP_KM);

export const curvePowers = (): number[] =>
  Array.from({ length: Math.round((POWER_MAX_DBM - POWER_MIN_DBM) / POWER_STEP_DBM) + 1 },
    (_, i) => POWER_MIN_DBM + i * POWER_STEP_DBM);
