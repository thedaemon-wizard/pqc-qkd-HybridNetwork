/**
 * The improved two-way CV-QKD protocol, in its continuous-mode form: a model of the page's own simulation after
 * Sun, Ma, Wang, Yu, Chen and Guo, arXiv:2601.19348v1 (2026-01-27), "Continuous-mode Analysis of Improved
 * Two-way CV-QKD", equation numbers as in that arXiv version. Not a test of any device: nothing here is measured.
 *
 * The protocol: both parties prepare continuous-mode coherent states; Bob sends his state to Alice; Alice
 * interferes it with her own state through a beam splitter of transmittance TA; Alice measures one output with
 * homodyne detection and sends the other back to Bob, who measures it with heterodyne detection (TB = 1/2).
 * The residual continuous-mode mismatch is modelled by the four mode-matching coefficients ηm_AA, ηm_AB, ηm_BA
 * and ηm_BB (their Table 1), each the squared overlap of the state's envelope ξ and the detector's effective
 * envelope Ξ_DSP (their Eq. (6)); the receiver's shot-noise unit is normalized by σ_SNU (their Eq. (2)).
 *
 * This module computes the continuous-mode quantities the paper derives: the mode-matching coefficients, the
 * shot-noise normalization, the covariance matrices of the ideal scenario (Eqs. (17) and (18)) and of finite-size
 * adaptive normalization (Eqs. (20) and (21)), the finite-size bounds t_min and σ_max² (Eqs. (13) and (14), with
 * z from Eqs. (15) and (16)), and the mutual information I_AB (Eq. (23)). The paper's Holevo bound (Eqs. (24) to
 * (31)) needs the symplectic eigenvalues of the covariance matrices and the conditional matrix of Eq. (30); that
 * part is not reproduced here, and the paper's reported numerical points (48.27 km ideal, 31.38 km practical,
 * 25.27 km one-way, about 24 % higher, about three times the excess-noise tolerance at 50 km) are shown as the
 * authors report them, not computed. tools/cvqkd_two_way.py is the reference and writes cvqkdTwoWayGolden.json.
 */

/** The reader's parameters; defaults are the paper's simulation parameters (section 4). */
export interface TwoWayParams {
  /** Alice's TCMSV variance V_A and Bob's V_B (SNU). */
  VA: number;
  VB: number;
  /** Alice's beam-splitter transmittance T_A; Bob's heterodyne transmittance T_B = 1/2. */
  TA: number;
  /** The system's excess noise ε and the reconciliation efficiency β_R. */
  eps: number;
  beta: number;
  /** Signals exchanged N, signals disclosed for parameter estimation m, and the failure probability ε_PE. */
  N: number;
  m: number;
  epsPe: number;
  /** The envelopes' widths (σ_A, σ_B) and the detectors' effective envelope width σ_DSP, in the model's time units. */
  sigmaA: number;
  sigmaB: number;
  sigmaDsp: number;
  /** Shot-noise normalization inputs: mean photons per pulsed LO μ_LO, sampling interval Δt_s (s), DSP gain g_DSP. */
  muLo: number;
  dtS: number;
  gDsp: number;
  /** Channel loss α in dB/km and the fibre length L in km. */
  alphaDbPerKm: number;
  lengthKm: number;
}

export const TWO_WAY_DEFAULTS: Readonly<TwoWayParams> = Object.freeze({
  VA: 20, VB: 20, TA: 0.8, eps: 0.1, beta: 0.95, N: 1e8, m: 5e7, epsPe: 1e-10,
  sigmaA: 1, sigmaB: 1, sigmaDsp: 0.78, muLo: 1e4, dtS: 1e-9, gDsp: 1,
  alphaDbPerKm: 0.2, lengthKm: 20,
});

export const TWO_WAY_LIMITS = {
  VA: { min: 1, max: 100 }, VB: { min: 1, max: 100 }, TA: { min: 0.01, max: 1 }, eps: { min: 0, max: 1 },
  beta: { min: 0.01, max: 1 }, N: { min: 1e4, max: 1e12 }, m: { min: 1e3, max: 1e12 }, epsPe: { min: 1e-16, max: 0.5 },
  sigmaA: { min: 0.1, max: 10 }, sigmaB: { min: 0.1, max: 10 }, sigmaDsp: { min: 0.1, max: 10 },
  muLo: { min: 1, max: 1e12 }, dtS: { min: 1e-12, max: 1 }, gDsp: { min: 0.01, max: 100 },
  alphaDbPerKm: { min: 0, max: 2 }, lengthKm: { min: 0, max: 200 },
} as const;

/** The channel transmittance T = 10^(-α L / 10) (the paper's section 4). */
export function transmittanceOf(p: Pick<TwoWayParams, "alphaDbPerKm" | "lengthKm">): number {
  return 10 ** (-p.alphaDbPerKm * p.lengthKm / 10);
}

/** χ = (1 - T)/T + ε (the paper's Eq. (19)). */
export function chiOf(T: number, eps: number): number {
  return (1 - T) / T + eps;
}

/**
 * The mode-matching coefficient ηm = |∫ Ξ_DSP*(t) ξ(t) dt|² (Eq. (6)) for two normalized Gaussian envelopes of
 * widths σξ and σDSP: it is 2 σξ σDSP / (σξ² + σDSP²), and 1 when the widths are equal.
 */
export function modeMatching(sigmaXi: number, sigmaDsp: number): number {
  return 2 * sigmaXi * sigmaDsp / (sigmaXi * sigmaXi + sigmaDsp * sigmaDsp);
}

/** The four coefficients of Table 1: Alice's ξ_A against Alice's and Bob's detectors, Bob's ξ_B against both. */
export function modeCoefficients(p: Pick<TwoWayParams, "sigmaA" | "sigmaB" | "sigmaDsp">): {
  aa: number; ab: number; ba: number; bb: number;
} {
  return {
    aa: modeMatching(p.sigmaA, p.sigmaDsp), ab: modeMatching(p.sigmaA, p.sigmaDsp),
    ba: modeMatching(p.sigmaB, p.sigmaDsp), bb: modeMatching(p.sigmaB, p.sigmaDsp),
  };
}

/** The receiver's shot-noise normalization σ_SNU = √(μ_LO/Δt_s² · ∫|ξ_LO|² |G_DSP|² dτ) (Eq. (2)), with the LO envelope normalized and the DSP gain constant. */
export function snuNormalization(p: Pick<TwoWayParams, "muLo" | "dtS" | "gDsp">): number {
  return Math.sqrt((p.muLo / (p.dtS * p.dtS)) * p.gDsp * p.gDsp);
}

/**
 * The complementary error function erfc(x) = 2 e^{-x²}/√π ∫_0^∞ e^{-2xu-u²} du, by Simpson's rule over u ∈ [0, 4]
 * (the tail past 4 is below e^{-16}); the Abramowitz-Stegun approximation loses its absolute accuracy at the
 * tail ε_PE = 1e-10, where the integrand's scale is the tail itself.
 */
export function erfcOf(x: number): number {
  if (x === 0) return 1;
  const steps = 4000, h = 4 / steps;
  let sum = 0;
  for (let i = 0; i <= steps; i++) {
    const u = i * h;
    const f = Math.exp(-2 * x * u - u * u);
    sum += (i === 0 || i === steps ? 1 : i % 2 ? 4 : 2) * f;
  }
  return 2 * Math.exp(-x * x) * (sum * h / 3) / Math.sqrt(Math.PI);
}

/** z_{ε_PE/2} solving ½ erfc(z/√2) = ε_PE/2 (Eq. (15)); computed by bisection on erfc. */
export function zOf(epsPe: number): number {
  let lo = 0, hi = 10;
  for (let i = 0; i < 60; i++) {
    const mid = (lo + hi) / 2;
    const v = 0.5 * erfcOf(mid / Math.SQRT2);
    if (v > epsPe / 2) lo = mid; else hi = mid;
  }
  return (lo + hi) / 2;
}

/** The one-sided finite-size bounds (Eqs. (13) and (14)): t_min ≈ t̂ - z √(σ̂²/(m V_mod)), σ_max² ≈ σ̂² + z √(2 σ̂²/m). */
export function finiteSizeBounds(T: number, eps: number, p: Pick<TwoWayParams, "m" | "VA" | "epsPe">): {
  tMin: number; sigmaMax2: number; z: number; sigma2: number;
} {
  const z = zOf(p.epsPe);
  const sigma2 = 1 + T * eps;
  const tMin = Math.sqrt(T) - z * Math.sqrt(sigma2 / (p.m * p.VA));
  const sigmaMax2 = sigma2 + z * Math.sqrt(2 * sigma2 / p.m);
  return { tMin, sigmaMax2, z, sigma2 };
}

/** The ideal covariance matrix's individual elements (Eq. (18)); T is the channel transmittance. */
export function idealCovarianceElements(T: number, p: Pick<TwoWayParams, "VA" | "VB" | "TA" | "eps">): {
  VB1: number; VB2: number; VA2: number; VA1: number;
  CB2B1: number; CB1A2: number; CB2A2: number; CB2A1: number; CA2A1: number; chi: number;
} {
  const chi = chiOf(T, p.eps);
  const VB1 = p.VB;
  const VB2 = T * ((1 - p.TA) * p.VA + chi + T * p.TA * (p.VB + chi));
  const VA2 = p.TA * p.VA + T * (1 - p.TA) * (p.VB + chi);
  const VA1 = p.VA;
  const CB2B1 = T * Math.sqrt(p.TA * (p.VB * p.VB - 1));
  const CB1A2 = -Math.sqrt(T * (1 - p.TA) * (p.VB * p.VB - 1));
  const arg = T * (1 - p.TA) * p.TA * (p.VB - T * (p.VB + chi));
  const CB2A2 = Math.sqrt(Math.max(arg, 0));
  const CB2A1 = Math.sqrt(T * (1 - p.TA) * (p.VA * p.VA - 1));
  const CA2A1 = Math.sqrt(p.TA * (p.VA * p.VA - 1));
  return { VB1, VB2, VA2, VA1, CB2B1, CB1A2, CB2A2, CB2A1, CA2A1, chi };
}

/** The finite-size adaptive-normalization covariance matrix's individual elements (Eq. (21)); Tmin and σmax² from Eqs. (13)-(14). */
export function fanCovarianceElements(Tmin: number, sigmaMax2: number, p: Pick<TwoWayParams, "VA" | "VB" | "TA">,
                                        eta: { aa: number; ab: number; ba: number; bb: number }): {
  VB1: number; VB2: number; VA2: number; VA1: number;
  CB2B1: number; CB1A2: number; CB2A2: number; CB2A1: number; CA2A1: number;
} {
  const VB1 = p.VB;
  const VB2 = Tmin * (1 - p.TA) * (eta.ab * p.VA + (1 - eta.ab)) + (sigmaMax2 - Tmin)
    + Tmin * p.TA * (Tmin * eta.bb * p.VB + Tmin * (1 - eta.bb) + (sigmaMax2 - Tmin));
  const VA2 = p.TA * (eta.aa * p.VA + (1 - eta.aa))
    + (1 - p.TA) * (Tmin * eta.ba * p.VB + Tmin * (1 - eta.ba) + (sigmaMax2 - Tmin));
  const VA1 = p.VA;
  const CB2B1 = Tmin * Math.sqrt(p.TA * eta.bb * (p.VB * p.VB - 1));
  const CB1A2 = -Math.sqrt(Tmin * (1 - p.TA) * eta.ba * (p.VB * p.VB - 1));
  const bracket = Math.sqrt(eta.ab * eta.aa * p.VA) + Math.sqrt(1 - eta.ab) * Math.sqrt(1 - eta.aa)
    - (Tmin * Math.sqrt(eta.bb * eta.ba * p.VB) + Tmin * Math.sqrt(1 - eta.bb) * Math.sqrt(1 - eta.ba) + sigmaMax2 - Tmin);
  const CB2A2 = Math.sqrt(Tmin * (1 - p.TA) * p.TA) * bracket;
  const CB2A1 = Math.sqrt(Tmin * (1 - p.TA) * eta.ab * (p.VA * p.VA - 1));
  const CA2A1 = Math.sqrt(p.TA * eta.aa * (p.VA * p.VA - 1));
  return { VB1, VB2, VA2, VA1, CB2B1, CB1A2, CB2A2, CB2A1, CA2A1 };
}

/** The mutual information I_AB of Eq. (23), with the ηm_AB coefficient. */
export function mutualInformation(T: number, p: Pick<TwoWayParams, "VA" | "TA" | "eps">, etaAb: number): number {
  const chi = chiOf(T, p.eps);
  const num = T * T * p.TA * (chi + 1) + T * chi + 1 + T * (1 - p.TA) * (etaAb * p.VA + 1 - etaAb);
  const den = T * T * p.TA * (chi + 1) + T * chi + 1 + T * (1 - p.TA);
  return Math.log2(num / den);
}

/** The finite-size privacy-amplification term Δ(n) of Eq. (8), dim H_X = 2, ε̄ = ε_PA = 1e-10. */
export function deltaOf(n: number): number {
  return 7 * Math.sqrt(Math.log2(2 / 1e-10) / n) + (2 / n) * Math.log2(1 / 1e-10);
}

/** The paper's reported numerical points (section 4, Figs. 3 to 5), shown as the authors report them. */
export const TWO_WAY_REPORTED = Object.freeze({
  idealMaxKm: 48.27, practicalMaxKm: 31.38, oneWayMaxKm: 25.27, advantagePct: 24,
  excessNoiseRatioAt50Km: 3, modeMatching: 0.97, N: 1e8,
});

/** Everything the page shows for one set of parameters. */
export function twoWaySummary(p: TwoWayParams): {
  T: number; chi: number; eta: { aa: number; ab: number; ba: number; bb: number }; sigmaSnu: number;
  bounds: { tMin: number; sigmaMax2: number; z: number; sigma2: number };
  ideal: ReturnType<typeof idealCovarianceElements>;
  fan: ReturnType<typeof fanCovarianceElements>;
  iab: number; delta: number;
} {
  const T = transmittanceOf(p);
  const eta = modeCoefficients(p);
  const bounds = finiteSizeBounds(T, p.eps, p);
  const ideal = idealCovarianceElements(T, p);
  const fan = fanCovarianceElements(bounds.tMin, bounds.sigmaMax2, p, eta);
  const iab = mutualInformation(T, p, eta.ab);
  const n = Math.max(1, p.N - p.m);
  return { T, chi: chiOf(T, p.eps), eta, sigmaSnu: snuNormalization(p), bounds, ideal, fan, iab, delta: deltaOf(n) };
}
