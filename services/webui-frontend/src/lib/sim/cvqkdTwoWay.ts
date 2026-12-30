/**
 * The improved two-way CV-QKD protocol, in its continuous-mode form: a model of the page's own simulation after
 * Sun, Ma, Wang, Yu, Chen and Guo, "Continuous-Mode Analysis of Improved Two-Way CV-QKD", Symmetry 18, 382 (2026),
 * doi:10.3390/sym18020382, with its equation numbers (its preprint, arXiv:2601.19348v1, has others, and other
 * mode-matching coefficients in section 4). Not a test of any device: nothing here is measured.
 *
 * The protocol: both parties prepare continuous-mode coherent states; Bob sends his state to Alice; Alice
 * interferes it with her own state through a beam splitter of transmittance TA; Alice measures one output with
 * homodyne detection and sends the other back to Bob, who measures it with heterodyne detection (TB = 1/2).
 * The residual continuous-mode mismatch is modelled by the four mode-matching coefficients ηm_AA, ηm_AB, ηm_BA
 * and ηm_BB (their Table 1), each the squared overlap of the state's envelope ξ and the detector's effective
 * envelope Ξ_DSP (their Eq. (15)); the receiver's shot-noise unit is normalized by σ_SNU (their Eq. (8)).
 *
 * This module computes the continuous-mode quantities the paper derives: the mode-matching coefficients, the
 * shot-noise normalization, the covariance matrices of the ideal scenario (Eqs. (26) and (27)) and of finite-size
 * adaptive normalization (Eqs. (29) and (39)), the finite-size bounds t_min and σ_max² (Eqs. (22) and (23), with
 * z from Eqs. (24) and (25); σ_max² = σ² + z σ² √(2/m)), the mutual information I_AB (Eq. (41)) and the Holevo
 * bound (Eqs. (42) to (49)) on both matrices: S(E) - S(E|xB,pB) from the symplectic eigenvalues of the seven-mode
 * covariance matrix (B2 and B1 split by Bob's heterodyne and A1 by Alice's, each adding a vacuum mode, which is why
 * Eq. (43) sums seven terms) after the gamma_k transform of Eqs. (45)-(46), with k = T √T_A √ηm_BB √((V_B-1)/(V_B+1))
 * of Eq. (47), and the conditional covariance of Eq. (48), conditioned on xB (B4) and pB (B6) with Eq. (45)'s output
 * order B4,B3,B5,B6,A2,A1X,A1P (five modes left, Eq. (49)'s five terms). A matrix whose symplectic eigenvalues are not
 * all at least 1 is not physical and gives null. The ideal scenario is the paper's: perfect mode matching (I_AB
 * with ηm_AB = 1) and the asymptotic regime; the finite-size one is Eq. (16), K_finite = (n/N) [β_R I_AB −
 * (S_BE)_εPE − Δ(n)]. The longest fibre with key in each is found by bisection on the length: at the paper's
 * parameters 48.59 km ideal and 38.17 km practical, against the 48.27 km and 38.04 km it reports; m = N/2 and
 * ε_PE = 1e-10 are this page's choices, which the paper does not give. tools/cvqkd_two_way.py is the reference and
 * writes cvqkdTwoWayGolden.json; tests/test_cvqkd_two_way.py builds the state from first principles and checks
 * Eq. (27), the ideal Holevo bound and I_AB against it.
 */

import { ramanTerms, type CvParams } from "./cvqkdWdm";

/** The reader's parameters; defaults are the paper's section 4 parameters, with m = N/2 and ε_PE = 1e-10, which it does not give. */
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
  /**
   * Table 1's mode-matching coefficients: "set" gives the two paths over the fibre (AB, BA) the value etaLong and the
   * two within a station (AA, BB) etaLocal, as the paper's simulations do (0.97 and 0.995); "envelopes" computes them from the page's Gaussian envelope widths below (Eq. (15)).
   */
  etaSource: "set" | "envelopes";
  etaLong: number;
  etaLocal: number;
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
  VA: 20, VB: 20, TA: 0.8, eps: 0.1, beta: 0.95, N: 1e8, m: 5e7, epsPe: 1e-10, etaSource: "set", etaLong: 0.97, etaLocal: 0.995,
  sigmaA: 1, sigmaB: 1, sigmaDsp: 0.78, muLo: 1e4, dtS: 1e-9, gDsp: 1,
  alphaDbPerKm: 0.2, lengthKm: 20,
});

export const TWO_WAY_LIMITS = {
  VA: { min: 1, max: 100 }, VB: { min: 1, max: 100 }, TA: { min: 0.01, max: 1 }, eps: { min: 0, max: 1 },
  beta: { min: 0.01, max: 1 }, N: { min: 1e4, max: 1e12 }, m: { min: 1e3, max: 1e12 }, epsPe: { min: 1e-16, max: 0.5 },
  etaLong: { min: 0.01, max: 1 },
  etaLocal: { min: 0.01, max: 1 },
  sigmaA: { min: 0.1, max: 10 }, sigmaB: { min: 0.1, max: 10 }, sigmaDsp: { min: 0.1, max: 10 },
  muLo: { min: 1, max: 1e12 }, dtS: { min: 1e-12, max: 1 }, gDsp: { min: 0.01, max: 100 },
  alphaDbPerKm: { min: 0, max: 2 }, lengthKm: { min: 0, max: 200 },
} as const;

/** The channel transmittance T = 10^(-α L / 10) (the paper's section 4). */
export function transmittanceOf(p: Pick<TwoWayParams, "alphaDbPerKm" | "lengthKm">): number {
  return 10 ** (-p.alphaDbPerKm * p.lengthKm / 10);
}

/** χ = (1 - T)/T + ε (the paper's Eq. (28)). */
export function chiOf(T: number, eps: number): number {
  return (1 - T) / T + eps;
}

/**
 * The mode-matching coefficient ηm = |∫ Ξ_DSP*(t) ξ(t) dt|² (Eq. (15)) for two normalized Gaussian envelopes of
 * widths σξ and σDSP: it is 2 σξ σDSP / (σξ² + σDSP²), and 1 when the widths are equal.
 */
export function modeMatching(sigmaXi: number, sigmaDsp: number): number {
  return 2 * sigmaXi * sigmaDsp / (sigmaXi * sigmaXi + sigmaDsp * sigmaDsp);
}

/** The four coefficients of Table 1: Alice's ξ_A against Alice's and Bob's detectors, Bob's ξ_B against both. */
export function modeCoefficients(p: Pick<TwoWayParams, "sigmaA" | "sigmaB" | "sigmaDsp"> & Partial<Pick<TwoWayParams, "etaSource" | "etaLong" | "etaLocal">>): {
  aa: number; ab: number; ba: number; bb: number;
} {
  if ((p.etaSource ?? "set") === "set" && p.etaLong !== undefined && p.etaLocal !== undefined) {
    return { aa: p.etaLocal, ab: p.etaLong, ba: p.etaLong, bb: p.etaLocal };
  }
  return {
    aa: modeMatching(p.sigmaA, p.sigmaDsp), ab: modeMatching(p.sigmaA, p.sigmaDsp),
    ba: modeMatching(p.sigmaB, p.sigmaDsp), bb: modeMatching(p.sigmaB, p.sigmaDsp),
  };
}

/** The receiver's shot-noise normalization σ_SNU = √(μ_LO/Δt_s² · ∫|ξ_LO|² |G_DSP|² dτ) (Eq. (8)), with the LO envelope normalized and the DSP gain constant. */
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

/** z_{ε_PE/2} solving ½ erfc(z/√2) = ε_PE/2 (Eq. (24)); computed by bisection on erfc. */
export function zOf(epsPe: number): number {
  let lo = 0, hi = 10;
  for (let i = 0; i < 60; i++) {
    const mid = (lo + hi) / 2;
    const v = 0.5 * erfcOf(mid / Math.SQRT2);
    if (v > epsPe / 2) lo = mid; else hi = mid;
  }
  return (lo + hi) / 2;
}

/** The one-sided finite-size bounds (Eqs. (22) and (23)): t_min ≈ t̂ - z √(σ̂²/(m V_mod)), σ_max² ≈ σ̂² + z σ̂² √(2/m); V_mod is taken as V_A. */
export function finiteSizeBounds(T: number, eps: number, p: Pick<TwoWayParams, "m" | "VA" | "epsPe">): {
  tMin: number; sigmaMax2: number; z: number; sigma2: number;
} {
  const z = zOf(p.epsPe);
  const sigma2 = 1 + T * eps;
  const tMin = Math.sqrt(T) - z * Math.sqrt(sigma2 / (p.m * p.VA));
  const sigmaMax2 = sigma2 + z * sigma2 * Math.sqrt(2 / p.m);
  return { tMin, sigmaMax2, z, sigma2 };
}

/**
 * This page's assumption, not the paper's: [eps_f, eps_r], the excess noise of the forward leg (Bob to Alice) and of
 * the return leg (Alice to Bob), each referred to its input, for a fibre that carries classical channels whose Raman
 * noise differs by direction (tools/cvqkd_two_way.py, docs/keyrate.md section 10.14).
 */
export type LegNoise = readonly [number, number];

/** The ideal covariance matrix's individual elements (Eq. (27)); T is the channel transmittance. With `legs`, the
 * forward leg's chi enters VA2, CB2A2 and VB2's T T_A (V_B + chi), the return leg's VB2's other chi; without, both are
 * p.eps, as in the paper, to the last bit. */
export function idealCovarianceElements(T: number, p: Pick<TwoWayParams, "VA" | "VB" | "TA" | "eps">, legs?: LegNoise): {
  VB1: number; VB2: number; VA2: number; VA1: number;
  CB2B1: number; CB1A2: number; CB2A2: number; CB2A1: number; CA2A1: number; chi: number; chiF?: number; chiR?: number;
} {
  const chiF = chiOf(T, legs ? legs[0] : p.eps);
  const chiR = legs ? chiOf(T, legs[1]) : chiF;
  const VB1 = p.VB;
  const VB2 = T * ((1 - p.TA) * p.VA + chiR + T * p.TA * (p.VB + chiF));
  const VA2 = p.TA * p.VA + T * (1 - p.TA) * (p.VB + chiF);
  const VA1 = p.VA;
  const CB2B1 = T * Math.sqrt(p.TA * (p.VB * p.VB - 1));
  const CB1A2 = -Math.sqrt(T * (1 - p.TA) * (p.VB * p.VB - 1));
  const CB2A2 = Math.sqrt(T * (1 - p.TA) * p.TA) * (p.VA - T * (p.VB + chiF));
  const CB2A1 = Math.sqrt(T * (1 - p.TA) * (p.VA * p.VA - 1));
  const CA2A1 = Math.sqrt(p.TA * (p.VA * p.VA - 1));
  const out = { VB1, VB2, VA2, VA1, CB2B1, CB1A2, CB2A2, CB2A1, CA2A1, chi: chiF };
  return legs ? { ...out, chiF, chiR } : out;
}

/** The finite-size adaptive-normalization covariance matrix's individual elements (Eq. (39)); Tmin and σmax² from Eqs. (22)-(23). */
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
  const bracket = Math.sqrt(eta.ab * eta.aa) * p.VA + Math.sqrt(1 - eta.ab) * Math.sqrt(1 - eta.aa)
    - (Tmin * Math.sqrt(eta.bb * eta.ba) * p.VB + Tmin * Math.sqrt(1 - eta.bb) * Math.sqrt(1 - eta.ba) + sigmaMax2 - Tmin);
  const CB2A2 = Math.sqrt(Tmin * (1 - p.TA) * p.TA) * bracket;
  const CB2A1 = Math.sqrt(Tmin * (1 - p.TA) * eta.ab * (p.VA * p.VA - 1));
  const CA2A1 = Math.sqrt(p.TA * eta.aa * (p.VA * p.VA - 1));
  return { VB1, VB2, VA2, VA1, CB2B1, CB1A2, CB2A2, CB2A1, CA2A1 };
}

/** The mutual information I_AB of Eq. (41), with the ηm_AB coefficient; with `legs`, the forward leg's chi is the one
 * Alice's beam splitter passes on (T² T_A (chi + 1)), the return leg's the one added on the way back (T chi). */
export function mutualInformation(T: number, p: Pick<TwoWayParams, "VA" | "TA" | "eps">, etaAb: number, legs?: LegNoise): number {
  const chiF = chiOf(T, legs ? legs[0] : p.eps);
  const chiR = legs ? chiOf(T, legs[1]) : chiF;
  const num = T * T * p.TA * (chiF + 1) + T * chiR + 1 + T * (1 - p.TA) * (etaAb * p.VA + 1 - etaAb);
  const den = T * T * p.TA * (chiF + 1) + T * chiR + 1 + T * (1 - p.TA);
  return Math.log2(num / den);
}

/** The finite-size privacy-amplification term Δ(n) of Eq. (17), dim H_X = 2, ε̄ = ε_PA = 1e-10. */
export function deltaOf(n: number): number {
  return 7 * Math.sqrt(Math.log2(2 / 1e-10) / n) + (2 / n) * Math.log2(1 / 1e-10);
}

/** The paper's reported numerical points (section 4, Figs. 3 to 5), shown as the authors report them. */
export const TWO_WAY_REPORTED = Object.freeze({
  idealMaxKm: 48.27, practicalMaxKm: 38.04, oneWayMaxKm: 25.27, advantagePct: 50,
  excessNoiseRatioAt50Km: 3, etaLong: 0.97, etaLocal: 0.995, N: 1e8,
  tolerableEpsAt30KmAbove: 0.1, oneWayTolerableEpsAt30Km: 0.08,
  tolerableEpsAt50KmAbove: 0.05, oneWayTolerableEpsAt50Km: 0.0182,
});

export type Matrix = number[][];

export function matMul(A: Matrix, B: Matrix): Matrix {
  const n = A.length, m = B[0].length, k = B.length;
  const C = Array.from({ length: n }, () => Array(m).fill(0));
  for (let i = 0; i < n; i++) for (let j = 0; j < m; j++) {
    let s = 0;
    for (let t = 0; t < k; t++) s += A[i][t] * B[t][j];
    C[i][j] = s;
  }
  return C;
}

function transpose(A: Matrix): Matrix {
  return A[0].map((_, j) => A.map((row) => row[j]));
}

/**
 * Eigenvalues and eigenvectors of a real symmetric matrix by the cyclic Jacobi method: each rotation zeroes one
 * off-diagonal pair, and sweeps stop when the off-diagonal part is below 1e-30 of the matrix's square norm. For the
 * 8x8 to 14x14 matrices here this is a few sweeps, accurate to the last digits.
 */
export function jacobiEigen(A: Matrix): { values: number[]; vectors: Matrix } {
  const n = A.length;
  const a = A.map((row) => row.slice());
  const v: Matrix = Array.from({ length: n }, (_, i) => Array.from({ length: n }, (_, j): number => (i === j ? 1 : 0)));
  let norm = 0;
  for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) norm += a[i][j] * a[i][j];
  for (let sweep = 0; sweep < 100; sweep++) {
    let off = 0;
    for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) off += a[i][j] * a[i][j];
    if (off <= 1e-30 * norm) break;
    for (let p = 0; p < n; p++) for (let q = p + 1; q < n; q++) {
      const apq = a[p][q];
      if (apq === 0) continue;
      const theta = (a[q][q] - a[p][p]) / (2 * apq);
      const t = (theta >= 0 ? 1 : -1) / (Math.abs(theta) + Math.sqrt(theta * theta + 1));
      const c = 1 / Math.sqrt(t * t + 1), sn = t * c;
      for (let k = 0; k < n; k++) {
        const akp = a[k][p], akq = a[k][q];
        a[k][p] = c * akp - sn * akq; a[k][q] = sn * akp + c * akq;
      }
      for (let k = 0; k < n; k++) {
        const apk = a[p][k], aqk = a[q][k];
        a[p][k] = c * apk - sn * aqk; a[q][k] = sn * apk + c * aqk;
      }
      for (let k = 0; k < n; k++) {
        const vkp = v[k][p], vkq = v[k][q];
        v[k][p] = c * vkp - sn * vkq; v[k][q] = sn * vkp + c * vkq;
      }
    }
  }
  return { values: a.map((row, i) => row[i]), vectors: v };
}

/**
 * The n symplectic eigenvalues of a 2n x 2n covariance matrix γ, smallest first; null if γ is not positive definite
 * or any of them is below 1 (the uncertainty principle), that is, if γ is not a physical covariance matrix.
 * With S = γ^(1/2), the matrix S Ωᵀ γ Ω S is symmetric with eigenvalues ν_i², each twice (it is minus the square
 * of the antisymmetric S Ω S, whose eigenvalues are ±i ν_i); both steps are symmetric eigenproblems.
 */
export function symplecticEigenvalues(gamma: Matrix, n: number): number[] | null {
  const m = 2 * n;
  const g = jacobiEigen(gamma);
  if (Math.min(...g.values) <= 0) return null;
  const S = Array.from({ length: m }, (_, i) => Array.from({ length: m }, (_, j) => {
    let x = 0;
    for (let k = 0; k < m; k++) x += g.vectors[i][k] * Math.sqrt(g.values[k]) * g.vectors[j][k];
    return x;
  }));
  // Ωᵀ γ Ω for Ω = ⊕ [[0, 1], [-1, 0]]: (Ωᵀ γ Ω)[i][j] = s(i) s(j) γ[i^1][j^1], with s = -1 on x rows and +1 on p rows.
  const sign = (i: number) => (i % 2 === 0 ? -1 : 1);
  const B = Array.from({ length: m }, (_, i) => Array.from({ length: m }, (_, j) => sign(i) * sign(j) * gamma[i ^ 1][j ^ 1]));
  const M = matMul(matMul(S, B), S);
  for (let i = 0; i < m; i++) for (let j = i + 1; j < m; j++) { const x = (M[i][j] + M[j][i]) / 2; M[i][j] = x; M[j][i] = x; }
  const mu = jacobiEigen(M).values.sort((a, b) => a - b);
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    const nu = Math.sqrt(Math.max(0, (mu[2 * i] + mu[2 * i + 1]) / 2));
    if (nu < 1 - 1e-9) return null;
    out.push(nu);
  }
  return out;
}

/** Eq. (26)/(20)'s four-mode covariance matrix as an 8x8 scalar matrix, quadratures [xB2,pB2,xB1,pB1,xA2,pA2,xA1,pA1]. */
export function scalarCovariance(e: {
  VB1: number; VB2: number; VA2: number; VA1: number;
  CB2B1: number; CB1A2: number; CB2A2: number; CB2A1: number; CA2A1: number;
}): Matrix {
  const g = Array.from({ length: 8 }, () => Array(8).fill(0));
  const diag = [e.VB2, e.VB2, e.VB1, e.VB1, e.VA2, e.VA2, e.VA1, e.VA1];
  for (let i = 0; i < 8; i++) g[i][i] = diag[i];
  const pair = (i: number, j: number, v: number) => { g[i][j] = v; g[j][i] = v; };
  pair(0, 2, e.CB2B1); pair(1, 3, -e.CB2B1);
  pair(0, 4, e.CB2A2); pair(1, 5, e.CB2A2);
  pair(0, 6, e.CB2A1); pair(1, 7, -e.CB2A1);
  pair(2, 4, e.CB1A2); pair(3, 5, -e.CB1A2);
  pair(4, 6, e.CA2A1); pair(5, 7, -e.CA2A1);
  return g;
}

/** Eq. (14)'s 14x14 covariance matrix of the seven modes B2X,B2P,B1X,B1P,A2,A1X,A1P after the heterodyne beam splitters. */
export function sevenModeCovariance(e: {
  VB1: number; VB2: number; VA2: number; VA1: number;
  CB2B1: number; CB1A2: number; CB2A2: number; CB2A1: number; CA2A1: number;
}): Matrix {
  const c = Array.from({ length: 14 }, () => Array(14).fill(0));
  const diag2 = (v: number): Matrix => [[v, 0], [0, v]];
  const diagMat = (a: number, b: number): Matrix => [[a, 0], [0, b]];
  const block = (i: number, j: number, B: Matrix) => {
    for (let a = 0; a < 2; a++) for (let b = 0; b < 2; b++) {
      c[2 * i + a][2 * j + b] = B[a][b];
      c[2 * j + b][2 * i + a] = B[b][a];
    }
  };
  block(0, 0, diag2((1 + e.VB2) / 2)); block(1, 1, diag2((1 + e.VB2) / 2));
  block(2, 2, diag2((1 + e.VB1) / 2)); block(3, 3, diag2((1 + e.VB1) / 2));
  block(4, 4, diag2(e.VA2)); block(5, 5, diag2((1 + e.VA1) / 2)); block(6, 6, diag2((1 + e.VA1) / 2));
  block(0, 1, diag2((1 - e.VB2) / 2));
  const c1 = diagMat(e.CB2B1 / 2, -e.CB2B1 / 2);
  block(0, 2, c1); block(0, 3, diagMat(-c1[0][0], -c1[1][1])); block(1, 2, diagMat(-c1[0][0], -c1[1][1])); block(1, 3, c1);
  const c2 = diag2(e.CB2A2 / Math.SQRT2);
  block(0, 4, c2); block(1, 4, diagMat(-c2[0][0], -c2[1][1]));
  const c3 = diagMat(e.CB2A1 / 2, -e.CB2A1 / 2);
  block(0, 5, c3); block(0, 6, diagMat(-c3[0][0], -c3[1][1])); block(1, 5, diagMat(-c3[0][0], -c3[1][1])); block(1, 6, c3);
  block(2, 3, diag2((1 - e.VB1) / 2));
  const c4 = diagMat(e.CB1A2 / Math.SQRT2, -e.CB1A2 / Math.SQRT2);
  block(2, 4, c4); block(3, 4, diagMat(-c4[0][0], -c4[1][1]));
  const c5 = diagMat(e.CA2A1 / Math.SQRT2, -e.CA2A1 / Math.SQRT2);
  block(4, 5, c5); block(4, 6, diagMat(-c5[0][0], -c5[1][1]));
  block(5, 6, diag2((1 - e.VA1) / 2));
  return c;
}

/** Eqs. (45)-(47): reorder Eq. (14) to B2X,B1X,B1P,B2P,A2,A1X,A1P, apply gamma_k to B2X/B1X and B1P/B2P, leave A2,A1X,A1P; k carries √ηm_BB (Eq. (47)). */
export function transformedCovariance(e: {
  VB1: number; VB2: number; VA2: number; VA1: number;
  CB2B1: number; CB1A2: number; CB2A2: number; CB2A1: number; CA2A1: number;
}, T: number, TA: number, VB: number, etaBB = 1): Matrix {
  const c = sevenModeCovariance(e);
  const perm = [0, 1, 4, 5, 6, 7, 2, 3, 8, 9, 10, 11, 12, 13];
  const cin = perm.map((i) => perm.map((j) => c[i][j]));
  const k = T * Math.sqrt(TA) * Math.sqrt(etaBB) * Math.sqrt((VB - 1) / (VB + 1));
  const gk = [[1, 0, -k, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, k, 0, 1]];
  const u = Array.from({ length: 14 }, () => Array(14).fill(0));
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) u[i][j] = gk[i][j];
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) u[4 + i][4 + j] = gk[i][j];
  for (let i = 8; i < 14; i++) u[i][i] = 1;
  return matMul(matMul(u, cin), transpose(u));
}

/** Eq. (48): modes B3,B5,A2,A1X,A1P conditioned on xB (x quadrature of B4) and pB (p quadrature of B6).
 * Eq. (45)'s output order is B4,B3,B5,B6,A2,A1X,A1P, so B5 is [4,5] and B6 is [6,7]. */
export function conditionalCovariance(ab: Matrix): Matrix {
  const rem = [2, 3, 4, 5, 8, 9, 10, 11, 12, 13];
  const b4 = [0, 1], b6 = [6, 7];
  const block = (rows: number[], cols: number[]) => rows.map((r) => cols.map((c) => ab[r][c]));
  const cb4 = block(rem, b4), cb6 = block(rem, b6);
  const gb4 = block(b4, b4), gb6 = block(b6, b6);
  const out = block(rem, rem);
  for (let i = 0; i < 10; i++) for (let j = 0; j < 10; j++) {
    out[i][j] -= cb4[i][0] * cb4[j][0] / gb4[0][0];
    out[i][j] -= cb6[i][1] * cb6[j][1] / gb6[1][1];
  }
  return out;
}

/** Eq. (44): G(lambda). */
export function gOf(lam: number): number {
  if (lam <= 1) return 0;
  const a = (lam + 1) / 2, b = (lam - 1) / 2;
  return a * Math.log2(a) - b * Math.log2(b);
}

/** Eqs. (42)-(49) on the ideal covariance matrix Eqs. (26)-(27). */
export function holevoIdeal(T: number, p: Pick<TwoWayParams, "VA" | "VB" | "TA" | "eps">, legs?: LegNoise): {
  symplectic: number[]; entropyE: number; conditionalSymplectic: number[]; entropyCond: number; holevo: number;
} | null {
  const e = idealCovarianceElements(T, p, legs);
  const l = symplecticEigenvalues(scalarCovariance(e), 4);
  if (l === null) return null;
  const ab = transformedCovariance(e, T, p.TA, p.VB);
  const lc = symplecticEigenvalues(conditionalCovariance(ab), 5);
  if (lc === null) return null;
  const se = l.reduce((s, x) => s + gOf(x), 0);
  const sc = lc.reduce((s, x) => s + gOf(x), 0);
  return { symplectic: l, entropyE: se, conditionalSymplectic: lc, entropyCond: sc, holevo: se - sc };
}

/** Eqs. (42)-(49) on the finite-size covariance matrix Eqs. (29) and (39); null when that matrix is not physical. */
export function holevoFan(Tmin: number, sigmaMax2: number, p: Pick<TwoWayParams, "VA" | "VB" | "TA" | "eps" | "lengthKm" | "alphaDbPerKm">,
                          eta: { aa: number; ab: number; ba: number; bb: number }): {
  symplectic: number[]; entropyE: number; conditionalSymplectic: number[]; entropyCond: number; holevo: number;
} | null {
  const e = fanCovarianceElements(Tmin, sigmaMax2, p, eta);
  const l = symplecticEigenvalues(scalarCovariance(e), 4);
  if (l === null) return null;
  const T = transmittanceOf(p);
  const ab = transformedCovariance(e, T, p.TA, p.VB, eta.bb);
  const lc = symplecticEigenvalues(conditionalCovariance(ab), 5);
  if (lc === null) return null;
  const se = l.reduce((s, x) => s + gOf(x), 0);
  const sc = lc.reduce((s, x) => s + gOf(x), 0);
  return { symplectic: l, entropyE: se, conditionalSymplectic: lc, entropyCond: sc, holevo: se - sc };
}


/** Everything the page shows for one set of parameters. */
export function twoWaySummary(p: TwoWayParams): {
  T: number; chi: number; eta: { aa: number; ab: number; ba: number; bb: number }; sigmaSnu: number;
  bounds: { tMin: number; sigmaMax2: number; z: number; sigma2: number };
  ideal: ReturnType<typeof idealCovarianceElements>;
  fan: ReturnType<typeof fanCovarianceElements>;
  iab: number; iabIdeal: number; delta: number;
  holevoIdeal: ReturnType<typeof holevoIdeal>;
  holevoFan: ReturnType<typeof holevoFan>;
  idealRate: number | null; finiteRate: number | null;
} {
  const T = transmittanceOf(p);
  const eta = modeCoefficients(p);
  const bounds = finiteSizeBounds(T, p.eps, p);
  const ideal = idealCovarianceElements(T, p);
  const fan = fanCovarianceElements(bounds.tMin * bounds.tMin, bounds.sigmaMax2, p, eta);
  const iab = mutualInformation(T, p, eta.ab);
  // The ideal scenario is perfect mode matching and the asymptotic regime (the paper's section 4): ηm_AB = 1.
  const iabIdeal = mutualInformation(T, p, 1);
  const n = Math.max(0, p.N - p.m);
  const delta = n > 0 ? deltaOf(n) : Infinity;
  const holevoIdealV = holevoIdeal(T, p);
  const holevoFanV = holevoFan(bounds.tMin * bounds.tMin, bounds.sigmaMax2, p, eta);
  const idealRate = holevoIdealV ? p.beta * iabIdeal - holevoIdealV.holevo : null;
  // Eq. (16): K_finite = (n/N) [β_R I_AB − (S_BE)_εPE − Δ(n)], all three terms inside the bracket.
  const finiteRate = n > 0 && holevoFanV ? (n / p.N) * (p.beta * iab - holevoFanV.holevo - delta) : null;
  return { T, chi: chiOf(T, p.eps), eta, sigmaSnu: snuNormalization(p), bounds, ideal, fan, iab, iabIdeal, delta,
           holevoIdeal: holevoIdealV, holevoFan: holevoFanV, idealRate, finiteRate };
}

/** This page's assumption, not the paper's: the ideal-scenario rate (perfect mode matching, asymptotic) with each leg's
 * own excess noise; null when the matrix is not physical. With legs = [eps, eps] it is rateAt(p, "ideal"). */
export function idealRateWithLegs(p: TwoWayParams, legs: LegNoise): number | null {
  const T = transmittanceOf(p);
  const h = holevoIdeal(T, p, legs);
  return h === null ? null : p.beta * mutualInformation(T, p, 1, legs) - h.holevo;
}

/**
 * This page's assumption: each leg's Raman noise, referred to its input, from the classical channels in tab C's fibre
 * (the shared section's channels, forwardChannels running Alice to Bob and backwardChannels Bob to Alice, as on tab A).
 * The return leg (Alice to Bob) has forwardChannels with it and backwardChannels against it; the forward leg (Bob to
 * Alice) the other way round. Length and loss are tab C's own. Returns [xi_f, xi_r].
 */
export function legRaman(p: Pick<TwoWayParams, "lengthKm" | "alphaDbPerKm">, wdm: CvParams): [number, number] {
  const q = { ...wdm, alphaDbPerKm: p.alphaDbPerKm };
  const [withR, againstR] = ramanTerms(q, p.lengthKm);
  const [withF, againstF] = ramanTerms({ ...q, forwardChannels: wdm.backwardChannels, backwardChannels: wdm.forwardChannels }, p.lengthKm);
  return [withF + againstF, withR + againstR];
}

/** The upper end of the lengths the longest-fibre search looks at (km), and the halvings of each search. */
export const MAX_DISTANCE_SEARCH_KM = 200;
export const SEARCH_HALVINGS = 50;

/** The ideal rate (ηm = 1, asymptotic) or the finite-size rate of Eq. (16) at p; null when the matrix is not physical. */
export function rateAt(p: TwoWayParams, scenario: "ideal" | "practical"): number | null {
  const T = transmittanceOf(p);
  if (scenario === "ideal") {
    const h = holevoIdeal(T, p);
    return h === null ? null : p.beta * mutualInformation(T, p, 1) - h.holevo;
  }
  const eta = modeCoefficients(p);
  const n = Math.max(0, p.N - p.m);
  if (n <= 0) return null;
  const b = finiteSizeBounds(T, p.eps, p);
  const h = holevoFan(b.tMin * b.tMin, b.sigmaMax2, p, eta);
  return h === null ? null : (n / p.N) * (p.beta * mutualInformation(T, p, eta.ab) - h.holevo - deltaOf(n));
}

function bisect(f: (x: number) => number, lo: number, hi: number): number | null {
  if (f(lo) <= 0 || f(hi) > 0) return null;
  for (let i = 0; i < SEARCH_HALVINGS; i++) {
    const mid = (lo + hi) / 2;
    if (f(mid) > 0) lo = mid; else hi = mid;
  }
  return (lo + hi) / 2;
}

/**
 * The longest fibre with a positive rate in the ideal or the finite-size scenario, by bisection on [0, 200] km, as
 * tools/cvqkd_two_way.py's max_distance_km; null when there is no key at 0 km or still key at 200 km.
 */
export function maxDistanceKm(p: TwoWayParams, scenario: "ideal" | "practical"): number | null {
  return bisect((lengthKm) => rateAt({ ...p, lengthKm }, scenario) ?? -1, 0, MAX_DISTANCE_SEARCH_KM);
}

/** The most tolerable excess noise at a length (the paper's Fig. 5), by bisection on ε in [0, 1]. */
export function maxExcessNoise(p: TwoWayParams, lengthKm: number, scenario: "ideal" | "practical" = "practical"): number | null {
  return bisect((eps) => rateAt({ ...p, lengthKm, eps }, scenario) ?? -1, 0, 1);
}

/** What the page sets beside the paper's reported points: the same quantities, computed at the reader's parameters. */
export function twoWayReproduction(p: TwoWayParams): {
  idealMaxKm: number | null; practicalMaxKm: number | null; tolerableEpsAt30Km: number | null; tolerableEpsAt50Km: number | null;
} {
  // The paper's Fig. 5 keeps the fibre's coefficient for all four, to compare with the one-way protocol fairly (section 4).
  const fig5 = { ...p, etaLocal: p.etaLong };
  return {
    idealMaxKm: maxDistanceKm(p, "ideal"), practicalMaxKm: maxDistanceKm(p, "practical"),
    tolerableEpsAt30Km: maxExcessNoise(fig5, 30), tolerableEpsAt50Km: maxExcessNoise(fig5, 50),
  };
}
