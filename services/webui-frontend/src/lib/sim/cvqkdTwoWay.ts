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
 * (31)) is evaluated on the ideal covariance matrix (Eqs. (17)-(18)): S(E) - S(E|xB,pB) from the symplectic
 * eigenvalues of the seven-mode covariance matrix after the gamma_k transform (Eqs. (27)-(29)) and the conditional
 * covariance of Eq. (30). The finite-size covariance matrix (Eqs. (20)-(21)) is not positive semidefinite at the
 * paper's own parameters, so its symplectic eigenvalues are complex and the practical Holevo bound cannot be
 * evaluated as written; the reported numerical points (48.27 km ideal, 31.38 km practical, 25.27 km one-way,
 * about 24 % higher, about three times the excess-noise tolerance at 50 km) are shown as the authors report them,
 * not computed. tools/cvqkd_two_way.py is the reference and writes cvqkdTwoWayGolden.json.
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
  const CB2A2 = Math.sqrt(T * (1 - p.TA) * p.TA) * (p.VA - T * (p.VB + chi));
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

type Matrix = number[][];

function matMul(A: Matrix, B: Matrix): Matrix {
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

function trace(A: Matrix): number {
  let s = 0;
  for (let i = 0; i < A.length; i++) s += A[i][i];
  return s;
}

/** Characteristic polynomial of A: x^n + c1 x^(n-1) + ... + cn, from Newton identities on traces of A^k. */
function characteristicPolynomial(A: Matrix): number[] {
  const n = A.length;
  const p = [0];
  let M = A;
  for (let k = 1; k <= n; k++) { p[k] = trace(M); M = matMul(M, A); }
  const c = [1];
  for (let k = 1; k <= n; k++) {
    let s = p[k];
    for (let i = 1; i < k; i++) s += c[i] * p[k - i];
    c[k] = -s / k;
  }
  return c;
}

interface Complex { re: number; im: number }
function cMul(a: Complex, b: Complex): Complex { return { re: a.re * b.re - a.im * b.im, im: a.re * b.im + a.im * b.re }; }
function cSub(a: Complex, b: Complex): Complex { return { re: a.re - b.re, im: a.im - b.im }; }
function cDiv(a: Complex, b: Complex): Complex {
  const d = b.re * b.re + b.im * b.im;
  return { re: (a.re * b.re + a.im * b.im) / d, im: (a.im * b.re - a.re * b.im) / d };
}
function evalPoly(c: number[], z: Complex): Complex {
  let re = c[0], im = 0;
  for (let k = 1; k < c.length; k++) {
    const nr = re * z.re - im * z.im + c[k];
    const ni = re * z.im + im * z.re;
    re = nr; im = ni;
  }
  return { re, im };
}

/** Durand-Kerner roots of a real polynomial, coefficients descending. */
function polynomialRoots(c: number[]): Complex[] {
  const n = c.length - 1;
  let max = 1;
  for (const x of c) max = Math.max(max, Math.abs(x));
  const R = Math.pow(max, 1 / n) + 1;
  let roots: Complex[] = [];
  for (let i = 0; i < n; i++) {
    const ang = 2 * Math.PI * i / n;
    roots.push({ re: R * Math.cos(ang), im: R * Math.sin(ang) });
  }
  for (let it = 0; it < 200; it++) {
    let maxDelta = 0;
    const next: Complex[] = [];
    for (let i = 0; i < n; i++) {
      const pv = evalPoly(c, roots[i]);
      let den: Complex = { re: 1, im: 0 };
      for (let j = 0; j < n; j++) if (j !== i) den = cMul(den, cSub(roots[i], roots[j]));
      const q = cDiv(pv, den);
      const nr = cSub(roots[i], q);
      maxDelta = Math.max(maxDelta, Math.hypot(q.re, q.im));
      next.push(nr);
    }
    roots = next;
    if (maxDelta < 1e-12) break;
  }
  return roots;
}

/** The n positive symplectic eigenvalues of a 2n x 2n covariance matrix; null if the matrix is not physical. */
export function symplecticEigenvalues(gamma: Matrix, n: number): number[] | null {
  const omega = Array.from({ length: 2 * n }, () => Array(2 * n).fill(0));
  for (let i = 0; i < 2 * n; i += 2) { omega[i][i + 1] = 1; omega[i + 1][i] = -1; }
  const roots = polynomialRoots(characteristicPolynomial(matMul(omega, gamma)));
  const out: number[] = [];
  for (const r of roots) {
    if (Math.abs(r.re) > 1e-7) return null;
    if (r.im > 0) out.push(r.im);
  }
  if (out.length !== n) return null;
  return out.sort((a, b) => a - b);
}

/** Eq. (17)/(20)'s four-mode covariance matrix as an 8x8 scalar matrix, quadratures [xB2,pB2,xB1,pB1,xA2,pA2,xA1,pA1]. */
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

/** Eq. (5)'s 14x14 covariance matrix of the seven modes B2X,B2P,B1X,B1P,A2,A1X,A1P after the heterodyne beam splitters. */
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

/** Eqs. (27)-(29): reorder Eq. (5) to B2X,B1X,B1P,B2P,A2,A1X,A1P, apply gamma_k to B2X/B1X and B1P/B2P, leave A2,A1X,A1P. */
export function transformedCovariance(e: {
  VB1: number; VB2: number; VA2: number; VA1: number;
  CB2B1: number; CB1A2: number; CB2A2: number; CB2A1: number; CA2A1: number;
}, T: number, TA: number, VB: number): Matrix {
  const c = sevenModeCovariance(e);
  const perm = [0, 1, 4, 5, 6, 7, 2, 3, 8, 9, 10, 11, 12, 13];
  const cin = perm.map((i) => perm.map((j) => c[i][j]));
  const k = T * Math.sqrt(TA) * Math.sqrt((VB - 1) / (VB + 1));
  const gk = [[1, 0, -k, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, k, 0, 1]];
  const u = Array.from({ length: 14 }, () => Array(14).fill(0));
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) u[i][j] = gk[i][j];
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) u[4 + i][4 + j] = gk[i][j];
  for (let i = 8; i < 14; i++) u[i][i] = 1;
  return matMul(matMul(u, cin), transpose(u));
}

/** Eq. (30): modes B3,B5,A2,A1X,A1P conditioned on xB (x quadrature of B4) and pB (p quadrature of B6). */
export function conditionalCovariance(ab: Matrix): Matrix {
  const rem = [2, 3, 6, 7, 8, 9, 10, 11, 12, 13];
  const b4 = [0, 1], b6 = [4, 5];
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

/** Eq. (26): G(lambda). */
export function gOf(lam: number): number {
  if (lam <= 1) return 0;
  const a = (lam + 1) / 2, b = (lam - 1) / 2;
  return a * Math.log2(a) - b * Math.log2(b);
}

/** Eqs. (24)-(31) on the ideal covariance matrix Eqs. (17)-(18). */
export function holevoIdeal(T: number, p: Pick<TwoWayParams, "VA" | "VB" | "TA" | "eps">): {
  symplectic: number[]; entropyE: number; conditionalSymplectic: number[]; entropyCond: number; holevo: number;
} | null {
  const e = idealCovarianceElements(T, p);
  const l = symplecticEigenvalues(scalarCovariance(e), 4);
  if (l === null) return null;
  const ab = transformedCovariance(e, T, p.TA, p.VB);
  const lc = symplecticEigenvalues(conditionalCovariance(ab), 5);
  if (lc === null) return null;
  const se = l.reduce((s, x) => s + gOf(x), 0);
  const sc = lc.reduce((s, x) => s + gOf(x), 0);
  return { symplectic: l, entropyE: se, conditionalSymplectic: lc, entropyCond: sc, holevo: se - sc };
}

/** Eqs. (24)-(31) on the finite-size covariance matrix Eqs. (20)-(21); null when that matrix is not physical. */
export function holevoFan(Tmin: number, sigmaMax2: number, p: Pick<TwoWayParams, "VA" | "VB" | "TA" | "eps" | "lengthKm" | "alphaDbPerKm">,
                          eta: { aa: number; ab: number; ba: number; bb: number }): {
  symplectic: number[]; entropyE: number; conditionalSymplectic: number[]; entropyCond: number; holevo: number;
} | null {
  const e = fanCovarianceElements(Tmin, sigmaMax2, p, eta);
  const l = symplecticEigenvalues(scalarCovariance(e), 4);
  if (l === null) return null;
  const T = transmittanceOf(p);
  const ab = transformedCovariance(e, T, p.TA, p.VB);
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
  iab: number; delta: number;
  holevoIdeal: ReturnType<typeof holevoIdeal>;
  holevoFan: ReturnType<typeof holevoFan>;
} {
  const T = transmittanceOf(p);
  const eta = modeCoefficients(p);
  const bounds = finiteSizeBounds(T, p.eps, p);
  const ideal = idealCovarianceElements(T, p);
  const fan = fanCovarianceElements(bounds.tMin * bounds.tMin, bounds.sigmaMax2, p, eta);
  const iab = mutualInformation(T, p, eta.ab);
  const n = Math.max(1, p.N - p.m);
  const holevoIdealV = holevoIdeal(T, p);
  const holevoFanV = holevoFan(bounds.tMin * bounds.tMin, bounds.sigmaMax2, p, eta);
  return { T, chi: chiOf(T, p.eps), eta, sigmaSnu: snuNormalization(p), bounds, ideal, fan, iab, delta: deltaOf(n),
           holevoIdeal: holevoIdealV, holevoFan: holevoFanV };
}
