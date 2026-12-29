/**
 * Key rates for a finite number of signals, beside the asymptotic ones of protocolRates.ts, for the dotted curves on
 * /qkd-protocols. A teaching model in the browser, like the rest of the page. docs/keyrate.md section 9.8 has the formulas,
 * what each was held to, and what the three do not share.
 *
 * `signals` is always the number sent: pulses for BB84, pulses of the pair source for BBM92, pairs of pulses for MDI-QKD.
 * Counts are the expected ones of the channel model, as in the papers' own simulations. The functions return what the formula
 * gives, below zero where there is no key, so that a search has a slope to follow; `finiteRates` clips to zero.
 */
import { H2, limCountsFromChannel, limKeyLength } from "./keyrate";
import {
  backgroundPerSide, bbm92GainQber, besselI0, fibreTransmittance, mdiGainRect, ratePoint, type RateParams, type RateProtocol,
} from "./protocolRates";

/** The failure probability of the BB84 and the BBM92 key. BB84's correctness has 1e-15 of its own, as in config/qkd_params.yaml. */
export const FINITE_EPS = 1e-10;
const BB84_EPS_COR = 1e-15;
/** The two-sided Gaussian tail of 1e-10, in standard deviations: how far each MDI-QKD count is moved against the key. */
export const MDI_DEVIATIONS = 6.47;

// ---- Decoy-state BB84: Lim et al., arXiv:1311.7129, Eqs. (1)-(5), in keyrate.ts -----------
/** Two decoys, the weaker one the vacuum. `qx` is each side's probability of the basis that gives the key. */
export interface Bb84Settings { mu: number; nu: number; pMu: number; pNu: number; qx: number }

export function bb84FiniteRate(eta: number, y0: number, eD: number, f: number, signals: number, { mu, nu, pMu, pNu, qx }: Bb84Settings): number {
  if (!(nu < mu)) return -Infinity;
  const mus = [mu, nu, 0], ps = [pMu, pNu, 1 - pMu - pNu];
  const counts = limCountsFromChannel({ N: signals, qx, mus, ps, Y0: y0, etaTotal: eta, eD });
  return limKeyLength({ ...counts, mus, ps, epsSec: FINITE_EPS, epsCor: BB84_EPS_COR, fEC: f }).ellRaw / signals;
}

// ---- BBM92: Lim, Xu, Pan and Ekert, arXiv:2009.04882v2 (PRL 126, 100501), Theorem 1 with Lemma 2 -----------
/**
 * The key's length from `n` bits, with `k` more compared to bound its errors: the largest l that the paper's Eq. (1),
 * 2^-t + 2 eps_pe + eps_pa <= eps, allows, with 2^-t = eps / 100 as there. eps_pe^2 is the sum of Lemma 2's two terms.
 * `share` is the part of eps that eps_pe takes and `split` the first term's part of eps_pe^2: they stand for the paper's
 * nu and xi, and any choice of them between 0 and 1 is a sound one.
 */
export function bbm92KeyLength(n: number, k: number, qber: number, f: number, eps: number, share: number, split: number): number {
  const m = n + k, epsCor = eps / 100;
  const epsPe = (share * (eps - epsCor)) / 2, epsPa = (1 - share) * (eps - epsCor);
  const xi = Math.sqrt(((n + 1) * -Math.log(split * epsPe ** 2)) / (2 * m * k));
  const errors = m * (qber + xi);
  const gamma = 1 / (errors + 1) + 1 / (m - errors + 1);
  const nu = xi + Math.sqrt(1 - Math.log((1 - split) * epsPe ** 2) / (2 * gamma)) / n;
  if (!(qber + nu < 0.5)) return -Infinity;
  return n * (1 - H2(qber + nu) - f * H2(qber)) + Math.log2(epsCor) + 2 * Math.log2(2 * epsPa);
}

// ---- MDI-QKD: Xu, Xu and Lo, arXiv:1406.0188v1 (PRA 89, 052333), Eq. (1) with two decoys, Eqs. (A5) and (A6) -----------
/** The gain and the error rate of a pair of intensities in the key basis Z and in X. */
export type MdiGains = Record<"z" | "x", (muA: number, muB: number) => { q: number; e: number }>;
/**
 * Alice's signal and decoy intensities and Bob's, in one ratio; the other decoy is the vacuum. `pMu` and `pNu` are the
 * probabilities of the two, and `xMu`, `xNu`, `x0` those of X given the intensity, the same on both sides.
 */
export interface MdiSettings {
  muA: number; nuA: number; muB: number; nuB: number; pMu: number; pNu: number; xMu: number; xNu: number; x0: number;
}

/** Ma and Razavi (2012), Eqs. (B7), (B12) and (B16): the gain and the error in the diagonal basis, with the fake announcements of protocolRates.ts. */
export function mdiGainDiag(etaA: number, etaB: number, muA: number, muB: number, pd: number, eD: number, pF = 0): { q: number; e: number } {
  const y = (1 - pd) * Math.exp(-(etaA * muA + etaB * muB) / 4);
  const x = Math.sqrt(etaA * muA * etaB * muB) / 2;
  const i2 = besselI0(2 * x);
  const honest = 2 * y * y * (1 + 2 * y * y - 4 * y * besselI0(x) + i2);
  const q = honest + pF;
  return { q, e: q > 0 ? (0.5 * q - 2 * (0.5 - eD) * y * y * (i2 - 1)) / q : 0.5 };
}

export function mdiFiniteRate(gains: MdiGains, s: MdiSettings, f: number, signals: number, deviations = MDI_DEVIATIONS): number {
  const { muA, nuA, muB, nuB, pMu, pNu, xMu, xNu, x0 } = s, p0 = 1 - pMu - pNu;
  const a = [muA, nuA, 0], b = [muB, nuB, 0];
  const chosen = { x: [pMu * xMu, pNu * xNu, p0 * x0], z: [pMu * (1 - xMu), pNu * (1 - xNu), p0 * (1 - x0)] };
  /** e^(a + b) times the gain, or the gain of the errors, moved up or down by the deviation of its count. */
  const moved = (basis: "x" | "z", i: number, j: number, sign: 1 | -1, ofErrors = false) => {
    const { q, e } = gains[basis](a[i], b[j]);
    const v = ofErrors ? q * e : q;
    return Math.exp(a[i] + b[j]) * (v + sign * deviations * Math.sqrt(v / (signals * chosen[basis][i] * chosen[basis][j])));
  };
  // Eq. (A5) at omega = 0, written for two arms: with muA / muB = nuA / nuB no term but Y11's is left with a plus sign.
  const y11 = (basis: "x" | "z") => {
    const vacuum = moved(basis, 2, 2, -1);
    const weak = moved(basis, 1, 1, -1) - moved(basis, 1, 2, 1) - moved(basis, 2, 1, 1) + vacuum;
    const strong = moved(basis, 0, 0, 1) - moved(basis, 0, 2, -1) - moved(basis, 2, 0, -1) + vacuum;
    return ((muA / (nuA * nuB)) * weak - (nuA / (muA * muB)) * strong) / (muA - nuA);
  };
  const yZ = y11("z"), yX = y11("x");
  if (!(nuA < muA && yZ > 0 && yX > 0)) return -Infinity;
  const e11 = (moved("x", 1, 1, 1, true) - moved("x", 1, 2, -1, true) - moved("x", 2, 1, -1, true) + moved("x", 2, 2, 1, true))
    / (nuA * nuB * yX); // (A6)
  if (!(e11 < 0.5)) return -Infinity;
  const { q, e } = gains.z(muA, muB);
  return chosen.z[0] ** 2 * (muA * muB * Math.exp(-muA - muB) * yZ * (1 - H2(e11)) - f * q * H2(e));
}

// ---- The settings, chosen afresh at each length -----------
/** The best point of `fn` near `start`: steps in one coordinate at a time, halved when none of them helps. */
export function climb(fn: (at: number[]) => number, start: number[], step = 0.4): { at: number[]; value: number } {
  let at = start, value = fn(at);
  for (; step > 2e-3; step /= 2) {
    for (let sweeps = 0, better = true; better && sweeps < 200; sweeps++) {
      better = false;
      for (let i = 0; i < at.length; i++) for (const d of [step, -step]) {
        const next = at.map((x, j) => (j === i ? x + d : x)), v = fn(next);
        if (v > value) { at = next; value = v; better = true; }
      }
    }
  }
  return { at, value };
}

/** Any real number as a probability, and back. */
const prob = (x: number): number => 1 / (1 + Math.exp(-x));
const logit = (p: number): number => Math.log(p / (1 - p));
/** Two real numbers as the probabilities of two of three choices. */
const twoOfThree = (a: number, b: number): [number, number] => {
  const sum = 1 + Math.exp(a) + Math.exp(b);
  return [Math.exp(a) / sum, Math.exp(b) / sum];
};

/** The finite rate as a function of real coordinates, and where to start from. */
function searchOf(protocol: RateProtocol, km: number, p: RateParams, relayShare: number, pF: number, signals: number, intensity: number): { rate: (x: number[]) => number; starts: number[][] } {
  const y0 = backgroundPerSide(p.pd);
  if (protocol === "bb84") {
    const eta = p.etaD * fibreTransmittance(p.alphaDbPerKm, km);
    return {
      rate: ([mu, nu, a, b, qx]) => {
        const [pMu, pNu] = twoOfThree(a, b);
        return bb84FiniteRate(eta, y0, p.eD, p.f, signals, { mu: Math.exp(mu), nu: Math.exp(nu), pMu, pNu, qx: prob(qx) });
      },
      starts: [[Math.log(0.8 * intensity), Math.log(0.2 * intensity), 1.5, 0.5, logit(0.9)]],
    };
  }
  const etaA = p.etaD * fibreTransmittance(p.alphaDbPerKm, km * relayShare);
  const etaB = p.etaD * fibreTransmittance(p.alphaDbPerKm, km * (1 - relayShare));
  if (protocol === "bbm92") {
    return {
      rate: ([lambda, px, share, split]) => {
        const { q, e } = bbm92GainQber(etaA, etaB, Math.exp(lambda), y0, p.eD);
        // The key from one basis and the errors from the other: pX^2 and (1 - pX)^2 of the coincidences.
        const n = signals * q * prob(px) ** 2, k = signals * q * prob(-px) ** 2;
        return bbm92KeyLength(n, k, e, p.f, FINITE_EPS, prob(share), prob(split)) / signals;
      },
      starts: [[Math.log(intensity), logit(0.8), 1, 0]],
    };
  }
  const ratio = etaA / etaB;
  const gains: MdiGains = {
    z: (a, b) => mdiGainRect(etaA, etaB, a, b, p.pd, p.eD, pF), x: (a, b) => mdiGainDiag(etaA, etaB, a, b, p.pd, p.eD, pF),
  };
  return {
    rate: ([m, n, a, b, xMu, xNu, x0]) => {
      const [pMu, pNu] = twoOfThree(a, b), muA = Math.exp(m), nuA = Math.exp(n);
      return mdiFiniteRate(gains, { muA, nuA, muB: muA * ratio, nuB: nuA * ratio, pMu, pNu, xMu: prob(xMu), xNu: prob(xNu), x0: prob(x0) }, p.f, signals);
    },
    // For many signals, and for few, where the decoys take most of the pulses.
    starts: [[Math.log(0.6 * intensity), Math.log(0.12 * intensity), 1.6, 0.9, logit(0.05), logit(0.7), logit(0.8)],
      [Math.log(0.6 * intensity), Math.log(0.18 * intensity), 0, 1, logit(0.35), logit(0.75), logit(0.9)]],
  };
}

/**
 * Bits per signal sent at each length, one length at a time, so that a page can stop between two. The lengths must rise:
 * each search starts from the settings of the length before, and past the last key there is none. A search that finds no key
 * is made again from every start first, since a point without key need not be near one with it.
 */
export function* finiteRates(protocol: RateProtocol, lengths: readonly number[], p: RateParams, relayShare: number, pF: number, signals: number): Generator<number> {
  let at: number[] | null = null, ended = false;
  for (const km of lengths) {
    const { intensity } = ratePoint(protocol, km, p, relayShare, pF);
    if (ended || intensity === null) { yield 0; continue; }
    const { rate, starts } = searchOf(protocol, km, p, relayShare, pF, signals, intensity);
    let best = climb(rate, at ?? starts[0], at ? 0.1 : 0.4);
    for (const start of best.value > 0 ? [] : starts) {
      const again = climb(rate, start);
      if (again.value > best.value) best = again;
    }
    ended = !(best.value > 0);
    at = best.at;
    yield Math.max(0, best.value);
  }
}
