/**
 * /cv-qkd's run, held to what it says of itself (docs/keyrate.md section 10.6).
 *
 * The thresholds below were written before the engine was first run against them
 * (2026-12-13), from the closed forms and from the size of each sample, and are not
 * fitted to what it then gave:
 *
 *   estimators  over B seeded blocks the mean of each estimator is within
 *               SE_LIMIT = 4 standard errors of the true value, the standard error
 *               from the estimator's closed-form variance;
 *   coverage    each one-sided bound holds in its nominal share of blocks, within
 *               4 sqrt(p (1 - p) / B) of p;
 *   drawing     the sums of a block drawn at once and the sums of every symbol drawn
 *               agree in distribution: two-sample Kolmogorov-Smirnov, 1,000 blocks
 *               each, D below its 0.1 % critical value, 0.0872; a link whose noise
 *               is 5 % larger must be told apart, D above 0.3;
 *   finite size the finite-size rate is never above the asymptotic rate of
 *               cvqkdWdm.ts, rises with the block, and at 1e12 symbols is within
 *               1 % of it per kept symbol;
 *   no key      a block whose worst case leaves no key gives 0 bits, and says why;
 *   the twin    tools/cvqkd_run.py's golden file, to a relative 1e-9.
 *
 * The finite-size tolerance was set knowing the closed form's value (a scratch
 * evaluation of the formula had been used to choose the default block size); the
 * others were set with no draw seen.
 */
import { describe, expect, it } from "vitest";

import golden from "./cvqkdRunGolden.json";
import {
  BLOCK_SYMBOLS_MAX, BLOCK_SYMBOLS_MIN, EPSILONS, KEY_DIMENSION, PER_SYMBOL_MAX, RUN_DEFAULTS, Rng, SHOWN_SYMBOLS,
  WORST_CASE_STEPS, addStats, asymptoticRate, blockSeed, blockSplit, drawStats, estimate, expectedFiniteRate,
  expectedStats, finiteRate, finiteSizeDelta, holevoAt, linearModel, linkAt, normalQuantile, normalUpperQuantile,
  quadraturesPerSymbol, runBlock, type BlockStats, type Estimates, type RateTerms, type RunLink, type RunSettings,
} from "./cvqkdRun";
import { PAGE_DEFAULTS, PAGE_LENGTH_KM, gg02Terms, type Detection } from "./cvqkdWdm";

// ---- the thresholds, written first ----
const SE_LIMIT = 4;
const KS_ALPHA_001 = Math.sqrt(-Math.log(0.001 / 2) / 2); // 1.9495
const KS_BLOCKS = 1000;
const KS_LIMIT = KS_ALPHA_001 * Math.sqrt(2 / KS_BLOCKS); // 0.0872
const KS_CONTROL_AT_LEAST = 0.3;
const TWIN_REL = 1e-9;
const CONVERGED_WITHIN = 0.01; // of the asymptotic rate, per kept symbol, at 1e12 symbols
const SEED = 20261213;

const DETECTIONS: Detection[] = ["homodyne", "heterodyne"];
const at20 = (detection: Detection): RunLink => linkAt({ ...PAGE_DEFAULTS, detection }, PAGE_LENGTH_KM, true);
const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;

function close(got: number | null, want: number | null, what: string) {
  if (want === null || got === null) { expect(got, what).toBe(want); return; }
  const scale = Math.max(Math.abs(want), 1e-300);
  expect(Math.abs(got - want) / scale, `${what}: ${got} against ${want}`).toBeLessThanOrEqual(TWIN_REL);
}

// ---- the golden file's names ----
type G = Record<string, number | string | null>;
const link = (g: G): RunLink => ({
  detection: g.detection as Detection, vA: g.v_a as number, eta: g.eta as number, vEl: g.v_el as number,
  beta: g.beta as number, transmittance: g.transmittance as number, xi: g.xi as number,
});
const settings = (g: G): RunSettings => ({
  blockSymbols: g.block_symbols as number, disclosedFraction: g.disclosed_fraction as number,
  epsPe: g.eps_pe as number, epsSmooth: g.eps_smooth as number, epsPa: g.eps_pa as number,
});
const stats = (g: G): BlockStats => ({ pairs: g.pairs as number, sxx: g.sxx as number, sxy: g.sxy as number, syy: g.syy as number });
const ESTIMATE_NAMES: [keyof Estimates, string][] = [
  ["pairs", "pairs"], ["slope", "slope"], ["noiseVar", "noise_var"], ["vA", "v_a"], ["transmittance", "transmittance"],
  ["xi", "xi"], ["z", "z"], ["slopeMin", "slope_min"], ["slopeMax", "slope_max"], ["noiseVarMin", "noise_var_min"],
  ["noiseVarMax", "noise_var_max"], ["transmittanceMin", "transmittance_min"], ["transmittanceMax", "transmittance_max"],
  ["xiMax", "xi_max"], ["xiMin", "xi_min"],
];
const RATE_NAMES: [keyof RateTerms, string][] = [
  ["iAb", "i_ab"], ["chiCorner", "chi_corner"], ["chiWorst", "chi_worst"], ["worstAt", "worst_at"], ["delta", "delta"],
  ["keptShare", "kept_share"], ["perKept", "per_kept"], ["cornerRate", "corner_rate"], ["rate", "rate"],
];
function sameEstimates(got: Estimates, want: G, what: string) {
  for (const [ts, py] of ESTIMATE_NAMES) close(got[ts] as number | null, want[py] as number | null, `${what} ${py}`);
}
function sameRate(got: RateTerms, want: G, what: string) {
  for (const [ts, py] of RATE_NAMES) close(got[ts] as number | null, want[py] as number | null, `${what} ${py}`);
  expect(got.reason, `${what} reason`).toBe(want.reason);
}

describe("the reference's golden file (tools/cvqkd_run.py), to a relative 1e-9", () => {
  it("the normal quantile, down to an upper tail of 1e-300", () => {
    expect(golden.quantiles.length).toBe(12);
    for (const q of golden.quantiles) close(normalUpperQuantile(q.upper_tail), q.z, `z(${q.upper_tail})`);
  });

  it("the correction term", () => {
    expect(golden.delta.length).toBe(18);
    for (const d of golden.delta) close(finiteSizeDelta(d.kept_pairs, d.eps_smooth, d.eps_pa), d.delta, "delta");
  });

  it("the estimates and the rate with the estimators at their expected values, at 17 links and 6 blocks", () => {
    expect([golden.links.length, golden.settings.length, golden.expected.length]).toEqual([17, 6, 102]);
    for (const [i, c] of golden.expected.entries()) {
      const l = link(golden.links[c.link] as G);
      const s = settings(golden.settings[c.settings] as G);
      const split = blockSplit(s, l.detection);
      const m = linearModel(l);
      close(m.slope, c.slope, `case ${i} slope`);
      close(m.noiseVar, c.noise_var, `case ${i} noise`);
      const e = estimate(expectedStats(l, split.disclosedPairs), l, s.epsPe);
      sameEstimates(e, c.estimates as G, `case ${i}`);
      sameRate(finiteRate(e, l, split, s), c.rate as G, `case ${i}`);
      sameRate(expectedFiniteRate(l, s), c.rate as G, `case ${i}, in one call`);
      close(asymptoticRate(l), c.asymptotic, `case ${i} asymptotic`);
    }
  });

  it("the estimates and the rate from sums a block's own would be, at 45 of them", () => {
    expect(golden.from_stats.length).toBe(45);
    for (const [i, c] of golden.from_stats.entries()) {
      const l = link(golden.links[c.link] as G);
      const s = settings(golden.settings[c.settings] as G);
      const e = estimate(stats(c.stats as G), l, s.epsPe);
      sameEstimates(e, c.estimates as G, `sums ${i}`);
      sameRate(finiteRate(e, l, blockSplit(s, l.detection), s), c.rate as G, `sums ${i}`);
    }
  });

  it("the page's curve of the finite-size rate against length, and the rate against the block at 20 km", () => {
    const p = golden.page;
    expect(settings(p.settings as G)).toEqual({ ...RUN_DEFAULTS });
    for (const [i, km] of p.lengths_km.entries()) {
      close(expectedFiniteRate(linkAt(PAGE_DEFAULTS, km, true), RUN_DEFAULTS).rate, p.finite_with_classical[i], `${km} km, with`);
      close(expectedFiniteRate(linkAt(PAGE_DEFAULTS, km, false), RUN_DEFAULTS).rate, p.finite_without_classical[i], `${km} km, without`);
      close(Math.max(asymptoticRate(linkAt(PAGE_DEFAULTS, km, true)), 0), p.asymptotic_with_classical[i], `${km} km, asymptotic`);
    }
    for (const [i, n] of p.at_20_km.block_symbols.entries()) {
      const r = expectedFiniteRate(at20("homodyne"), { ...RUN_DEFAULTS, blockSymbols: n });
      close(r.rate, p.at_20_km.rate[i], `${n} symbols`);
      close(r.perKept, p.at_20_km.per_kept[i], `${n} symbols, per kept`);
    }
  });
});

describe("the pieces", () => {
  it("the normal quantile is the inverse of the error function's tail, and symmetric", () => {
    expect(normalQuantile(0.5)).toBe(0);
    expect(normalQuantile(0.975)).toBeCloseTo(1.959963984540054, 14);
    expect(normalQuantile(0.025)).toBeCloseTo(-1.959963984540054, 14);
    // Leverrier et al.: "For eps_PE = 1e-10, one has z about 6.5".
    expect(normalUpperQuantile(5e-11)).toBeGreaterThan(6.4);
    expect(normalUpperQuantile(5e-11)).toBeLessThan(6.5);
    expect(Number.isNaN(normalQuantile(0))).toBe(true);
    expect(Number.isNaN(normalQuantile(1))).toBe(true);
  });

  it("the correction is 7 sqrt(log2(2/eps)/n) + (2/n) log2(1/eps_PA), Leverrier et al.'s Eqs. (4) and (32)", () => {
    expect(2 * KEY_DIMENSION + 3).toBe(7);
    expect(finiteSizeDelta(1e8, 1e-10, 1e-10)).toBeCloseTo(7 * Math.sqrt(Math.log2(2e10) / 1e8) + 2e-8 * Math.log2(1e10), 15);
    // Their text under Fig. 1: Delta(n) is above 0.01 for raw keys shorter than 1e7.
    expect(finiteSizeDelta(1e7, 1e-10, 1e-10)).toBeGreaterThan(0.01);
    expect(finiteSizeDelta(1e8, 1e-10, 1e-10)).toBeLessThan(0.01);
  });

  it("a block is cut into disclosed and kept symbols, one of each at least, and twice the pairs with heterodyne", () => {
    expect(blockSplit(RUN_DEFAULTS, "homodyne")).toEqual({ symbols: 1e8, disclosed: 5e7, kept: 5e7, disclosedPairs: 5e7, keptPairs: 5e7 });
    expect(blockSplit(RUN_DEFAULTS, "heterodyne")).toEqual({ symbols: 1e8, disclosed: 5e7, kept: 5e7, disclosedPairs: 1e8, keptPairs: 1e8 });
    expect(blockSplit({ ...RUN_DEFAULTS, blockSymbols: 10, disclosedFraction: 0 }, "homodyne").disclosed).toBe(1);
    expect(blockSplit({ ...RUN_DEFAULTS, blockSymbols: 10, disclosedFraction: 1 }, "homodyne").kept).toBe(1);
    expect(quadraturesPerSymbol("homodyne")).toBe(1);
    expect(quadraturesPerSymbol("heterodyne")).toBe(2);
  });

  it("I(A:B) from the slope and the noise is cvqkdWdm.ts's, and the linear model's signal-to-noise ratio is its", () => {
    for (const detection of DETECTIONS) {
      for (const km of [0, 5, 20, 40, 80]) {
        const l = linkAt({ ...PAGE_DEFAULTS, detection }, km, true);
        const e = estimate(expectedStats(l, 1e9), l, 1e-10);
        const r = finiteRate(e, l, blockSplit(RUN_DEFAULTS, detection), RUN_DEFAULTS);
        const model = gg02Terms(l.vA, l.transmittance, l.xi, l.eta, l.vEl, l.beta, detection);
        expect(Math.abs(r.iAb - model.iAb)).toBeLessThan(1e-12);
        expect(Math.abs(holevoAt(l, e.slope, e.noiseVar) - model.chiBe)).toBeLessThan(1e-9);
        expect(Math.abs(e.transmittance - l.transmittance)).toBeLessThan(1e-12);
        expect(Math.abs(e.xi - l.xi)).toBeLessThan(1e-9);
      }
    }
  });

  it("the limits and choices the page offers are the ones named here", () => {
    expect([BLOCK_SYMBOLS_MIN, BLOCK_SYMBOLS_MAX]).toEqual([1e4, 1e12]);
    expect(EPSILONS.map(Number)).toEqual([1e-2, 1e-4, 1e-6, 1e-8, 1e-10, 1e-12]);
    expect(EPSILONS).toContain("1e-10");
    expect([RUN_DEFAULTS.epsPe, RUN_DEFAULTS.epsSmooth, RUN_DEFAULTS.epsPa]).toEqual([1e-10, 1e-10, 1e-10]);
    expect(WORST_CASE_STEPS).toBe(64);
  });
});

describe("the generator", () => {
  it("gives the same numbers for the same seed, and others for another", () => {
    const a = new Rng(7);
    const b = new Rng(7);
    const c = new Rng(8);
    const xs = Array.from({ length: 8 }, () => a.normal());
    expect(Array.from({ length: 8 }, () => b.normal())).toEqual(xs);
    expect(Array.from({ length: 8 }, () => c.normal())).not.toEqual(xs);
    expect(blockSeed(SEED, 3)).toBe(blockSeed(SEED, 3));
    expect(new Set(Array.from({ length: 1000 }, (_, i) => blockSeed(SEED, i))).size).toBe(1000);
  });

  it("draws normals and chi-squareds with their moments, within 4 standard errors", () => {
    const rng = new Rng(SEED);
    const n = 200_000;
    const z = Array.from({ length: n }, () => rng.normal());
    expect(Math.abs(mean(z))).toBeLessThan(SE_LIMIT / Math.sqrt(n));
    expect(Math.abs(mean(z.map((x) => x * x)) - 1)).toBeLessThan(SE_LIMIT * Math.sqrt(2 / n));
    expect(Math.abs(mean(z.map((x) => x ** 4)) - 3)).toBeLessThan(SE_LIMIT * Math.sqrt(96 / n));
    for (const dof of [1, 2, 3, 10, 1999, 5e7, 5e11]) {
      const m = 20_000;
      const c = Array.from({ length: m }, () => rng.chiSquared(dof));
      expect(Math.abs(mean(c) - dof), `mean of chi2(${dof})`).toBeLessThan(SE_LIMIT * Math.sqrt((2 * dof) / m));
      const v = mean(c.map((x) => (x - dof) ** 2));
      // The variance of a squared deviation of chi2(k) is 8k(k + 6).
      expect(Math.abs(v - 2 * dof), `variance of chi2(${dof})`).toBeLessThan(SE_LIMIT * Math.sqrt((8 * dof * (dof + 6)) / m));
    }
    expect(rng.chiSquared(0)).toBe(0);
  });
});

/** B blocks' estimates at one link. */
function blocks(l: RunLink, s: RunSettings, count: number, path: "auto" | "every symbol" | "block sums", shown?: number, seed = SEED) {
  return Array.from({ length: count }, (_, i) => runBlock(l, s, seed, i, { path, shown }));
}

describe("the estimators (gate i)", () => {
  const cases: { what: string; s: RunSettings; path: "every symbol" | "block sums"; count: number }[] = [
    { what: "every symbol drawn, 2,000 disclosed", s: { ...RUN_DEFAULTS, blockSymbols: 4000 }, path: "every symbol", count: 2000 },
    { what: "the block's sums drawn, 500,000 disclosed", s: { ...RUN_DEFAULTS, blockSymbols: 1e6 }, path: "block sums", count: 4000 },
  ];
  for (const detection of DETECTIONS) {
    for (const c of cases) {
      it(`${detection}, ${c.what}: each estimator's mean is within 4 standard errors of the true value`, () => {
        const l = at20(detection);
        const k = quadraturesPerSymbol(detection);
        const { slope, noiseVar } = linearModel(l);
        const pairs = blockSplit(c.s, detection).disclosedPairs;
        const got = blocks(l, c.s, c.count, c.path).map((b) => b.estimates);
        const root = Math.sqrt(c.count);
        // t-hat is normal about t given the x, with variance sigma^2 / sum(x^2), whose mean is sigma^2 / (V_A (m - 2)).
        const sdSlope = Math.sqrt(noiseVar / (l.vA * (pairs - 2)));
        // m sigma-hat^2 / sigma^2 is chi-squared with m - 1 degrees of freedom.
        const sdNoise = (noiseVar * Math.sqrt(2 * (pairs - 1))) / pairs;
        const sdT = (k / l.eta) * 2 * slope * sdSlope;
        const sdXi = Math.hypot(sdNoise / slope ** 2, (2 * l.xi * sdSlope) / slope);
        expect(Math.abs(mean(got.map((e) => e.slope)) - slope)).toBeLessThanOrEqual((SE_LIMIT * sdSlope) / root);
        expect(Math.abs(mean(got.map((e) => e.noiseVar)) - noiseVar)).toBeLessThanOrEqual((SE_LIMIT * sdNoise) / root);
        expect(Math.abs(mean(got.map((e) => e.transmittance)) - l.transmittance)).toBeLessThanOrEqual((SE_LIMIT * sdT) / root);
        expect(Math.abs(mean(got.map((e) => e.xi)) - l.xi)).toBeLessThanOrEqual((SE_LIMIT * sdXi) / root);
        expect(Math.abs(mean(got.map((e) => e.vA)) - l.vA)).toBeLessThanOrEqual((SE_LIMIT * l.vA * Math.sqrt(2 / pairs)) / root);
        // And their spread is the closed form's: the mean squared deviation within 4 standard errors of the variance.
        const spread = (xs: number[], truth: number) => mean(xs.map((x) => (x - truth) ** 2));
        expect(Math.abs(spread(got.map((e) => e.slope), slope) / sdSlope ** 2 - 1)).toBeLessThanOrEqual(SE_LIMIT * Math.sqrt(2 / c.count) * 1.05);
        expect(Math.abs(spread(got.map((e) => e.noiseVar), noiseVar) / sdNoise ** 2 - 1)).toBeLessThanOrEqual(SE_LIMIT * Math.sqrt(2 / c.count) * 1.05);
      });
    }
  }

  for (const [epsPe, each] of [[0.1, 0.95], [0.01, 0.995]] as const) {
    it(`eps_PE = ${epsPe}: each bound holds in ${each * 100} % of 4,000 blocks, within the binomial tolerance`, () => {
      const count = 4000;
      const tolerance = (p: number) => SE_LIMIT * Math.sqrt((p * (1 - p)) / count);
      for (const detection of DETECTIONS) {
        const l = at20(detection);
        const { slope, noiseVar } = linearModel(l);
        const got = blocks(l, { ...RUN_DEFAULTS, blockSymbols: 1e6, epsPe }, count, "block sums").map((b) => b.estimates);
        const share = (ok: (e: Estimates) => boolean) => got.filter(ok).length / count;
        expect(Math.abs(share((e) => e.slopeMin <= slope) - each), "t_min").toBeLessThanOrEqual(tolerance(each));
        expect(Math.abs(share((e) => e.slopeMax >= slope) - each), "t_max").toBeLessThanOrEqual(tolerance(each));
        expect(Math.abs(share((e) => e.noiseVarMax >= noiseVar) - each), "sigma^2_max").toBeLessThanOrEqual(tolerance(each));
        expect(Math.abs(share((e) => e.noiseVarMin <= noiseVar) - each), "sigma^2_min").toBeLessThanOrEqual(tolerance(each));
        const both = 1 - epsPe;
        expect(Math.abs(share((e) => e.transmittanceMin <= l.transmittance && l.transmittance <= e.transmittanceMax) - both), "T")
          .toBeLessThanOrEqual(tolerance(both));
        // xi_max needs t_min and sigma^2_max to hold together: at least 1 - eps_PE by the union bound.
        expect(share((e) => e.xiMax !== null && e.xiMax >= l.xi), "xi_max").toBeGreaterThanOrEqual(both - tolerance(both));
        expect(share((e) => e.xiMin !== null && e.xiMin <= l.xi && e.xiMax !== null && e.xiMax >= l.xi), "xi's band")
          .toBeGreaterThanOrEqual(1 - 2 * epsPe - tolerance(1 - 2 * epsPe));
      }
    });
  }
});

/** The two-sample Kolmogorov-Smirnov statistic. */
function ks(a: number[], b: number[]): number {
  const x = [...a].sort((p, q) => p - q);
  const y = [...b].sort((p, q) => p - q);
  let i = 0;
  let j = 0;
  let d = 0;
  while (i < x.length && j < y.length) {
    const v = Math.min(x[i], y[j]);
    while (i < x.length && x[i] <= v) i++;
    while (j < y.length && y[j] <= v) j++;
    d = Math.max(d, Math.abs(i / x.length - j / y.length));
  }
  return d;
}

describe("drawing a block's sums at once (gate iii)", () => {
  const s: RunSettings = { ...RUN_DEFAULTS, blockSymbols: 8000 }; // 4,000 disclosed symbols
  const of = (bs: ReturnType<typeof blocks>) => ({
    slope: bs.map((b) => b.estimates.slope), noise: bs.map((b) => b.estimates.noiseVar), vA: bs.map((b) => b.estimates.vA),
  });

  it("the critical value is the 0.1 % one for 1,000 against 1,000", () => {
    expect(KS_LIMIT).toBeCloseTo(0.0872, 4);
    expect(ks([1, 2, 3], [1, 2, 3])).toBe(0);
    expect(ks([1, 2, 3], [4, 5, 6])).toBe(1);
  });

  for (const detection of DETECTIONS) {
    it(`${detection}: the sums drawn at once, and with the figure's first symbols drawn, are distributed as every symbol drawn`, () => {
      const l = at20(detection);
      const every = of(blocks(l, s, KS_BLOCKS, "every symbol", undefined, SEED));
      const atOnce = of(blocks(l, s, KS_BLOCKS, "block sums", 0, SEED + 1));
      const mixed = of(blocks(l, s, KS_BLOCKS, "block sums", SHOWN_SYMBOLS, SEED + 2));
      for (const [name, other] of [["at once", atOnce], ["mixed", mixed]] as const) {
        expect(ks(every.slope, other.slope), `${name}: t-hat`).toBeLessThan(KS_LIMIT);
        expect(ks(every.noise, other.noise), `${name}: sigma-hat^2`).toBeLessThan(KS_LIMIT);
        expect(ks(every.vA, other.vA), `${name}: sum(x^2)/m`).toBeLessThan(KS_LIMIT);
      }
    });

    it(`${detection}: the control, a link with 5 % more noise, is told apart`, () => {
      const l = at20(detection);
      const { slope, noiseVar } = linearModel(l);
      const noisier: RunLink = { ...l, xi: l.xi + (0.05 * noiseVar) / slope ** 2 };
      expect(linearModel(noisier).noiseVar / noiseVar).toBeCloseTo(1.05, 12);
      const every = of(blocks(l, s, KS_BLOCKS, "every symbol", undefined, SEED));
      const other = of(blocks(noisier, s, KS_BLOCKS, "block sums", 0, SEED + 1));
      expect(ks(every.noise, other.noise)).toBeGreaterThan(KS_CONTROL_AT_LEAST);
    });
  }

  it("a sum of no pairs is nothing, and the sums add", () => {
    const rng = new Rng(1);
    expect(drawStats(rng, 0, 10, 0.4, 1)).toEqual({ pairs: 0, sxx: 0, sxy: 0, syy: 0 });
    const a = drawStats(rng, 5, 10, 0.4, 1);
    const b = drawStats(rng, 7, 10, 0.4, 1);
    expect(addStats(a, b)).toEqual({ pairs: 12, sxx: a.sxx + b.sxx, sxy: a.sxy + b.sxy, syy: a.syy + b.syy });
  });

  it("draws every disclosed symbol up to a million, and above that the figure's first symbols and the rest at once", () => {
    const l = at20("homodyne");
    const small = runBlock(l, { ...RUN_DEFAULTS, blockSymbols: 2 * PER_SYMBOL_MAX }, SEED, 0);
    expect([small.path, small.drawnSymbols]).toEqual(["every symbol", PER_SYMBOL_MAX]);
    const large = runBlock(l, RUN_DEFAULTS, SEED, 0);
    expect([large.path, large.drawnSymbols, large.stats.pairs]).toEqual(["block sums", SHOWN_SYMBOLS, 5e7]);
    expect(large.sample.xA.length).toBe(SHOWN_SYMBOLS);
    const largest = runBlock(at20("heterodyne"), { ...RUN_DEFAULTS, blockSymbols: BLOCK_SYMBOLS_MAX }, SEED, 0);
    expect([largest.path, largest.stats.pairs, largest.sample.yX.length]).toEqual(["block sums", 1e12, SHOWN_SYMBOLS]);
  });

  it("a block is the same for the same seed and number, and another for the next", () => {
    const l = at20("homodyne");
    const a = runBlock(l, RUN_DEFAULTS, SEED, 5);
    expect(runBlock(l, RUN_DEFAULTS, SEED, 5)).toEqual(a);
    expect(runBlock(l, RUN_DEFAULTS, SEED, 6).estimates.slope).not.toBe(a.estimates.slope);
    expect(runBlock(l, RUN_DEFAULTS, SEED + 1, 5).estimates.slope).not.toBe(a.estimates.slope);
  });

  it("homodyne keeps the quadrature Bob chose, about half of each; heterodyne keeps both", () => {
    const hom = runBlock(at20("homodyne"), { ...RUN_DEFAULTS, blockSymbols: 20000 }, SEED, 0, { shown: 10000 });
    const p = mean(hom.sample.quadrature);
    expect(Math.abs(p - 0.5)).toBeLessThan(SE_LIMIT * Math.sqrt(0.25 / 10000));
    expect(hom.stats.pairs).toBe(10000);
    expect(hom.sample.yX.length).toBe(0);
    const het = runBlock(at20("heterodyne"), { ...RUN_DEFAULTS, blockSymbols: 20000 }, SEED, 0, { shown: 10000 });
    expect(het.stats.pairs).toBe(20000);
    expect(het.sample.quadrature.length).toBe(0);
    expect(het.sample.yP.length).toBe(10000);
  });
});

describe("the finite-size rate against the asymptotic one (gate ii)", () => {
  const sizes = [1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12];

  it("with the estimators at their expected values it is never above the kept share of the asymptotic rate", () => {
    let checked = 0;
    for (const detection of DETECTIONS) {
      for (const vA of [1, 2.5, 10, 40]) {
        for (const eta of [0.3, 0.426, 0.8, 1]) {
          for (const km of [0, 2, 5, 10, 20, 30, 50, 80]) {
            for (const xi0 of [0, 0.005, 0.01, 0.05]) {
              for (const n of [1e4, 1e6, 1e8, 1e12]) {
                for (const f of [0.1, 0.5, 0.9]) {
                  const l = linkAt({ ...PAGE_DEFAULTS, detection, vA, eta, xi0 }, km, true);
                  const r = expectedFiniteRate(l, { ...RUN_DEFAULTS, blockSymbols: n, disclosedFraction: f });
                  const limit = Math.max(asymptoticRate(l), 0);
                  expect(r.rate).toBeLessThanOrEqual(r.keptShare * limit);
                  if (r.perKept !== null) expect(r.perKept).toBeLessThan(asymptoticRate(l));
                  checked++;
                }
              }
            }
          }
        }
      }
    }
    expect(checked).toBe(2 * 4 * 4 * 8 * 4 * 4 * 3);
  });

  for (const detection of DETECTIONS) {
    it(`${detection}: per kept symbol it rises with the block and is within 1 % of the asymptotic rate at 1e12 symbols`, () => {
      const l = at20(detection);
      const limit = asymptoticRate(l);
      expect(limit).toBeGreaterThan(0);
      const per = sizes.map((n) => expectedFiniteRate(l, { ...RUN_DEFAULTS, blockSymbols: n }).perKept!);
      for (let i = 1; i < per.length; i++) expect(per[i]).toBeGreaterThan(per[i - 1]);
      const last = per[per.length - 1];
      expect(last).toBeLessThan(limit);
      expect(1 - last / limit).toBeLessThanOrEqual(CONVERGED_WITHIN);
    });

    it(`${detection}: no drawn block is above the asymptotic rate, and at 1e12 symbols each is within 1 % of it per kept symbol`, () => {
      const l = at20(detection);
      const limit = asymptoticRate(l);
      for (const [n, count] of [[1e6, 30], [1e8, 500], [1e10, 500], [1e12, 500]] as const) {
        const got = blocks(l, { ...RUN_DEFAULTS, blockSymbols: n }, count, "auto");
        expect(got.filter((b) => b.rate.rate > limit).length, `${n} symbols`).toBe(0);
        expect(got.filter((b) => b.rate.perKept! >= limit).length, `${n} symbols, per kept`).toBe(0);
        if (n === 1e12) expect(got.filter((b) => 1 - b.rate.perKept! / limit > CONVERGED_WITHIN).length).toBe(0);
      }
    });
  }
});

describe("the worst case (docs/keyrate.md section 10.6)", () => {
  it("the Holevo bound rises with the noise at every slope, so the region's largest is at its largest noise", () => {
    let checked = 0;
    for (const detection of DETECTIONS) {
      const k = quadraturesPerSymbol(detection);
      for (const vA of [0.5, 2, 10, 50]) {
        for (const eta of [0.1, 0.426, 0.9, 1]) {
          for (const vEl of [0, 0.01, 0.3]) {
            for (const t of [1, 0.9, 0.5, 0.1, 0.01, 0.001]) {
              for (const xi of [0, 0.001, 0.01, 0.1, 1]) {
                const l: RunLink = { detection, vA, eta, vEl, beta: 1, transmittance: t, xi };
                const slope = Math.sqrt((eta * t) / k);
                const noise = 1 + vEl + slope * slope * xi;
                expect(holevoAt(l, slope, noise * (1 + 1e-5))).toBeGreaterThan(holevoAt(l, slope, noise));
                checked++;
              }
            }
          }
        }
      }
    }
    expect(checked).toBe(2 * 4 * 4 * 3 * 6 * 5);
  });

  it("along the slope it falls at high transmittance and rises at low, so neither end of the interval is always the worst", () => {
    const l0 = linkAt(PAGE_DEFAULTS, 0, true);
    const l20 = at20("homodyne");
    for (const [l, falls] of [[l0, true], [l20, false]] as const) {
      const { slope, noiseVar } = linearModel(l);
      const step = slope * 1e-4;
      const below = holevoAt(l, slope - step, noiseVar);
      const above = holevoAt(l, slope + step, noiseVar);
      expect(below > above, `at T = ${l.transmittance}`).toBe(falls);
    }
    // At the page's defaults the largest bound is at the interval's upper end at 20 km and at its lower end at 0 km.
    expect(expectedFiniteRate(l20, RUN_DEFAULTS).worstAt).toBe(1);
    expect(expectedFiniteRate(l0, RUN_DEFAULTS).worstAt).toBe(0);
  });

  it("the bound used is never below the corner's, so the rate is never above the first source's recipe", () => {
    for (const c of golden.expected) {
      const r = expectedFiniteRate(link(golden.links[c.link] as G), settings(golden.settings[c.settings] as G));
      if (r.chiWorst === null) continue;
      expect(r.chiWorst).toBeGreaterThanOrEqual(r.chiCorner!);
      expect(r.rate).toBeLessThanOrEqual(Math.max(r.cornerRate!, 0));
    }
  });
});

describe("no key (gate iv)", () => {
  it("a block of 1e6 symbols at the page's defaults gives none: the worst case leaves the rate negative", () => {
    const l = at20("homodyne");
    expect(asymptoticRate(l)).toBeGreaterThan(0);
    const s = { ...RUN_DEFAULTS, blockSymbols: 1e6 };
    const expected = expectedFiniteRate(l, s);
    expect([expected.rate, expected.reason]).toEqual([0, "rate"]);
    expect(expected.perKept!).toBeLessThan(0);
    for (const b of blocks(l, s, 20, "auto")) {
      expect([b.rate.rate, b.finalBits, b.rate.reason]).toEqual([0, 0, "rate"]);
      // The excess noise is known only to be below a bound more than twice what it is.
      expect(b.estimates.xiMax!).toBeGreaterThan(2 * l.xi);
    }
  });

  it("the same link gives key from 1e8 symbols, and more per block from more", () => {
    const l = at20("homodyne");
    const a = runBlock(l, RUN_DEFAULTS, SEED, 0);
    expect(a.rate.reason).toBeNull();
    expect(a.finalBits).toBe(Math.floor(a.rate.rate * 1e8));
    expect(a.finalBits).toBeGreaterThan(1e6);
    const b = runBlock(l, { ...RUN_DEFAULTS, blockSymbols: 1e10 }, SEED, 0);
    expect(b.rate.rate).toBeGreaterThan(a.rate.rate);
  });

  it("where the transmittance cannot be bounded above zero there is no key, and no bound to quote", () => {
    const far = linkAt(PAGE_DEFAULTS, 200, false);
    const b = runBlock(far, { ...RUN_DEFAULTS, blockSymbols: 1e4 }, SEED, 0);
    expect(b.estimates.slopeMin).toBeLessThanOrEqual(0);
    expect([b.rate.rate, b.rate.reason, b.rate.chiWorst, b.estimates.xiMax, b.estimates.transmittanceMin])
      .toEqual([0, "slope", null, null, 0]);
    expect(b.finalBits).toBe(0);
  });

  it("more excess noise never gives more key", () => {
    const l = at20("homodyne");
    let last = Infinity;
    for (const xi of [0, 0.01, 0.02, 0.04, 0.08, 0.16]) {
      const r = expectedFiniteRate({ ...l, xi }, RUN_DEFAULTS).rate;
      expect(r).toBeLessThanOrEqual(last);
      last = r;
    }
    expect(last).toBe(0);
  });
});
