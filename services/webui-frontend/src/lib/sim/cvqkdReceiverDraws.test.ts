/**
 * /cv-qkd's run with Bob's receiver outside its linear range: drawn blocks against the
 * closed form, with the port's own generator (docs/keyrate.md section 10.9). The other
 * half of the registered thresholds is in cvqkdReceiver.test.ts, which says when and how
 * they were registered; these are its "means" and "drawing":
 *
 *   means      over 2,000 blocks the mean of T-hat, xi-hat, Var(y_c) and Cov(x, y_c) within
 *              4 standard errors of the closed form, the standard error the delta method's,
 *              and the spread of the first two within 10 % of it, on both paths;
 *   drawing    the five sums drawn at once and every symbol drawn: two-sample Kolmogorov-
 *              Smirnov at 100,000 disclosed symbols, 1,000 blocks each, below 0.0872; the
 *              option off is told apart, above 0.9 (its blocks drawn as sums, which is the
 *              same in distribution as each symbol, cvqkdRun.test.ts).
 */
import { describe, expect, it } from "vitest";

import { RUN_DEFAULTS, linkAt, runBlock, type RunLink, type RunSettings } from "./cvqkdRun";
import { RECEIVER_DEFAULTS, estimatorSpread, pairModel, pairMoments, type ReceiverModel } from "./cvqkdReceiver";
import { PAGE_DEFAULTS, type Detection } from "./cvqkdWdm";

const SE_LIMIT = 4;
const SPREAD_WITHIN = 0.1;
const KS_BLOCKS = 1000;
const KS_LIMIT = Math.sqrt(-Math.log(0.001 / 2) / 2) * Math.sqrt(2 / KS_BLOCKS); // 0.0872
const KS_CONTROL_AT_LEAST = 0.9;
const SEED = 20261213;

const DETECTIONS: Detection[] = ["homodyne", "heterodyne"];
const page = (detection: Detection = "homodyne", km = 20): RunLink => linkAt({ ...PAGE_DEFAULTS, detection }, km, true);
const on = (o: Partial<ReceiverModel> = {}): ReceiverModel => ({ ...RECEIVER_DEFAULTS, on: true, ...o });
const PAPER_FIG5B: RunLink = {
  detection: "homodyne", vA: 10, eta: 0.55, vEl: 0.01, beta: 0.95, transmittance: 10 ** -0.525, xi: 2.9134,
};
const paperOffset = (r: number, eta: number) => r * Math.sqrt(eta * 1e8) * (1 - 2 * 0.49);
const config = (name: "P" | "Q" | "M", detection: Detection = "homodyne"): [RunLink, ReceiverModel] =>
  name === "P" ? [PAPER_FIG5B, on({ offset: paperOffset(0.1274, 0.55), addedNoise: 0 })]
    : [page(detection), on({ offset: name === "Q" ? 18.5 : 15 })];
const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
const sd = (xs: number[]) => { const m = mean(xs); return Math.sqrt(xs.reduce((a, x) => a + (x - m) ** 2, 0) / (xs.length - 1)); };

// ---- drawn blocks against the closed form ----

/** T-hat, xi-hat, Var(y_c) and Cov(x, y_c) of drawn blocks. */
function drawn(l: RunLink, md: ReceiverModel, symbols: number, blocks: number, path: "every symbol" | "block sums", seed: number) {
  const s: RunSettings = { ...RUN_DEFAULTS, blockSymbols: 2 * symbols, receiver: md };
  const out = { transmittance: [] as number[], xi: [] as number[], variance: [] as number[], covariance: [] as number[] };
  for (let b = 0; b < blocks; b++) {
    const r = runBlock(l, s, seed, b, { path });
    const { pairs, sx, sy, sxy, syy } = r.stats;
    out.transmittance.push(r.estimates.transmittance);
    out.xi.push(r.estimates.xi);
    out.variance.push((syy - (sy as number) ** 2 / pairs) / pairs);
    out.covariance.push((sxy - ((sx as number) * (sy as number)) / pairs) / pairs);
  }
  return out;
}

describe("drawn blocks have the closed form's means and spread", () => {
  const CONFIGS: ["P" | "Q" | "M", Detection][] = [["P", "homodyne"], ["Q", "homodyne"], ["Q", "heterodyne"], ["M", "homodyne"], ["M", "heterodyne"]];
  for (const [name, detection] of CONFIGS) {
    for (const path of ["every symbol", "block sums"] as const) {
      it(`${name}, ${detection}, ${path}`, () => {
        const [l, md] = config(name, detection);
        const symbols = path === "every symbol" ? 20_000 : 5_000_000;
        const k = detection === "heterodyne" ? 2 : 1;
        const blocks = 2000;
        const got = drawn(l, md, symbols, blocks, path, SEED);
        const sp = estimatorSpread(pairMoments(pairModel(l, md)), k * symbols, l.eta, l.vEl, k);
        for (const q of ["transmittance", "xi", "variance", "covariance"] as const) {
          const m = mean(got[q]);
          expect(Math.abs(m - sp[q]), `${q}: mean ${m}, closed form ${sp[q]}, sd ${sp.sd[q]}`)
            .toBeLessThanOrEqual(SE_LIMIT * sp.sd[q] / Math.sqrt(blocks));
          if (q === "transmittance" || q === "xi") {
            expect(Math.abs(sd(got[q]) / sp.sd[q] - 1), `${q}: spread ${sd(got[q])} against ${sp.sd[q]}`).toBeLessThanOrEqual(SPREAD_WITHIN);
          }
        }
      }, 60_000);
    }
  }
});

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

describe("the sums drawn at once are distributed as every symbol drawn", () => {
  for (const detection of DETECTIONS) {
    it(`Q, ${detection}, 100,000 disclosed symbols, 1,000 blocks each`, () => {
      const [l, md] = config("Q", detection);
      const every = drawn(l, md, 100_000, KS_BLOCKS, "every symbol", SEED);
      const atOnce = drawn(l, md, 100_000, KS_BLOCKS, "block sums", SEED + 1);
      for (const q of ["transmittance", "xi", "variance"] as const) {
        expect(ks(every[q], atOnce[q]), q).toBeLessThan(KS_LIMIT);
      }
      // The control: the option off, at the same link.
      const off: number[] = [];
      for (let b = 0; b < KS_BLOCKS; b++) {
        off.push(runBlock(l, { ...RUN_DEFAULTS, blockSymbols: 200_000 }, SEED + 2, b, { path: "block sums" }).estimates.xi);
      }
      expect(ks(off, every.xi)).toBeGreaterThan(KS_CONTROL_AT_LEAST);
    }, 120_000);
  }
});
