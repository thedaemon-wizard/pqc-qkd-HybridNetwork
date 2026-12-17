/**
 * /cv-qkd's run with Bob's receiver outside its linear range (docs/keyrate.md section 10.9),
 * held to the reference and to itself with the port's own generator.
 *
 * The thresholds were registered before either implementation of the model was first run
 * (2026-12-13; tests/test_cvqkd_receiver.py names the frozen text's SHA-256). This file
 * holds four of them, and cvqkdReceiverDraws.test.ts the other two (the means of drawn
 * blocks, and the sums drawn at once against every symbol drawn):
 *
 *   twin       tools/cvqkd_run.py's cvqkdReceiverGolden.json to a relative 1e-9 (the
 *              rate's terms also to an absolute 1e-12: see close below);
 *   unchanged  with the option off every field the run returned on main 6395773 is the
 *              same, bit for bit (cvqkdRunOptionOffFingerprint.json, recorded before the
 *              change), and the check discards nothing;
 *   the check  every block discarded at the 2018 paper's Fig. 5(b) and at the page's
 *              defaults with its default offset; no block of an honest receiver with a
 *              limit; and where the closed form gives one block in two, the share drawn
 *              within 4 binomial standard errors;
 *   default    the page's default offset hides the added noise, and the block would count
 *              key the channel does not allow.
 *
 * Where a block of a million symbols has each of them drawn, the port is held to 200 and
 * 400 blocks rather than the registered 2,000 and 4,000 (time: each is half a million
 * draws), with the tolerance of the smaller number; the reference draws the registered
 * numbers.
 */
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";

import fingerprint from "./cvqkdRunOptionOffFingerprint.json";
import golden from "./cvqkdReceiverGolden.json";
import {
  RUN_DEFAULTS, blockSplit, estimate, expectedReceiverBlock, hidingOffset, linkAt, runBlock, type BlockResult,
  type BlockStats, type Estimates, type RateTerms, type RunLink, type RunSettings,
} from "./cvqkdRun";
import {
  CHECK_MARGIN, PAGE_DEFAULT_OFFSET, RECEIVER_DEFAULTS, erfc, estimatorSpread, normalCdf, outsideShare, pairModel,
  pairMoments, partialMoments, trueAsymptoticRate, type ReceiverModel,
} from "./cvqkdReceiver";
import { CvRunner, type RunRequest } from "./cvqkdRunner";
import { PAGE_DEFAULTS, type Detection } from "./cvqkdWdm";

// ---- the thresholds, registered first ----
const SE_LIMIT = 4;
const TWIN_REL = 1e-9;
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

/**
 * Relative TWIN_REL; below 1e-300 absolutely 1e-15. `floor` is an absolute tolerance for the rate's terms: changed after
 * the first run, at which the Holevo bound of a receiver driven far past its limit (an offset of 26, T-hat 4e-11), 1.3e-10
 * bits per symbol as a difference of entropies of order 1, differed at 4e-15, a relative 2.7e-5. Those terms are held to
 * 1e-12 bits per symbol absolutely as well, far below the 3 figures the page shows of them.
 */
function close(got: number | null, want: number | null, what: string, floor = 0) {
  if (want === null || got === null) { expect(got, what).toBe(want); return; }
  if (Math.abs(want) < 1e-300) { expect(Math.abs(got), `${what}: ${got} against ${want}`).toBeLessThanOrEqual(1e-15); return; }
  if (Math.abs(got - want) <= floor) return;
  expect(Math.abs(got - want) / Math.abs(want), `${what}: ${got} against ${want}`).toBeLessThanOrEqual(TWIN_REL);
}
const RATE_FLOOR = 1e-12;

// ---- the golden file's names ----
type G = Record<string, unknown>;
const link = (g: G): RunLink => ({
  detection: g.detection as Detection, vA: g.v_a as number, eta: g.eta as number, vEl: g.v_el as number,
  beta: g.beta as number, transmittance: g.transmittance as number, xi: g.xi as number,
});
const model = (g: G): ReceiverModel => ({
  on: g.on as boolean, linearRange: g.linear_range as number, offset: g.offset as number, addedNoise: g.added_noise as number,
});
const settings = (g: G): RunSettings => ({
  blockSymbols: g.block_symbols as number, disclosedFraction: g.disclosed_fraction as number,
  epsPe: g.eps_pe as number, epsSmooth: g.eps_smooth as number, epsPa: g.eps_pa as number,
});
const ESTIMATE_NAMES: [keyof Estimates, string][] = [
  ["pairs", "pairs"], ["slope", "slope"], ["noiseVar", "noise_var"], ["vA", "v_a"], ["transmittance", "transmittance"],
  ["xi", "xi"], ["slopeMin", "slope_min"], ["slopeMax", "slope_max"], ["noiseVarMax", "noise_var_max"],
  ["transmittanceMin", "transmittance_min"], ["xiMax", "xi_max"], ["xiMin", "xi_min"],
];
const RATE_NAMES: [keyof RateTerms, string][] = [
  ["iAb", "i_ab"], ["chiWorst", "chi_worst"], ["delta", "delta"], ["perKept", "per_kept"], ["rate", "rate"],
];
const sameEstimates = (got: Estimates, want: G, what: string) => {
  for (const [ts, py] of ESTIMATE_NAMES) {
    const w = want[py] as number | null;
    if (typeof w === "number" && !Number.isFinite(w)) continue;
    close(got[ts] as number | null, w, `${what} ${py}`);
  }
};

describe("the reference's golden file (tools/cvqkd_run.py), to a relative 1e-9", () => {
  it("the normal distribution, erfc and the partial moments", () => {
    expect(golden.check_margin).toBe(CHECK_MARGIN);
    for (const c of golden.normal_cdf) close(normalCdf(c.x), c.phi, `Phi(${c.x})`);
    for (const c of golden.erfc) close(erfc(c.x), c.erfc, `erfc(${c.x})`);
    for (const c of golden.partial_moments) {
      partialMoments(c.a, c.b, 8).forEach((m, j) => close(m, c.m[j], `M_${j}(${c.a}, ${c.b})`));
    }
  });

  it("the moments, the check's share, the spread and the expected blocks, at 42 links and models", () => {
    expect(golden.cases.length).toBe(42);
    const all = golden.settings.map((s) => settings(s as G));
    for (const [i, c] of golden.cases.entries()) {
      const l = link(c.link as G);
      const md = model(c.model as G);
      const pm = pairModel(l, md);
      const m = pairMoments(pm);
      const want = c.moments as G;
      for (const name of ["y_var", "inside", "mean", "variance", "covariance"]) {
        const ts = { y_var: m.yVar, inside: m.inside, mean: m.mean, variance: m.variance, covariance: m.covariance }[name] as number;
        close(ts, want[name] as number, `case ${i} ${name}`);
      }
      (want.means as number[]).forEach((v, j) => close(m.means[j], v, `case ${i} means[${j}]`));
      (want.cov as number[][]).forEach((row, r) => row.forEach((v, j) => {
        // A covariance that is zero in exact arithmetic is a difference of rounded terms: held absolutely.
        if (Math.abs(v) < 1e-9 * Math.abs((want.cov as number[][])[r][r] || 1)) {
          expect(Math.abs(m.cov[r][j] - v), `case ${i} cov[${r}][${j}]`).toBeLessThan(1e-9);
        } else close(m.cov[r][j], v, `case ${i} cov[${r}][${j}]`);
      }));
      close(outsideShare(pm, md.linearRange - CHECK_MARGIN), c.outside_share, `case ${i} outside`);
      const k = l.detection === "heterodyne" ? 2 : 1;
      const sp = estimatorSpread(m, 5e7, l.eta, l.vEl, k);
      const wantSp = c.spread as G;
      for (const name of ["transmittance", "xi", "variance", "covariance"] as const) {
        close(sp[name], wantSp[name] as number, `case ${i} spread ${name}`);
        close(sp.sd[name], (wantSp.sd as G)[name] as number, `case ${i} sd ${name}`);
      }
      close(trueAsymptoticRate(l, md), c.true_asymptotic, `case ${i} true rate`);
      for (const b of c.blocks) {
        const s = all[b.settings];
        const e = expectedReceiverBlock(l, s, md);
        sameEstimates(e.estimates, b.estimates as G, `case ${i} block ${b.settings}`);
        for (const [ts, py] of RATE_NAMES) {
          close(e.unchecked[ts] as number | null, (b.unchecked as G)[py] as number | null, `case ${i} block ${b.settings} ${py}`,
                RATE_FLOOR);
        }
        expect(e.unchecked.reason, `case ${i} block ${b.settings} reason`).toBe((b.unchecked as G).reason);
        close(e.flagChance, b.flag_chance, `case ${i} block ${b.settings} flag chance`);
        close(e.trueAllowed, b.true_allowed, `case ${i} block ${b.settings} allowed`);
      }
    }
  });

  it("the central-moment estimates from sums a block's own would be", () => {
    expect(golden.from_stats.length).toBe(12);
    for (const [i, c] of golden.from_stats.entries()) {
      const l = link(c.link as G);
      const st = c.stats as G;
      const stats: BlockStats = {
        pairs: st.pairs as number, sxx: st.sxx as number, sxy: st.sxy as number, syy: st.syy as number,
        sx: st.sx as number, sy: st.sy as number,
      };
      sameEstimates(estimate(stats, l, RUN_DEFAULTS.epsPe), c.estimates as G, `sums ${i}`);
    }
  });

  it("the hiding offset, which is the page's default, and the 2018 paper's Eq. (20)", () => {
    expect(golden.hiding_offset.homodyne).toBe(PAGE_DEFAULT_OFFSET);
    for (const d of DETECTIONS) expect(hidingOffset(page(d), { ...RUN_DEFAULTS }, on())).toBe(golden.hiding_offset[d]);
    for (const p of golden.paper_offsets) close(paperOffset(p.r, p.eta), p.offset, `D(${p.r}, ${p.eta})`);
  });
});

// ---- the option off: nothing changed ----

/** A block's fields as they were on main 6395773, those added since left out. */
const asItWas = (r: BlockResult) => {
  const { check: _check, receiver: _receiver, phase: _phase, ...rest } = r; // eslint-disable-line @typescript-eslint/no-unused-vars
  return rest;
};

describe("with the option off the run is the one main 6395773 drew, bit for bit", () => {
  it("every field of 24 blocks, both paths, both detections", () => {
    expect(fingerprint.cases.length).toBe(24);
    for (const c of fingerprint.cases) {
      const l = linkAt({ ...PAGE_DEFAULTS, detection: c.detection as Detection }, c.lengthKm, true);
      for (const receiver of [undefined, { ...RECEIVER_DEFAULTS }, on({ on: false, offset: 19, linearRange: 6 })]) {
        const s: RunSettings = receiver === undefined ? { ...RUN_DEFAULTS, blockSymbols: c.blockSymbols }
          : { ...RUN_DEFAULTS, blockSymbols: c.blockSymbols, receiver };
        const r = runBlock(l, s, c.seed, c.index);
        const text = JSON.stringify(asItWas(r));
        expect(createHash("sha256").update(text).digest("hex"), `${c.detection} ${c.lengthKm} km ${c.blockSymbols}`).toBe(c.sha256);
        expect(r.check).toEqual({ modelled: false, threshold: null, values: (c.detection === "heterodyne" ? 2 : 1) * c.blockSymbols,
                                  outside: 0, flagged: false, chance: 0 });
        expect(r.receiver).toBeNull();
      }
    }
  });

  it("the runner's history over five blocks", async () => {
    const l = linkAt({ ...PAGE_DEFAULTS }, 20, true);
    const runner = new CvRunner(async (q: RunRequest) => runBlock(q.link, q.settings, q.seed, q.index), () => undefined,
      { setInterval: () => 0, clearInterval: () => undefined });
    runner.configure(l, { ...RUN_DEFAULTS }, 20261213);
    for (let i = 0; i < 5; i++) { runner.step(); await new Promise((r) => setTimeout(r, 0)); }
    const rows = runner.snapshot.history.map((row) => {
      const { check: _c, ...rest } = row; // eslint-disable-line @typescript-eslint/no-unused-vars
      return rest;
    });
    expect(rows.length).toBe(fingerprint.history_blocks);
    expect(createHash("sha256").update(JSON.stringify(rows)).digest("hex")).toBe(fingerprint.history_sha256);
  });
});

// ---- the check ----

function flagged(l: RunLink, md: ReceiverModel, symbols: number, blocks: number, seed: number, path?: "every symbol" | "block sums") {
  let n = 0;
  for (let b = 0; b < blocks; b++) {
    const r = runBlock(l, { ...RUN_DEFAULTS, blockSymbols: symbols, receiver: md }, seed, b, path ? { path } : {});
    if (r.check.flagged) {
      n += 1;
      expect(r.finalBits).toBe(0);
      expect(r.rate.reason).toBe("check");
    }
  }
  return n;
}

describe("the check discards every block it is for", () => {
  const cases: [string, RunLink, ReceiverModel][] = [
    ["the 2018 paper's Fig. 5(b)", ...config("P")],
    ["the page's defaults, homodyne", page("homodyne"), on()],
    ["the page's defaults, heterodyne", page("heterodyne"), on()],
  ];
  for (const [what, l, md] of cases) {
    for (const symbols of [1e4, 1e6, 1e8, 1e12]) {
      const blocks = symbols === 1e6 ? 200 : 2000;
      it(`${what}, ${symbols} symbols, ${blocks} blocks`, () => {
        expect(flagged(l, md, symbols, blocks, SEED)).toBe(blocks);
      }, 60_000);
    }
  }

  it("and the block it discards would have counted key the channel does not allow", () => {
    const r = runBlock(page(), { ...RUN_DEFAULTS, receiver: on() }, SEED, 0);
    expect(r.check.flagged).toBe(true);
    expect(r.receiver?.unchecked.rate).toBeGreaterThan(0);
    expect(r.receiver?.uncheckedBits).toBeGreaterThan(0);
    expect(r.receiver?.trueAsymptotic).toBeLessThanOrEqual(0);
    expect(r.receiver?.trueAllowed).toBe(0);
    expect(r.receiver?.trueXi).toBeCloseTo(page().xi + 2, 12);
    expect(r.estimates.xi).toBeLessThan(page().xi + 0.05);
  });
});

describe("the check does not discard an honest receiver's blocks", () => {
  for (const detection of DETECTIONS) {
    for (const symbols of [1e4, 1e6, 1e8, 1e12]) {
      const blocks = symbols === 1e6 ? 200 : 2000;
      it(`no offset, no added noise, ${detection}, ${symbols} symbols, ${blocks} blocks`, () => {
        const md = on({ offset: 0, addedNoise: 0 });
        expect(expectedReceiverBlock(page(detection), { ...RUN_DEFAULTS, blockSymbols: symbols }, md).flagChance).toBeLessThan(1e-12);
        expect(flagged(page(detection), md, symbols, blocks, SEED)).toBe(0);
      }, 60_000);
    }
  }

  it("and where the closed form gives one block in two, it discards one in two", () => {
    const md = on({ offset: 0, addedNoise: 0, linearRange: 11.05 });
    const s = { ...RUN_DEFAULTS, blockSymbols: 1e6 };
    const p = expectedReceiverBlock(page(), s, md).flagChance;
    expect(p).toBeGreaterThan(0.45);
    expect(p).toBeLessThan(0.55);
    const sums = flagged(page(), md, 1e6, 4000, SEED, "block sums");
    const each = flagged(page(), md, 1e6, 400, SEED + 1, "every symbol");
    expect(Math.abs(sums / 4000 - p)).toBeLessThanOrEqual(SE_LIMIT * Math.sqrt((p * (1 - p)) / 4000));
    expect(Math.abs(each / 400 - p)).toBeLessThanOrEqual(SE_LIMIT * Math.sqrt((p * (1 - p)) / 400));
  }, 120_000);
});

describe("the page's default offset", () => {
  it("hides the 2 SNU added at the page's defaults, and the block would count key the channel does not allow", () => {
    const l = page();
    expect(hidingOffset(l, { ...RUN_DEFAULTS }, on())).toBe(PAGE_DEFAULT_OFFSET);
    const e = expectedReceiverBlock(l, { ...RUN_DEFAULTS }, on());
    expect(e.estimates.xi).toBeLessThanOrEqual(l.xi);
    expect(e.unchecked.rate).toBeGreaterThan(0);
    expect(e.trueAsymptotic).toBeLessThanOrEqual(0);
    expect(e.flagChance).toBe(1);
  });

  it("a block split as the run splits it", () => {
    expect(blockSplit({ ...RUN_DEFAULTS, receiver: on() }, "homodyne")).toEqual(blockSplit(RUN_DEFAULTS, "homodyne"));
  });
});
