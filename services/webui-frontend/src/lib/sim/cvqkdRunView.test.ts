/**
 * What /cv-qkd's run says of itself and what its plots are drawn from: the text of its
 * stages, why a block gave no key, its log, and the circles, the Wigner function and the
 * rate curves of its four plots.
 */
import { describe, expect, it } from "vitest";

import golden from "./cvqkdRunGolden.json";
import { RUN_DEFAULTS, expectedFiniteRate, linearModel, linkAt, runBlock, type BlockResult, type RunSettings } from "./cvqkdRun";
import { bobPoints, circle, phaseSpaceRadii, rateCurves, wignerSurface } from "./cvqkdRunFigures";
import { EMPTY_RUN, type RunState } from "./cvqkdRunner";
import {
  BOB_TO_ALICE,
  drawPathText, figureLine, fmtBits, fmtCount, fmtShort, fmtSnu, fmtT, noKeyText, runLine, runLogLines, stageTexts,
} from "./cvqkdRunView";
import { PAGE_DEFAULTS, PAGE_LENGTH_KM, nullKeyExcessNoise } from "./cvqkdWdm";

const LINK = linkAt(PAGE_DEFAULTS, PAGE_LENGTH_KM, true);
const SEED = 20261213;
const NO_KEY: RunSettings = { ...RUN_DEFAULTS, blockSymbols: 1e6 };
const after = (b: BlockResult): RunState => ({
  ...EMPTY_RUN, blocks: 1, keyed: b.finalBits > 0 ? 1 : 0, last: b, storeBits: b.finalBits, keys: Math.floor(b.finalBits / 256),
});
const ODD = /\bNaN\b|\bundefined\b|\bInfinity\b|\[object /;

describe("numbers as the run writes them", () => {
  it("counts whole below a million and in powers of ten from there; in full for the table and the log", () => {
    expect([fmtShort(0), fmtShort(400), fmtShort(123457), fmtShort(1e6), fmtShort(5e7), fmtShort(1.74e10), fmtShort(1e12)])
      .toEqual(["0", "400", "123,457", "1e6", "5e7", "1.74e10", "1e12"]);
    expect(fmtCount(49999600)).toBe("49,999,600");
    expect([fmtT(0.38019), fmtT(6.3e-5), fmtT(0)]).toEqual(["0.3802", "6.3e-5", "0.0000"]);
    expect([fmtSnu(0.02319), fmtSnu(2.3e-4), fmtSnu(0), fmtSnu(null)]).toEqual(["0.0232", "2.3e-4", "0", "not bounded"]);
    expect([fmtBits(0.01743), fmtBits(2.5e-5), fmtBits(0), fmtBits(null)]).toEqual(["0.0174", "2.50e-5", "0", "none"]);
  });
});

describe("why a block gave no key (gate iv)", () => {
  it("says the excess noise's bound, the eavesdropper's share at the worst case, the finite-size term and what reconciliation would keep", () => {
    const b = runBlock(LINK, NO_KEY, SEED, 0);
    expect(b.finalBits).toBe(0);
    const text = noKeyText(b, LINK);
    expect(text).toContain("No key from this block: its 500,000 disclosed symbols bound the excess noise only below "
      + `${fmtSnu(b.estimates.xiMax)} SNU (estimate ${fmtSnu(b.estimates.xi)})`);
    expect(text).toContain(`the eavesdropper's share, ${fmtBits(b.rate.chiWorst)} bits per symbol, with the finite-size term `
      + `${fmtBits(b.rate.delta)}, is above the ${fmtBits(LINK.beta * b.rate.iAb)} that reconciliation would keep`);
    expect(text).toMatch(/Alice and Bob stop before reconciliation\.$/);
    // What it says is what the numbers are: the share and the term together exceed what is kept.
    expect(b.rate.chiWorst! + b.rate.delta).toBeGreaterThan(LINK.beta * b.rate.iAb);
    // The bound is above the noise at which even the asymptotic key ends, so no block size's term matters here.
    expect(b.estimates.xiMax!).toBeGreaterThan(nullKeyExcessNoise(PAGE_DEFAULTS, PAGE_LENGTH_KM)!);
    expect(runLine(after(b), LINK)).toContain(text);
    expect(figureLine(after(b))).toBe(`Block 1: no key. The excess noise is only known to be below ${fmtSnu(b.estimates.xiMax)} SNU, `
      + "and at that worst case no key is left.");
  });

  it("says the transmittance is not bounded where it is not", () => {
    const far = linkAt(PAGE_DEFAULTS, 200, false);
    const b = runBlock(far, { ...RUN_DEFAULTS, blockSymbols: 1e4 }, SEED, 0);
    expect(b.rate.reason).toBe("slope");
    expect(noKeyText(b, far)).toMatch(/its 5,000 disclosed symbols do not bound the transmittance above zero \(estimate [-\d.e]+\)/);
    expect(figureLine(after(b))).toBe("Block 1: no key. The disclosed symbols do not bound the transmittance above zero.");
    expect(runLine(after(b), far)).not.toMatch(ODD);
  });
});

describe("the run in a line", () => {
  it("says what to press before any block, the block's numbers after it, and the error if it stopped", () => {
    expect(runLine(EMPTY_RUN, LINK)).toBe("No block yet: press Run or Step.");
    expect(runLine({ ...EMPTY_RUN, running: true }, LINK)).toBe("The run is on its opening block.");
    const b = runBlock(LINK, RUN_DEFAULTS, SEED, 0);
    expect(runLine(after(b), LINK)).toBe(
      `Block 1: T estimated ${fmtT(b.estimates.transmittance)}, excess noise ${fmtSnu(b.estimates.xi)} SNU, at most `
      + `${fmtSnu(b.estimates.xiMax)}; ${fmtBits(b.rate.rate)} bits per symbol, ${fmtCount(b.finalBits)} bits from this block; `
      + `the store counts ${fmtCount(b.finalBits)} bits, ${fmtCount(Math.floor(b.finalBits / 256))} keys of 256 bits.`);
    expect(runLine({ ...EMPTY_RUN, error: "the worker failed" }, LINK)).toBe("The run stopped: the worker failed.");
  });

  it("says how a block is drawn at its size", () => {
    expect(drawPathText({ ...RUN_DEFAULTS, blockSymbols: 2e6 }, LINK)).toBe("Each of the 1,000,000 disclosed symbols of a block is drawn.");
    expect(drawPathText(RUN_DEFAULTS, LINK)).toMatch(/^The leading 400 disclosed symbols of a block are drawn one by one.*the sums of the other 49,999,600 are drawn at once from their exact distributions \(three draws\)/);
  });
});

describe("the stages' text", () => {
  it("names the sender and receiver: Alice to Bob by default, Bob to Alice for tab B's second run", () => {
    const ab = stageTexts(LINK, RUN_DEFAULTS, 20, 0, 0, EMPTY_RUN);
    expect([ab[0].title, ab[2].title, ab[0].lines[0]]).toEqual(["Alice", "Bob", "Gaussian modulation, V_A = 10 SNU"]);
    const ba = stageTexts(LINK, RUN_DEFAULTS, 20, 0, 0, EMPTY_RUN, BOB_TO_ALICE);
    expect([ba[0].title, ba[2].title, ba[0].lines[0]]).toEqual(["Bob", "Alice", "Gaussian modulation, V_B = 10 SNU"]);
    expect(ba.map((x) => x.id)).toEqual(ab.map((x) => x.id));
  });

  it("before any block says what each stage will do, and counts nothing", () => {
    const s = stageTexts(LINK, RUN_DEFAULTS, 20, 0.0132, 1, EMPTY_RUN);
    expect(s.map((x) => x.title)).toEqual(["Alice", "Fibre, 20 km", "Bob", "Parameter estimation", "Reconciliation",
      "Privacy amplification", "Key store"]);
    expect(s[0].lines).toEqual(["Gaussian modulation, V_A = 10 SNU", "blocks of 1e8 symbols"]);
    expect(s[1].lines).toEqual(["T = 0.3802", "excess noise 0.0232 SNU at its input", "0.0132 of it Raman, 1 classical channel"]);
    expect(s[3].lines).toEqual(["5e7 symbols disclosed", "estimates T and ξ", "and their worst case"]);
    expect(s[6].lines).toEqual(["a count: no key is held", "0 bits so far", "0 keys of 256 bits"]);
  });

  it("after a block gives its numbers, and says reconciliation and privacy amplification are not run", () => {
    const b = runBlock(LINK, RUN_DEFAULTS, SEED, 0);
    const s = stageTexts(LINK, RUN_DEFAULTS, 20, 0, 0, after(b));
    expect(s[1].lines[2]).toBe("no Raman noise counted");
    expect(s[3].lines).toEqual(["5e7 symbols disclosed", `T ${fmtT(b.estimates.transmittance)}, at least ${fmtT(b.estimates.transmittanceMin)}`,
      `ξ ${fmtSnu(b.estimates.xi)}, at most ${fmtSnu(b.estimates.xiMax)}`]);
    expect(s[4].lines).toEqual(["not run: β = 0.9, an input", `β·I(A:B) = ${fmtBits(0.9 * b.rate.iAb)} bits`]);
    expect(s[5].lines).toEqual(["not run: bits are counted", `${fmtBits(b.rate.rate)} bits per symbol`, `${fmtShort(b.finalBits)} bits, this block`]);
    for (const x of s) for (const line of x.lines) expect(line).not.toMatch(ODD);
  });
});

describe("the log", () => {
  it("carries the seed, the link, the block, how it was drawn and a line per block", () => {
    const blocks = [0, 1, 2].map((i) => runBlock(LINK, i === 1 ? NO_KEY : RUN_DEFAULTS, SEED, i));
    const state: RunState = {
      ...EMPTY_RUN, blocks: 3, keyed: 2, last: blocks[2], storeBits: blocks[0].finalBits + blocks[2].finalBits, keys: 1,
      history: blocks.map((b) => ({
        n: b.index + 1, transmittance: b.estimates.transmittance, transmittanceMin: b.estimates.transmittanceMin,
        transmittanceMax: b.estimates.transmittanceMax, xi: b.estimates.xi, xiMin: b.estimates.xiMin, xiMax: b.estimates.xiMax,
        betaIAb: 0.9 * b.rate.iAb, chiWorst: b.rate.chiWorst, delta: b.rate.delta, rate: b.rate.rate, finalBits: b.finalBits,
        reason: b.rate.reason, pooledTransmittance: 0, pooledTransmittanceMin: 0, pooledTransmittanceMax: 0, pooledXi: 0,
        pooledXiMin: null, pooledXiMax: null,
      })),
    };
    const lines = runLogLines(state, LINK, RUN_DEFAULTS, 20, SEED, true, "a Web Worker");
    expect(lines[0]).toMatch(/drawn from a seeded generator \(a simulation; nothing is measured\)/);
    expect(lines[1]).toBe("# seed: 20261213 (pinned by ?seed=)");
    expect(runLogLines(state, LINK, RUN_DEFAULTS, 20, SEED, false, null)[1]).toMatch(/drawn for this visit/);
    expect(lines.join("\n")).toContain("a count; no key is made");
    expect(lines.filter((l) => !l.startsWith("#"))).toHaveLength(3);
    expect(lines[lines.length - 2]).toMatch(/\tworst-case rate not positive$/);
    expect(lines.join("\n")).not.toMatch(ODD);
  });
});

describe("the plots' numbers", () => {
  it("a circle is closed and of its radius", () => {
    const c = circle(2, 1, -1, 72);
    expect(c.x.length).toBe(73);
    expect([c.x[0], c.y[0]]).toEqual([c.x[72], c.y[72]].map((v) => Number(v.toFixed(12))));
    for (let i = 0; i < c.x.length; i++) expect(Math.hypot(c.x[i] - 1, c.y[i] + 1)).toBeCloseTo(2, 12);
  });

  it("the phase space's circles are the model's standard deviations", () => {
    const r = phaseSpaceRadii(LINK);
    const { slope, noiseVar } = linearModel(LINK);
    expect(r.alice).toBeCloseTo(Math.sqrt(10), 12);
    expect(r.bob ** 2).toBeCloseTo(slope * slope * 10 + noiseVar, 12);
    expect(r.noise ** 2).toBeCloseTo(noiseVar, 12);
    expect(r.shot).toBe(1);
    // A block's symbols have them: the sample variances of 10,000 symbols are within 4 standard errors.
    const b = runBlock({ ...LINK, detection: "heterodyne" }, { ...RUN_DEFAULTS, blockSymbols: 20000 }, SEED, 0, { shown: 10000 });
    const het = phaseSpaceRadii({ ...LINK, detection: "heterodyne" });
    const variance = (xs: number[]) => xs.reduce((a, v) => a + v * v, 0) / xs.length;
    const tolerance = 4 * Math.sqrt(2 / 10000);
    expect(Math.abs(variance(b.sample.xA) / het.alice ** 2 - 1)).toBeLessThan(tolerance);
    expect(Math.abs(variance(b.sample.yX) / het.bob ** 2 - 1)).toBeLessThan(tolerance);
    expect(Math.abs(variance(b.sample.yP) / het.bob ** 2 - 1)).toBeLessThan(tolerance);
  });

  it("Bob's homodyne values are drawn on the axis he measured, his heterodyne values as pairs", () => {
    const hom = bobPoints(runBlock(LINK, RUN_DEFAULTS, SEED, 0).sample);
    expect(hom.x.length).toBe(400);
    for (let i = 0; i < 400; i++) {
      expect(hom.measured[i] === "x" ? hom.y[i] : hom.x[i]).toBe(0);
    }
    expect(new Set(hom.measured)).toEqual(new Set(["x", "p"]));
    const het = bobPoints(runBlock({ ...LINK, detection: "heterodyne" }, RUN_DEFAULTS, SEED, 0).sample);
    expect(new Set(het.measured)).toEqual(new Set(["both"]));
    expect(het.x.filter((v) => v === 0).length + het.y.filter((v) => v === 0).length).toBe(0);
  });

  it("the Wigner function is the model's two Gaussians: each integrates to 1, peaks where and as high as it should", () => {
    const w = wignerSurface(LINK, [2, -1], 201);
    const step = w.axis[1] - w.axis[0];
    const total = (z: number[][]) => z.reduce((a, row) => a + row.reduce((b, v) => b + v, 0), 0) * step * step;
    expect(w.symbolVar).toBeCloseTo(1 + LINK.transmittance * LINK.xi, 12);
    expect(w.averageVar).toBeCloseTo(LINK.transmittance * 10 + 1 + LINK.transmittance * LINK.xi, 12);
    expect(w.centre[0]).toBeCloseTo(2 * Math.sqrt(LINK.transmittance), 12);
    expect(w.centre[1]).toBeCloseTo(-Math.sqrt(LINK.transmittance), 12);
    // The grid reaches three standard deviations of the average, which holds all but exp(-9/2) of it.
    expect(total(w.symbol)).toBeGreaterThan(0.999);
    expect(total(w.symbol)).toBeLessThan(1.001);
    expect(total(w.average)).toBeGreaterThan(1 - 2 * Math.exp(-4.5) - 0.001);
    expect(total(w.average)).toBeLessThan(1.001);
    const peak = Math.max(...w.symbol.flat());
    expect(peak).toBeLessThanOrEqual(1 / (2 * Math.PI * w.symbolVar));
    expect(peak).toBeGreaterThan(0.98 / (2 * Math.PI * w.symbolVar));
    expect(Math.max(...w.average.flat())).toBeCloseTo(1 / (2 * Math.PI * w.averageVar), 12);
    // With no loss and no noise one symbol is a coherent state: the vacuum's Gaussian, displaced.
    const coherent = wignerSurface({ ...LINK, transmittance: 1, xi: 0 }, [0, 0], 41);
    expect(coherent.symbolVar).toBe(1);
    expect(coherent.symbol[20][20]).toBeCloseTo(1 / (2 * Math.PI), 12);
  });

  it("the rate curves are the reference's at the page's defaults, and the finite-size one is under the kept share of the asymptotic", () => {
    const c = rateCurves(PAGE_DEFAULTS, RUN_DEFAULTS, true);
    expect(c.lengths).toEqual(golden.page.lengths_km);
    for (const [i, want] of golden.page.finite_with_classical.entries()) {
      expect(Math.abs(c.finite[i] - want)).toBeLessThanOrEqual(1e-9 * Math.max(want, 1e-12));
      expect(c.finite[i]).toBeLessThanOrEqual(c.keptShareOfAsymptotic[i]);
      expect(c.keptShareOfAsymptotic[i]).toBeCloseTo(0.5 * c.asymptotic[i], 15);
    }
    expect(c.finiteReachKm).toBe(27);
    expect(c.finite[27]).toBeGreaterThan(0);
    expect(c.finite[28]).toBe(0);
    expect(c.finite[20]).toBe(expectedFiniteRate(LINK, RUN_DEFAULTS).rate);
    // Without the classical channels the same block reaches further; a block of 1e4 symbols gives no key at any length.
    expect(rateCurves(PAGE_DEFAULTS, RUN_DEFAULTS, false).finiteReachKm!).toBeGreaterThan(27);
    expect(rateCurves(PAGE_DEFAULTS, { ...RUN_DEFAULTS, blockSymbols: 1e4 }, true).finiteReachKm).toBeNull();
  });
});
