/** The two field experiments of /qkd-protocols against their papers (checklist row 4.4e.21). */
import { describe, expect, it } from "vitest";
import { CAMPUS_REPORTED, PAIR_ERRORS, SHARED, byChance, campusKbps, sharedFibre } from "./fieldExperiments";

describe("entangled photons beside ordinary traffic, arXiv:2612.12793", () => {
  it("gives the paper's own estimates of the pairs by chance and of the scattered light", () => {
    expect(Math.abs(byChance(SHARED.bobClicks) - SHARED.accidentalsExpected)).toBeLessThan(1);
    expect(sharedFibre(SHARED.launchMw).raman / 650).toBeGreaterThan(0.95); // printed: about 650 a second
    expect(sharedFibre(SHARED.launchMw).raman / 650).toBeLessThan(1);
  });
  it("explains 2.7 to 4.9 % of errors by chance pairs, and leaves a share for the others", () => {
    const share = [SHARED.accidentalsExpected, SHARED.accidentals].map((n) => (n / 2 / SHARED.coincidences) * 100);
    expect(share.map((v) => v.toFixed(1))).toEqual(["2.7", "4.9"]);
    expect(PAIR_ERRORS * 100).toBeCloseTo(2.0, 1);
  });
  it("gives the reported point back, and a key that is not below the reported one", () => {
    const at = sharedFibre(SHARED.launchMw);
    expect(at.qber).toBeCloseTo(SHARED.qber, 10);
    expect(at.accidentals).toBeCloseTo(SHARED.accidentals, 10);
    expect(at.keyAtMost).toBeGreaterThan(SHARED.keyBps);
    expect(at.keyAtMost).toBeLessThan(1.2 * SHARED.keyBps);
  });
  it("more light makes more errors and less key", () => {
    const [none, some, much] = [0, SHARED.launchMw, SHARED.measuredToMw].map(sharedFibre);
    expect([none.qber < some.qber, some.qber < much.qber, none.keyAtMost > some.keyAtMost, some.keyAtMost > much.keyAtMost]).toEqual([true, true, true, true]);
    expect(none.raman).toBe(0);
  });
});

describe("BB84 on a campus, arXiv:2611.41427", () => {
  it("the finite-key formula of this project gives each of the five reported rates within 10 %", () => {
    for (const p of CAMPUS_REPORTED) expect(Math.abs(campusKbps(p.lossDb) / p.kbps - 1), `${p.lossDb} dB`).toBeLessThan(0.1);
    // With the lower end of the paper's range for its detectors.
    expect(CAMPUS_REPORTED.map((p) => (campusKbps(p.lossDb, 0.85) / p.kbps).toFixed(2))).toEqual(["0.86", "0.89", "1.01", "0.95", "0.92"]);
  });
});
