/** Twin-field QKD against its authors' own curves and against an experiment's own numbers (checklist row 4.4e.22). */
import { describe, expect, it } from "vitest";
import { bestTwinPoint, phaseError, TORONTO, TORONTO_DETECTORS, TORONTO_REPORTED, torontoAt, twinPoint, withoutMiddle, yieldOf } from "./twinField";
import { H2 } from "./keyrate";

/** Fig. 1 of arXiv:1807.07667v2, solid lines: [dark counts, loss in dB, key per pulse], read from the figure's vector file on 2026-12-30, the blue bound setting the scale. The article in npj Quantum Information names 2 % and 1.16. */
const FIG_1 = [[1e-8, 10, 9.6297e-3], [1e-8, 30, 7.404e-4], [1e-8, 50, 6.1956e-5], [1e-8, 70, 4.1618e-6], [1e-7, 20, 2.5005e-3], [1e-7, 40, 2.0422e-4], [1e-7, 57, 2.0242e-5],
  [1e-6, 20, 2.3637e-3], [1e-6, 40, 1.6035e-4], [1e-6, 50, 2.9319e-5], [1e-5, 10, 8.4491e-3], [1e-5, 30, 3.6873e-4]] as const;
/** The supplement of arXiv:1902.10209v1: clicks, bit error, the yields 00, 11, 02 and 20 it bounds, its phase error and key of one detector, at the intensity of Table I. */
const SUPPLEMENT = [
  [0.02495, 1.1625e-4, 5.8043e-3, 6.9776e-7, 4.6722e-4, 6.046e-3, 5.6272e-3, 0.14675, 3.9369e-5],
  [0.02495, 1.1614e-4, 3.1767e-3, 4.0039e-7, 2.1468e-3, 6.7111e-3, 6.3392e-3, 0.15744, 3.902e-5],
  [0.0183, 6.3155e-5, 5.9033e-3, 6.7859e-7, 1.7455e-4, 3.3325e-3, 1.0892e-2, 0.16311, 1.8804e-5],
  [0.0183, 6.2834e-5, 5.6327e-3, 6.2168e-7, 1.7629e-5, 4.8162e-3, 1.0738e-2, 0.17243, 1.7502e-5],
  [0.0175, 3.1489e-5, 1.1575e-2, 5.9412e-7, 2.0453e-4, 8.1004e-4, 2.5307e-3, 0.13355, 1.0305e-5],
] as const;

describe("twin-field QKD", () => {
  it.each(FIG_1)("gives the authors' curve: dark counts %f, %f dB", (dark, loss, rate) => {
    const got = bestTwinPoint(loss, { dark, misalignment: 0.02, ecEfficiency: 1.16 }).rate / rate;
    expect(got).toBeGreaterThan(0.99);
    expect(got).toBeLessThan(1.01);
  });

  it("ends where the authors' curves end: 39.9, 58.7, 76.5 and 93.5 dB", () => {
    for (const [dark, end] of [[1e-5, 39.9], [1e-6, 58.66], [1e-7, 76.45], [1e-8, 93.45]] as const) {
      const system = { dark, misalignment: 0.02, ecEfficiency: 1.16 };
      expect(bestTwinPoint(end - 0.5, system).rate, `${dark}`).toBeGreaterThan(0);
      expect(bestTwinPoint(end + 0.5, system).rate, `${dark}`).toBe(0);
    }
  });

  it("turns the experiment's yields into the phase error and the key that its supplement prints", () => {
    for (const [mu, p, e, y00, y11, y02, y20, phase, key] of SUPPLEMENT) {
      const got = phaseError(mu, p, [[0, 0, y00], [1, 1, y11], [0, 2, y02], [2, 0, y20]]);
      expect(Math.abs(got / phase - 1), `${p}`).toBeLessThan(0.002);
      expect((p * (1 - 1.16 * H2(e) - H2(phase))) / key).toBeCloseTo(1, 2);
    }
  });

  it("gives the clicks the experiment counted, with nothing fitted, and 1.1 to 1.5 times its key", () => {
    for (const r of TORONTO_REPORTED) {
      const at = twinPoint(r.lossDb, r.intensity, torontoAt(r));
      expect(Math.abs(at.clicks / r.clicks - 1), `${r.lossDb}`).toBeLessThan(0.025);
      expect(Math.abs(at.qber - r.qber), `${r.lossDb}`).toBeLessThan(0.0015);
      expect(at.rate / r.rate, `${r.lossDb}`).toBeGreaterThan(1.1);
      expect(at.rate / r.rate, `${r.lossDb}`).toBeLessThan(1.5);
      expect(r.least < r.rate && r.rate < r.most).toBe(true);
    }
    // It is no upper limit: the reported range reaches above it at three losses.
    expect(TORONTO_REPORTED.map((r) => twinPoint(r.lossDb, r.intensity, torontoAt(r)).rate < r.most)).toEqual([true, false, true, true]);
  });

  it("has a higher key in part because it knows seven yields: with the experiment's four, known exactly, it is 0.8 to 1.3 times the reported one", () => {
    const four = [[0, 0], [0, 2], [2, 0], [1, 1]] as const, ratios = TORONTO_REPORTED.map((r) => {
      const s = torontoAt(r), at = twinPoint(r.lossDb, r.intensity, s), phase = phaseError(r.intensity, at.clicks, four.map(([n, m]) => [n, m, yieldOf(n, m, 10 ** (-r.lossDb / 20), s)]));
      return (2 * at.clicks * (1 - s.ecEfficiency * H2(at.qber) - H2(phase))) / r.rate;
    });
    expect(ratios.map((r) => r.toFixed(2))).toEqual(["1.07", "0.97", "1.25", "0.84"]);
  });

  it("beats the bound only where the bound is taken over the detectors' loss too", () => {
    const over = (r: (typeof TORONTO_REPORTED)[number]) => withoutMiddle(r.lossDb + 20 * Math.log10(TORONTO_DETECTORS)) / r.rate;
    expect(TORONTO_REPORTED.map((r) => Math.round(over(r)))).toEqual([63, 29, 33, 19]);
    expect(TORONTO_REPORTED.map((r) => (r.rate / withoutMiddle(r.lossDb)).toFixed(1))).toEqual(["1.2", "2.5", "2.2", "3.9"]);
  });

  it("falls with the root of what gets through, where the bound without a middle falls with all of it", () => {
    const perfect = { dark: 0, misalignment: 0, ecEfficiency: 1 }, steps = [40, 60].map((l) => bestTwinPoint(l, perfect).rate);
    // Ten times for 20 dB would be the root alone; the yields taken as 1 weigh more as the others fall.
    expect(steps[0] / steps[1]).toBeGreaterThan(10);
    expect(steps[0] / steps[1]).toBeLessThan(13);
    expect(withoutMiddle(40) / withoutMiddle(60)).toBeCloseTo(100, 0);
    expect(bestTwinPoint(30, TORONTO).rate).toBeLessThan(withoutMiddle(30));
    expect(bestTwinPoint(50, TORONTO).rate).toBeGreaterThan(withoutMiddle(50));
  });

  it("one photon makes either detector click half the time, and two that meet leave together and do the same", () => {
    const ideal = { dark: 0, misalignment: 0, ecEfficiency: 1 };
    expect(yieldOf(1, 0, 1, ideal)).toBeCloseTo(0.5, 12);
    expect(yieldOf(1, 1, 1, ideal)).toBeCloseTo(0.5, 12);
    expect(yieldOf(0, 0, 1, { ...ideal, dark: 1e-6 })).toBeCloseTo(1e-6 * (1 - 1e-6), 15);
  });
});
