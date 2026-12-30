/** /cv-qkd, reported results: two published sets of numbers from deployed links, held to this page's formulas (checklist rows 4.4l.68 and 4.4l.69). */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import CvHybridChannel from "../../components/CvHybridChannel";
import RamanDirections from "../../components/RamanDirections";
import { fadingVariance, HYBRID_CHANNEL, medianOf, ratios } from "./cvHybridChannel";
import { BEFORE_STEP, calculatedRatio, line, lossForRatio, measuredRatio, RAMAN_DIRECTIONS } from "./ramanDirections";

const words = (c: () => ReturnType<typeof CvHybridChannel>) => renderToStaticMarkup(createElement(c)).replace(/<sub>/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");

describe("key rates of a link that fades", () => {
  it("come out within 2 % of the published ones for all 22 clusters", () => {
    const r = ratios();
    expect(r).toHaveLength(22);
    expect(r[0]).toBeGreaterThan(0.98);
    expect(r[21]).toBeLessThan(1.02);
    expect(medianOf(r)).toBeCloseTo(0.991, 3);
  });

  it("need the noise that fading adds: without it they are up to three times too high", () => {
    for (const c of HYBRID_CHANNEL.clusters) expect(fadingVariance(c), c.run + c.cluster).toBeGreaterThan(0);
    const bare = ratios(false);
    expect(bare[21]).toBeGreaterThan(3);
    expect(medianOf(bare)).toBeGreaterThan(1.15);
  });

  it("are said to be calculated on both sides, with what the data lack", () => {
    const text = words(CvHybridChannel);
    for (const w of ["0.986 to 1.017 times the published rate", "Both sides are calculated", "not keys that were distilled", "Why it is 1 % low is not known", "Left out are 8 clusters", "they hold 64 % of the published key", "times the cluster's share of all frames", HYBRID_CHANNEL.doi, "CC BY 4.0"])
      expect(text).toContain(w);
    expect(text).not.toMatch(/validated|reproduce|complian/i);
  });
});

describe("Raman noise in both directions", () => {
  it("grows in a straight line with the power, and faster against the light", () => {
    for (const way of ["with", "against"] as const) expect(line(way).farthest / line(way).atZero, way).toBeLessThan(0.02);
    expect(measuredRatio()).toBeCloseTo(2.87, 2);
    // After the step the first count is lower than the last before it, though its power is higher; with those points the ratio is another.
    const { kcps } = RAMAN_DIRECTIONS.against;
    expect(kcps[BEFORE_STEP.against]).toBeLessThan(kcps[BEFORE_STEP.against - 1]);
    expect(measuredRatio(true)).toBeCloseTo(2.31, 2);
  });

  it("has the ratio sinh(x)/x of the fibre's loss, whatever the coefficient", () => {
    const x = (0.21 * RAMAN_DIRECTIONS.km * Math.log(10)) / 10;
    expect(calculatedRatio(0.21)).toBeCloseTo(Math.sinh(x) / x, 10);
    expect(calculatedRatio(lossForRatio(2.5))).toBeCloseTo(2.5, 9);
  });

  it("is what the formulas give for the losses of ordinary fibre, and the page says that three points decide where", () => {
    expect(lossForRatio(measuredRatio(true))).toBeCloseTo(0.21, 2);
    expect(lossForRatio(measuredRatio())).toBeCloseTo(0.24, 2);
    const text = words(RamanDirections);
    for (const w of ["Some 930 thousand a second are the quantum signal", "Without those three the noise rises 2.87 times as fast, with them 2.31 times", "It is 2.31 at the 0.21 dB/km", "2.87 at 0.24 dB/km", "do not choose within it",
      "would give 4.35", "not the coefficient of the noise", RAMAN_DIRECTIONS.doi]) expect(text).toContain(w);
  });
});
