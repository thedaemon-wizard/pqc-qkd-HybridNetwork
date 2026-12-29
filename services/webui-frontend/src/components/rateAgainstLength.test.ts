/** /physics's figure: the curves are the page's own two rates, and the lengths at which they end are the documented ones. */
import { expect, it } from "vitest";

import { keyEndsAtKm, rateCurves } from "./RateAgainstLength";
import { BUNDLED_PARAMS as P, skrBpsForLink } from "../lib/sim/keyrate";

it("ends the two rates where docs/keyrate.md does, and draws two curves for the shipped values", () => {
  const curves = rateCurves(P, P);
  expect(curves.map((c) => [c.name, c.endsAtKm])).toEqual([["Finite key, these values", 98.1], ["Asymptotic, these values", 253.5]]);
  expect(curves[0].bps[5]).toBe(skrBpsForLink(P, { km: 10 }));
});

it("adds the shipped values once a value differs, and shows that 10 km's best intensities are not 90 km's", () => {
  const [here, , shipped] = rateCurves({ ...P, intensitySignalMu: 0.38, intensityDecoy1Nu1: 0.16 }, P);
  expect(shipped.endsAtKm).toBe(98.1);
  expect(here.rate(10)).toBeGreaterThan(shipped.rate(10));
  expect(here.rate(90)).toBeLessThan(skrBpsForLink({ ...P, intensitySignalMu: 0.48, intensityDecoy1Nu1: 0.2 }, { km: 90 }));
});

it("says so where there is no key at all, or no end inside the chart", () => {
  expect(keyEndsAtKm(() => 0)).toBeNull();
  expect(keyEndsAtKm(() => 1)).toBeNull();
});
