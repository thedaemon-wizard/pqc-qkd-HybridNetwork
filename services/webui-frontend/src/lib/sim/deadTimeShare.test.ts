/** The share /physics states beside its rate in bit/s: docs/keyrate.md section 7; the same number as the Python test's. */
import { expect, it } from "vitest";

import { BUNDLED_PARAMS as P, channelFromParams, deadTimeShare } from "./keyrate";

const share = (linkLengthKm: number, pulseRateHz: number = P.pulseRateHz) => {
  const { etaTotal, Y0 } = channelFromParams({ ...P, linkLengthKm, pulseRateHz });
  return deadTimeShare(Y0, etaTotal, [P.intensitySignalMu, P.intensityDecoy1Nu1, P.intensityDecoy2Nu2], pulseRateHz);
};

it("is one half at the shipped defaults, and nears one for a long link or a slow clock", () => {
  expect(share(P.linkLengthKm)).toBeCloseTo(0.5, 2);
  expect(share(100)).toBeGreaterThan(0.98);
  expect(share(P.linkLengthKm, 1e6)).toBeGreaterThan(0.998);
});
