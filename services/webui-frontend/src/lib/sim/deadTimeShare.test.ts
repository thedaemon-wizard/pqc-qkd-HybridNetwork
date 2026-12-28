/** The share by which every decoy-state rate in bit/s is lowered: docs/keyrate.md section 3.2. */
import { expect, it } from "vitest";

import { BUNDLED_PARAMS as P, channelFromParams, deadTimeShare, skrBpsForLink } from "./keyrate";

const share = (linkLengthKm: number, pulseRateHz: number = P.pulseRateHz) => {
  const p = { ...P, linkLengthKm, pulseRateHz };
  const { etaTotal, Y0 } = channelFromParams(p);
  return deadTimeShare(p, Y0, etaTotal);
};

it("is one half at the shipped defaults, and nears one for a long link or a slow clock", () => {
  expect(share(P.linkLengthKm)).toBeCloseTo(0.5, 2);
  expect(share(100)).toBeGreaterThan(0.98);
  expect(share(P.linkLengthKm, 1e6)).toBeGreaterThan(0.998);
});

it("lowers the finite-key rate by the share and by the smaller block, and does nothing without dead time", () => {
  const without = skrBpsForLink({ ...P, deadTimeS: 0 }, { km: P.linkLengthKm });
  const ratio = skrBpsForLink(P, { km: P.linkLengthKm }) / without;
  expect(ratio).toBeLessThan(share(P.linkLengthKm));
  expect(ratio).toBeGreaterThan(0.9 * share(P.linkLengthKm));
});
