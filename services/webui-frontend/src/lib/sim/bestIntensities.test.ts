/** What /physics's Optimize button recommends (docs/keyrate.md section 6). */
import { expect, it } from "vitest";

import { bestIntensities, OPT_GRID } from "./bestIntensities";
import { asymptoticSkrPerPulse, BUNDLED_PARAMS as P, channelFromParams, skrBpsForLink } from "./keyrate";

it.each([[10, 0.38, 0.16], [50, 0.48, 0.18], [90, 0.48, 0.2]])("finds a better finite-key rate at %i km, away from the grid's edge", (km, mu, nu1) => {
  const best = bestIntensities(P, km);
  expect([best.mu, best.nu1]).toEqual([mu, nu1]);
  expect(best.bps).toBeGreaterThan(skrBpsForLink(P, { km }));
  expect(best.bps).toBe(skrBpsForLink({ ...P, intensitySignalMu: mu, intensityDecoy1Nu1: nu1 }, { km }));
});

it("keeps the given intensities where no point has a key", () => {
  expect(bestIntensities(P, 200)).toEqual({ mu: P.intensitySignalMu, nu1: P.intensityDecoy1Nu1, bps: 0 });
});

it("does not search the asymptotic rate, whose best decoy is the weakest one and leaves no finite key at 50 km", () => {
  const { etaTotal, Y0 } = channelFromParams({ ...P, linkLengthKm: 50 });
  const asymptotic = (nu1: number) => asymptoticSkrPerPulse({ Y0, etaTotal, eD: P.misalignmentErrorEd, mu: 0.6, nu1, nu2: 0, fEC: P.ecEfficiencyF });
  expect(asymptotic(OPT_GRID.nuFrom)).toBeGreaterThan(asymptotic(0.1));
  expect(skrBpsForLink({ ...P, intensitySignalMu: 0.6, intensityDecoy1Nu1: OPT_GRID.nuFrom }, { km: 50 })).toBe(0);
});
