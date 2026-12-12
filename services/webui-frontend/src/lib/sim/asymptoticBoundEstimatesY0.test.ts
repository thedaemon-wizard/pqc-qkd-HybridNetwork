/**
 * The browser's asymptotic rate estimates the vacuum yield from the decoys.
 *
 * Ma, Qi, Zhao and Lo, arXiv:quant-ph/0503005v5, Eq. (18) bounds Y0 from the
 * two decoys' gains, and Eq. (21), the bound on Y1, is written with that
 * Y0^L. Until 2026-12-12 `asymptoticSkrPerPulse` -- the number /physics shows
 * -- put the configured dark-count yield there instead, which at nu2 > 0
 * overstated the rate. tests/test_asymptotic_bound_estimates_the_vacuum_yield.py
 * holds the Python reference to the same; tests/test_keyrate_ports_agree.py
 * holds the two ports to each other, bounds included.
 *
 * The check that needs this port on its own is the last one: its finite-key
 * estimators (Lim et al. 2014, `limKeyLength`), fed the same expected counts
 * at an enormous block, must reach the asymptotic bounds.
 */
import { describe, expect, it } from "vitest";

import {
  BUNDLED_PARAMS, asymptoticSkrPerPulse, gainQmu, limCountsFromChannel, limKeyLength,
  totalTransmittance, twoDecoyBounds, vacuumYieldLowerBound,
} from "./keyrate";

const P = BUNDLED_PARAMS;
const Y0 = P.darkCountRateHz / P.pulseRateHz;
const eD = P.misalignmentErrorEd, mu = P.intensitySignalMu, nu1 = P.intensityDecoy1Nu1;
const etaAt = (km: number) => totalTransmittance(P.detectorEfficiency, P.fiberAttenuationDbPerKm, km);

describe("Y0^L, Eq. (18)", () => {
  it("is the paper's expression, and never above the yield it bounds", () => {
    for (const km of [0, 100, 200, 250, 300]) {
      for (const nu2 of [0.001, 0.01, 0.05, 0.09]) {
        const eta = etaAt(km);
        const Q1 = gainQmu(Y0, eta, nu1), Q2 = gainQmu(Y0, eta, nu2);
        const want = Math.max((nu1 * Q2 * Math.exp(nu2) - nu2 * Q1 * Math.exp(nu1)) / (nu1 - nu2), 0);
        const got = vacuumYieldLowerBound({ Q_nu1: Q1, Q_nu2: Q2, nu1, nu2 });
        expect(got).toBeCloseTo(want, 20);
        expect(got).toBeGreaterThanOrEqual(0);
        expect(got).toBeLessThanOrEqual(Y0 * (1 + 1e-12));
        expect(twoDecoyBounds({ Y0, etaTotal: eta, eD, mu, nu1, nu2 })!.Y0_L).toBe(got);
      }
    }
  });

  it("is the vacuum's own gain at nu2 = 0, so the shipped rate is bit-identical", () => {
    for (const km of [0, 10, 100, 250]) {
      expect(twoDecoyBounds({ Y0, etaTotal: etaAt(km), eD, mu, nu1, nu2: 0 })!.Y0_L).toBe(Y0);
    }
    // The value 4.7.3's curve has always shown at 10 km.
    expect(asymptoticSkrPerPulse({ Y0, etaTotal: etaAt(10), eD, mu, nu1, nu2: 0, fEC: P.ecEfficiencyF }))
      .toBeCloseTo(1.233366e-2, 8);
  });

  it("moves a weak second decoy's rate down by what Eq. (18) costs", () => {
    // Before (configured Y0) and after (Y0^L), from the Python reference.
    const cases: [number, number, number][] = [
      [150, 0.05, 1.825334e-5], [200, 0.05, 1.632797e-6], [250, 0.05, 1.547114e-8],
      [200, 0.01, 1.703231e-6],
    ];
    for (const [km, nu2, after] of cases) {
      const r = asymptoticSkrPerPulse({ Y0, etaTotal: etaAt(km), eD, mu, nu1, nu2, fEC: P.ecEfficiencyF });
      expect(r / after).toBeCloseTo(1, 5);
    }
  });
});

describe("the finite-key estimators reach the asymptotic bounds", () => {
  const N = 1e40, qx = 0.5, ps = [0.7, 0.15, 0.15];
  for (const km of [10, 200, 250]) {
    for (const nu2 of [0, 0.01, 0.05]) {
      it(`at ${km} km, nu2 = ${nu2}`, () => {
        const eta = etaAt(km), mus = [mu, nu1, nu2];
        const b = twoDecoyBounds({ Y0, etaTotal: eta, eD, mu, nu1, nu2 })!;
        const c = limCountsFromChannel({ N, qx, mus, ps, Y0, etaTotal: eta, eD });
        const r = limKeyLength({ ...c, mus, ps, epsSec: 1e-10, epsCor: 1e-15, fEC: P.ecEfficiencyF });
        const scale = N * qx * qx;
        const s0 = r.sX0 / (scale * r.tau0), s1 = r.sX1 / (scale * r.tau1);
        if (b.Y0_L === 0) expect(s0).toBe(0);
        else expect(Math.abs(s0 / b.Y0_L - 1)).toBeLessThan(1e-8);
        expect(Math.abs(s1 / b.Y1_L - 1)).toBeLessThan(1e-8);
        expect(Math.abs(r.vZ1 / r.sZ1 / b.e1_U - 1)).toBeLessThan(1e-8);
      });
    }
  }
});
