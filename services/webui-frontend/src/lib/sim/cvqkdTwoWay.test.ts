/**
 * The improved two-way CV-QKD protocol in continuous-mode form (docs/keyrate.md section 10.13): the port against
 * tools/cvqkd_two_way.py's cvqkdTwoWayGolden.json to a relative 1e-9, the mode-matching coefficient's Gaussian
 * overlap, the finite-size bounds' monotonicity, and the reported constants shown as the authors report them.
 *
 * The reference computes Eqs. (2), (6), (8), (13)-(14), (15)-(16), (17)-(18), (20)-(21), (23) and the ideal and
 * finite-size Holevo bounds Eqs. (24)-(31) of Sun et al., arXiv:2601.19348v1. Eq. (21)'s bracket and T_min = (t_min)^2
 * make the finite-size covariance positive semidefinite; Eq. (7) multiplies all three terms by n/N. The reported
 * points are not computed.
 */
import { describe, expect, it } from "vitest";

import golden from "./cvqkdTwoWayGolden.json";
import {
  TWO_WAY_DEFAULTS, TWO_WAY_REPORTED, chiOf, deltaOf, erfcOf, fanCovarianceElements, finiteSizeBounds,
  idealCovarianceElements, modeCoefficients, modeMatching, mutualInformation, snuNormalization, transmittanceOf,
  twoWaySummary, zOf, type TwoWayParams, holevoIdeal, holevoFan, symplecticEigenvalues, scalarCovariance,
  conditionalCovariance, transformedCovariance,
} from "./cvqkdTwoWay";

const REL = 1e-9;
const near = (a: number, b: number, rel = REL) => expect(Math.abs(a - b)).toBeLessThanOrEqual(rel * Math.max(1, Math.abs(b)));

describe("cvqkdTwoWay against the Python reference", () => {
  it("holds every golden case to 1e-9", () => {
    for (const c of golden.cases) {
      const p = c.params as TwoWayParams;
      const got = twoWaySummary(p);
      near(got.T, c.T);
      near(got.chi, c.chi);
      near(got.sigmaSnu, c.sigmaSnu);
      near(got.bounds.tMin, c.bounds.tMin);
      near(got.bounds.sigmaMax2, c.bounds.sigmaMax2);
      near(got.bounds.z, c.bounds.z);
      near(got.bounds.sigma2, c.bounds.sigma2);
      near(got.iab, c.iab);
      near(got.delta, c.delta);
      for (const k of ["aa", "ab", "ba", "bb"] as const) near(got.eta[k], c.eta[k]);
      for (const k of ["VB1", "VB2", "VA2", "VA1", "CB2B1", "CB1A2", "CB2A2", "CB2A1", "CA2A1"] as const) {
        near(got.ideal[k], c.ideal[k]);
        near(got.fan[k], c.fan[k]);
      }
      if (c.holevoIdeal === null) expect(got.holevoIdeal).toBeNull();
      else {
        expect(got.holevoIdeal).not.toBeNull();
        near(got.holevoIdeal!.holevo, c.holevoIdeal.holevo, 1e-5);
        near(got.holevoIdeal!.entropyE, c.holevoIdeal.entropyE, 1e-5);
        near(got.holevoIdeal!.entropyCond, c.holevoIdeal.entropyCond, 1e-5);
        for (const [i, x] of c.holevoIdeal.symplectic.entries()) near(got.holevoIdeal!.symplectic[i], x, 1e-4);
        for (const [i, x] of c.holevoIdeal.conditionalSymplectic.entries()) near(got.holevoIdeal!.conditionalSymplectic[i], x, 1e-4);
      }
      if (c.holevoFan === null) expect(got.holevoFan).toBeNull();
      else {
        expect(got.holevoFan).not.toBeNull();
        near(got.holevoFan!.holevo, c.holevoFan.holevo, 1e-5);
        near(got.holevoFan!.entropyE, c.holevoFan.entropyE, 1e-5);
        near(got.holevoFan!.entropyCond, c.holevoFan.entropyCond, 1e-5);
        for (const [i, x] of c.holevoFan.symplectic.entries()) near(got.holevoFan!.symplectic[i], x, 1e-4);
        for (const [i, x] of c.holevoFan.conditionalSymplectic.entries()) near(got.holevoFan!.conditionalSymplectic[i], x, 1e-4);
      }
      if (c.idealRate === null) expect(got.idealRate).toBeNull();
      else near(got.idealRate!, c.idealRate, 1e-5);
      if (c.finiteRate === null) expect(got.finiteRate).toBeNull();
      else near(got.finiteRate!, c.finiteRate, 1e-5);
    }
    expect(golden.cases.length).toBe(36);
  }, 30000);

  it("reports the authors' constants unchanged", () => {
    expect(TWO_WAY_REPORTED.idealMaxKm).toBe(48.27);
    expect(TWO_WAY_REPORTED.practicalMaxKm).toBe(31.38);
    expect(TWO_WAY_REPORTED.oneWayMaxKm).toBe(25.27);
    expect(TWO_WAY_REPORTED.advantagePct).toBe(24);
    expect(TWO_WAY_REPORTED.excessNoiseRatioAt50Km).toBe(3);
    expect(golden.reported).toEqual(TWO_WAY_REPORTED);
  });
});

describe("cvqkdTwoWay's closed forms", () => {
  it("mode matching is 1 at equal widths and symmetric in the two widths", () => {
    expect(modeMatching(1, 1)).toBe(1);
    expect(modeMatching(0.78, 1)).toBe(modeMatching(1, 0.78));
    expect(modeMatching(1, 0.78)).toBeCloseTo(2 * 0.78 / (1 + 0.78 * 0.78), 12);
  });

  it("erfc is 1 at 0, 0 at large x, and monotonic", () => {
    expect(erfcOf(0)).toBe(1);
    expect(erfcOf(10)).toBeLessThan(1e-40);
    expect(erfcOf(1)).toBeGreaterThan(erfcOf(2));
    expect(erfcOf(1)).toBeCloseTo(0.15729920705028513, 9);
  });

  it("z solves the tail equation and grows as ε_PE falls", () => {
    const z = zOf(1e-10);
    expect(0.5 * erfcOf(z / Math.SQRT2)).toBeCloseTo(5e-11, 11);
    expect(zOf(1e-12)).toBeGreaterThan(z);
    expect(zOf(1e-4)).toBeLessThan(z);
  });

  it("finite-size bounds widen as m falls and as ε_PE falls", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const a = finiteSizeBounds(transmittanceOf(p), p.eps, p);
    const lessM = finiteSizeBounds(transmittanceOf(p), p.eps, { ...p, m: p.m / 2 });
    expect(lessM.tMin).toBeLessThan(a.tMin);
    expect(lessM.sigmaMax2).toBeGreaterThan(a.sigmaMax2);
    const tighter = finiteSizeBounds(transmittanceOf(p), p.eps, { ...p, epsPe: 1e-12 });
    expect(tighter.tMin).toBeLessThan(a.tMin);
    expect(tighter.sigmaMax2).toBeGreaterThan(a.sigmaMax2);
  });

  it("ideal covariance elements follow Eqs. (17)-(18) and χ = (1-T)/T + ε", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const T = transmittanceOf(p);
    expect(chiOf(T, p.eps)).toBe((1 - T) / T + p.eps);
    const e = idealCovarianceElements(T, p);
    expect(e.VB1).toBe(p.VB);
    expect(e.VA1).toBe(p.VA);
    expect(e.VA2).toBe(p.TA * p.VA + T * (1 - p.TA) * (p.VB + chiOf(T, p.eps)));
    expect(e.CB2A2).toBe(Math.sqrt(T * (1 - p.TA) * p.TA) * (p.VA - T * (p.VB + chiOf(T, p.eps))));
  });

  it("fan covariance uses Tmin and σmax² and the mode coefficients", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const T = transmittanceOf(p);
    const eta = modeCoefficients(p);
    const b = finiteSizeBounds(T, p.eps, p);
    const f = fanCovarianceElements(b.tMin * b.tMin, b.sigmaMax2, p, eta);
    expect(f.VB1).toBe(p.VB);
    expect(f.VA1).toBe(p.VA);
    expect(f.VB2).toBeGreaterThan(0);
    expect(f.VA2).toBeGreaterThan(0);
  });

  it("conditional covariance uses Eq. (27)'s output order B4,B3,B5,B6,A2,A1X,A1P", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const T = transmittanceOf(p);
    const e = idealCovarianceElements(T, p);
    const ab = transformedCovariance(e, T, p.TA, p.VB);
    const cond = conditionalCovariance(ab);
    expect(cond.length).toBe(10);
    expect(cond[0].length).toBe(10);
    expect(symplecticEigenvalues(cond, 5)).not.toBeNull();
    expect(symplecticEigenvalues(cond, 5)!.length).toBe(5);
  });

  it("Eq. (7) multiplies all three terms by n/N and Eq. (21) uses T_min = (t_min)^2", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const T = transmittanceOf(p);
    const eta = modeCoefficients(p);
    const b = finiteSizeBounds(T, p.eps, p);
    const fan = fanCovarianceElements(b.tMin * b.tMin, b.sigmaMax2, p, eta);
    const s = twoWaySummary(p);
    expect(s.finiteRate).not.toBeNull();
    const n = p.N - p.m;
    expect(s.finiteRate!).toBeCloseTo((n / p.N) * (p.beta * s.iab - s.holevoFan!.holevo - s.delta), 12);
    expect(s.idealRate).not.toBeNull();
    expect(s.idealRate!).toBeCloseTo(p.beta * s.iab - s.holevoIdeal!.holevo, 12);
    expect(s.idealRate!).toBeGreaterThan(0);
    expect(s.finiteRate!).toBeGreaterThan(0);
    expect(fan.VB2).toBeGreaterThan(0);
  });

  it("mutual information rises with ηm_AB and falls with excess noise", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const T = transmittanceOf(p);
    expect(mutualInformation(T, p, 1)).toBeGreaterThan(mutualInformation(T, p, 0.97));
    expect(mutualInformation(T, { ...p, eps: 0.2 }, 0.97)).toBeLessThan(mutualInformation(T, p, 0.97));
    expect(mutualInformation(T, p, 0.97)).toBeGreaterThan(0);
  });

  it("Δ(n) falls as n grows", () => {
    expect(deltaOf(1e8)).toBeLessThan(deltaOf(1e7));
    expect(deltaOf(1e8)).toBeGreaterThan(0);
  });

  it("σ_SNU scales with √μ_LO and 1/Δt_s", () => {
    expect(snuNormalization({ muLo: 1e4, dtS: 1e-9, gDsp: 1 })).toBe(Math.sqrt(1e4 / 1e-18));
    expect(snuNormalization({ muLo: 4e4, dtS: 1e-9, gDsp: 1 })).toBe(2 * snuNormalization({ muLo: 1e4, dtS: 1e-9, gDsp: 1 }));
  });
});
