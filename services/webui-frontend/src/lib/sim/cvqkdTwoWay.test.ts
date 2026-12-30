/**
 * The improved two-way CV-QKD protocol in continuous-mode form (docs/keyrate.md section 10.13): the port against
 * tools/cvqkd_two_way.py's cvqkdTwoWayGolden.json, the closed forms, and the longest fibre and most tolerable excess
 * noise against the points the paper reports.
 *
 * The reference follows Y. Sun, J. Ma, X. Wang, S. Yu, Z. Chen and H. Guo, Symmetry 18, 382 (2026): Eqs. (8), (15), (17),
 * (22)-(23), (24)-(25), (26)-(27), (29) and (39), (41) and the ideal and finite-size Holevo bounds of Eqs. (42)-(49).
 * Its ideal scenario is the paper's: mode matching 1, asymptotic (section 4). tests/test_cvqkd_two_way.py holds
 * the reference's Eq. (27) and ideal Holevo bound to a first-principles construction.
 */
import { describe, expect, it } from "vitest";

import golden from "./cvqkdTwoWayGolden.json";
import {
  TWO_WAY_DEFAULTS, TWO_WAY_REPORTED, chiOf, deltaOf, erfcOf, fanCovarianceElements, finiteSizeBounds,
  holevoIdeal, idealCovarianceElements, idealRateWithLegs, jacobiEigen, legRaman, maxDistanceKm, maxExcessNoise, modeCoefficients, modeMatching,
  mutualInformation, rateAt, snuNormalization, transmittanceOf, twoWayReproduction, twoWaySummary, zOf,
  type TwoWayParams, symplecticEigenvalues, conditionalCovariance, transformedCovariance,
} from "./cvqkdTwoWay";
import { PAGE_DEFAULTS, type CvParams } from "./cvqkdWdm";

const REL = 1e-12;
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
      near(got.iabIdeal, c.iabIdeal);
      near(got.delta, c.delta);
      for (const k of ["aa", "ab", "ba", "bb"] as const) near(got.eta[k], c.eta[k]);
      for (const k of ["VB1", "VB2", "VA2", "VA1", "CB2B1", "CB1A2", "CB2A2", "CB2A1", "CA2A1"] as const) {
        near(got.ideal[k], c.ideal[k]);
        near(got.fan[k], c.fan[k]);
      }
      if (c.holevoIdeal === null) expect(got.holevoIdeal).toBeNull();
      else {
        expect(got.holevoIdeal).not.toBeNull();
        near(got.holevoIdeal!.holevo, c.holevoIdeal.holevo, 1e-9);
        near(got.holevoIdeal!.entropyE, c.holevoIdeal.entropyE, 1e-9);
        near(got.holevoIdeal!.entropyCond, c.holevoIdeal.entropyCond, 1e-9);
        for (const [i, x] of c.holevoIdeal.symplectic.entries()) near(got.holevoIdeal!.symplectic[i], x, 1e-9);
        for (const [i, x] of c.holevoIdeal.conditionalSymplectic.entries()) near(got.holevoIdeal!.conditionalSymplectic[i], x, 1e-9);
      }
      if (c.holevoFan === null) expect(got.holevoFan).toBeNull();
      else {
        expect(got.holevoFan).not.toBeNull();
        near(got.holevoFan!.holevo, c.holevoFan.holevo, 1e-9);
        near(got.holevoFan!.entropyE, c.holevoFan.entropyE, 1e-9);
        near(got.holevoFan!.entropyCond, c.holevoFan.entropyCond, 1e-9);
        for (const [i, x] of c.holevoFan.symplectic.entries()) near(got.holevoFan!.symplectic[i], x, 1e-9);
        for (const [i, x] of c.holevoFan.conditionalSymplectic.entries()) near(got.holevoFan!.conditionalSymplectic[i], x, 1e-9);
      }
      if (c.idealRate === null) expect(got.idealRate).toBeNull();
      else near(got.idealRate!, c.idealRate, 1e-9);
      if (c.finiteRate === null) expect(got.finiteRate).toBeNull();
      else near(got.finiteRate!, c.finiteRate, 1e-9);
    }
    expect(golden.cases.length).toBe(60);
  }, 30000);

  it("computes the longest fibre and the most tolerable excess noise the reference computes", () => {
    const got = twoWayReproduction({ ...TWO_WAY_DEFAULTS });
    for (const k of ["idealMaxKm", "practicalMaxKm", "tolerableEpsAt30Km", "tolerableEpsAt50Km"] as const) {
      expect(got[k]).not.toBeNull();
      near(got[k]!, golden.reproduced[k], 1e-9);
    }
  }, 30000);

  it("reports the authors' constants unchanged", () => {
    expect(TWO_WAY_REPORTED.idealMaxKm).toBe(48.27);
    expect(TWO_WAY_REPORTED.practicalMaxKm).toBe(38.04);
    expect(TWO_WAY_REPORTED.oneWayMaxKm).toBe(25.27);
    expect(TWO_WAY_REPORTED.advantagePct).toBe(50);
    expect(TWO_WAY_REPORTED.excessNoiseRatioAt50Km).toBe(3);
    expect(TWO_WAY_REPORTED.tolerableEpsAt30KmAbove).toBe(0.1);
    expect(TWO_WAY_REPORTED.oneWayTolerableEpsAt30Km).toBe(0.08);
    expect(TWO_WAY_REPORTED.tolerableEpsAt50KmAbove).toBe(0.05);
    expect(TWO_WAY_REPORTED.oneWayTolerableEpsAt50Km).toBe(0.0182);
    expect(golden.reported).toEqual(TWO_WAY_REPORTED);
  });
});

describe("cvqkdTwoWay against the paper's reported points (section 4, Figs. 3 to 5)", () => {
  const p = { ...TWO_WAY_DEFAULTS };
  it("the longest fibre with key is within 1 % of the reported 48.27 km (ideal) and 38.04 km (practical)", () => {
    const ideal = maxDistanceKm(p, "ideal")!, practical = maxDistanceKm(p, "practical")!;
    expect(Math.abs(ideal - TWO_WAY_REPORTED.idealMaxKm) / TWO_WAY_REPORTED.idealMaxKm).toBeLessThan(0.01);
    expect(Math.abs(practical - TWO_WAY_REPORTED.practicalMaxKm) / TWO_WAY_REPORTED.practicalMaxKm).toBeLessThan(0.01);
    expect(rateAt({ ...p, lengthKm: practical - 0.05 }, "practical")!).toBeGreaterThan(0);
    expect(rateAt({ ...p, lengthKm: practical + 0.05 }, "practical") ?? -1).toBeLessThanOrEqual(0);
  }, 30000);

  it("with the preprint's one coefficient for all four, the same formula gives the preprint's 31.38 km within 1 %", () => {
    const km = maxDistanceKm({ ...p, etaLong: 0.97, etaLocal: 0.97 }, "practical")!;
    expect(Math.abs(km - 31.38) / 31.38).toBeLessThan(0.01);
  }, 30000);

  it("the most tolerable excess noise exceeds 0.1 at 30 km and 0.05 at 50 km, as reported", () => {
    // Fig. 5 keeps 0.97 for all four coefficients.
    const fig5 = { ...p, etaLocal: p.etaLong }, at30 = maxExcessNoise(fig5, 30)!, at50 = maxExcessNoise(fig5, 50)!;
    expect(at30).toBeGreaterThan(TWO_WAY_REPORTED.tolerableEpsAt30KmAbove);
    expect(at50).toBeGreaterThan(TWO_WAY_REPORTED.tolerableEpsAt50KmAbove);
    // about three times the one-way protocol's 0.0182 at 50 km (the one-way protocol is not computed here)
    expect(at50 / TWO_WAY_REPORTED.oneWayTolerableEpsAt50Km).toBeGreaterThan(2.5);
    expect(at50 / TWO_WAY_REPORTED.oneWayTolerableEpsAt50Km).toBeLessThan(3.5);
  }, 30000);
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

  it("ideal covariance elements follow Eqs. (26)-(27) and χ = (1-T)/T + ε", () => {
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

  it("conditional covariance uses Eq. (45)'s output order B4,B3,B5,B6,A2,A1X,A1P", () => {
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

  it("Eq. (16) multiplies all three terms by n/N; the ideal rate is the paper's: mode matching 1, asymptotic", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const s = twoWaySummary(p);
    const n = p.N - p.m;
    expect(s.finiteRate!).toBeCloseTo((n / p.N) * (p.beta * s.iab - s.holevoFan!.holevo - s.delta), 12);
    expect(s.idealRate!).toBeCloseTo(p.beta * s.iabIdeal - s.holevoIdeal!.holevo, 12);
    expect(s.iabIdeal).toBe(mutualInformation(s.T, p, 1));
    expect(s.iabIdeal).toBeGreaterThan(s.iab);
    expect(s.idealRate!).toBeGreaterThan(s.finiteRate!);
    expect(s.finiteRate!).toBeGreaterThan(0);
  });

  it("Eq. (23) is σ_max² = σ² + z σ² √(2/m)", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const b = finiteSizeBounds(transmittanceOf(p), p.eps, p);
    expect(b.sigmaMax2).toBeCloseTo(b.sigma2 + b.z * b.sigma2 * Math.sqrt(2 / p.m), 14);
    expect(b.sigmaMax2 - b.sigma2).toBeLessThan(0.01);
  });

  it("Eq. (47)'s k carries √ηm_BB: it changes the matrix only where γ_k acts", () => {
    const p = { ...TWO_WAY_DEFAULTS };
    const T = transmittanceOf(p);
    const e = idealCovarianceElements(T, p);
    const a1 = transformedCovariance(e, T, p.TA, p.VB, 1), a2 = transformedCovariance(e, T, p.TA, p.VB, 0.81);
    expect(a1.some((row, i) => row.some((x, j) => x !== a2[i][j]))).toBe(true);
    for (let i = 8; i < a1.length; i++) for (let j = 8; j < a1.length; j++) expect(a2[i][j]).toBe(a1[i][j]);
  });

  it("the mode-matching coefficients are set as the paper sets them, or computed from the envelopes", () => {
    expect(modeCoefficients({ ...TWO_WAY_DEFAULTS })).toEqual({ aa: 0.995, ab: 0.97, ba: 0.97, bb: 0.995 });
    const env = modeCoefficients({ ...TWO_WAY_DEFAULTS, etaSource: "envelopes" });
    expect(env.ab).toBeCloseTo(modeMatching(TWO_WAY_DEFAULTS.sigmaA, TWO_WAY_DEFAULTS.sigmaDsp), 14);
  });

  it("Jacobi gives A = V diag(λ) Vᵀ, and the symplectic eigenvalues of a thermal state and of a pure state", () => {
    const A = [[4, 1, 0.5], [1, 3, -0.2], [0.5, -0.2, 2]];
    const { values, vectors } = jacobiEigen(A);
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) {
      let s = 0;
      for (let k = 0; k < 3; k++) s += vectors[i][k] * values[k] * vectors[j][k];
      expect(s).toBeCloseTo(A[i][j], 12);
    }
    expect(symplecticEigenvalues([[3, 0], [0, 3]], 1)![0]).toBeCloseTo(3, 12);
    // a two-mode squeezed vacuum of variance V is pure: both symplectic eigenvalues are 1
    const V = 20, c = Math.sqrt(V * V - 1);
    const tmsv = [[V, 0, c, 0], [0, V, 0, -c], [c, 0, V, 0], [0, -c, 0, V]];
    for (const nu of symplecticEigenvalues(tmsv, 2)!) expect(nu).toBeCloseTo(1, 9);
    // not a state: a covariance below the vacuum
    expect(symplecticEigenvalues([[0.5, 0], [0, 0.5]], 1)).toBeNull();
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

describe("this page's assumption: each leg with its own Raman noise (not the paper's)", () => {
  it("holds every per-leg golden case to 1e-9", () => {
    expect(golden.legs.length).toBe(12);
    for (const c of golden.legs) {
      const p = c.params as TwoWayParams;
      const wdm = { ...PAGE_DEFAULTS, ...c.wdm } as CvParams;
      const [xiF, xiR] = legRaman(p, wdm);
      near(xiF, c.xiF, 1e-9);
      near(xiR, c.xiR, 1e-9);
      const legs = [p.eps + xiF, p.eps + xiR] as const;
      const T = transmittanceOf(p);
      const e = idealCovarianceElements(T, p, legs) as unknown as Record<string, number>;
      for (const [k, v] of Object.entries(c.ideal)) near(e[k], v as number, 1e-9);
      near(mutualInformation(T, p, 1, legs), c.iabIdeal, 1e-9);
      near(holevoIdeal(T, p, legs)!.holevo, c.holevo!, 1e-9);
      near(idealRateWithLegs(p, legs)!, c.rate!, 1e-9);
    }
  });

  it("equal legs are the paper's ideal rate to the last bit, and no classical channel gives no Raman noise", () => {
    for (const lengthKm of [0.5, 20, 50]) {
      const p = { ...TWO_WAY_DEFAULTS, lengthKm };
      expect(idealRateWithLegs(p, [p.eps, p.eps])).toBe(rateAt(p, "ideal"));
    }
    expect(legRaman(TWO_WAY_DEFAULTS, { ...PAGE_DEFAULTS, forwardChannels: 0, backwardChannels: 0 })).toEqual([0, 0]);
  });

  it("a channel running Alice to Bob is with the return leg and against the forward leg", () => {
    const one = legRaman(TWO_WAY_DEFAULTS, { ...PAGE_DEFAULTS, forwardChannels: 1, backwardChannels: 0 });
    const other = legRaman(TWO_WAY_DEFAULTS, { ...PAGE_DEFAULTS, forwardChannels: 0, backwardChannels: 1 });
    // the two directions swap the legs' noise exactly
    near(one[0], other[1]);
    near(one[1], other[0]);
    // against a leg (backscatter gathering at its receiver) and with it (spread along the fibre) are not the same here
    expect(one[0]).not.toBeCloseTo(one[1], 6);
  });
});
