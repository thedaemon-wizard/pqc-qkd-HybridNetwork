/**
 * /physics's distances beside data light, held to arXiv:2612.29498v1. With its Eq. (26) as printed the port gives 89 of
 * the 90 distances of Tables IV and V; the page computes with the integral of Eq. (22), sqrt(pi) wider. `bestMargin` is
 * a second way to the same numbers that shares no code with the port: the paper's equations written out, the integral of
 * Eq. (22) summed, and the photon's width and the window searched on a grid.
 */
import { describe, expect, it } from "vitest";

import { ramanAtReceiver } from "./cvqkdWdm";
import { FILTER_GHZ, FILTER_INTEGRAL, longestFibreKm, POWERS_MW, type QuantumNm } from "./fibreDistance";

/** Tables IV and V, km, by filter width (GHz) and then by power, 0.1 to 10 mW. */
const PRINTED: Record<QuantumNm, Record<number, number[]>> = {
  1548: {
    20: [170, 140, 126, 90, 74], 30: [174, 143, 128, 92, 76], 50: [177, 145, 130, 94, 77],
    100: [180, 147, 131, 95, 79], 200: [181, 147, 131, 95, 78], 500: [177, 142, 126, 90, 73],
    800: [171, 136, 121, 83, 66], 1000: [168, 133, 117, 80, 62], 1200: [165, 129, 114, 76, 59],
  },
  1310: {
    20: [107, 94, 87, 67, 59], 30: [112, 99, 92, 73, 64], 50: [118, 105, 98, 79, 70],
    100: [126, 114, 106, 88, 79], 200: [134, 122, 115, 96, 87], 500: [143, 130, 123, 104, 96],
    800: [145, 133, 125, 107, 98], 1000: [146, 134, 126, 107, 99], 1200: [147, 134, 127, 108, 99],
  },
};
const cells = (nm: QuantumNm) => Object.entries(PRINTED[nm]).flatMap(([ghz, row]) =>
  row.map((km, i) => ({ nm, ghz: Number(ghz), mw: POWERS_MW[i], km })));

const C = 299792458;
const H = 6.62607015e-34;
const perKm = (db: number) => (db * Math.LN10) / 10;
const lossOf = (nm: QuantumNm) => perKm(nm === 1548 ? 0.2 : 0.35);

/** Eq. (22): the power response of Eq. (20) summed over wavelength, in nm. */
function filterNm(nm: number, ghz: number): number {
  const width = (nm * 1e-9) ** 2 * ghz * 1e9 / C * 1e9;
  const step = width / 200;
  let sum = 0;
  for (let i = -2000; i <= 2000; i++) {
    const detuning = C / ((nm + i * step) * 1e-9) - C / (nm * 1e-9);
    sum += Math.exp(-((detuning / (ghz * 1e9)) ** 2)) * step;
  }
  return sum;
}

/** Raman photons a second at the receiver, Eqs. (23), (24), (27) and (33). */
function ramanPhotons(km: number, nm: QuantumNm, watts: number, coefficient: number, widthNm: number, both = true): number {
  const aq = lossOf(nm);
  const ac = perKm(0.2);
  const forward = aq === ac ? km * Math.exp(-aq * km) : (Math.exp(-ac * km) - Math.exp(-aq * km)) / (aq - ac);
  const backward = (1 - Math.exp(-(ac + aq) * km)) / (ac + aq);
  return watts * coefficient * widthNm * (forward + (both ? backward : 0)) * nm * 1e-9 / (H * C);
}

/** erf by Simpson's rule on its definition. */
function erf(z: number): number {
  const n = 200;
  let sum = 0;
  for (let i = 0; i <= n; i++) sum += (i === 0 || i === n ? 1 : i % 2 ? 4 : 2) * Math.exp(-((z * i / n) ** 2));
  return 2 / Math.sqrt(Math.PI) * sum * z / n / 3;
}

/** M of Eq. (51) at its largest over the photon widths and windows section 4.3 allows; the key ends where it is 1. */
function bestMargin(km: number, nm: QuantumNm, mw: number, ghz: number, coefficient: number): { margin: number; windowPs: number } {
  const watts = mw * 1e-3;
  const leak = 1e-9 * watts * (1 + Math.exp(-perKm(0.2) * km)) * 1550e-9 / (H * C);
  const countsPerS = 0.1 * (ramanPhotons(km, nm, watts, coefficient, filterNm(nm, ghz)) + leak) + 1e5;
  const f = 2 * Math.PI * ghz * 1e9;
  let best = { margin: 0, windowPs: 0 };
  for (let i = 0; i <= 120; i++) {
    const s = 2 * Math.PI * 0.159e9 * (1264 / 0.159) ** (i / 120);
    const root = Math.hypot(s, f);
    for (let j = 0; j <= 30; j++) {
      const windowPs = 1000 ** (j / 30);
      const signal = 0.1 * Math.exp(-lossOf(nm) * km) * f / root * erf(s * f * windowPs * 1e-12 / (2 * root));
      const margin = 0.282143 * signal / ((1 - signal) * windowPs * 1e-12 * countsPerS);
      if (margin > best.margin) best = { margin, windowPs };
    }
  }
  return best;
}

describe("Tables IV and V, with Eq. (26) as printed", () => {
  it("gives 89 of the 90 distances, rounded down; the other is 146.9985 km against 147", () => {
    const off = [...cells(1548), ...cells(1310)]
      .map((c) => ({ ...c, got: longestFibreKm(c.nm, c.mw, c.ghz, 1) }))
      .filter((c) => Math.floor(c.got) !== c.km);
    expect(off).toHaveLength(1);
    expect(off[0]).toMatchObject({ nm: 1548, ghz: 200, mw: 0.5, km: 147 });
    expect(off[0].got).toBeCloseTo(146.9985, 3);
  });
});

describe("the page's distances, with the integral of Eq. (22)", () => {
  it("takes sqrt(pi) times the width of Eq. (26)", () => {
    expect(filterNm(1548, 100) / ((1548e-9) ** 2 * 100e9 / C * 1e9)).toBeCloseTo(FILTER_INTEGRAL, 5);
  });

  it("is 7.5 to 14.7 km below the printed equation's at 1548 nm, and the same at 1310 nm", () => {
    const less = cells(1548).map((c) => longestFibreKm(1548, c.mw, c.ghz, 1) - longestFibreKm(1548, c.mw, c.ghz));
    expect(Math.min(...less)).toBeCloseTo(7.53, 2);
    expect(Math.max(...less)).toBeCloseTo(14.66, 2);
    for (const c of cells(1310)) expect(Math.floor(longestFibreKm(1310, c.mw, c.ghz))).toBe(c.km);
  });

  // The corners of the controls, and the page's start.
  it.each(([1548, 1310] as const).flatMap((nm) => [[0.1, FILTER_GHZ.min], [10, FILTER_GHZ.min], [0.1, FILTER_GHZ.max],
    [10, FILTER_GHZ.max], [1, 100]].map(([mw, ghz]) => ({ nm, mw, ghz }))))(
    "$nm nm, $mw mW, $ghz GHz: the equations written out end the key there, with a window of 1 ps", ({ nm, mw, ghz }) => {
      const km = longestFibreKm(nm, mw, ghz);
      const rho = nm === 1548 ? 1.5e-9 : 0;
      const before = bestMargin(km - 0.1, nm, mw, ghz, rho);
      expect(before.margin).toBeGreaterThan(1);
      expect(before.windowPs).toBe(1);
      expect(bestMargin(km + 0.1, nm, mw, ghz, rho).margin).toBeLessThan(1);
    });
});

describe("the Raman noise", () => {
  it("is /cv-qkd's: its photons per mode times the filter's width in hertz are Eqs. (23), (27) and (33)", () => {
    for (const km of [1, 25, 150]) {
      const [f, b] = ramanAtReceiver(km, 0.2, 1548, 1.5e-9, 1e-3, 1e-3);
      expect((f + b) * FILTER_INTEGRAL * 100e9 / ramanPhotons(km, 1548, 1e-3, 1.5e-9, filterNm(1548, 100))).toBeCloseTo(1, 5);
    }
  });

  it("left out at 1310 nm, would take off up to 0.4 km to 100 GHz and 3.6 km at 1200 GHz", () => {
    // arXiv:2612.12793v1, Fig. 3: 3.29e3 counts/s per mW, forward, 30 km, behind 100 GHz; 10 % detectors, 3.4 dB of filter loss.
    const seen = 0.1 * 10 ** -0.34 * ramanPhotons(30, 1310, 1e-3, 1, (1310e-9) ** 2 * 100e9 / C * 1e9, false);
    const less = (ghz: number) => {
      const km = longestFibreKm(1310, 10, ghz);
      let lo = km - 10;
      let hi = km;
      while (hi - lo > 0.005) {
        const mid = (lo + hi) / 2;
        if (bestMargin(mid, 1310, 10, ghz, 3.29e3 / seen).margin > 1) lo = mid; else hi = mid;
      }
      return km - lo;
    };
    expect(less(100)).toBeCloseTo(0.36, 1);
    expect(less(1200)).toBeCloseTo(3.61, 1);
  });
});
