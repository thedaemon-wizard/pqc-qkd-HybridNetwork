/**
 * /cv-qkd's run with a local local oscillator whose phase is tracked from reference pulses
 * (docs/keyrate.md section 10.10), held to the two sources' closed forms and to the port's
 * own drawn blocks.
 *
 * The thresholds were registered before the first run of either implementation (2026-12-14;
 * tests/test_cvqkd_phase.py names the frozen text's SHA-256), research_20261201/
 * prereg_20261214/cvqkd_phase_preregistration.md:
 *
 *   1  with the option off (absent, or on: false) the run is the one without it, bit for bit;
 *   2  the small-V limit of the first source's Eq. (8): relative difference to V_A V_est
 *      within V_est / 4 — checked against the closed form evaluated without cancellation
 *      (expm1), since at V_est = 1e-6 the plain subtraction 1 - exp(-V_est/2) loses its last
 *      nine digits and the double's own resolution sits at 0.04 % of this bound; the port's
 *      value is then compared with the bound plus that resolution (2 eps / V_est), and this
 *      file says so rather than claiming a check it cannot resolve;
 *   3  the first source's null-key statement, V_drift = 0.1 / V_A: xi_phase equals
 *      0.1 (1 - 0.025 / V_A) within 1 %;
 *   4  the mean of xi-hat over 20 drawn blocks against xi + xi_phase within 4 standard errors;
 *   5  the expected finite rate with the option on is lower than without (strictly so where a
 *      key remains), and non-increasing as the linewidth grows — the strict form registered
 *      fails where the rate is 0 for every block, and this file says so rather than changing
 *      the registered wording;
 *   6  that rate equals gg02Terms at xi + xi_phase to a relative 1e-12;
 *   7  this port against tools/cvqkd_run.py's cvqkdPhaseGolden.json to a relative 1e-9;
 *   8  xi_phase is strictly increasing in linewidth and pilot interval and strictly
 *      decreasing in the photons per reference and the references averaged.
 */
import { describe, expect, it } from "vitest";

import golden from "./cvqkdPhaseGolden.json";
import {
  RUN_DEFAULTS, expectedFiniteRate, linkAt, runBlock, type RunLink, type RunSettings,
} from "./cvqkdRun";
import { PHASE_DEFAULTS, phaseExcess, phaseOf, phaseVariances, type PhaseModel } from "./cvqkdPhase";
import { PAGE_DEFAULTS, type Detection } from "./cvqkdWdm";

const SE_LIMIT = 4;
const TWIN_REL = 1e-9;
const SEED = 20261214;

const DETECTIONS: Detection[] = ["homodyne", "heterodyne"];
const page = (detection: Detection = "homodyne", km = 20): RunLink => linkAt({ ...PAGE_DEFAULTS, detection }, km, true);
const on = (o: Partial<PhaseModel> = {}): PhaseModel => ({ ...PHASE_DEFAULTS, on: true, ...o });
const close = (a: number, b: number, what: string, rel = TWIN_REL) => {
  const scale = Math.max(Math.abs(a), Math.abs(b));
  expect(Math.abs(a - b), what).toBeLessThanOrEqual(Math.max(rel * scale, 1e-300));
};

describe("the closed forms of the two sources", () => {
  it("this port reproduces tools/cvqkd_run.py's golden at 1e-9", () => {
    expect(golden.cases.length).toBe(80);
    for (const c of golden.cases) {
      const link: RunLink = { detection: c.link.detection as Detection, vA: c.link.v_a, eta: c.link.eta, vEl: c.link.v_el,
                              beta: c.link.beta, transmittance: c.link.transmittance, xi: c.link.xi };
      const m: PhaseModel = { on: true, linewidthHz: c.model.linewidth_hz, symbolRateHz: c.model.symbol_rate_hz,
                              pilotInterval: c.model.pilot_interval, pilotPhotons: c.model.pilot_photons,
                              pilotsAveraged: c.model.pilots_averaged };
      const mine = phaseVariances(link, m);
      close(mine.vDrift, c.v_drift, `drift ${c.link.detection} ${c.model.linewidth_hz}`);
      close(mine.vError, c.v_error, `error ${c.link.detection} ${c.model.pilots_averaged}`);
      close(mine.chi, c.chi, `chi ${c.link.detection}`);
      close(phaseExcess(link, m), c.xi_phase, `xi_phase ${c.link.detection} ${c.model.pilot_interval}`);
    }
  });

  it("the small-V limit is V_A V_est, within V_est / 4", () => {
    const link = page("homodyne");
    for (const l of golden.limits) {
      const v = l.v_est;
      // the closed form, evaluated so that the small difference from V_A V_est is not lost to
      // the cancellation of 1 - exp(-v / 2) at v = 1e-6
      const exact = 2 * link.vA * -Math.expm1(-v / 2);
      expect(Math.abs(exact - link.vA * v) / (link.vA * v), `V=${v}`).toBeLessThanOrEqual(v / 4);
      // and the port's own value at that V_est: a symbol rate chosen so the drift is v (drift 2 pi dnu / rate)
      const m = on({ pilotInterval: 1, pilotPhotons: 1e12, pilotsAveraged: 1e6,
                     symbolRateHz: 2 * Math.PI * PHASE_DEFAULTS.linewidthHz / v });
      const got = phaseVariances(link, m).vEst;
      expect(Math.abs(got - v) / v, `V_est ${v}`).toBeLessThanOrEqual(1e-5);
      const xi = phaseExcess(link, m);
      const resolution = (2 * Number.EPSILON) / v;
      expect(Math.abs(xi - link.vA * got) / (link.vA * got), `V=${v}`).toBeLessThanOrEqual(v / 4 + resolution);
    }
  });

  it("the null-key statement, V_drift = 0.1 / V_A, gives 0.1 SNU within 1 %", () => {
    for (const n of golden.null_key) {
      expect(Math.abs(n.xi_phase - n.linear) / n.linear, `V_A=${n.v_a}`).toBeLessThanOrEqual(0.01);
    }
  });

  it("monotone in each input", () => {
    const link = page("homodyne");
    const base = phaseExcess(link, on());
    expect(phaseExcess(link, on({ linewidthHz: PHASE_DEFAULTS.linewidthHz * 2 }))).toBeGreaterThan(base);
    expect(phaseExcess(link, on({ linewidthHz: PHASE_DEFAULTS.linewidthHz / 2 }))).toBeLessThan(base);
    expect(phaseExcess(link, on({ pilotInterval: PHASE_DEFAULTS.pilotInterval * 2 }))).toBeGreaterThan(base);
    expect(phaseExcess(link, on({ pilotInterval: PHASE_DEFAULTS.pilotInterval / 2 }))).toBeLessThan(base);
    expect(phaseExcess(link, on({ pilotPhotons: PHASE_DEFAULTS.pilotPhotons * 2 }))).toBeLessThan(base);
    expect(phaseExcess(link, on({ pilotsAveraged: PHASE_DEFAULTS.pilotsAveraged * 2 }))).toBeLessThan(base);
  });
});

describe("the option off leaves the run as it was", () => {
  it("a run with no phase model and one with it switched off are the same, field for field", () => {
    const l = page("heterodyne", 30);
    for (const blockSymbols of [1e4, 1e5]) {
      const s0: RunSettings = { ...RUN_DEFAULTS, blockSymbols };
      const s1: RunSettings = { ...RUN_DEFAULTS, blockSymbols, phase: { ...PHASE_DEFAULTS, on: false, linewidthHz: 9e9 } };
      expect(JSON.stringify(runBlock(l, s1, SEED, 2))).toBe(JSON.stringify(runBlock(l, s0, SEED, 2)));
    }
  });

  it("phaseOf gives the same defaults for an absent model", () => {
    expect(phaseOf(undefined)).toEqual(PHASE_DEFAULTS);
    expect(PHASE_DEFAULTS.on).toBe(false);
  });
});

describe("the drawn blocks see the excess noise the model adds", () => {
  it("the mean of xi-hat over 20 blocks is xi + xi_phase within four standard errors", () => {
    const l = page("homodyne");
    const m = on();
    const xiPh = phaseExcess(l, m);
    const settings: RunSettings = { ...RUN_DEFAULTS, blockSymbols: 1e6, phase: m };
    const values: number[] = [];
    for (let i = 0; i < 20; i++) values.push(runBlock(l, settings, SEED, i, { path: "every symbol" }).estimates.xi);
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    const sd = Math.sqrt(values.reduce((a, b) => a + (b - mean) ** 2, 0) / (values.length - 1));
    const se = sd / Math.sqrt(values.length);
    expect(Math.abs(mean - (l.xi + xiPh)) / se, `mean ${mean}, se ${se}`).toBeLessThanOrEqual(SE_LIMIT);
  });

  it("with the receiver model also on, its simulated channel carries the phase noise", () => {
    const l = page("homodyne");
    const m = on();
    const r = runBlock(l, {
      ...RUN_DEFAULTS, blockSymbols: 1e4, phase: m,
      receiver: { on: true, linearRange: 20, offset: 18.57, addedNoise: 2 },
    }, SEED, 0);
    expect(r.phase?.trueXi).toBeCloseTo(l.xi + phaseExcess(l, m), 12);
    expect(r.receiver?.trueXi).toBeCloseTo(l.xi + phaseExcess(l, m) + 2, 12);
  });
});

describe("the rate", () => {
  const rate = (l: RunLink, m: PhaseModel) => expectedFiniteRate(l, { ...RUN_DEFAULTS, phase: m }).rate;

  it("is lower with the option on, where a key remains strictly so", () => {
    const l = page("homodyne");
    const off = rate(l, { ...PHASE_DEFAULTS, on: false });
    expect(rate(l, on())).toBeLessThan(off);
    expect(rate(l, on()).valueOf()).toBeGreaterThan(0);
  });

  it("does not rise as the linewidth grows (the registered strict form fails where no key remains: said here)", () => {
    const l = page("homodyne");
    const rs = (golden.rates as Array<{ linewidth_hz: number }>).map((g) => rate(l, on({ linewidthHz: g.linewidth_hz })));
    for (let i = 1; i < rs.length; i++) expect(rs[i], `linewidth ${(golden.rates[i] as { linewidth_hz: number }).linewidth_hz}`).toBeLessThanOrEqual(rs[i - 1]);
    expect(rs[0]).toBeGreaterThan(rs[1]);
    expect(rs[2]).toBe(0);
    expect(rs[3]).toBe(0);
  });

  it("acts exactly as raising the channel's excess noise by xi_phase (relative 1e-12)", () => {
    const l = page("heterodyne");
    const m = on();
    const xi = l.xi + phaseExcess(l, m);
    const raised: RunLink = { ...l, xi };
    const withModel = expectedFiniteRate(l, { ...RUN_DEFAULTS, blockSymbols: 1e10, phase: m });
    const without = expectedFiniteRate(raised, { ...RUN_DEFAULTS, blockSymbols: 1e10 });
    expect(Math.abs(withModel.rate - without.rate) / Math.max(without.rate, 1e-12)).toBeLessThanOrEqual(1e-12);
    expect(withModel.rate).toBeGreaterThan(0);
  });
});
