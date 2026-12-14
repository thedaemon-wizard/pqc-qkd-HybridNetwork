/**
 * The browser's CV-QKD model reproduces the Python reference: the rate's two halves and
 * the Raman noise to the digit, the page's curves, its longest fibre and highest power,
 * and the three sources' numbers. tests/test_cvqkd_wdm.py holds the reference itself to
 * the sources: the covariance matrices the closed forms come from, the integral along the
 * fibre, Qi et al.'s Fig. 4, Hajomer et al.'s Table 1 and Kumar et al.'s Fig. 2b.
 */
import { describe, expect, it } from "vitest";

import golden from "./cvqkdWdmGolden.json";
import {
  CURVE_MAX_KM, PAGE_DEFAULTS, PAGE_LENGTH_KM, QI2010_FIG4, REPLAY_POWERS_DBM, curveLengths, curvePowers,
  gg02Terms, maxDistanceKm, maxPowerDbm, nullKeyExcessNoise, photonsPerModePerWattM, ramanAtReceiver,
  ramanExcessNoise, ramanTerms, rateAt, type CvParams, type Detection,
} from "./cvqkdWdm";

const close = (a: number, b: number, rel = 1e-12, abs = 0) =>
  expect(Math.abs(a - b)).toBeLessThanOrEqual(Math.max(rel * Math.abs(b), abs));

/** The golden file's parameters, in the reference's names, as the port's. */
const fromReference = (p: Record<string, unknown>): CvParams => ({
  detection: p.detection as Detection, vA: p.v_a as number, eta: p.eta as number, vEl: p.v_el as number,
  xi0: p.xi0 as number, beta: p.beta as number, alphaDbPerKm: p.alpha_db_per_km as number,
  lambdaNm: p.lambda_nm as number, ramanCoefficient: p.raman_coefficient as number,
  forwardChannels: p.forward_channels as number, backwardChannels: p.backward_channels as number,
  powerDbm: p.power_dbm as number, powerReference: p.power_reference as CvParams["powerReference"],
});

describe("the rate's two halves", () => {
  it.each(golden.rate_cases)("$detection at T $t, xi $xi", (c) => {
    const got = gg02Terms(c.v_a, c.t, c.xi, c.eta, c.v_el, c.beta, c.detection as Detection);
    close(got.iAb, c.i_ab);
    close(got.chiBe, c.chi_be, 1e-11, 1e-14);
    close(got.rate, c.rate, 1e-10, 1e-14);
  });
});

describe("the pure state, T = 1 and xi = 0", () => {
  // The bound is 0 there: lambda_1 = lambda_2 = 1 and C^2 = 4D. Taken from C^2 - 4D, the heterodyne pair put lambda_3 a
  // part in 1e8 above 1 and the bound up to 1.52e-7 bit below 0 (docs/keyrate.md section 10.8); near a double root the
  // port, as the reference, takes it from lambda_3 - lambda_4 (section 10.1).
  it.each(["homodyne", "heterodyne"] as Detection[])("gives Eve nothing, exactly, %s", (detection) => {
    for (const vA of [0.5, 1, 2, 3.3, 4.71, 10, 20, 40, 123.4])
      for (const eta of [0.3, 0.426, 0.6, 0.685, 0.9, 1])
        for (const vEl of [0, 0.001, 0.01, 0.0313, 0.1, 0.5])
          expect(gg02Terms(vA, 1, 0, eta, vEl, 1, detection).chiBe, `${vA} ${eta} ${vEl}`).toBe(0);
  });
});

describe("the Raman noise", () => {
  it.each(golden.raman_cases)("at $length_km km", (c) => {
    const at = ramanAtReceiver(c.length_km, c.alpha_db_per_km, c.lambda_nm, c.raman_coefficient, c.forward_w, c.backward_w);
    const input = ramanExcessNoise(c.length_km, c.alpha_db_per_km, c.lambda_nm, c.raman_coefficient, c.forward_w, c.backward_w);
    for (let i = 0; i < 2; i++) {
      close(at[i], c.at_receiver[i]);
      close(input[i], c.at_input[i]);
    }
  });

  it("counts lambda^3 / (h c^2) photons per mode for 1 W per metre of wavelength", () => {
    close(photonsPerModePerWattM(1550), 0.06253133, 1e-6);
  });
});

describe("the page at its defaults, Qi et al. (2010), Fig. 4", () => {
  const page = golden.page;
  const p = fromReference(page.parameters);

  it("starts at the reference's parameters", () => {
    expect(p).toEqual(PAGE_DEFAULTS);
    expect(fromReference(golden.qi2010_fig4.parameters)).toEqual(QI2010_FIG4);
    expect(page.length_km).toBe(PAGE_LENGTH_KM);
    expect(golden.replay_powers_dbm).toEqual(REPLAY_POWERS_DBM);
  });

  it("draws the same curve against length", () => {
    expect(curveLengths()).toEqual(page.curve.map((r) => r.length_km));
    expect(curveLengths().at(-1)).toBe(CURVE_MAX_KM);
    for (const row of page.curve) {
      close(rateAt(p, row.length_km, false), row.rate_without, 1e-9, 1e-15);
      close(rateAt(p, row.length_km), row.rate_with, 1e-9, 1e-15);
      const [f, b] = ramanTerms(p, row.length_km);
      close(f, row.raman_forward, 1e-11);
      close(b, row.raman_backward, 1e-11);
    }
  });

  it("draws the same curve against power", () => {
    expect(curvePowers()).toEqual(page.power_curve.map((r) => r.power_dbm));
    for (const row of page.power_curve) close(rateAt({ ...p, powerDbm: row.power_dbm }, PAGE_LENGTH_KM), row.rate, 1e-9, 1e-15);
  });

  it("finds the same longest fibre, null-key noise and highest power", () => {
    expect(maxDistanceKm(p, false)).toBe(page.max_distance_km.without);
    expect(maxDistanceKm(p)).toBe(page.max_distance_km.with);
    close(nullKeyExcessNoise(p, PAGE_LENGTH_KM)!, page.null_key_excess_noise!, 1e-9);
    close(maxPowerDbm(p, PAGE_LENGTH_KM)!, page.max_power_dbm!, 1e-9);
  });

  it("plays the same replay", () => {
    for (const step of page.replay) {
      const q = { ...p, powerDbm: step.power_dbm };
      const [f, b] = ramanTerms(q, PAGE_LENGTH_KM);
      close(f, step.raman_forward, 1e-11);
      close(b, step.raman_backward, 1e-11, 1e-300);
      close(rateAt(q, PAGE_LENGTH_KM), step.rate, 1e-9, 1e-15);
    }
  });
});

describe("the sources' numbers", () => {
  const qi = golden.qi2010_fig4;

  it.each(["0", "1", "38"] as const)("Qi et al. (2010), Fig. 4, with %s channels: the same reach, within the figure's", (m) => {
    const got = maxDistanceKm({ ...QI2010_FIG4, forwardChannels: Number(m) });
    expect(got).toBe(qi.model.max_distance_km[m]);
    expect(Math.abs(got - qi.read_from_figure.max_distance_km[m])).toBeLessThanOrEqual(qi.read_from_figure.tolerance_km);
  });

  it.each(["1", "38"] as const)("a doubled Raman coefficient misses Fig. 4 with %s channels", (m) => {
    const q = { ...QI2010_FIG4, forwardChannels: Number(m) };
    const got = maxDistanceKm({ ...q, ramanCoefficient: 2 * q.ramanCoefficient });
    expect(got).toBe(qi.doubled_raman_coefficient.max_distance_km[m]);
    expect(Math.abs(got - qi.read_from_figure.max_distance_km[m])).toBeGreaterThan(5 * qi.read_from_figure.tolerance_km);
  });

  it("Hajomer et al. (2025), 120 km: the text's 48.3 kbit/s at 125 MBaud, with Table 1's conditions", () => {
    const h = golden.hajomer2025_table1_120km;
    const hp = h.parameters;
    const r = gg02Terms(hp.v_a, hp.t, hp.xi_at_output / hp.t, hp.eta, hp.v_el, hp.beta, hp.detection as Detection).rate;
    close(r, h.model_rate_bits_per_symbol, 1e-10);
    expect(Math.abs((r * hp.symbol_rate_baud) / 1e3 / h.reported_kbit_s - 1)).toBeLessThanOrEqual(h.tolerance_relative);
  });

  it("Kumar et al. (2015), section III, with no DEMUX loss", () => {
    const s = golden.kumar2015.section_iii;
    close(ramanAtReceiver(25, 0.2, 1531.12, 3e-9, 1e-3, 0)[0], s.model_forward);
    close(ramanAtReceiver(25, 0.2, 1531.12, 3e-9, 0, 1e-3)[1], s.model_backward);
  });
});
