/**
 * The browser's key-rate curves reproduce the Python reference, digit for digit
 * where no optimiser is involved. tests/test_protocol_rates.py holds the reference
 * itself to the sources: exact linear optics for the single-photon terms, a direct
 * integration for the overall gain, and the curves of Lo, Curty and Qi, Fig. 2.
 * A relay that fakes announcements (pF) is held to the same golden file: the
 * reference proves that the rate only falls with it, and finds where it ends the key.
 */
import { describe, expect, it } from "vitest";

import golden from "./protocolRatesGolden.json";
import {
  PUBLISHED_RATE_PARAMS, backgroundPerSide, bb84Rate, bb84Terms, bbm92GainQber, bbm92Rate, besselI0,
  fibreTransmittance, maxDistanceKm, mdiE11, mdiGainRect, mdiRate, mdiY11, plobBound, ratePoint,
} from "./protocolRates";

const close = (a: number, b: number, rel = 1e-12) =>
  expect(Math.abs(a - b)).toBeLessThanOrEqual(rel * Math.max(Math.abs(b), 1e-300));

describe("the golden vectors", () => {
  it.each(golden.mdi)("MDI-QKD at eta $eta_a, $eta_b", (c) => {
    close(mdiY11(c.eta_a, c.eta_b, c.pd), c.y11);
    close(mdiE11(c.eta_a, c.eta_b, c.pd, c.e_d), c.e11);
    const g = mdiGainRect(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d);
    close(g.q, c.q_rect);
    close(g.e, c.e_rect);
    close(mdiRate(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d, c.f), c.rate, 1e-11);
  });

  it.each(golden.bbm92)("BBM92 at eta $eta_a, $eta_b", (c) => {
    const g = bbm92GainQber(c.eta_a, c.eta_b, c.lambda, c.y0, c.e_d);
    close(g.q, c.gain, 1e-11);
    close(g.e, c.qber, 1e-11);
    close(bbm92Rate(c.eta_a, c.eta_b, c.lambda, c.y0, c.e_d, c.f), c.rate, 1e-10);
  });

  it.each(golden.bb84)("decoy-state BB84 at eta $eta", (c) => {
    const t = bb84Terms(c.eta, c.mu, c.y0, c.e_d);
    close(t.q, c.gain);
    close(t.e, c.qber);
    close(t.q1, c.q1);
    close(t.e1, c.e1);
    close(bb84Rate(c.eta, c.mu, c.y0, c.e_d, c.f), c.rate, 1e-11);
  });
});

describe("the curves at the published parameters", () => {
  it.each(golden.curve)("match the reference at $length_km km", (row) => {
    for (const name of ["bb84", "bbm92", "mdi"] as const) {
      const got = ratePoint(name, row.length_km, PUBLISHED_RATE_PARAMS);
      close(got.rate, row[name].rate, 1e-9);
      expect(got.intensity === null).toBe(row[name].intensity === null);
    }
  });

  it("give the same longest fibre", () => {
    for (const name of ["bb84", "bbm92", "mdi"] as const) {
      expect(maxDistanceKm(name, PUBLISHED_RATE_PARAMS)).toBe(golden.max_distance_km[name]);
    }
    expect(maxDistanceKm("mdi", PUBLISHED_RATE_PARAMS, 0.25)).toBe(golden.max_distance_km_relay_at_a_quarter.mdi);
  });

  it("use the published parameters, which the reference names too", () => {
    expect(PUBLISHED_RATE_PARAMS).toEqual({
      alphaDbPerKm: golden.published_parameters.alpha, etaD: golden.published_parameters.eta_d,
      pd: golden.published_parameters.pd, eD: golden.published_parameters.e_d, f: golden.published_parameters.f,
    });
  });
});

describe("the pieces", () => {
  it("I0 is 1 at 0 and matches its value at 1 and 5", () => {
    expect(besselI0(0)).toBe(1);
    close(besselI0(1), 1.2660658777520084, 1e-14);
    close(besselI0(5), 27.239871823604442, 1e-14);
  });

  it("I0 returns for an argument its series cannot sum: NaN, Infinity, and past the overflow", () => {
    // Each of these looped for ever before 2026-11-25: the sum stops being finite,
    // and a term never falls below 1e-17 of it.
    expect(besselI0(Number.NaN)).toBeNaN();
    expect(besselI0(Number.POSITIVE_INFINITY)).toBe(Number.POSITIVE_INFINITY);
    expect(besselI0(800)).toBe(Number.POSITIVE_INFINITY);
    close(besselI0(700), 1.5295933476718737e302, 1e-12);
  });

  it("a detector that sees nothing gives no key, and the curves still come back", () => {
    // /qkd-protocols accepts any number from 0 up in its fields. A detector
    // efficiency of 0 made MDI's balance 0 / 0, and the page froze.
    const blind = { ...PUBLISHED_RATE_PARAMS, etaD: 0 };
    for (const name of ["bb84", "bbm92", "mdi"] as const) {
      expect(ratePoint(name, 10, blind)).toEqual({ rate: 0, intensity: null });
      expect(maxDistanceKm(name, blind)).toBe(0);
    }
  });

  it("an arm whose transmittance underflows to 0 gives no key at that length", () => {
    // 10 dB/km: 900 km on Alice's side transmits 1e-900, which is 0 in a double,
    // while Bob's 100 km do not -- the balance was then 0 / x or x / 0.
    const lossy = { ...PUBLISHED_RATE_PARAMS, alphaDbPerKm: 10 };
    for (const share of [0.1, 0.5, 0.9]) {
      expect(ratePoint("mdi", 1000, lossy, share)).toEqual({ rate: 0, intensity: null });
      expect(Number.isFinite(maxDistanceKm("mdi", lossy, share))).toBe(true);
    }
  });

  it("no key at a dark channel, and no rate is ever negative where a curve is drawn", () => {
    const dark = { ...PUBLISHED_RATE_PARAMS, alphaDbPerKm: 5 };
    for (const name of ["bb84", "bbm92", "mdi"] as const) {
      const far = ratePoint(name, 500, dark);
      expect(far.rate).toBe(0);
      expect(far.intensity).toBeNull();
    }
  });

  it("never lets a protocol pass the repeaterless bound over the same fibre", () => {
    for (const length of [10, 50, 100, 200, 300]) {
      const bound = plobBound(fibreTransmittance(PUBLISHED_RATE_PARAMS.alphaDbPerKm, length));
      for (const name of ["bb84", "bbm92", "mdi"] as const) {
        expect(ratePoint(name, length, PUBLISHED_RATE_PARAMS).rate).toBeLessThan(bound);
      }
    }
  });

  it("counts both detectors at one end as background", () => {
    close(backgroundPerSide(3e-6), 2 * 3e-6 - 9e-12, 1e-9);
  });

  it("gets worse as the relay leaves the middle, at the same total fibre", () => {
    const mid = ratePoint("mdi", 150, PUBLISHED_RATE_PARAMS, 0.5).rate;
    const off = ratePoint("mdi", 150, PUBLISHED_RATE_PARAMS, 0.15).rate;
    expect(mid).toBeGreaterThan(0);
    expect(off).toBeLessThanOrEqual(mid);
  });
});

describe("a relay that fakes announcements", () => {
  it.each(golden.mdi_fake_announcements)("MDI-QKD at eta $eta_a, $eta_b with p_f $p_f", (c) => {
    close(mdiY11(c.eta_a, c.eta_b, c.pd, c.p_f), c.y11);
    close(mdiE11(c.eta_a, c.eta_b, c.pd, c.e_d, c.p_f), c.e11);
    const g = mdiGainRect(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d, c.p_f);
    close(g.q, c.q_rect);
    close(g.e, c.e_rect);
    close(mdiRate(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d, c.f, c.p_f), c.rate, 1e-11);
  });

  it("at p_f = 0 changes nothing, to the last bit", () => {
    for (const c of golden.mdi) {
      expect(mdiY11(c.eta_a, c.eta_b, c.pd, 0)).toBe(mdiY11(c.eta_a, c.eta_b, c.pd));
      expect(mdiE11(c.eta_a, c.eta_b, c.pd, c.e_d, 0)).toBe(mdiE11(c.eta_a, c.eta_b, c.pd, c.e_d));
      expect(mdiGainRect(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d, 0))
        .toEqual(mdiGainRect(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d));
      expect(mdiRate(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d, c.f, 0))
        .toBe(mdiRate(c.eta_a, c.eta_b, c.mu_a, c.mu_b, c.pd, c.e_d, c.f));
    }
    for (const row of golden.curve) {
      expect(ratePoint("mdi", row.length_km, PUBLISHED_RATE_PARAMS, 0.5, 0))
        .toEqual(ratePoint("mdi", row.length_km, PUBLISHED_RATE_PARAMS));
    }
    expect(maxDistanceKm("mdi", PUBLISHED_RATE_PARAMS, 0.5, 0)).toBe(golden.max_distance_km.mdi);
  });

  it.each(golden.curve_mdi_fake_announcements)("matches the reference at $length_km km with p_f $p_f", (row) => {
    const got = ratePoint("mdi", row.length_km, PUBLISHED_RATE_PARAMS, 0.5, row.p_f);
    close(got.rate, row.rate, 1e-9);
    expect(got.intensity === null).toBe(row.intensity === null);
  });

  it("gives the reference's longest fibre for each p_f the page offers", () => {
    for (const r of golden.max_distance_km_mdi_fake_announcements) {
      expect(maxDistanceKm("mdi", PUBLISHED_RATE_PARAMS, 0.5, r.p_f)).toBe(r.mdi);
    }
  });

  it.each(golden.zero_key_fake_rate.points)("leaves key at $length_km km just below the reference's end, and none just above", (pnt) => {
    expect(ratePoint("mdi", pnt.length_km, PUBLISHED_RATE_PARAMS, 0.5, pnt.below).rate).toBeGreaterThan(0);
    expect(ratePoint("mdi", pnt.length_km, PUBLISHED_RATE_PARAMS, 0.5, pnt.above)).toEqual({ rate: 0, intensity: null });
    expect(pnt.above / pnt.below).toBeLessThanOrEqual(1 + golden.zero_key_fake_rate.relative_tolerance);
  });

  it("only ever lowers the rate as p_f grows", () => {
    const grid = [0, 1e-10, 1e-8, 1e-7, 1e-6, 1e-5, 1e-4, 1e-3];
    for (const length of [0, 50, 100, 150, 200]) {
      const rates = grid.map((pF) => ratePoint("mdi", length, PUBLISHED_RATE_PARAMS, 0.5, pF).rate);
      for (let i = 1; i < rates.length; i++) expect(rates[i]).toBeLessThanOrEqual(rates[i - 1]);
    }
  });

  it("is refused for a protocol with no relay, and outside [0, 1]", () => {
    for (const name of ["bb84", "bbm92"] as const) {
      expect(() => ratePoint(name, 10, PUBLISHED_RATE_PARAMS, 0.5, 1e-6)).toThrow(RangeError);
      expect(ratePoint(name, 10, PUBLISHED_RATE_PARAMS, 0.5, 0).rate).toBeGreaterThan(0);
    }
    for (const bad of [-1e-9, 1.5, Number.NaN]) {
      expect(() => ratePoint("mdi", 10, PUBLISHED_RATE_PARAMS, 0.5, bad)).toThrow(RangeError);
    }
  });
});
