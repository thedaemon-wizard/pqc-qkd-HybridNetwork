import { describe, expect, it } from "vitest";
import { beats, CARRIER_BELOW_PILOT_DB, experimentSteps, fft, JAIN, rootRaisedCosine, runExperiment, snrFromNumbers, snrSpread, spectrum } from "./cvExperiment";

const around = (s: { mhz: number; dB: number }[], mhz: number, by = 2) => Math.max(...s.filter((p) => Math.abs(p.mhz - mhz) <= by).map((p) => p.dB));

describe("the filter and the transform", () => {
  it("two root-raised-cosine filters in a row leave a symbol alone and its neighbours at 0", () => {
    const h = rootRaisedCosine();
    const both = (shift: number) => h.reduce((s, v, i) => s + v * (h[i + shift] ?? 0), 0);
    expect(both(0)).toBeCloseTo(1, 12);
    for (let k = 1; k < 12; k++) expect(Math.abs(both(10 * k)), `${k} symbols off`).toBeLessThan(3e-3); // the filter ends after 20 symbols
  });

  it("the transform is the sum it stands for", () => {
    const n = 16, re = Float64Array.from({ length: n }, (_, i) => Math.sin(i * i)), im = Float64Array.from({ length: n }, (_, i) => Math.cos(3 * i)), a = re.slice(), b = im.slice();
    fft(a, b);
    for (let k = 0; k < n; k++) {
      let r = 0, m = 0;
      for (let t = 0; t < n; t++) { const w = (-2 * Math.PI * k * t) / n; r += re[t] * Math.cos(w) - im[t] * Math.sin(w); m += re[t] * Math.sin(w) + im[t] * Math.cos(w); }
      expect(a[k]).toBeCloseTo(r, 10); expect(b[k]).toBeCloseTo(m, 10);
    }
  });
});

describe("the experiment's signals", () => {
  it("the received symbols have the signal-to-noise ratio of the paper's own numbers; it estimates 0.335", () => {
    expect(snrFromNumbers()).toBeCloseTo(0.3494, 4);
    const run = runExperiment(60_000, 11);
    expect(Math.abs(run.snr - snrFromNumbers())).toBeLessThan(4 * snrSpread(60_000));
    // The spread is the one that runs show: 30 of 2,000 symbols.
    const runs = Array.from({ length: 30 }, (_, i) => runExperiment(2000, 100 + i).snr), mean = runs.reduce((a, b) => a + b) / 30;
    const sd = Math.sqrt(runs.reduce((a, b) => a + (b - mean) ** 2, 0) / 29);
    expect(sd / snrSpread(2000)).toBeGreaterThan(0.65); expect(sd / snrSpread(2000)).toBeLessThan(1.4);
    // Rounding of the printed numbers does not explain the paper's 0.335, nor does that of the total transmittance, 0.25.
    for (const t of [0.355 * 0.685, 0.245]) expect((t * 1.445) / (1 + JAIN.excess + JAIN.electronic)).toBeGreaterThan(0.34);
  });

  it("the delay and the phase between the lasers are found, whatever they are", () => {
    for (let seed = 1; seed <= 25; seed++) {
      const run = runExperiment(1500, seed);
      expect(run.foundDelay, `seed ${seed}`).toBe(run.delay);
      expect(Math.abs(run.phaseError), `seed ${seed}`).toBeLessThan(0.2);
    }
  });

  it("the spectra have what the paper's insets have, at its places", () => {
    const run = runExperiment(12_000, 7), awg = spectrum(run.awg), adc = spectrum({ re: run.adc }), level = (mhz: number, by: number) => { const p = adc.filter((q) => Math.abs(q.mhz - mhz) <= by); return p.reduce((n, q) => n + q.dB, 0) / p.length; }, floor = level(420, 20);
    // Left inset: a pilot at 25 MHz and a band of 100 MHz (and its roll-off) around 200 MHz, nothing beside it.
    expect(around(awg, 200, 40) - around(awg, 100)).toBeGreaterThan(40);
    expect(Math.abs(around(awg, 152) - around(awg, 248))).toBeLessThan(1.5);
    expect(around(awg, 25) - around(awg, 200, 40)).toBeGreaterThan(10);
    // Right inset: the band low, the pilot below the carrier's beat.
    expect(beats()).toEqual({ band: 120, pilot: 295, carrier: 320 });
    // The symbols stand on the noise by 10 log10(1 + SNR), 1.30 dB.
    expect(level(120, 35) - floor).toBeCloseTo(10 * Math.log10(1 + snrFromNumbers()), 0);
    const [pilot, carrier] = [around(adc, 295), around(adc, 320)];
    expect(pilot - carrier).toBeGreaterThan(8); // both stand on the noise, so by less than in the light
    expect(pilot - carrier).toBeLessThan(CARRIER_BELOW_PILOT_DB);
    expect(carrier).toBeGreaterThan(floor + 4);
  });

  it("each step says one thing and lights links", () => {
    const steps = experimentSteps(runExperiment(200, 1));
    expect(steps).toHaveLength(7);
    for (const s of steps) { expect(s.lights.length).toBeGreaterThan(0); expect(s.text).toMatch(/\.$/); }
  });
});
