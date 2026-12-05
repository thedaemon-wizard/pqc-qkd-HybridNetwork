/**
 * /physics's copy of TNO's key rate (tnoSpline.ts) gives, on whatever CPU runs this, the values its files were made
 * to give, and the accuracy the page states.
 *
 * The copy was judged once, on a held-out test set of 5,000 points with its criteria set beforehand, by running this
 * evaluator in headless Chrome and in Node on one machine: its rate within 1 % of TNO's for 95 % of the points with a
 * rate of 1e-6 or more (it was 0.084 %), its no-key call right for 99 % of the points (99.68 %) and wrong for none of
 * those, and its values within 1e-12 of SciPy's from the same two files. The files and how to make them again are
 * tools/tno-spline/. This test repeats the comparison with SciPy on the machine that runs it (a CI runner is another
 * CPU), recomputes the accuracy from this evaluator's own output, and pins the files by size and SHA-256, so the
 * numbers on the page and the files the page fetches cannot drift apart.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { MODEL_FILES, loadTnoModel } from "./tnoModel";
import {
  DECOYS, estimate, features, inRange, modelFrom, NO_KEY, pNoKey, RANGES, type RawInput, type TnoSplineHeader,
} from "./tnoSpline";

const DIR = join(new URL(".", import.meta.url).pathname, "tno-spline");
const file = (name: string): Buffer => readFileSync(join(DIR, name));
const arrayBuffer = (b: Buffer): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
const sha256 = (b: Buffer): string => createHash("sha256").update(b).digest("hex");

const HEADER = file("header.json");
const COEF = file("coef.f64");
const header = JSON.parse(HEADER.toString("utf8")) as TnoSplineHeader;
const model = modelFrom(header, arrayBuffer(COEF));

/** The test set: A_dB, eta, log10 dark counts per second, e_d, mu, TNO's rate, SciPy's rate and the network's probability. */
const TEST = file("test-5000.f64");
const COLUMNS = 8;
const T = new Float64Array(arrayBuffer(TEST));
const ROWS = Array.from({ length: T.length / COLUMNS }, (_, i) => T.subarray(i * COLUMNS, (i + 1) * COLUMNS));
const input = (r: Float64Array): RawInput => ({
  attenuationDb: r[0], efficiency: r[1], darkCountsPerSecond: Math.pow(10, r[2]), misalignment: r[3], mu: r[4],
});
const relDiff = (a: number, b: number) => Math.abs(a - b) / Math.max(Math.abs(b), 1e-300);
const percentile = (v: number[], q: number) => {
  // NumPy's default (linear between the two nearest ranks).
  const s = [...v].sort((x, y) => x - y);
  const h = (s.length - 1) * q;
  const lo = Math.floor(h);
  return s[lo] + (h - lo) * ((s[Math.min(lo + 1, s.length - 1)]) - s[lo]);
};

describe("the files the page fetches", () => {
  it("are the ones made and judged, by size and SHA-256", () => {
    expect(HEADER.byteLength).toBe(MODEL_FILES.header.bytes);
    expect(sha256(HEADER)).toBe(MODEL_FILES.header.sha256);
    expect(COEF.byteLength).toBe(MODEL_FILES.coef.bytes);
    expect(sha256(COEF)).toBe(MODEL_FILES.coef.sha256);
    expect(sha256(TEST)).toBe("7075f0c0afc3389a0093bae921a3b8190d84f51c82e3ccc7aa301ceed9130712");
    expect(ROWS).toHaveLength(5000);
  });

  it("hold a 121 x 21 x 11 x 11 cubic spline and a 5-64-64-1 network", () => {
    expect(header.shape).toEqual([121, 21, 11, 11]);
    header.knots.forEach((t, d) => {
      expect(t).toHaveLength(header.shape[d] + 4);
      for (let i = 1; i < t.length; i++) expect(t[i]).toBeGreaterThanOrEqual(t[i - 1]);
      expect(new Set(t.slice(0, 4)).size).toBe(1);
      expect(new Set(t.slice(-4)).size).toBe(1);
    });
    const c = header.classifier;
    expect(c.kind).toBe("C2");
    if (c.kind !== "C2") return;
    expect(c.layers.map((l) => [l.nIn, l.nOut])).toEqual([[5, 64], [64, 64], [64, 1]]);
    expect(c.threshold).toBe(0.5);
  });

  it("are rejected by the loader when a byte, the size or the status is wrong", async () => {
    const serve = (coef: Buffer, status = 200): typeof fetch => (async (url: string | URL | Request) => {
      const body = String(url).includes("coef") ? coef : HEADER;
      return new Response(new Uint8Array(body), { status });
    }) as typeof fetch;
    const ok = await loadTnoModel(serve(COEF));
    expect(ok.bytes).toBe(MODEL_FILES.header.bytes + MODEL_FILES.coef.bytes);
    expect(ok.model.coef).toEqual(model.coef);
    const flipped = Buffer.from(COEF);
    flipped[1234] ^= 1;
    await expect(loadTnoModel(serve(flipped))).rejects.toThrow(/SHA-256/);
    await expect(loadTnoModel(serve(COEF.subarray(8)))).rejects.toThrow(/bytes, expected/);
    await expect(loadTnoModel(serve(COEF, 404))).rejects.toThrow(/HTTP 404/);
  });
});

describe("the evaluator on this CPU", () => {
  it("gives SciPy's values from the same files to 1e-12 at all 5,000 test points", () => {
    let worstR = 0;
    let worstP = 0;
    const c = model.classifier;
    if (c.kind !== "C2") throw new Error("expected the network");
    for (const r of ROWS) {
      const x = input(r);
      const e = estimate(model, x);
      expect(e, `outside the box at ${Array.from(r.subarray(0, 5))}`).not.toBeNull();
      worstR = Math.max(worstR, relDiff(e!.rateFromSpline, r[6]));
      worstP = Math.max(worstP, relDiff(pNoKey(c, features(x)), r[7]));
    }
    expect(worstR).toBeLessThanOrEqual(1e-12);
    expect(worstP).toBeLessThanOrEqual(1e-12);
  });

  it("is as accurate against TNO as the page says", () => {
    const err: number[] = [];
    let right = 0;
    let missed = 0;
    for (const r of ROWS) {
      const e = estimate(model, input(r))!;
      const noKey = !Number.isFinite(r[5]) || r[5] <= NO_KEY;
      if (e.noKey === noKey) right++;
      if (r[5] >= 1e-6 && !noKey) {
        err.push(Math.abs(e.rateFromSpline - r[5]) / r[5]);
        if (e.noKey) missed++;
      }
    }
    expect(err).toHaveLength(2455);
    const p95 = percentile(err, 0.95);
    const median = percentile(err, 0.5);
    // The registered result, which this evaluator's output reproduces to rounding.
    expect(p95).toBeCloseTo(0.0008417972516321689, 10);
    expect(median).toBeCloseTo(2.8406861818977377e-05, 10);
    expect(right / ROWS.length).toBe(0.9968);
    expect(missed).toBe(0);
    // The criteria it was judged by.
    expect(p95).toBeLessThanOrEqual(0.01);
    expect(median).toBeLessThanOrEqual(0.002);
    // What the panel states.
    const panel = readFileSync(join(DIR, "..", "..", "..", "components", "TnoCopyPanel.tsx"), "utf8");
    expect(panel).toContain(`within ${(p95 * 100).toFixed(3)} % of TNO`);
    expect(panel).toContain(`right for ${((right / ROWS.length) * 100).toFixed(2)} % of the`);
    const nodes = header.shape.reduce((a, b) => a * b, 1);
    expect(panel).toContain(`made from\n        ${nodes.toLocaleString("en-US")} of TNO&apos;s values`);
  });

  it("agrees with the testbed's pinned TNO rates at 10, 50 and 100 km", () => {
    // tests/test_tno_asymptotic_rates_are_pinned.py: config/qkd_params.yaml's detector, mu 0.9, decoys 0.1 and 0.01.
    const pinned: [number, number][] = [[10, 0.025673707996832516], [50, 0.00385820921314073],
      [100, 0.0003248509679873259]];
    for (const [km, want] of pinned) {
      const e = estimate(model, { attenuationDb: 0.2 * km, efficiency: 0.2, darkCountsPerSecond: 100, misalignment: 0.015, mu: 0.9 })!;
      expect(e.noKey).toBe(false);
      expect(relDiff(e.rate!, want), `${km} km`).toBeLessThan(1e-4);
    }
  });

  it("answers inside the box, edges included, and nothing outside it", () => {
    const at = (k: keyof typeof RANGES, v: number): RawInput => ({
      attenuationDb: 10, efficiency: 0.2, darkCountsPerSecond: 100, misalignment: 0.015, mu: 0.5, [k]: v,
    });
    for (const k of Object.keys(RANGES) as (keyof typeof RANGES)[]) {
      const [lo, hi] = RANGES[k];
      expect(estimate(model, at(k, lo)), `${k} = ${lo}`).not.toBeNull();
      expect(estimate(model, at(k, hi)), `${k} = ${hi}`).not.toBeNull();
      const below = lo === 0 ? -1e-9 : lo * (1 - 1e-9);
      expect(inRange(at(k, below)), `${k} below`).toBe(false);
      expect(estimate(model, at(k, below))).toBeNull();
      expect(estimate(model, at(k, hi * (1 + 1e-9)))).toBeNull();
      expect(estimate(model, at(k, Number.NaN))).toBeNull();
    }
    expect(DECOYS).toEqual([0.1, 0.01]);
  });

  it("takes well under a TNO evaluation's time a point", () => {
    // Judged once at 7.75 µs a point in Chrome and 5.9 µs in Node, against TNO's 3.46 ms. A shared CI runner is
    // slower and noisier, so this only catches an evaluator made slow by a change, not the figure itself.
    const xs = Array.from({ length: 10000 }, (_, i) => input(ROWS[i % ROWS.length]));
    const times: number[] = [];
    let sink = 0;
    for (let run = 0; run < 5; run++) {
      const t0 = performance.now();
      for (const x of xs) sink += estimate(model, x)!.rateFromSpline;
      times.push(performance.now() - t0);
    }
    expect(Number.isFinite(sink)).toBe(true);
    const perPoint = percentile(times, 0.5) / 1000 / xs.length;
    expect(perPoint).toBeLessThan(200e-6);
  });
});
