/**
 * /physics's copies of TNO's key rate (tnoSpline.ts evaluating the files tnoModel.ts lists) give, on whatever CPU runs
 * this, the values their files were made to give, and the accuracy each was judged at.
 *
 * Each copy was judged once, on a held-out test set of 5,000 points with its criteria set beforehand, by running this
 * evaluator in headless Chrome and in Node on one machine (tools/tno-spline/README.md). This test repeats, for every
 * copy, the comparison with SciPy's values from the same files on the machine that runs it (a CI runner is another
 * CPU), recomputes the accuracy from this evaluator's own output against the figures tnoModel.ts states, and pins the
 * files by size and SHA-256, so the numbers on the page and the files the page fetches cannot drift apart.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { COPIES, copyFor, loadTnoModel, type TnoCopy } from "./tnoModel";
import { inputOf, percentile, TEST_COLUMNS } from "./tnoRecheck";
import {
  DECOYS, estimate, features, inRange, modelFrom, NO_KEY, pNoKey, RANGES, type RawInput, type TnoSplineHeader,
} from "./tnoSpline";

const HERE = new URL(".", import.meta.url).pathname;
const arrayBuffer = (b: Buffer): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
const sha256 = (b: Buffer): string => createHash("sha256").update(b).digest("hex");
const relDiff = (a: number, b: number) => Math.abs(a - b) / Math.max(Math.abs(b), 1e-300);

function filesOf(copy: TnoCopy) {
  const dir = join(HERE, "tno-spline", copy.id);
  const header = readFileSync(join(dir, "header.json"));
  const coef = readFileSync(join(dir, "coef.f64"));
  const test = readFileSync(join(dir, "test-5000.f64"));
  const parsed = JSON.parse(header.toString("utf8")) as TnoSplineHeader;
  const t = new Float64Array(arrayBuffer(test));
  const rows = Array.from({ length: t.length / TEST_COLUMNS }, (_, i) => t.subarray(i * TEST_COLUMNS, (i + 1) * TEST_COLUMNS));
  return { header, coef, test, parsed, model: modelFrom(parsed, arrayBuffer(coef)), rows };
}

describe("the copies", () => {
  it("are found by their decoys, and the decoys are the evaluator's names for them", () => {
    expect(COPIES.map((c) => c.id)).toEqual(["v3b", "v4b"]);
    expect(copyFor(0.1, 0.01)?.id).toBe("v3b");
    expect(copyFor(0.1, 0)?.id).toBe("v4b"); // config/qkd_params.yaml's decoys
    expect(copyFor(0.1, 0.02)).toBeNull();
    expect(DECOYS).toEqual([0.1, 0.01]);
  });
});

describe.each(COPIES.map((c) => [c.id, c] as const))("copy %s", (_id, copy) => {
  const f = filesOf(copy);

  it("its files are the ones made and judged, by size and SHA-256", () => {
    for (const [buf, ref] of [[f.header, copy.files.header], [f.coef, copy.files.coef], [f.test, copy.files.test]] as const) {
      expect(buf.byteLength).toBe(ref.bytes);
      expect(sha256(buf)).toBe(ref.sha256);
    }
    expect(f.rows).toHaveLength(copy.judged.points);
  });

  it("holds a cubic spline of the judged size and a 5-64-64-1 network", () => {
    expect(f.parsed.shape.reduce((a, b) => a * b, 1)).toBe(copy.judged.gridNodes);
    f.parsed.knots.forEach((t, d) => {
      expect(t).toHaveLength(f.parsed.shape[d] + 4);
      for (let i = 1; i < t.length; i++) expect(t[i]).toBeGreaterThanOrEqual(t[i - 1]);
      expect(new Set(t.slice(0, 4)).size).toBe(1);
      expect(new Set(t.slice(-4)).size).toBe(1);
    });
    // The spline's dark-count axis starts at the copy's lower bound (log10 of the probability per window).
    expect(f.parsed.knots[1][0]).toBeCloseTo(Math.log10(copy.darkCountsPerSecond[0]) - 7, 12);
    const c = f.parsed.classifier;
    expect(c.kind).toBe("C2");
    if (c.kind === "C2") {
      expect(c.layers.map((l) => [l.nIn, l.nOut])).toEqual([[5, 64], [64, 64], [64, 1]]);
      expect(c.threshold).toBe(0.5);
    }
  });

  it("the evaluator gives SciPy's values from the same files to 1e-12 at all 5,000 test points, on this CPU", () => {
    let worstR = 0;
    let worstP = 0;
    const c = f.model.classifier;
    if (c.kind !== "C2") throw new Error("expected the network");
    for (const r of f.rows) {
      const x = inputOf(r);
      const e = estimate(f.model, x);
      expect(e, `outside the box at ${Array.from(r.subarray(0, 5))}`).not.toBeNull();
      worstR = Math.max(worstR, relDiff(e!.rateFromSpline, r[6]));
      worstP = Math.max(worstP, relDiff(pNoKey(c, features(x)), r[7]));
    }
    expect(worstR).toBeLessThanOrEqual(1e-12);
    expect(worstP).toBeLessThanOrEqual(1e-12);
  });

  it("gives no rate, rather than one below zero, where the spline follows TNO's program there", () => {
    const below = f.rows.map((r) => estimate(f.model, inputOf(r))!).filter((e) => e.rateFromSpline <= 0);
    expect(below.length).toBeGreaterThan(100);
    expect(below.filter((e) => e.rate !== null)).toEqual([]);
  });

  it("is as accurate against TNO as tnoModel.ts states, and within the criteria it was judged by", () => {
    const err: number[] = [];
    let right = 0;
    let missed = 0;
    for (const r of f.rows) {
      const e = estimate(f.model, inputOf(r))!;
      const noKey = !Number.isFinite(r[5]) || r[5] <= NO_KEY;
      if (e.noKey === noKey) right++;
      if (r[5] >= 1e-6 && !noKey) {
        err.push(Math.abs(e.rateFromSpline - r[5]) / r[5]);
        if (e.noKey) missed++;
      }
    }
    expect(err).toHaveLength(copy.judged.keyedAbove1e6);
    const p95 = percentile(err, 0.95);
    const median = percentile(err, 0.5);
    expect(p95).toBeCloseTo(copy.judged.p95, 10);
    expect(median).toBeCloseTo(copy.judged.median, 10);
    expect(right / f.rows.length).toBe(copy.judged.noKeyAccuracy);
    expect(missed).toBe(copy.judged.missed);
    expect(p95).toBeLessThanOrEqual(0.01);
    expect(median).toBeLessThanOrEqual(0.002);
    expect(right / f.rows.length).toBeGreaterThanOrEqual(0.99);
    expect(missed).toBe(0);
  });

  it("is refused by the loader when a byte, the size or the status is wrong", async () => {
    const serve = (coef: Buffer, status = 200): typeof fetch => (async (url: string | URL | Request) => {
      const body = String(url).includes("coef") ? coef : f.header;
      return new Response(new Uint8Array(body), { status });
    }) as typeof fetch;
    const ok = await loadTnoModel(copy, serve(f.coef));
    expect(ok.bytes).toBe(copy.files.header.bytes + copy.files.coef.bytes);
    const flipped = Buffer.from(f.coef);
    flipped[1234] ^= 1;
    await expect(loadTnoModel(copy, serve(flipped))).rejects.toThrow(/SHA-256/);
    await expect(loadTnoModel(copy, serve(f.coef.subarray(8)))).rejects.toThrow(/bytes, expected/);
    await expect(loadTnoModel(copy, serve(f.coef, 404))).rejects.toThrow(/HTTP 404/);
  });

  it("takes well under a TNO evaluation's time a point", () => {
    // Judged once at about 8 µs a point in Chrome and 6 µs in Node, against TNO's 3.4 ms. A shared CI runner is slower
    // and noisier, so this only catches an evaluator made slow by a change, not the figure itself.
    const xs = Array.from({ length: 10000 }, (_, i) => inputOf(f.rows[i % f.rows.length]));
    const times: number[] = [];
    let sink = 0;
    for (let run = 0; run < 5; run++) {
      const t0 = performance.now();
      for (const x of xs) sink += estimate(f.model, x)!.rateFromSpline;
      times.push(performance.now() - t0);
    }
    expect(Number.isFinite(sink)).toBe(true);
    expect(percentile(times, 0.5) / 1000 / xs.length).toBeLessThan(200e-6);
  });
});

describe("against TNO's own values at the testbed's configuration", () => {
  const at = (km: number, mu: number): RawInput => ({ attenuationDb: 0.2 * km, efficiency: 0.2, darkCountsPerSecond: 100, misalignment: 0.015, mu });
  it("v3b: the testbed's pinned rates at 10, 50 and 100 km (mu 0.9, decoys 0.1 and 0.01) to 1e-4", () => {
    // tests/test_tno_asymptotic_rates_are_pinned.py.
    const m = filesOf(COPIES[0]).model;
    for (const [km, want] of [[10, 0.025673707996832516], [50, 0.00385820921314073], [100, 0.0003248509679873259]] as const) {
      const e = estimate(m, at(km, 0.9))!;
      expect(e.noKey).toBe(false);
      expect(relDiff(e.rate!, want), `${km} km`).toBeLessThan(1e-4);
    }
  });

  it("v4b: TNO's rates at the shipped decoys (mu 0.5, 0.1 and 0) at 10, 50 and 100 km to 1e-4", () => {
    // Computed with tno-qkd-key-rate 2.0.5 in the bb84-kme image on 2026-12-05, as the pinned ones were.
    const m = filesOf(COPIES[1]).model;
    for (const [km, want] of [[10, 2.571322e-02], [50, 3.971366e-03], [100, 3.452385e-04]] as const) {
      const e = estimate(m, at(km, 0.5))!;
      expect(e.noKey).toBe(false);
      expect(relDiff(e.rate!, want), `${km} km`).toBeLessThan(1e-4);
    }
  });
});

describe("the evaluator's box", () => {
  it("answers inside it, edges included, and nothing outside it", () => {
    const m = filesOf(COPIES[0]).model;
    const at = (k: keyof typeof RANGES, v: number): RawInput => ({
      attenuationDb: 10, efficiency: 0.2, darkCountsPerSecond: 100, misalignment: 0.015, mu: 0.5, [k]: v,
    });
    for (const k of Object.keys(RANGES) as (keyof typeof RANGES)[]) {
      const [lo, hi] = RANGES[k];
      expect(estimate(m, at(k, lo)), `${k} = ${lo}`).not.toBeNull();
      expect(estimate(m, at(k, hi)), `${k} = ${hi}`).not.toBeNull();
      const below = lo === 0 ? -1e-9 : lo * (1 - 1e-9);
      expect(inRange(at(k, below)), `${k} below`).toBe(false);
      expect(estimate(m, at(k, below))).toBeNull();
      expect(estimate(m, at(k, hi * (1 + 1e-9)))).toBeNull();
      expect(estimate(m, at(k, Number.NaN))).toBeNull();
    }
  });
});
