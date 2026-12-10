/**
 * /physics's TNO-copy panel uses the copy made for the decoys on the page, shows TNO's rate only inside the box that
 * copy was made for, says why not everywhere else, and states the figures its one judged look gave, which
 * tnoSpline.test.ts holds to the test points. It fetches nothing until the reader asks. The re-check (lib/sim/tnoRecheck.ts)
 * gives, on any machine, the figures that depend only on arithmetic as they were judged. Server renders, with the model
 * read from the repository's files where a loaded panel is needed.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { COPIES, copyFor, type LoadedModel } from "../lib/sim/tnoModel";
import { recheck } from "../lib/sim/tnoRecheck";
import { modelFrom, type TnoSplineHeader } from "../lib/sim/tnoSpline";
import TnoCopyPanel, { describeEstimate, RecheckTable, tnoInput, whyNot, type PageInputs } from "./TnoCopyPanel";

const HERE = new URL(".", import.meta.url).pathname;
const [V3B, V4B] = COPIES;
const buf = (b: Buffer) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
function loadedFrom(copy: typeof V3B): LoadedModel {
  const dir = join(HERE, "..", "lib", "sim", "tno-spline", copy.id);
  const header = JSON.parse(readFileSync(join(dir, "header.json"), "utf8")) as TnoSplineHeader;
  return { copy, model: modelFrom(header, buf(readFileSync(join(dir, "coef.f64")))), header, seconds: 0.05,
    bytes: copy.files.header.bytes + copy.files.coef.bytes };
}
const loaded = loadedFrom(V3B);
const loadedV4b = loadedFrom(V4B);
const test = new Float64Array(buf(readFileSync(join(HERE, "..", "lib", "sim", "tno-spline", "v3b", "test-5000.f64"))));

/** config/qkd_params.yaml's values at 50 km, with v3b's decoys. */
const AT_50_KM: PageInputs = {
  detectorEfficiency: 0.2, fiberAttenuationDbPerKm: 0.2, linkLengthKm: 50, darkCountRateHz: 100,
  misalignmentErrorEd: 0.015, mu: 0.9, nu1: 0.1, nu2: 0.01,
};
const shown = (html: string) => html.replace(/&#x27;/g, "'");
const render = (inputs: PageInputs | null, closedForm?: number, withModel = true) =>
  shown(renderToStaticMarkup(createElement(TnoCopyPanel, { inputs, closedForm, preloaded: withModel ? [loaded, loadedV4b] : undefined })));

describe("before the reader asks", () => {
  it("fetches nothing and offers the copy for the page's decoys, naming its size", () => {
    const html = render(AT_50_KM, 0.002, false);
    expect(html).toContain("Load TNO's model for ν₁ = 0.1, ν₂ = 0.01 (2.6 MB, checked by SHA-256)");
    expect(html).not.toContain("SKR (bits/pulse) · TNO copy");
  });
});

describe("with the model loaded", () => {
  it("shows TNO's rate, its ratio to the closed form and TNO's gain, and offers the re-check", () => {
    const html = render(AT_50_KM, 0.002);
    // TNO's own value here is 3.858e-3 (tests/test_tno_asymptotic_rates_are_pinned.py).
    expect(html).toContain(">3.858e-3<");
    expect(html).toContain(`>${(0.0038583005097249006 / 0.002).toPrecision(3)}<`);
    expect(html).not.toContain("Not computed");
    expect(html).toContain("Re-run its judged test in this browser (0.32 MB more)");
  });

  it("states the figures its judged look gave, as tnoModel.ts holds them", () => {
    const html = render(AT_50_KM, 0.002);
    expect(html).toContain(`within ${(V3B.judged.p95 * 100).toFixed(3)} % of TNO's`);
    expect(html).toContain(`right for ${(V3B.judged.noKeyAccuracy * 100).toFixed(2)} % of the points`);
    expect(html).toContain(`made from 307,461 of TNO's values`);
    expect(html).toContain("called none of those no key, and it took 8 µs a point in Chrome");
  });

  it("says it copies v2.0.5 as it is, including its tolerances at low gains (#10), for each copy", () => {
    for (const nu2 of [0.01, 0]) {
      const html = render({ ...AT_50_KM, nu2 }, 0.002, false);
      expect(html).toContain("It copies v2.0.5's output as it is: at low gains v2.0.5's own linear programs are solved only to");
      expect(html).toContain("tolerances near the gains, which can move its rate (TNO-Quantum/communication.qkd_key_rate#10).");
    }
  });

  it("computes nothing at decoys no copy was made for, and lists the ones there are", () => {
    expect(copyFor(0.1, 0.02)).toBeNull();
    const html = render({ ...AT_50_KM, mu: 0.5, nu2: 0.02 }, 0.002);
    expect(html).toContain("Not computed: the copies were made for the decoys ν₁ = 0.1, ν₂ = 0.01, and ν₁ = 0.1, ν₂ = 0, and the parameters above have ν₁ = 0.1 and ν₂ = 0.02");
    expect(html).not.toMatch(/>\d\.\d{3}e-\d+</);
  });

  it("at the shipped decoys (a vacuum decoy) uses v4b, with its own figures", () => {
    expect(copyFor(0.1, 0)).toBe(V4B);
    const html = render({ ...AT_50_KM, mu: 0.5, nu2: 0, linkLengthKm: 10 }, 0.0125);
    // TNO's own value at 10 km, mu 0.5, decoys 0.1 and 0: 2.571322e-2 (tnoSpline.test.ts).
    expect(html).toContain(">2.571e-2<");
    expect(html).toContain(`within ${(V4B.judged.p95 * 100).toFixed(3)} % of TNO's`);
    expect(html).toContain("made from 600,281 of TNO's values");
    expect(html).toContain("(ν₁ = 0.1, ν₂ = 0)");
    expect(render({ ...AT_50_KM, nu2: 0 }, 0.002, false)).toContain("Load TNO's model for ν₁ = 0.1, ν₂ = 0 (4.9 MB, checked by SHA-256)");
  });

  it("refuses 1 dark count a second at the vacuum decoy, saying why", () => {
    const html = render({ ...AT_50_KM, nu2: 0, darkCountRateHz: 1 }, 0.002);
    expect(html).toContain("dark counts per second 1 is outside 1.01 to 10000");
    expect(html).toContain("cannot be solved at exactly 1 count a second (TNO-Quantum/communication.qkd_key_rate#10)");
    expect(whyNot({ ...AT_50_KM, darkCountRateHz: 1 })).toBeNull(); // v3b's box starts at 1
  });

  it("does not extrapolate: outside the box it names the input", () => {
    const html = render({ ...AT_50_KM, linkLengthKm: 400 }, 0.002);
    expect(html).toContain("Not computed: outside the box this copy was made for: the link's attenuation (dB) 80 is outside 0 to 60");
    const two = whyNot({ ...AT_50_KM, darkCountRateHz: 2e4, mu: 0.99 })!;
    expect(two).toContain("dark counts per second 20000 is outside 1 to 10000");
    expect(two).toContain("μ 0.99 is outside 0.3 to 0.95");
  });

  it("says no key where the network says so, and gives no ratio", () => {
    const deep: PageInputs = { ...AT_50_KM, detectorEfficiency: 0.05, linkLengthKm: 300, darkCountRateHz: 1e4,
      misalignmentErrorEd: 0.05, mu: 0.3 };
    expect(whyNot(deep)).toBeNull();
    const html = render(deep, 1e-9);
    expect(html).toContain(">no key<");
    expect(html).toContain(">—<");
  });

  it("says a parameter is missing when the page has none to give", () => {
    expect(render(null, undefined)).toContain("Not computed: a parameter above is missing");
  });
});

describe("the re-check in the reader's browser", () => {
  const r = recheck(loaded.model, test, { points: 2000, runs: 1 });

  it("gives the judged figures again, the arithmetic being the same on any machine", () => {
    expect([r.points, r.keyedAbove1e6, r.missed, r.outside]).toEqual([V3B.judged.points, V3B.judged.keyedAbove1e6, 0, 0]);
    expect(r.p95).toBeCloseTo(V3B.judged.p95, 10);
    expect(r.median).toBeCloseTo(V3B.judged.median, 10);
    expect(r.noKeyAccuracy).toBe(V3B.judged.noKeyAccuracy);
    expect(r.fromScipy.rate).toBeLessThanOrEqual(1e-12);
    expect(r.fromScipy.pNoKey).toBeLessThanOrEqual(1e-12);
    expect(r.secondsPerPoint).toBeGreaterThan(0);
  });

  it("shows them beside the judged ones", () => {
    const html = shown(renderToStaticMarkup(createElement(RecheckTable, { copy: V3B, result: r })));
    for (const s of ["Judged", "This browser", "2455 of 5000", "0.0842 %", "99.68 %", "Largest relative difference from SciPy"]) expect(html).toContain(s);
    expect(html).not.toMatch(/NaN|undefined|Infinity/);
  });
});

describe("the page's parameters", () => {
  it("become TNO's inputs, the attenuation being the fibre's loss over the link", () => {
    expect(tnoInput(AT_50_KM)).toEqual({ attenuationDb: 10, efficiency: 0.2, darkCountsPerSecond: 100,
      misalignment: 0.015, mu: 0.9 });
    expect(describeEstimate({ rate: 1e-3, noKey: false, rateFromSpline: 1e-3, gain: 0.1 }, 0)).toEqual(
      { rate: "1.000e-3", ratio: "—" });
  });

  it("are the ones /physics passes", () => {
    const page = readFileSync(join(HERE, "..", "pages", "PhysicsParams.tsx"), "utf8");
    const call = page.slice(page.indexOf("<TnoCopyPanel"), page.indexOf("<FieldReferencePanel />"));
    for (const path of ["physical.detector_efficiency", "physical.fiber_attenuation_db_per_km", "physical.link_length_km",
      "physical.dark_count_rate_hz"]) expect(call).toContain(`pv("${path}")`);
    expect(call).toMatch(/misalignmentErrorEd: model\.eD, mu: model\.mu, nu1: model\.nu1, nu2: model\.nu2/);
    expect(call).toContain("closedForm={model?.skrPerPulse}");
  });
});
