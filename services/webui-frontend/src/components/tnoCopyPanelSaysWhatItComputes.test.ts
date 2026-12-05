/**
 * /physics's TNO-copy panel shows TNO's rate only where its copy was made for, and says why not everywhere else.
 *
 * The copy (lib/sim/tnoSpline.ts) was made for decoys 0.1 and 0.01 and a box of inputs; it was not made for the
 * shipped configuration's vacuum decoy (ν₂ = 0), so at the page's defaults the panel computes nothing and says how to
 * get a value, instead of extrapolating. It fetches nothing until the reader asks (2.6 MB). These are server renders,
 * with the model loaded from the repository's files where a loaded panel is needed.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { modelFrom, type TnoSplineHeader } from "../lib/sim/tnoSpline";
import TnoCopyPanel, { describeEstimate, tnoInput, whyNot, type PageInputs } from "./TnoCopyPanel";

const HERE = new URL(".", import.meta.url).pathname;
const DIR = join(HERE, "..", "lib", "sim", "tno-spline");
const coef = readFileSync(join(DIR, "coef.f64"));
const header = JSON.parse(readFileSync(join(DIR, "header.json"), "utf8")) as TnoSplineHeader;
const loaded = {
  model: modelFrom(header, coef.buffer.slice(coef.byteOffset, coef.byteOffset + coef.byteLength) as ArrayBuffer),
  seconds: 0.05, bytes: 2561884,
};

/** config/qkd_params.yaml's values at 50 km, with the copy's decoys. */
const AT_50_KM: PageInputs = {
  detectorEfficiency: 0.2, fiberAttenuationDbPerKm: 0.2, linkLengthKm: 50, darkCountRateHz: 100,
  misalignmentErrorEd: 0.015, mu: 0.9, nu1: 0.1, nu2: 0.01,
};
const render = (inputs: PageInputs | null, closedForm?: number, withModel = true) =>
  renderToStaticMarkup(createElement(TnoCopyPanel, { inputs, closedForm, preloaded: withModel ? loaded : undefined }))
    .replace(/&#x27;/g, "'");

describe("before the reader asks", () => {
  it("fetches nothing and offers the model, naming its size", () => {
    const html = render(AT_50_KM, 0.002, false);
    expect(html).toContain("Load TNO's model (2.6 MB, checked by SHA-256)");
    expect(html).not.toContain("SKR (bits/pulse) · TNO copy");
  });
});

describe("with the model loaded", () => {
  it("shows TNO's rate, its ratio to the closed form and TNO's gain", () => {
    const html = render(AT_50_KM, 0.002);
    // TNO's own value here is 3.858e-3 (tests/test_tno_asymptotic_rates_are_pinned.py).
    expect(html).toContain(">3.858e-3<");
    expect(html).toContain(`>${(0.0038583005097249006 / 0.002).toPrecision(3)}<`);
    expect(html).not.toContain("Not computed");
    expect(html).toContain("Loaded in 0.05 s (2.56 MB from this site, both files matching their SHA-256), and computed in the browser.");
  });

  it("computes nothing at the shipped vacuum decoy, and says how to get a value", () => {
    const html = render({ ...AT_50_KM, mu: 0.5, nu2: 0 }, 0.002);
    expect(html).toContain("Not computed: the copy was made with the decoys at ν₁ = 0.1 and ν₂ = 0.01");
    expect(html).toContain("set them to 0.1 and 0.01 above to compare");
    expect(html).not.toMatch(/>\d\.\d{3}e-\d+</);
  });

  it("does not extrapolate: outside the box it names the input", () => {
    const html = render({ ...AT_50_KM, linkLengthKm: 400 }, 0.002);
    expect(html).toContain("Not computed: outside the box the copy was made for: the link's attenuation (dB) 80 is outside 0 to 60");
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
