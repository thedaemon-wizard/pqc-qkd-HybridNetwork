/** The measured drift of /bb84 (checklist row 4.4d.15): the file against itself, and the random walk against a second way to compute it. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import PolarisationTracking, { CYCLES } from "../../components/PolarisationTracking";
import { BUNDLED_PARAMS } from "./keyrate";
import data, { ageFor, bestInterval, decoyRate, driftSteps, errorsOf, INTERVALS, keyLeft, KM, LINES, meanOf, pointsOf, randomWalk, setBy, singlePhotonRate } from "./polarisationDrift";
import { chance, type V3 } from "./polarisation";

const at = (id: (typeof LINES)[number], age: number) => data.lines[id].error.find(([a]) => a === age)!;

describe.each(LINES)("the record of %s", (id) => {
  const line = data.lines[id];
  it("names its creator, source, licence and what was changed", () => {
    expect([line.creator, line.doi.startsWith("10.5281/zenodo."), data.licence, data.wind.licence]).toEqual(["Thomas Hühn", true, "CC BY 4.0", "CC BY 4.0"]);
    expect(data.changes).toContain("averaged over each second");
  });
  it("has whole hours of points on the sphere", () => {
    for (const hour of ["calm", "windy"] as const) {
      const points = pointsOf(id, hour);
      expect(points).toHaveLength(361);
      for (const p of points) expect(Math.abs(Math.hypot(...p) - 1)).toBeLessThan(0.002);
    }
    expect(line.hours.calm.gust).toBeLessThan(line.hours.windy.gust);
  });
  it("gets worse with the age of the setting, from under one per cent to nearly a coin's toss", () => {
    const means = line.error.map(([, mean]) => mean);
    expect(line.error.map(([a]) => a)).toEqual(data.ages);
    for (let i = 3; i < means.length; i++) expect(means[i], `age ${data.ages[i]}`).toBeGreaterThan(means[i - 1]); // the first ages differ by less than the shaking
    expect(means[0]).toBeLessThan(1);
    expect(means[means.length - 1]).toBeLessThan(50);
    for (const [, , median, ninety] of line.error) expect(median).toBeLessThan(ninety);
  });
  it("is what a random walk gives from five minutes on, within six points of a hundred", () => {
    for (const [a, mean] of line.error) if (a >= 300) expect(Math.abs(mean - 100 * randomWalk(line.linewidth_hz, a)), `age ${a}`).toBeLessThan(6);
  });
  it("depends on the gusts after ten seconds, and on the hour of the day after five minutes", () => {
    const ten = data.ages.indexOf(10), five = data.ages.indexOf(300), { by } = line.gusts;
    for (let i = 1; i < by.length; i++) expect(by[i].error[ten]).toBeGreaterThan(by[i - 1].error[ten]);
    expect(by[by.length - 1].error[ten] / by[0].error[ten]).toBeGreaterThan(8);
    expect(line.day.day.error[five] / line.day.night.error[five]).toBeGreaterThan(2.5);
  });
  it("is worse at each single reading than at the mean of a second, which hides what shakes faster", () => {
    expect(line.single["1"]).toBeGreaterThan(line.error[0][1]);
    expect(line.single["10"]).toBeGreaterThan(line.error[3][1]);
  });
  it("has the windows of the four classes of gusts add up", () => {
    expect(line.gusts.by.reduce((a, g) => a + g.windows, 0)).toBe(line.gusts.windows);
  });
});

describe("what the page works out from the points", () => {
  it("counts a bit wrong as Malus's law on the sphere has it, from where Bob last set his polarisers", () => {
    const points = pointsOf("sundhausen-erfurt", "windy");
    for (const minutes of [0, 1, 5, 10]) {
      const wrong = errorsOf(points, minutes);
      points.forEach((p, i) => {
        const from = points[minutes ? i - (i % (6 * minutes)) : 0];
        expect(setBy(i, minutes)).toBe(minutes ? i - (i % (6 * minutes)) : 0);
        expect(wrong[i]).toBeCloseTo(Math.max(0, 1 - chance(p, from)), 2);
      });
    }
    expect(meanOf(errorsOf(points, 1))).toBeLessThan(meanOf(errorsOf(points, 10)));
    expect(meanOf(errorsOf(points, 10))).toBeLessThan(meanOf(errorsOf(points, 0)));
  });
  it("steps through the hour minute by minute, and says when Bob sets his polarisers", () => {
    const steps = driftSteps("sundhausen-erfurt", "windy", 10);
    expect(steps).toHaveLength(61);
    expect(steps.flatMap((s, i) => (s.lights[0] === "set" ? [i] : []))).toEqual([0, 10, 20, 30, 40, 50, 60]);
  });
  it("finds the age at which the mean error has reached a given one", () => {
    expect(ageFor("sundhausen-erfurt", 0.015)).toBe(30);
    expect(at("sundhausen-erfurt", 30)[1]).toBeGreaterThanOrEqual(1.5);
    expect(at("sundhausen-erfurt", 20)[1]).toBeLessThan(1.5);
    expect(ageFor("sundhausen-erfurt", 0.6)).toBeNull();
  });
});

describe("the random walk (Czegledi et al., eq. 23)", () => {
  it("is what small turns about random axes add up to", () => {
    // Their eqs. 6 and 13: each step turns the Stokes vector by 2|a| about a, the three parts of a normal with variance 2 pi dp T.
    let seed = 20261231;
    const random = () => { seed = (Math.imul(seed ^ (seed >>> 15), seed | 1) + 0x6d2b79f5) | 0; let t = seed; t = Math.imul(t ^ (t >>> 7), 61 | t) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32; };
    const normal = () => Math.sqrt(-2 * Math.log(1 - random())) * Math.cos(2 * Math.PI * random());
    const dp = 2.7e-5, T = 10, walks = 4000, stops = [30, 90], sigma = Math.sqrt(2 * Math.PI * dp * T), wrong = [0, 0];
    for (let w = 0; w < walks; w++) {
      let v: V3 = [1, 0, 0];
      for (let k = 1; k <= stops[1]; k++) {
        const a = [normal() * sigma, normal() * sigma, normal() * sigma], n = Math.hypot(...a), u = a.map((x) => x / n), c = Math.cos(2 * n), s = Math.sin(2 * n), d = u[0] * v[0] + u[1] * v[1] + u[2] * v[2];
        v = [v[0] * c + (u[1] * v[2] - u[2] * v[1]) * s + u[0] * d * (1 - c), v[1] * c + (u[2] * v[0] - u[0] * v[2]) * s + u[1] * d * (1 - c), v[2] * c + (u[0] * v[1] - u[1] * v[0]) * s + u[2] * d * (1 - c)];
        const i = stops.indexOf(k);
        if (i >= 0) wrong[i] += (1 - v[0]) / 2 / walks;
      }
    }
    stops.forEach((k, i) => expect(Math.abs(wrong[i] - randomWalk(dp, k * T)), `${k} steps`).toBeLessThan(0.02));
  });
});

describe("what is left of the key by the time between two corrections", () => {
  const p = BUNDLED_PARAMS, own = p.misalignmentErrorEd, ideal = singlePhotonRate(p.ecEfficiencyF), left = (id: (typeof LINES)[number], rate = decoyRate(p, id), lost = 0) => INTERVALS.map((_, i) => keyLeft(id, i, rate, own, lost)!);
  it.each(LINES)("%s: the file's error is that of single readings, and grows as the ages of a setting say", (id) => {
    const { by } = data.lines[id].tracked, table = new Map(data.lines[id].error.map(([a, mean]) => [a, mean]));
    expect(Math.abs(by[0][1] - data.lines[id].single["1"])).toBeLessThan(0.04); // each second counts the same here, and each reading there
    for (const [every, mean, parts] of by) {
      expect(parts, `every ${every}`).toHaveLength(40);
      expect(Math.abs(meanOf(parts) / mean - 1), `every ${every}`).toBeLessThan(0.03); // the parts differ by one stretch in size
      expect([...parts].sort((a, b) => a - b)).toEqual(parts);
      // Above what a second's mean gives at half that age, by about what the shaking within a second adds, and below it at all of that age.
      const shaking = by[0][1] - table.get(1)!;
      if (every >= 60 && table.has(every / 2) && table.has(every)) { expect(mean - shaking, `every ${every}`).toBeGreaterThan(table.get(every / 2)! * 0.9); expect(mean - shaking, `every ${every}`).toBeLessThan(table.get(every)!); }
    }
  });
  it("is some four fifths with a correction every second, a fifth with one every ten minutes, and more for single photons", () => {
    const [erfurt, nordhausen] = LINES.map((id) => left(id).map((v) => Math.round(100 * v)));
    expect(INTERVALS).toEqual([1, 2, 5, 10, 20, 30, 60, 120, 180, 240, 300, 600]);
    expect(erfurt).toEqual([79, 78, 77, 75, 71, 69, 61, 51, 43, 37, 32, 18]);
    expect(nordhausen).toEqual([87, 88, 88, 87, 85, 83, 76, 63, 52, 45, 39, 24]);
    for (const id of LINES) left(id, ideal).forEach((v, i) => expect(v, `${id}, ${INTERVALS[i]} s`).toBeGreaterThan(left(id)[i]));
  });
  it("has the best time between two corrections grow with the time that one takes from the key", () => {
    const best = (lost: number) => LINES.map((id) => INTERVALS[bestInterval(left(id, undefined, lost))]);
    expect([0, 1, 10, 180].map(best)).toEqual([[1, 2], [20, 20], [60, 60], [180, 180]]);
    expect(left("sundhausen-erfurt", undefined, 10)[6]).toBeCloseTo(left("sundhausen-erfurt")[6] * (60 / 70), 12);
  });
  it("is all of it where the light does not move, and none where even that gives no key", () => {
    expect(keyLeft("sundhausen-erfurt", 0, () => 1, own)).toBeCloseTo(1, 12);
    expect(keyLeft("sundhausen-erfurt", 0, decoyRate(p, "sundhausen-erfurt"), 0.2)).toBeNull();
    // A turn that reads every bit wrong half of the time leaves an error of a half, whatever the system had before.
    const seen: number[] = [], spy = (e: number) => { seen.push(e); return 1; };
    keyLeft("sundhausen-erfurt", 11, spy, own);
    expect(seen.at(-1)).toBeCloseTo(own + (1 - 2 * own) * (data.lines["sundhausen-erfurt"].tracked.by[11][2][39] / 100), 12);
    expect(KM).toEqual({ "sundhausen-erfurt": 70, "sundhausen-nordhausen": 71 });
    // Single photons, by hand: with 1.16 for the correction of errors, 11 % leaves nothing and no error leaves all.
    expect([ideal(0), ideal(0.11)]).toEqual([1, 0]);
    expect(ideal(0.05)).toBeCloseTo(1 - 2.16 * 0.286397, 5);
  });
  it("names the three published controls with their own cycles", () => {
    const text = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(PolarisationTracking, { params: p }))).replace(/<!-- -->/g, "").replace(/<[^>]+>/g, "").replace(/\s+/g, " ");
    expect(CYCLES).toEqual([["a", 1], ["b", 12], ["c", 15]]);
    for (const says of ["a: 1 second (Agnesi et al., 2020, arXiv:1909.12703v2)", "b: 12 seconds (Ding et al., 2017, arXiv:1608.00366)", "c: 15 seconds (Bedroya et al., Quantum 8, 1435 (2024)", "for some 3 minutes on average, and then sent for several minutes (Peng et al., arXiv:quant-ph/0607129v3)",
      "a setting that is one second old reads 1.6 % of the bits wrong where the gusts reach 9 m/s, and 0.16 % where they stay below 3 m/s", "Every single reading of the polarimeter counts here, 4 and 17 a second"]) expect(text).toContain(says);
  });
});
