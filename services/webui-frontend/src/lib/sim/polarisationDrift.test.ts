/** The measured drift of /bb84 (checklist row 4.4d.15): the file against itself, and the random walk against a second way to compute it. */
import { describe, expect, it } from "vitest";
import data, { ageFor, driftSteps, errorsOf, LINES, meanOf, pointsOf, randomWalk, setBy } from "./polarisationDrift";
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
