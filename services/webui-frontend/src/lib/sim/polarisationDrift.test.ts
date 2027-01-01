/** The measured drift of /bb84 (checklist row 4.4d.15): the file against itself, and the random walk against a second way to compute it. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import PolarisationLook from "../../components/PolarisationLook";
import PolarisationSway from "../../components/PolarisationSway";
import PolarisationTracking, { CYCLES } from "../../components/PolarisationTracking";
import { BUNDLED_PARAMS } from "./keyrate";
import data, { ageFor, bestInterval, decoyRate, driftSteps, errorsOf, INTERVALS, keyLeft, KM, LINES, meanOf, pointsOf, randomWalk, setBy, singlePhotonRate, bestLook, lookError, LOOK_EVERY, LOOKS, sagOf, swaySteps, facing, minuteOf, swayTrace } from "./polarisationDrift";
import { chance, seen, type V3 } from "./polarisation";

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

describe("what the light does within seconds", () => {
  it.each(LINES)("%s: the spectrum has its peaks whatever the wind, and grows with the gusts", (id) => {
    const { hz, peaks, by, minute } = data.lines[id].sway, near = (f: number) => hz.reduce((k, v, i) => (Math.abs(v - f) < Math.abs(hz[k] - f) ? i : k), 0);
    expect(peaks).toEqual(id === "sundhausen-erfurt" ? [0.172, 0.448, 0.95] : [0.437, 1.968]);
    expect(by.map((b) => b.from)).toEqual([0, 3, 6, 9]);
    for (const b of by) {
      expect(b.deg_per_root_hz).toHaveLength(hz.length);
      // By hand, from the curve alone: near the peak it is a fifth above the middle of what stands a third of its frequency below and above, in every wind.
      const high = (f: number) => Math.max(...b.deg_per_root_hz.slice(near(f) - 3, near(f) + 4));
      for (const p of peaks) expect(high(p) / Math.sqrt(b.deg_per_root_hz[near(p * 0.68)] * b.deg_per_root_hz[near(p * 1.47)]), `${p} Hz, gusts from ${b.from}`).toBeGreaterThan(1.2);
    }
    for (const p of peaks) { const at = by.map((b) => b.deg_per_root_hz[near(p)]); expect([...at].sort((a, b) => a - b), `${p} Hz`).toEqual(at); expect(at[3] / at[0], `${p} Hz`).toBeGreaterThan(2); }
    expect(minute.points).toHaveLength(60 * minute.points_per_second + 1);
    for (const p of minute.points) expect(Math.abs(Math.hypot(...p) - 1)).toBeLessThan(2e-3);
    expect(swaySteps(id).map((s) => s.label)).toEqual(Array.from({ length: 61 }, (_, k) => `Second ${k}`));
  });
  it.each(LINES)("%s: the minute is drawn along the direction in which it moves most, from its mean, and on the reader's side", (id) => {
    const points = minuteOf(id), at = swayTrace(id), { turn, above } = facing(id);
    expect(at).toHaveLength(points.length);
    expect(Math.abs(meanOf(at))).toBeLessThan(1.5);
    // No other direction across the mean has more of the motion: tried every five degrees.
    const sum = points.reduce((m, p) => [m[0] + p[0], m[1] + p[1], m[2] + p[2]] as V3), n = Math.hypot(...sum), mean = sum.map((v) => v / n) as unknown as V3;
    const u0 = [mean[1], -mean[0], 0], un = Math.hypot(...u0), u = u0.map((v) => v / un), w = [mean[1] * u[2] - mean[2] * u[1], mean[2] * u[0] - mean[0] * u[2], mean[0] * u[1] - mean[1] * u[0]];
    const spread = Array.from({ length: 36 }, (_, k) => { const a = (k * Math.PI) / 36, d = u.map((v, i) => v * Math.cos(a) + w[i] * Math.sin(a)); return meanOf(points.map((p) => (p[0] * d[0] + p[1] * d[1] + p[2] * d[2]) ** 2)); });
    const own = meanOf(at.map((v) => Math.sin((v * Math.PI) / 180) ** 2));
    expect(own).toBeGreaterThan(Math.max(...spread) * 0.995);
    expect(seen(mean, turn, above).behind).toBeLessThan(-0.3);
  });
  it("has a span hang through as a string under its own weight that sways at that pace", () => {
    // By hand: a string of length l under the pull H = m g l^2 / (8 d) of its own weight swings at sqrt(H / m) / (2 l).
    for (const f of [0.172, 0.448]) { const d = sagOf(f), l = 300; expect(Math.sqrt((9.81 * l * l) / (8 * d)) / (2 * l)).toBeCloseTo(f, 10); }
    expect([0.172, 0.448].map((f) => Number(sagOf(f).toFixed(1)))).toEqual([10.4, 1.5]);
  });
  it("is set best by some five seconds of light, by more of it where the photons are few, and not by going on as before", () => {
    const best = (every: number, perSecond?: number) => LINES.map((id) => LOOKS[bestLook(LOOKS.map((s) => lookError(id, every, s, perSecond)))]);
    expect(LOOK_EVERY).toEqual([1, 10, 60]);
    expect([1, 10, 60].map((e) => best(e))).toEqual([[5, 5], [5, 5], [5, 3]]);
    expect([1000, 100, 10].map((n) => best(1, n))).toEqual([[5, 5], [10, 20], [30, 30]]);
    for (const id of LINES) {
      const { looked, tracked } = data.lines[id];
      expect(looked.ahead, id).toBeGreaterThan(looked.by[0][1][0] * 1.5);
      // By one second of light it is the error of the section above, whose stretches of ten minutes weigh the same.
      for (const [every, at] of looked.by) expect(Math.abs(at[0] - tracked.by[INTERVALS.indexOf(every)][1]), `${id}, every ${every}`).toBeLessThan(0.02);
    }
  });
  it("adds to that what chance does to a count of few photons: 1.2 over their number", () => {
    let seed = 7;
    const uniform = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
    for (const photons of [60, 300]) {
      let sum = 0;
      const tries = 20000;
      for (let k = 0; k < tries; k++) {
        const z = 2 * uniform() - 1, a = 2 * Math.PI * uniform(), r = Math.sqrt(1 - z * z), s = [r * Math.cos(a), r * Math.sin(a), z];
        const seen = s.map((v) => { let up = 0; for (let i = 0; i < photons / 3; i++) up += uniform() < (1 + v) / 2 ? 1 : 0; return (2 * up) / (photons / 3) - 1; }), n = Math.hypot(...seen) || 1;
        sum += (1 - (s[0] * seen[0] + s[1] * seen[1] + s[2] * seen[2]) / n) / 2;
      }
      expect(Math.abs(sum / tries / (1.2 / photons) - 1), `${photons} photons`).toBeLessThan(0.06);
    }
    const w = data.lines["sundhausen-erfurt"].looked.by[0][1][3] / 100;
    expect(lookError("sundhausen-erfurt", 1, 5, 100)).toBeCloseTo(100 * (w + (1 - 2 * w) * 0.0024), 12);
    expect(lookError("sundhausen-erfurt", 1, 1, 10)).toBeNull();
  });
  it("tells each second by what the points say, and draws the curves to the scale of their axes, in the legend's colours", () => {
    for (const id of LINES) {
      const points = minuteOf(id), n = data.lines[id].sway.minute.points_per_second, angle = (a: V3, b: V3) => (Math.acos(Math.min(1, (a[0] * b[0] + a[1] * b[1] + a[2] * b[2]) / Math.hypot(...a) / Math.hypot(...b))) * 180) / Math.PI;
      let way = 0;
      for (let i = 6 * n; i < 7 * n; i++) way += angle(points[i], points[i + 1]);
      const [, went, stands] = /went (\d+)° .* stands (\d+)° from where it began/.exec(swaySteps(id)[7].text)!.map(Number);
      expect(Math.abs(went - way), id).toBeLessThan(1.6); // three digits a coordinate
      expect(Math.abs(stands - angle(points[0], points[7 * n])), id).toBeLessThan(0.7);
    }
    const html = (of: () => ReturnType<typeof createElement>) => renderToStaticMarkup(createElement(MemoryRouter, null, of())), svg = (page: string, name: string) => page.slice(page.indexOf(`id="${name}"`)).split("</svg>")[0];
    /** Where a value stands on an axis of powers of ten, from two of its own ticks. */
    const axis = (chart: string, across: boolean, a: string, b: string) => {
      const ticks = [...chart.matchAll(/<line x1="([\d.]+)" x2="([\d.]+)" y1="([\d.]+)" y2="([\d.]+)"[^>]*><\/line><text[^>]*>([^<]+)<\/text>/g)].filter((m) => (across ? m[1] === m[2] : m[3] === m[4]));
      const [p, q] = [a, b].map((tick) => Number(ticks.find((m) => m[5] === tick)![across ? 1 : 3])), [u, v] = [a, b].map(Number.parseFloat);
      return (x: number) => p + ((q - p) * Math.log(x / u)) / Math.log(v / u);
    };
    const curve = (chart: string, name: string | number) => new RegExp(`data-curve="${name}" d="M([^"]+)"[^>]*stroke="([^"]+)"`).exec(chart)!, pairs = (d: string) => d.split("L").map((p) => p.split(" ").map(Number));
    const page = html(() => createElement(PolarisationSway)), spectrum = svg(page, "bb84-sway-chart-svg"), x = axis(spectrum, true, "0.1", "1"), y = axis(spectrum, false, "1", "100"), { hz, by } = data.lines["sundhausen-erfurt"].sway;
    const legend = [...page.matchAll(/background:([^;]+);vertical-align:middle;margin-right:6px"><\/span>(gusts of [^<]+)/g)].map((m) => [m[2], m[1]]);
    by.forEach((b, i) => {
      const [, d, stroke] = curve(spectrum, b.from), at = pairs(d);
      for (const k of [0, 40, hz.length - 1]) { expect(Math.abs(at[k][0] - x(hz[k])), `${b.from}, ${k}`).toBeLessThan(0.2); expect(Math.abs(at[k][1] - y(b.deg_per_root_hz[k])), `${b.from}, ${k}`).toBeLessThan(0.2); }
      expect(legend[i], `${b.from}`).toEqual([b.to > 90 ? "gusts of 9 m/s and more" : `gusts of ${b.from} to ${b.to} m/s`, stroke]);
    });
    const look = svg(html(() => createElement(PolarisationLook)), "bb84-look-chart-svg"), lx = axis(look, true, "1 s", "20 s"), ly = axis(look, false, "1", "10");
    for (const id of LINES) {
      const [, d, stroke] = curve(look, id), at = pairs(d), ring = new RegExp(`<circle cx="([\\d.]+)" cy="([\\d.]+)" r="6"[^>]*stroke="${stroke}"`).exec(look)!;
      LOOKS.forEach((s, i) => { expect(Math.abs(at[i][0] - lx(s)), `${id}, ${s}`).toBeLessThan(0.2); expect(Math.abs(at[i][1] - ly(lookError(id, 1, s)!)), `${id}, ${s}`).toBeLessThan(0.2); });
      expect(Math.abs(Number(ring[1]) - lx(5)), id).toBeLessThan(0.2);
    }
  });
  it("says it with the numbers of the file, and calls the spans a reading", () => {
    const html = (of: () => ReturnType<typeof createElement>) => renderToStaticMarkup(createElement(MemoryRouter, null, of())).replace(/<!-- -->/g, "").replace(/<[^>]+>/g, "").replace(/\s+/g, " ").replace(/&#x27;/g, "'");
    const sway = html(() => createElement(PolarisationSway)), look = html(() => createElement(PolarisationLook));
    for (const says of ["the light sways about 0.17 times a second (once in 5.8 s), 0.45 times a second (once in 2.2 s) and 0.95 times a second (once in 1.1 s), in calm air and in wind. In the strongest wind the first of these peaks is 4 times as high as in the calm.",
      "They are at 0.17, 0.45 and 0.95 Hz on the line to Erfurt, and at 0.44 and 1.97 Hz on the one to Nordhausen", "My reading, which the records do not settle", "10.4 m for 0.17 Hz, and 1.5 m for 0.45 Hz, near which the other line has a peak too", "91, 495, 368, 47 of them on this line", "What is faster than 1.6 Hz is not shown"]) expect(sway).toContain(says);
    for (const says of ["Bob reads the fewest bits wrong if he looks for 5 seconds on the line to Erfurt (0.79 %), and for 5 seconds on the line to Nordhausen (0.42 %).", "he would read 1.56 % and 1.10 % wrong, against 0.88 % and 0.54 % by the last second itself", "that was compared with no control"]) expect(look).toContain(says);
  });
});
