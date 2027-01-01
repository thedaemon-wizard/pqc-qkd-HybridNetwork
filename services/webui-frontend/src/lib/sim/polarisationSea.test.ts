import { describe, expect, it } from "vitest";
import data, { ageInWords, D, errorAt, H, pastLimit, PER_HOUR, SEA_LINES, seaSteps, turned, wrongOf, wrongOverAll } from "./polarisationSea";
import drift, { LINES } from "./polarisationDrift";
import type { V3 } from "./polarisation";

type Turn = readonly [number, number, number, number];
const turn = (axis: V3, degrees: number): Turn => { const n = Math.hypot(...axis), a = (degrees * Math.PI) / 360; return [Math.cos(a), ...(axis.map((v) => (v / n) * Math.sin(a)) as unknown as V3)]; };

describe("the turn of an undersea line (checklist row 4.4d.18)", () => {
  it("turns the sphere as Rodrigues' formula does", () => {
    const axis: V3 = [0.36, -0.48, 0.8], v: V3 = [0.6, 0, -0.8];
    for (const degrees of [0, 37, 180, 300]) {
      const a = (degrees * Math.PI) / 180, [x, y, z] = axis, along = axis.reduce((s, k, i) => s + k * v[i], 0), cross = [y * v[2] - z * v[1], z * v[0] - x * v[2], x * v[1] - y * v[0]];
      turned(turn(axis, degrees), v).forEach((got, i) => expect(got).toBeCloseTo(v[i] * Math.cos(a) + cross[i] * Math.sin(a) + axis[i] * along * (1 - Math.cos(a)), 12));
    }
    expect(turned(turn([0, 0, 1], 90), H)[1]).toBeCloseTo(1, 12); // about the axis of circular light, H goes to 45 degrees
  });
  it("gives the error over every polarisation: the mean of three directions at right angles, (1 - cos A) / 3", () => {
    const t = turn([0.36, -0.48, 0.8], 70), three: V3[] = [H, D, [0, 0, 1]];
    expect(three.reduce((s, v) => s + wrongOf(t, v), 0) / 3).toBeCloseTo((1 - Math.cos((70 * Math.PI) / 180)) / 3, 12);
    expect(wrongOverAll(t)).toBeCloseTo((1 - Math.cos((70 * Math.PI) / 180)) / 3, 12);
    expect(wrongOf(turn([1, 0, 0], 120), H)).toBeCloseTo(0, 12); // a turn about the state that was sent does not show
  });
  it("says that the setting lasts for hours on the sea floor and minutes on land", () => {
    expect(SEA_LINES.map((l) => [errorAt(l, 5), errorAt(l, 60), errorAt(l, 1440)])).toEqual([[0.112, 1.431, 8.216], [0.174, 0.891, 9.663]]);
    for (const sea of SEA_LINES) for (const land of LINES) expect(drift.lines[land].error.find(([s]) => s === 300)![1] / errorAt(sea, 5)).toBeGreaterThan(60);
  });
  it("comes back after a day of the sun on one line and not on the other, and not after a tide of the moon", () => {
    const [athens, marseille] = SEA_LINES.map((l) => data.lines[l].by_hour), dips = (v: number[]) => v.flatMap((e, i) => (i > 0 && i < v.length - 1 && e < v[i - 1] && e < v[i + 1] ? [i + 1] : []));
    expect(dips(athens)).toEqual([24, 48]);
    expect(dips(marseille)).toEqual([]);
    expect(athens.length).toBe(72);
    const [june, january] = [5, 0].map((m) => data.lines["athens-chania"].by_month[m]![0]);
    expect([june, january]).toEqual([29, 8.9]);
    // Around the tenth day: 240 hours, where the moon's day of 24.84 hours would have 248.
    const tenth = data.lines["athens-chania"].ten_days_on;
    expect(tenth.length).toBe(25);
    expect(228 + tenth.indexOf(Math.min(...tenth))).toBe(240);
    expect(SEA_LINES.map(pastLimit)).toEqual([6, 28]);
    expect(athens.slice(0, 24).indexOf(Math.max(...athens.slice(0, 24))) + 1).toBe(13);
  });
  it("says how often a line jumps, and what the error is without that", () => {
    const { number, on_weekdays, hour_without } = data.lines["marseille-genoa"].jumps;
    expect([number, on_weekdays, hour_without]).toEqual([832, 815, 0.39]);
    expect(data.lines["athens-chania"].by_month.flatMap((m, i) => (m && m[0] >= 29 ? [i] : []))).toEqual([5]); // June is the most of any month
    for (const l of SEA_LINES) for (const [, mean] of data.lines[l].error) expect(mean).toBeGreaterThan(0);
    for (const l of SEA_LINES) for (const [a, mean] of data.lines[l].error) if (a % 60 === 0 && a <= 4320) expect(Math.abs(mean - data.lines[l].by_hour[a / 60 - 1])).toBeLessThan(0.006);
  });
  it("leaves out the weeks in which the file repeats one turn, and says for how long", () => {
    for (const l of SEA_LINES) { const { days, days_without_readings, readings, seconds_between } = data.lines[l]; expect(days_without_readings).toBeGreaterThan(50); expect((readings * seconds_between) / 86400 + days_without_readings).toBeCloseTo(days, -0.5); }
  });
  it("replays two days of each line, whose turns are turns and whose steps say what the file says", () => {
    for (const l of SEA_LINES) {
      const { turns, began } = data.lines[l].replay, steps = seaSteps(l);
      expect(began).toMatch(/T00:00Z$/);
      expect([turns.length, steps.length]).toEqual([48 * PER_HOUR + 1, 49]);
      for (const t of turns) expect(Math.hypot(...t)).toBeCloseTo(1, 3);
      expect(turns[0]).toEqual([1, 0, 0, 0]);
      expect(steps[24].text).toContain(`${(100 * wrongOf(turns[24 * PER_HOUR], H)).toFixed(1)} % of the bits wrong in H/V`);
    }
  });
  it("names an age", () => expect([1, 30, 60, 360, 1440, 43200].map(ageInWords)).toEqual(["1 minute", "30 minutes", "1 hour", "6 hours", "1 day", "30 days"]));
});
