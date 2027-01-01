import raw from "./polarisationDrift.json";
import type { ReplayStep } from "../replay/replay";
import { asymptoticBpsForLink, H2, type LinkRateParams } from "./keyrate";
import { VIEW, type V3 } from "./polarisation";

/**
 * The polarisation of light after 70 km of laid fibre, as two published records have it, and what a receiver would read wrong that set its
 * polarisers by that light once and left them there. tools/polarisation-drift/drift.py writes the numbers; checklist row 4.4d.15.
 */
export const LINES = ["sundhausen-erfurt", "sundhausen-nordhausen"] as const;
export type LineId = (typeof LINES)[number];
export type HourId = "calm" | "windy";
type Part = { windows: number; /** by the ages of the setting, per cent */ error: number[] };
type Gust = Part & { from: number; to: number; days: number };
type Line = {
  creator: string; title: string; publisher: string; year: number; doi: string; began: string; seconds: number; readings: number; readings_without_light: number; seconds_without_a_reading: number;
  /** the mean error one and ten seconds after the setting, at each single reading and not at the mean of a second */ single: { "1": number; "10": number };
  /** [age of the setting in seconds, mean, median and 90th percentile of the error in per cent] */ error: number[][];
  linewidth_hz: number; gusts: { correlation: number; windows: number; by: Gust[] }; day: { day: Part; night: Part };
  /** for so many seconds of key between two corrections: [seconds, mean error in per cent at every single reading, and that of the ten-minute stretches, sorted and cut into forty equal parts] */ tracked: { by: [number, number, number[]][] };
  /** for so many seconds of key between two corrections: the mean error in per cent by how many seconds of light Bob sets his polarisers by (`look`) */ looked: { look: number[]; by: [number, number[]][]; /** every second, by where the light would be if it went on as in the last second */ ahead: number };
  sway: {
    hz: number[]; /** the frequencies at which every one of the curves has a peak */ peaks: number[];
    by: { from: number; to: number; stretches: number; /** of the light's point on the sphere, degrees per root hertz */ deg_per_root_hz: number[] }[];
    minute: { gust: number; at: number; points_per_second: number; points: number[][] };
  };
  hours: Record<HourId, { began: string; gust: number; points: number[][] }>;
};
const data = raw as unknown as { licence: string; licence_url: string; changes: string; wind: { source: string; licence: string; url: string; changes: string }; ages: number[]; lines: Record<LineId, Line> };
export default data;

/** Seconds between two points of an hour. */
export const EVERY = 10;
export const pointsOf = (line: LineId, hour: HourId) => data.lines[line].hours[hour].points as unknown as readonly V3[];
const wrongBetween = (a: V3, b: V3) => (1 - Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])) / 2;
/** The point that the receiver last set its polarisers by, where it does so every `minutes` (0: once, at the start). */
export const setBy = (i: number, minutes: number) => (minutes ? Math.floor((i * EVERY) / (60 * minutes)) * ((60 * minutes) / EVERY) : 0);
/** The share of bits read wrong at each point of the hour. */
export const errorsOf = (points: readonly V3[], minutes: number) => points.map((p, i) => wrongBetween(points[setBy(i, minutes)], p));
export const meanOf = (v: readonly number[]) => v.reduce((a, b) => a + b, 0) / v.length;

/** The mean error of a setting that is `t` seconds old if the light walks at random on the sphere: Czegledi et al., Sci. Rep. 6, 21217 (2016), eq. 23. */
export const randomWalk = (linewidth: number, t: number) => (1 - Math.exp(-8 * Math.PI * linewidth * t)) / 2;

/** Seconds of key between two corrections, as the file has them, and the length of each fibre (km). */
export const INTERVALS = data.lines["sundhausen-erfurt"].tracked.by.map(([every]) => every);
export const KM: Record<LineId, number> = { "sundhausen-erfurt": 70, "sundhausen-nordhausen": 71 };
/** Two ways to get key from the bits, as a function of the misalignment error: this repository's decoy-state rate over the fibre, and ideal single photons (docs/keyrate.md, section 9.11). */
export const decoyRate = (p: LinkRateParams, line: LineId) => (e: number) => asymptoticBpsForLink({ ...p, misalignmentErrorEd: e }, KM[line]);
export const singlePhotonRate = (f: number) => (e: number) => Math.max(0, 1 - (1 + f) * H2(Math.min(e, 0.5)));
/**
 * The share of the key that is left if Bob corrects after every INTERVALS[i] seconds of key and each correction stops it for `lost` seconds, against a fibre that does not
 * move; null where even that one gives no key. Each ten minutes give the key of their own error; a stretch with too many errors gives none.
 */
export function keyLeft(line: LineId, i: number, rate: (e: number) => number, own: number, lost = 0): number | null {
  const [every, , parts] = data.lines[line].tracked.by[i], still = rate(own);
  return still > 0 ? (meanOf(parts.map((w) => rate(own + (1 - 2 * own) * (w / 100)))) / still) * (every / (every + lost)) : null;
}
/** Which of the intervals leaves the most key. */
export const bestInterval = (left: readonly (number | null)[]) => left.reduce<number>((best, v, i) => ((v ?? 0) > (left[best] ?? 0) ? i : best), 0);

/**
 * What Bob reads wrong on average if he sets his polarisers by `look` seconds of light of which he detects `perSecond` photons a second, a third of them in each of three bases:
 * the measured error of the stretch, and of a setting that misses by what so many photons leave open, 1.2 over their number on average over the sphere (docs/keyrate.md, section 9.12).
 * In per cent; null for so few photons that the formula does not hold.
 */
export const LOOKS = data.lines["sundhausen-erfurt"].looked.look, LOOK_EVERY = data.lines["sundhausen-erfurt"].looked.by.map(([every]) => every);
export function lookError(line: LineId, every: number, look: number, perSecond = Infinity): number | null {
  const miss = 1.2 / (perSecond * look), w = data.lines[line].looked.by.find(([e]) => e === every)![1][LOOKS.indexOf(look)] / 100;
  return miss > 0.1 ? null : 100 * (w + (1 - 2 * w) * miss);
}
export const bestLook = (errors: readonly (number | null)[]) => errors.reduce<number>((best, v, i) => ((v ?? Infinity) < (errors[best] ?? Infinity) ? i : best), 0);

/** The measured minute along its main direction on the sphere: degrees from the mean, one for each point. */
export function swayTrace(line: LineId): number[] {
  const points = minuteOf(line), sum = points.reduce<number[]>((m, p) => m.map((v, i) => v + p[i]), [0, 0, 0]), mean = sum.map((v) => v / Math.hypot(...sum));
  const off = points.map((p) => { const along = p[0] * mean[0] + p[1] * mean[1] + p[2] * mean[2]; return p.map((v, i) => v - along * mean[i]); });
  // The direction of most motion: the covariance applied again and again.
  let axis = off.reduce((a, b) => (Math.hypot(...b) > Math.hypot(...a) ? b : a));
  for (let k = 0; k < 50; k++) { const next = [0, 0, 0]; for (const o of off) { const d = o[0] * axis[0] + o[1] * axis[1] + o[2] * axis[2]; for (let i = 0; i < 3; i++) next[i] += d * o[i]; } axis = next.map((v) => v / Math.hypot(...next)); }
  return off.map((o) => (Math.asin(Math.max(-1, Math.min(1, o[0] * axis[0] + o[1] * axis[1] + o[2] * axis[2]))) * 180) / Math.PI);
}
/** The part of `y`, `n` values a second, that swings `hz` times a second: its size, and its state at a time in seconds from -1 to 1. Least squares, with the mean. */
export function swingIn(y: readonly number[], n: number, hz: number): { size: number; at: (s: number) => number } {
  const mean = meanOf(y), w = 2 * Math.PI * hz;
  let cc = 0, ss = 0, cs = 0, yc = 0, ys = 0;
  y.forEach((v, i) => { const c = Math.cos((w * i) / n), s = Math.sin((w * i) / n); cc += c * c; ss += s * s; cs += c * s; yc += (v - mean) * c; ys += (v - mean) * s; });
  const det = cc * ss - cs * cs, a = (yc * ss - ys * cs) / det, b = (ys * cc - yc * cs) / det, size = Math.hypot(a, b);
  return { size, at: (s) => (a * Math.cos(w * s) + b * Math.sin(w * s)) / size };
}
/** That part of the measured minute, in degrees. */
export const swayAt = (line: LineId, hz: number) => swingIn(swayTrace(line), data.lines[line].sway.minute.points_per_second, hz);
/** From where the reader sees the minute in front: how far the sphere is turned, and whether from above its equator or from below (degrees). */
export function facing(line: LineId): { turn: number; above: number } {
  const [a, b, c] = minuteOf(line).reduce<number[]>((m, p) => m.map((v, i) => v + p[i]), [0, 0, 0]);
  return { turn: (Math.atan2(a, -b) * 180) / Math.PI, above: c < 0 ? -VIEW.above : VIEW.above };
}

/** How far a span hangs through (m) that sways sideways so many times a second: a string under the span's own weight, g / (32 f^2). */
export const sagOf = (hz: number) => 9.81 / (32 * hz * hz);
/** The measured minute, second by second: where the light stands from where it stood at the start, and how far it went in the last second (degrees on the sphere). */
const MINUTES = Object.fromEntries(LINES.map((l) => [l, data.lines[l].sway.minute.points.map(([a, b, c]): V3 => { const n = Math.hypot(a, b, c); return [a / n, b / n, c / n]; })])) as unknown as Record<LineId, readonly V3[]>;
export const minuteOf = (line: LineId) => MINUTES[line]; // back on the sphere: with the file's three digits small angles would be a degree off
const apart = (a: V3, b: V3) => (2 * Math.asin(Math.sqrt(wrongBetween(a, b))) * 180) / Math.PI;
export function swaySteps(line: LineId): ReplayStep[] {
  const points = minuteOf(line), n = data.lines[line].sway.minute.points_per_second;
  return Array.from({ length: 61 }, (_, s) => {
    const way = s ? points.slice((s - 1) * n, s * n).reduce((sum, p, i) => sum + apart(p, points[(s - 1) * n + i + 1]), 0) : 0;
    return { label: `Second ${s}`, lights: ["sway"], text: s ? `The light went ${way.toFixed(0)}° on the sphere in this second, and stands ${apart(points[0], points[s * n]).toFixed(0)}° from where it began.` : "Where the light stands when the minute begins." };
  });
}

/** The first of the ages at which the mean error has reached `e`, or null. */
export const ageFor = (line: LineId, e: number) => data.lines[line].error.find(([, mean]) => mean >= 100 * e)?.[0] ?? null;
export const ageSays = (s: number) => (s < 60 ? `${s} second${s === 1 ? "" : "s"}` : s < 3600 ? `${s / 60} minute${s === 60 ? "" : "s"}` : `${s / 3600} hour${s === 3600 ? "" : "s"}`);

export function driftSteps(line: LineId, hour: HourId, minutes: number): ReplayStep[] {
  const points = pointsOf(line, hour), wrong = errorsOf(points, minutes);
  return Array.from({ length: 61 }, (_, m) => {
    const i = (m * 60) / EVERY, from = setBy(i, minutes), angle = (2 * Math.asin(Math.sqrt(wrong[i])) * 180) / Math.PI;
    return {
      label: `Minute ${m}`, lights: from === i ? ["set"] : ["moved"],
      text: from === i ? "Bob sets his polarisers by the light that arrives now." : `The light stands ${angle.toFixed(0)}° on the sphere from where Bob set his polarisers: he would read ${(100 * wrong[i]).toFixed(1)} % of these bits wrong.`,
    };
  });
}
