import raw from "./polarisationDrift.json";
import type { ReplayStep } from "../replay/replay";
import { asymptoticBpsForLink, H2, type LinkRateParams } from "./keyrate";
import type { V3 } from "./polarisation";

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
