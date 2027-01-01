import raw from "./polarisationSea.json";
import type { ReplayStep } from "../replay/replay";
import type { V3 } from "./polarisation";

/**
 * How five working lines on the floor of the Mediterranean turn the polarisation, measured for more than a year, and what a receiver would read wrong that took the
 * turn back once and then left its setting alone. tools/polarisation-drift/undersea.py writes the numbers; checklist row 4.4d.18.
 */
export const SEA_LINES = ["athens-chania", "marseille-genoa", "golfo-aranci-rome", "haifa-catania", "tel-aviv-catania"] as const;
export type SeaLineId = (typeof SEA_LINES)[number];
/** cos(half the angle), and sin(half the angle) times the axis of a turn of the sphere. */
type Turn = readonly [number, number, number, number];
type SeaLine = {
  began: string; days: number; readings: number; seconds_between: number; /** the file repeats one turn there, and it is left out */ days_without_readings: number; /** the longest such stretch */ longest_without_days: number;
  /** [age of the setting in seconds, mean error in per cent] at single readings, each other than the one before it, with the receiver's noise in them */ single: [number, number][];
  /** [age in minutes, mean, median and 90th percentile of the error in per cent], each turn being the mean of a minute */ error: [number, number, number, number][];
  /** the mean error 1, 2, ... 72 hours after the setting */ by_hour: number[]; /** January to December: the mean error 12 and 24 hours after a setting made in that month, null without enough readings */ by_month: ([number, number] | null)[];
  /** the mean error 228 to 252 hours after the setting */ ten_days_on: number[];
  /** minutes after which more than 5 % would be read wrong: how many, how many of them on a weekday, and the error after an hour without the hours that have one */ jumps: { number: number; on_weekdays: number; hour_without: number };
  replay: { began: string; /** what has come since the start, every ten minutes */ turns: Turn[] };
};
const data = raw as unknown as { creator: string; title: string; publisher: string; year: number; doi: string; licence: string; licence_url: string; changes: string; ages_minutes: number[]; lines: Record<SeaLineId, SeaLine> };
export default data;

/** Turns of the replay in an hour. */
export const PER_HOUR = 6;
export function turned([w, x, y, z]: Turn, [a, b, c]: V3): V3 {
  // v + 2 u x (u x v + w v), u being the vector part
  const p = y * c - z * b + w * a, q = z * a - x * c + w * b, r = x * b - y * a + w * c;
  return [a + 2 * (y * r - z * q), b + 2 * (z * p - x * r), c + 2 * (x * q - y * p)];
}
/** The share read wrong of bits sent as the state `v`, and over every polarisation that could be sent. */
export const wrongOf = (turn: Turn, v: V3) => { const t = turned(turn, v); return Math.max(0, (1 - (t[0] * v[0] + t[1] * v[1] + t[2] * v[2])) / 2); };
export const wrongOverAll = ([w]: Turn) => (2 / 3) * (1 - Math.min(1, w * w));
export const H: V3 = [1, 0, 0], D: V3 = [0, 1, 0];

export const errorAt = (line: SeaLineId, minutes: number) => data.lines[line].error.find(([a]) => a === minutes)![1];
export const ageInWords = (minutes: number) => minutes < 60 ? `${minutes} minute${minutes === 1 ? "" : "s"}` : minutes < 1440 ? `${minutes / 60} hour${minutes === 60 ? "" : "s"}` : `${minutes / 1440} day${minutes === 1440 ? "" : "s"}`;

/** The first hour after which the mean error is over the 11 % up to which an ideal BB84 makes key. */
export const pastLimit = (line: SeaLineId) => data.lines[line].by_hour.findIndex((e) => e > 11) + 1;
/** The hours after which the error is smaller than one hour before and after. */
export const dips = (hours: readonly number[]) => hours.flatMap((e, i) => (i > 0 && i < hours.length - 1 && e < hours[i - 1] && e < hours[i + 1] ? [i + 1] : []));
/** Two days, hour by hour. */
export function seaSteps(line: SeaLineId): ReplayStep[] {
  const { turns } = data.lines[line].replay;
  return Array.from({ length: 49 }, (_, h) => {
    const t = turns[h * PER_HOUR], angle = (2 * Math.acos(Math.min(1, Math.abs(t[0]))) * 180) / Math.PI, pc = (v: number) => `${(100 * v).toFixed(1)} %`;
    return {
      label: `Hour ${h}`, lights: [h === 0 ? "set" : "moved"],
      text: h === 0 ? "Bob takes back what the fibre does to the light now, and leaves his setting so."
        : `Since then the fibre has come to turn the sphere by ${angle.toFixed(0)}°. He would read ${pc(wrongOf(t, H))} of the bits wrong in H/V and ${pc(wrongOf(t, D))} in the diagonal basis.`,
    };
  });
}
