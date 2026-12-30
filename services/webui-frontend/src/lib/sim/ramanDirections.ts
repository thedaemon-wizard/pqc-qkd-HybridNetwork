/**
 * Counts that another group published for classical light with and against the quantum light in 50 km of deployed fibre, beside the
 * two formulas of docs/keyrate.md section 10.2 (checklist row 4.4l.69). tools/published-measurements/raman_directions.py wrote ramanDirections.json.
 */
import { ramanAtReceiver } from "./cvqkdWdm";
import DATA from "./ramanDirections.json";

export { DATA as RAMAN_DIRECTIONS };
export type Way = "with" | "against";
/** The counts against the light step down after 300 uW and go on from a lower level, which the authors do not explain: a line through all points and one through those before the step. */
export const BEFORE_STEP: Record<Way, number> = { with: DATA.with.uw.length, against: DATA.against.uw.filter((p) => p <= 300).length };

/** The straight line through the counts, by least squares: thousands a second at no classical light, which are the quantum signal, and for each microwatt. */
export function line(way: Way, points = BEFORE_STEP[way]): { atZero: number; perUw: number; farthest: number } {
  const p = DATA[way].uw.slice(0, points), c = DATA[way].kcps.slice(0, points);
  const mean = (v: number[]) => v.reduce((a, b) => a + b) / v.length, mp = mean(p), mc = mean(c);
  const perUw = p.reduce((s, x, i) => s + (x - mp) * (c[i] - mc), 0) / p.reduce((s, x) => s + (x - mp) ** 2, 0), atZero = mc - perUw * mp;
  return { atZero, perUw, farthest: Math.max(...p.map((x, i) => Math.abs(c[i] - atZero - perUw * x))) };
}
export const measuredRatio = (allPoints = false) => line("against", allPoints ? DATA.against.uw.length : undefined).perUw / line("with").perUw;

/** Noise against the light over noise with it for the same power, by section 10.2's formulas: the coefficient and the detectors cancel. */
export function calculatedRatio(dbPerKm: number, km = DATA.km): number {
  const [forward, backward] = ramanAtReceiver(km, dbPerKm, 1550.12, 4e-9, 1e-3, 1e-3);
  return backward / forward;
}
/** The fibre loss in dB/km at which the formulas give this ratio. */
export function lossForRatio(ratio: number): number {
  let lo = 0.01, hi = 1;
  for (let i = 0; i < 60; i++) { const mid = (lo + hi) / 2; if (calculatedRatio(mid) < ratio) lo = mid; else hi = mid; }
  return lo;
}
