/**
 * The re-check /physics offers its reader: a copy's judged test set run again through the page's own evaluator
 * (tnoSpline.ts) on the reader's machine. It recomputes what the copy's one look at that set measured, the same way
 * tools/tno-spline/build_tno_spline.py's judge did:
 * - accuracy: the relative error against TNO over the points whose TNO rate is 1e-6 or more, its 95th percentile and
 *   median (NumPy's default, linear between ranks), and its largest value;
 * - the no-key call: right where TNO's rate is at or below 1e-12 (or not finite) and wrong elsewhere; and how many points
 *   with a rate of 1e-6 or more it calls no key;
 * - the time a point takes here, over 10,000 points (the test points repeated) and the median of five runs;
 * - and, as the judge's fourth criterion, the largest relative difference from SciPy's rate and the network's
 *   probability from the same files, which the test file carries.
 * The figures that depend only on the arithmetic come out as they were judged; the time is this machine's. It runs in a
 * Web Worker (tnoRecheck.worker.ts), so that the page stays responsive.
 */
import { estimate, features, NO_KEY, pNoKey, type RawInput, type TnoSplineModel } from "./tnoSpline";

/** Columns of a copy's test file: A_dB, eta, log10 dark counts per second, e_d, mu, TNO's rate, SciPy's rate, P(no key). */
export const TEST_COLUMNS = 8;

export interface Recheck {
  points: number;
  keyedAbove1e6: number;
  p95: number;
  median: number;
  max: number;
  noKeyAccuracy: number;
  missed: number;
  secondsPerPoint: number;
  /** Largest relative differences from SciPy's values in the file (the network's probability: NaN for a threshold rule). */
  fromScipy: { rate: number; pNoKey: number };
  /** Points the evaluator would not answer (outside its box): none for a judged test set. */
  outside: number;
}

export function percentile(values: readonly number[], q: number): number {
  const s = [...values].sort((x, y) => x - y);
  const h = (s.length - 1) * q;
  const lo = Math.floor(h);
  return s[lo] + (h - lo) * (s[Math.min(lo + 1, s.length - 1)] - s[lo]);
}

const relDiff = (a: number, b: number) => Math.abs(a - b) / Math.max(Math.abs(b), 1e-300);

export function inputOf(r: Float64Array): RawInput {
  return { attenuationDb: r[0], efficiency: r[1], darkCountsPerSecond: Math.pow(10, r[2]), misalignment: r[3], mu: r[4] };
}

export function recheck(model: TnoSplineModel, test: Float64Array, timing = { points: 10000, runs: 5 },
  now: () => number = () => performance.now()): Recheck {
  if (test.length % TEST_COLUMNS !== 0) throw new RangeError(`the test file is not whole rows of ${TEST_COLUMNS} values`);
  const rows = Array.from({ length: test.length / TEST_COLUMNS }, (_, i) => test.subarray(i * TEST_COLUMNS, (i + 1) * TEST_COLUMNS));
  const inputs = rows.map(inputOf);
  const err: number[] = [];
  let right = 0, missed = 0, outside = 0, worstRate = 0, worstP = Number.NaN;
  rows.forEach((r, i) => {
    const e = estimate(model, inputs[i]);
    if (!e) {
      outside++;
      return;
    }
    const tno = r[5];
    const noKey = !Number.isFinite(tno) || tno <= NO_KEY;
    if (e.noKey === noKey) right++;
    if (tno >= 1e-6 && !noKey) {
      err.push(Math.abs(e.rateFromSpline - tno) / tno);
      if (e.noKey) missed++;
    }
    worstRate = Math.max(worstRate, relDiff(e.rateFromSpline, r[6]));
    if (model.classifier.kind === "C2") worstP = Math.max(Number.isNaN(worstP) ? 0 : worstP, relDiff(pNoKey(model.classifier, features(inputs[i])), r[7]));
  });
  const xs = Array.from({ length: timing.points }, (_, i) => inputs[i % inputs.length]);
  const times: number[] = [];
  let sink = 0;
  for (let run = 0; run < timing.runs; run++) {
    const t0 = now();
    for (const x of xs) sink += estimate(model, x)?.rateFromSpline ?? 0;
    times.push(now() - t0);
  }
  if (!Number.isFinite(sink)) throw new Error("a rate was not finite");
  return {
    points: rows.length, keyedAbove1e6: err.length,
    p95: percentile(err, 0.95), median: percentile(err, 0.5), max: Math.max(...err),
    noKeyAccuracy: right / rows.length, missed,
    secondsPerPoint: percentile(times, 0.5) / 1000 / Math.max(timing.points, 1),
    fromScipy: { rate: worstRate, pNoKey: worstP },
    outside,
  };
}
