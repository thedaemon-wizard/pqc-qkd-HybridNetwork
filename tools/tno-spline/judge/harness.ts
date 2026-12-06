// The judge of tools/tno-spline/build_tno_spline.py: the page's evaluator (src/lib/sim/tnoSpline.ts),
// run over the test inputs in headless Chrome and in Node, with its time measured. Bundled by esbuild; not shipped.
import { estimate, features, modelFrom, pNoKey, type TnoSplineHeader, type TnoSplineModel } from "../../../services/webui-frontend/src/lib/sim/tnoSpline";

function rowsToInputs(rows: Float64Array) {
  const n = rows.length / 5;
  const xs = new Array(n);
  for (let i = 0; i < n; i++) {
    xs[i] = { attenuationDb: rows[5 * i], efficiency: rows[5 * i + 1], darkCountsPerSecond: Math.pow(10, rows[5 * i + 2]),
              misalignment: rows[5 * i + 3], mu: rows[5 * i + 4] };
  }
  return xs;
}

export function evaluate(m: TnoSplineModel, rows: Float64Array) {
  const xs = rowsToInputs(rows);
  const R: number[] = [], P: number[] = [], noKey: number[] = [], outside: number[] = [];
  for (const x of xs) {
    const e = estimate(m, x);
    if (e === null) { outside.push(R.length); R.push(NaN); P.push(NaN); noKey.push(1); continue; }
    R.push(e.rateFromSpline);
    noKey.push(e.noKey ? 1 : 0);
    P.push(m.classifier.kind === "C2" ? pNoKey(m.classifier, features(x)) : NaN);
  }
  return { R, P, noKey, outside };
}

export function timePerPoint(m: TnoSplineModel, rows: Float64Array, points: number, runs: number): number {
  const base = rowsToInputs(rows);
  const xs = Array.from({ length: points }, (_, i) => base[i % base.length]);
  const times: number[] = [];
  let sink = 0;
  for (let r = 0; r < runs; r++) {
    const t0 = performance.now();
    for (const x of xs) { const e = estimate(m, x); sink += e === null ? 0 : e.rateFromSpline; }
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  if (!Number.isFinite(sink)) throw new Error("non-finite sum");
  return times[(runs - 1) >> 1] / 1000 / points;
}

export async function runUrls(header: string, coef: string, rows: string, points: number, runs: number) {
  const t0 = performance.now();
  const h = (await (await fetch(header)).json()) as TnoSplineHeader;
  const c = await (await fetch(coef)).arrayBuffer();
  const m = modelFrom(h, c);
  const loadSeconds = (performance.now() - t0) / 1000;
  const r = new Float64Array(await (await fetch(rows)).arrayBuffer());
  return { ...evaluate(m, r), secondsPerPoint: timePerPoint(m, r, points, runs), loadSeconds, coefBytes: c.byteLength,
           userAgent: navigator.userAgent };
}

export function runBuffers(header: TnoSplineHeader, coef: ArrayBuffer, rows: Float64Array, points: number, runs: number) {
  const t0 = performance.now();
  const m = modelFrom(header, coef);
  const loadSeconds = (performance.now() - t0) / 1000;
  return { ...evaluate(m, rows), secondsPerPoint: timePerPoint(m, rows, points, runs), loadSeconds, coefBytes: coef.byteLength };
}
