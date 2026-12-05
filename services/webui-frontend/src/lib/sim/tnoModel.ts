/**
 * The copies of TNO's key rate /physics may use (tnoSpline.ts evaluates them), each made and judged once by
 * tools/tno-spline under criteria fixed before its test set was computed, with the decoys and the dark counts it was
 * made for and what its one look at the test set gave.
 *
 * A copy's files are fetched only when asked for, from the page's own origin, and checked against their size and SHA-256
 * in the browser before use. Vite emits them as hashed assets (the `?url` imports), so they are neither inlined in the
 * bundle nor fetched by a page that does not ask. Its test points (the judged inputs, TNO's rates, and SciPy's values
 * from the same files) are a third file, fetched only for the re-check (tnoRecheck.ts).
 */
import v3bCoefUrl from "./tno-spline/v3b/coef.f64?url";
import v3bHeaderUrl from "./tno-spline/v3b/header.json?url";
import v3bTestUrl from "./tno-spline/v3b/test-5000.f64?url";
import v4bCoefUrl from "./tno-spline/v4b/coef.f64?url";
import v4bHeaderUrl from "./tno-spline/v4b/header.json?url";
import v4bTestUrl from "./tno-spline/v4b/test-5000.f64?url";
import { modelFrom, type TnoSplineHeader, type TnoSplineModel } from "./tnoSpline";

export interface FileRef {
  url: string;
  bytes: number;
  sha256: string;
}

/** What the one look at a copy's test set gave, through this evaluator in headless Chrome. */
export interface Judged {
  /** Test points, and those with TNO's rate 1e-6 or more (the accuracy is over these). */
  points: number;
  keyedAbove1e6: number;
  p95: number;
  median: number;
  noKeyAccuracy: number;
  /** Points with a rate of 1e-6 or more called no key. */
  missed: number;
  chromeSecondsPerPoint: number;
  /** TNO's values the spline interpolates. */
  gridNodes: number;
}

export interface TnoCopy {
  id: string;
  /** The decoys it was made for: nu1, nu2. */
  decoys: readonly [number, number];
  /** The dark counts per second it was made for; the other inputs' range is tnoSpline.ts's RANGES. */
  darkCountsPerSecond: readonly [number, number];
  /** Why the dark counts start where they do, when that is not RANGES' own bound. */
  darkCountsNote?: string;
  files: { header: FileRef; coef: FileRef; test: FileRef };
  judged: Judged;
}

/** The copies, as tnoSpline.test.ts pins them. */
export const COPIES: readonly TnoCopy[] = [
  {
    id: "v3b",
    decoys: [0.1, 0.01],
    darkCountsPerSecond: [1, 1e4],
    files: {
      header: { url: v3bHeaderUrl, bytes: 102196, sha256: "1ef1f08e5d0f4d16e5308bcef8104e3a7b6b6579a1d623fc634e08ff560fcc9a" },
      coef: { url: v3bCoefUrl, bytes: 2459688, sha256: "cb0735e9a1ee4b3f2e99cef825ce017d32027cae37e174ae7e5c90d5bc29dc86" },
      test: { url: v3bTestUrl, bytes: 320000, sha256: "7075f0c0afc3389a0093bae921a3b8190d84f51c82e3ccc7aa301ceed9130712" },
    },
    judged: { points: 5000, keyedAbove1e6: 2455, p95: 0.0008417972516321689, median: 2.8406861818977377e-05,
      noKeyAccuracy: 0.9968, missed: 0, chromeSecondsPerPoint: 7.75e-6, gridNodes: 307461 },
  },
  {
    id: "v4b",
    decoys: [0.1, 0],
    darkCountsPerSecond: [1.01, 1e4],
    darkCountsNote: "with a vacuum decoy, TNO's linear program, at its solver's default tolerance, cannot be solved at exactly 1 count a second (TNO-Quantum/communication.qkd_key_rate#10), so this copy starts at 1.01",
    files: {
      header: { url: v4bHeaderUrl, bytes: 102938, sha256: "bad85e7bc40200c56584217f2f00ec66a09dd615ffede09bc451383b1bf23b47" },
      coef: { url: v4bCoefUrl, bytes: 4802248, sha256: "e647f775c910baadb63b487bf8774fabbc4e74691ca8a32c9f58c35563dd599d" },
      test: { url: v4bTestUrl, bytes: 320000, sha256: "80968e624bc97c5ddd9e8debf3abef101f774a220b5b65a9111b469287bd4c31" },
    },
    judged: { points: 5000, keyedAbove1e6: 2487, p95: 0.0004808235372640762, median: 1.0258483601982999e-05,
      noKeyAccuracy: 0.999, missed: 0, chromeSecondsPerPoint: 7.809999990463258e-06, gridNodes: 600281 },
  },
];

/** The copy made for these decoys (to 1e-12), or null. */
export function copyFor(nu1: number, nu2: number): TnoCopy | null {
  return COPIES.find((c) => Math.abs(c.decoys[0] - nu1) <= 1e-12 && Math.abs(c.decoys[1] - nu2) <= 1e-12) ?? null;
}

export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  if (!globalThis.crypto?.subtle) throw new Error("the browser offers no SHA-256 here (not a secure context)");
  const d = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function fetchChecked(file: FileRef, fetcher: typeof fetch = fetch): Promise<ArrayBuffer> {
  const r = await fetcher(file.url);
  if (!r.ok) throw new Error(`${file.url}: HTTP ${r.status}`);
  const buf = await r.arrayBuffer();
  if (buf.byteLength !== file.bytes) throw new Error(`${file.url}: ${buf.byteLength} bytes, expected ${file.bytes}`);
  const sum = await sha256Hex(buf);
  if (sum !== file.sha256) throw new Error(`${file.url}: SHA-256 ${sum.slice(0, 12)}…, expected ${file.sha256.slice(0, 12)}…`);
  return buf;
}

export interface LoadedModel {
  copy: TnoCopy;
  model: TnoSplineModel;
  /** The header as read, which the re-check's worker is given. */
  header: TnoSplineHeader;
  seconds: number;
  bytes: number;
}

/** Fetches, checks and reads a copy's two files. */
export async function loadTnoModel(copy: TnoCopy, fetcher: typeof fetch = fetch): Promise<LoadedModel> {
  const t0 = performance.now();
  const [h, c] = await Promise.all([fetchChecked(copy.files.header, fetcher), fetchChecked(copy.files.coef, fetcher)]);
  const header = JSON.parse(new TextDecoder().decode(h)) as TnoSplineHeader;
  const model = modelFrom(header, c);
  return { copy, model, header, seconds: (performance.now() - t0) / 1000, bytes: h.byteLength + c.byteLength };
}
