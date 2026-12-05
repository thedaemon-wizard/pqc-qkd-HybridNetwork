/**
 * The files of TNO's key-rate copy (tnoSpline.ts), fetched only when asked for, from the page's own origin, and
 * checked against their SHA-256 in the browser before use. Vite emits them as hashed assets (the `?url` imports), so
 * they are neither inlined in the bundle nor fetched by a page that does not ask.
 */
import coefUrl from "./tno-spline/coef.f64?url";
import headerUrl from "./tno-spline/header.json?url";
import { modelFrom, type TnoSplineHeader, type TnoSplineModel } from "./tnoSpline";

/** The files as tnoSpline.test.ts pins them. */
export const MODEL_FILES = {
  header: { url: headerUrl, bytes: 102196, sha256: "1ef1f08e5d0f4d16e5308bcef8104e3a7b6b6579a1d623fc634e08ff560fcc9a" },
  coef: { url: coefUrl, bytes: 2459688, sha256: "cb0735e9a1ee4b3f2e99cef825ce017d32027cae37e174ae7e5c90d5bc29dc86" },
} as const;

export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  if (!globalThis.crypto?.subtle) throw new Error("the browser offers no SHA-256 here (not a secure context)");
  const d = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function fetchChecked(file: { url: string; bytes: number; sha256: string }, fetcher: typeof fetch): Promise<ArrayBuffer> {
  const r = await fetcher(file.url);
  if (!r.ok) throw new Error(`${file.url}: HTTP ${r.status}`);
  const buf = await r.arrayBuffer();
  if (buf.byteLength !== file.bytes) throw new Error(`${file.url}: ${buf.byteLength} bytes, expected ${file.bytes}`);
  const sum = await sha256Hex(buf);
  if (sum !== file.sha256) throw new Error(`${file.url}: SHA-256 ${sum.slice(0, 12)}…, expected ${file.sha256.slice(0, 12)}…`);
  return buf;
}

export interface LoadedModel {
  model: TnoSplineModel;
  seconds: number;
  bytes: number;
}

/** Fetches, checks and reads the two files. */
export async function loadTnoModel(fetcher: typeof fetch = fetch): Promise<LoadedModel> {
  const t0 = performance.now();
  const [h, c] = await Promise.all([fetchChecked(MODEL_FILES.header, fetcher), fetchChecked(MODEL_FILES.coef, fetcher)]);
  const header = JSON.parse(new TextDecoder().decode(h)) as TnoSplineHeader;
  const model = modelFrom(header, c);
  return { model, seconds: (performance.now() - t0) / 1000, bytes: h.byteLength + c.byteLength };
}
