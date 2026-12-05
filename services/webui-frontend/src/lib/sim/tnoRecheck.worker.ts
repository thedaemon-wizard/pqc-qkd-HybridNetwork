/**
 * Runs tnoRecheck.ts's re-check off the page's thread. It is given the copy's header, its coefficients and its test
 * points (all fetched and checked by the page, nothing fetched here) and posts back the figures or the error.
 */
import { recheck, type Recheck } from "./tnoRecheck";
import { modelFrom, type TnoSplineHeader } from "./tnoSpline";

export interface RecheckRequest {
  header: TnoSplineHeader;
  coef: ArrayBuffer;
  test: ArrayBuffer;
}
export type RecheckReply = { ok: true; result: Recheck } | { ok: false; error: string };

self.onmessage = (e: MessageEvent<RecheckRequest>) => {
  let reply: RecheckReply;
  try {
    reply = { ok: true, result: recheck(modelFrom(e.data.header, e.data.coef), new Float64Array(e.data.test)) };
  } catch (err) {
    reply = { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  (self as unknown as Worker).postMessage(reply);
};
