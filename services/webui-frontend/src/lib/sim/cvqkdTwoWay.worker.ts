/**
 * Runs tab C's reproduction (cvqkdTwoWay.ts's twoWayReproduction: the longest fibre with key, ideal and practical,
 * and the most tolerable excess noise at 30 and 50 km, each by bisection) off the page's thread: about 0.3 s of
 * arithmetic that would otherwise hold the page while the reader types a parameter. It is given the parameters and
 * posts back the four numbers, tagged with the request's id so the page can drop a reply that a newer request has
 * overtaken.
 */
import { twoWayReproduction, type TwoWayParams } from "./cvqkdTwoWay";

export interface ReproductionRequest { id: number; params: TwoWayParams }
export type ReproductionResult = ReturnType<typeof twoWayReproduction>;
export type ReproductionReply = { id: number; ok: true; result: ReproductionResult } | { id: number; ok: false; error: string };

self.onmessage = (e: MessageEvent<ReproductionRequest>) => {
  let reply: ReproductionReply;
  try {
    reply = { id: e.data.id, ok: true, result: twoWayReproduction(e.data.params) };
  } catch (err) {
    reply = { id: e.data.id, ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  (self as unknown as Worker).postMessage(reply);
};
