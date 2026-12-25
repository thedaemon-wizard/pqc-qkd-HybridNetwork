/**
 * Distils /bb84's block (bb84Distil.ts) off the page's thread: 20 to 40 ms on a desktop, for
 * each round of a run that asks for four a second. It answers each request with the round it
 * was for.
 */
import { distilBlock, type DistilledBlock } from "./bb84Distil";

export interface BlockRequest { round: number; qber: number; seed: number }
export type BlockReply = { round: number; ok: true; block: DistilledBlock } | { round: number; ok: false; error: string };

self.onmessage = (e: MessageEvent<BlockRequest>) => {
  const { round, qber, seed } = e.data;
  let reply: BlockReply;
  try {
    reply = { round, ok: true, block: distilBlock(qber, seed) };
  } catch (err) {
    reply = { round, ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  (self as unknown as Worker).postMessage(reply);
};
