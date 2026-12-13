/**
 * Computes /cv-qkd's blocks off the page's thread. It is given a block's link, settings,
 * seed and number, and posts back the block cvqkdRun.ts makes of them or the error. It
 * keeps nothing between blocks, fetches nothing and sets no timer: the page's runner
 * (cvqkdRunner.ts) asks for each block when it is due.
 */
import { runBlock } from "./cvqkdRun";
import type { RunReply, RunRequest } from "./cvqkdRunner";

self.onmessage = (e: MessageEvent<RunRequest>) => {
  const { id, link, settings, seed, index } = e.data;
  let reply: RunReply;
  try {
    reply = { id, ok: true, block: runBlock(link, settings, seed, index) };
  } catch (err) {
    reply = { id, ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  (self as unknown as Worker).postMessage(reply);
};
