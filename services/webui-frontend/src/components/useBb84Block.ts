import { useEffect, useRef, useState } from "react";
import { blockRequest, type RoundRecord } from "../lib/sim/bb84Run";
import type { BlockReply, BlockRequest } from "../lib/sim/bb84Distil.worker";

/**
 * The block distilled for /bb84's rounds, in one Web Worker for the page's life. One request
 * is out at a time, and the latest round waits behind it, so a slow device skips rounds
 * instead of falling behind. Until a round's own block is back the one before it is
 * returned, which names its round. Null before a round, after Reset and for a round that
 * is aborted or sifted nothing: no block is distilled for those.
 */
export function useBb84Block(last: RoundRecord | null, seed: number | undefined): BlockReply | null {
  const worker = useRef<Worker | null>(null);
  const waiting = useRef<BlockRequest | null>(null);
  const busy = useRef(false);
  /** Reset came while a block was being computed: its answer is of the run before. */
  const ofRunBefore = useRef(false);
  const [reply, setReply] = useState<BlockReply | null>(null);

  const send = () => {
    if (busy.current || !waiting.current || !worker.current) return;
    busy.current = true;
    worker.current.postMessage(waiting.current);
    waiting.current = null;
  };

  useEffect(() => {
    const w = new Worker(new URL("../lib/sim/bb84Distil.worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e: MessageEvent<BlockReply>) => {
      busy.current = false;
      if (!ofRunBefore.current) setReply(e.data);
      ofRunBefore.current = false;
      send();
    };
    w.onerror = (e) => setReply({ round: 0, ok: false, error: e.message || "the worker failed" });
    worker.current = w;
    return () => { w.terminate(); worker.current = null; busy.current = false; };
  }, []);

  useEffect(() => {
    if (!last) { setReply(null); ofRunBefore.current = busy.current; }
    waiting.current = blockRequest(last, seed);
    send();
  }, [last, seed]);

  return last?.outcome === "kept" ? reply : null;
}
