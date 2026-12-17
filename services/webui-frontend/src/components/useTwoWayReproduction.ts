import { useEffect, useRef, useState } from "react";
import type { TwoWayParams } from "../lib/sim/cvqkdTwoWay";
import type { ReproductionReply, ReproductionRequest, ReproductionResult } from "../lib/sim/cvqkdTwoWay.worker";

/**
 * Tab C's reproduction in a Web Worker: one worker for the panel's life, the latest parameters posted to it, and only
 * the reply to the latest request kept. Until a reply comes the result is null and `computing` is true, so the
 * table says the numbers are being computed rather than showing stale ones.
 */
export function useTwoWayReproduction(params: TwoWayParams): { result: ReproductionResult | null; computing: boolean; error: string | null } {
  const worker = useRef<Worker | null>(null);
  const latest = useRef(0);
  const [state, setState] = useState<{ id: number; result: ReproductionResult | null; error: string | null }>({ id: 0, result: null, error: null });

  useEffect(() => {
    const w = new Worker(new URL("../lib/sim/cvqkdTwoWay.worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e: MessageEvent<ReproductionReply>) => {
      if (e.data.id !== latest.current) return;
      setState(e.data.ok ? { id: e.data.id, result: e.data.result, error: null } : { id: e.data.id, result: null, error: e.data.error });
    };
    w.onerror = (e) => setState({ id: latest.current, result: null, error: e.message || "the worker failed" });
    worker.current = w;
    return () => { w.terminate(); worker.current = null; };
  }, []);

  useEffect(() => {
    const w = worker.current;
    if (!w) return;
    const id = latest.current + 1;
    latest.current = id;
    const request: ReproductionRequest = { id, params };
    w.postMessage(request);
  }, [params]);

  const computing = state.id !== latest.current || (state.result === null && state.error === null);
  return { result: computing ? null : state.result, computing, error: computing ? null : state.error };
}
