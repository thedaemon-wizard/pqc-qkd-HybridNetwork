import { useEffect, useRef, useState } from "react";

import { runBlock, type BlockResult, type RunLink, type RunSettings } from "../lib/sim/cvqkdRun";
import { CvRunner, EMPTY_RUN, type Compute, type RunReply, type RunRequest, type RunState } from "../lib/sim/cvqkdRunner";

/** Where the blocks are computed, for the page to say. */
export type RunEngine = "a Web Worker" | "the page's own thread";

/**
 * /cv-qkd's run for a page: one runner (lib/sim/cvqkdRunner.ts) for as long as the page
 * is mounted, its blocks computed in a Web Worker made when the run is started and ended
 * with the page. A browser without Workers computes them on the page's thread instead,
 * and the page says which.
 *
 * A change of the link, the block or the seed starts the run over at block 1; a change
 * of speed only changes the interval. Leaving the page stops the interval and the Worker:
 * nothing runs after it (scripts/spa_tabs_smoke.py, `leave`).
 */
export function useCvRun(link: RunLink, settings: RunSettings, seed: number, periodMs: number) {
  const [state, setState] = useState<RunState>(EMPTY_RUN);
  const [engine, setEngine] = useState<RunEngine | null>(null);
  const runner = useRef<CvRunner | null>(null);

  useEffect(() => {
    let worker: Worker | null = null;
    const waiting = new Map<number, { resolve: (b: BlockResult) => void; reject: (e: Error) => void }>();
    const failAll = (message: string) => {
      for (const w of waiting.values()) w.reject(new Error(message));
      waiting.clear();
    };
    const compute: Compute = (request: RunRequest) => new Promise<BlockResult>((resolve, reject) => {
      if (typeof Worker === "undefined") {
        setEngine("the page's own thread");
        try {
          resolve(runBlock(request.link, request.settings, request.seed, request.index));
        } catch (e) {
          reject(e instanceof Error ? e : new Error(String(e)));
        }
        return;
      }
      if (!worker) {
        worker = new Worker(new URL("../lib/sim/cvqkdRun.worker.ts", import.meta.url), { type: "module" });
        worker.onmessage = (e: MessageEvent<RunReply>) => {
          const w = waiting.get(e.data.id);
          if (!w) return;
          waiting.delete(e.data.id);
          if (e.data.ok) w.resolve(e.data.block); else w.reject(new Error(e.data.error));
        };
        worker.onerror = (e) => failAll(e.message || "the worker failed");
        setEngine("a Web Worker");
      }
      waiting.set(request.id, { resolve, reject });
      worker.postMessage(request);
    });
    const r = new CvRunner(compute, setState);
    runner.current = r;
    return () => {
      r.dispose();
      runner.current = null;
      worker?.terminate();
      worker = null;
      waiting.clear();
    };
  }, []);

  // By value: the page makes the link and the settings anew on every render.
  const configured = JSON.stringify([link, settings, seed]);
  useEffect(() => {
    runner.current?.configure(link, settings, seed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [configured]);

  useEffect(() => { runner.current?.setPeriod(periodMs); }, [periodMs]);

  return {
    state,
    engine,
    run: () => runner.current?.run(periodMs),
    pause: () => runner.current?.pause(),
    step: () => runner.current?.step(),
    reset: () => runner.current?.reset(),
  };
}

export type CvRun = ReturnType<typeof useCvRun>;
