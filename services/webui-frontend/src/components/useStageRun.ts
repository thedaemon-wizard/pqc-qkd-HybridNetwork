import { useEffect, useRef, useState } from "react";

import { EMPTY_STAGE_RUN, StageRunner, type StageRunState } from "../lib/sim/stageRunner";

/**
 * Tab C's stage run for a page: one StageRunner (lib/sim/stageRunner.ts) for as long as the page is mounted. A change
 * of `configured` (the two-way parameters, or the classical channels the stages read) starts it over before its first
 * stage; a change of speed only changes the interval. Leaving the page clears the interval.
 */
export function useStageRun(configured: string, periodMs: number) {
  const [state, setState] = useState<StageRunState>(EMPTY_STAGE_RUN);
  const runner = useRef<StageRunner | null>(null);

  useEffect(() => {
    const r = new StageRunner(setState);
    runner.current = r;
    return () => {
      r.dispose();
      runner.current = null;
    };
  }, []);

  useEffect(() => { runner.current?.configure(); }, [configured]);
  useEffect(() => { runner.current?.setPeriod(periodMs); }, [periodMs]);

  return {
    state,
    run: () => runner.current?.run(periodMs),
    pause: () => runner.current?.pause(),
    step: () => runner.current?.step(),
    reset: () => runner.current?.reset(),
  };
}

export type StageRun = ReturnType<typeof useStageRun>;
