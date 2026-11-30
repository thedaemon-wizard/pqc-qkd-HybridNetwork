import { useEffect, useReducer, useState } from "react";
import { DEFAULT_REPLAY_MS, initialReplay, replay, type ReplayStep } from "../../lib/replay/replay";

/**
 * The replay of a page's steps: the reducer of `lib/replay/replay.ts` and one timer. A new
 * set of steps (a new run) is shown whole and stops any replay. That reset happens while
 * the page renders, not in an effect after it: rendered once with the last run's cursor,
 * a run with fewer steps would be read past its end (the every-tab gate found it on
 * 2026-11-30, when a broken handshake replaced a finished one). The timer is cleared when
 * the replay pauses, when the steps change and when the page unmounts, so leaving the tab
 * leaves nothing running.
 */
export function useReplay(steps: readonly ReplayStep[]) {
  const [state, dispatch] = useReducer(replay, steps.length, initialReplay);
  const [stepMs, setStepMs] = useState<number>(DEFAULT_REPLAY_MS);
  const [shownSteps, setShownSteps] = useState(steps);
  if (shownSteps !== steps) {
    setShownSteps(steps);
    dispatch({ type: "load", count: steps.length });
  }

  useEffect(() => {
    if (!state.playing) return undefined;
    const timer = setTimeout(() => dispatch({ type: "tick" }), stepMs);
    return () => clearTimeout(timer);
  }, [state.playing, state.cursor, stepMs]);

  return { state, dispatch, stepMs, setStepMs };
}
