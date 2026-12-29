import { vi } from "vitest";
import { E2ESim, type E2EState } from "./e2eSim";

/**
 * For the tests: a run of /e2e, started and left alone for `ms` on a clock of the test's own; `during` may press a button on the way,
 * at half that time. The state after it.
 */
export function ranE2e(ms: number, during?: (sim: E2ESim) => void): E2EState {
  const had = (globalThis as { window?: unknown }).window;
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date", "performance"] });
  (globalThis as { window?: unknown }).window = globalThis;
  try {
    let last!: E2EState;
    const sim = new E2ESim((s) => { last = s; });
    sim.start();
    vi.advanceTimersByTime(ms / 2);
    during?.(sim);
    vi.advanceTimersByTime(ms / 2);
    sim.dispose();
    return last;
  } finally {
    vi.useRealTimers();
    if (had === undefined) delete (globalThis as { window?: unknown }).window; else (globalThis as { window?: unknown }).window = had;
  }
}
