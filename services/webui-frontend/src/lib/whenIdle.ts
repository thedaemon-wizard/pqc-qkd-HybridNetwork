/** Runs `run` in a task of its own when the browser is idle, 0.2 s later at most, so that what is on screen goes first. */
export const whenIdle = (run: () => void): unknown =>
  (typeof requestIdleCallback === "function" ? requestIdleCallback(run, { timeout: 200 }) : setTimeout(run, 16));
