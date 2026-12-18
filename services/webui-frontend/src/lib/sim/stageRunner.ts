/**
 * The clock and the memory of tab C's stage run (lib/sim/cvqkdTwoWayStages.ts): Run, Pause, Step and Reset over the
 * stages of the two-way protocol, one stage a tick at the page's run speed, the cycle starting over after the last.
 * As CvRunner (lib/sim/cvqkdRunner.ts) is for the blocks of tabs A and B: no React and no DOM, the timers given, one
 * interval at most, cleared by Pause, Reset and dispose. A stage is computed by nothing here: the runner counts ticks,
 * and the page reads the stage and its values from the count.
 */
import type { Timers } from "./cvqkdRunner";

export interface StageRunState {
  running: boolean;
  /** Stages lit since the run was last set or reset: tick k lights stage ((k - 1) mod count) + 1. */
  ticks: number;
}

export const EMPTY_STAGE_RUN: StageRunState = Object.freeze({ running: false, ticks: 0 });

const BROWSER_TIMERS: Timers = {
  setInterval: (tick, ms) => globalThis.setInterval(tick, ms),
  clearInterval: (handle) => globalThis.clearInterval(handle as ReturnType<typeof globalThis.setInterval>),
};

export class StageRunner {
  private state: StageRunState = EMPTY_STAGE_RUN;
  private timer: unknown = null;
  private disposed = false;

  constructor(private readonly onChange: (s: StageRunState) => void, private readonly timers: Timers = BROWSER_TIMERS) {}

  get snapshot(): StageRunState { return this.state; }

  /** New parameters: the run starts over before its first stage, and goes on running if it was. */
  configure(): void {
    this.set({ ...EMPTY_STAGE_RUN, running: this.state.running });
  }

  /** The next stage at once, and one more every `periodMs`. */
  run(periodMs: number): void {
    if (this.disposed || this.timer !== null) return;
    this.set({ ...this.state, running: true });
    this.timer = this.timers.setInterval(() => this.tick(), periodMs);
    this.tick();
  }

  pause(): void {
    this.stopTimer();
    if (this.state.running) this.set({ ...this.state, running: false });
  }

  /** Exactly one stage, with the run paused. */
  step(): void {
    if (this.disposed) return;
    this.pause();
    this.tick();
  }

  /** Back to before the first stage, paused. */
  reset(): void {
    this.stopTimer();
    this.set({ ...EMPTY_STAGE_RUN });
  }

  setPeriod(periodMs: number): void {
    if (this.timer === null) return;
    this.stopTimer();
    this.timer = this.timers.setInterval(() => this.tick(), periodMs);
  }

  dispose(): void {
    this.stopTimer();
    this.disposed = true;
  }

  private stopTimer(): void {
    if (this.timer === null) return;
    this.timers.clearInterval(this.timer);
    this.timer = null;
  }

  private set(s: StageRunState): void {
    this.state = s;
    if (!this.disposed) this.onChange(s);
  }

  private tick(): void {
    if (this.disposed) return;
    this.set({ ...this.state, ticks: this.state.ticks + 1 });
  }
}
