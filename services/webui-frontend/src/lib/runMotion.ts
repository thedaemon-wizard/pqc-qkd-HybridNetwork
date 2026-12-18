/**
 * Where a page's run stands, and what its figures may move: one status for the whole page, read by every status
 * line and every figure, so that nothing reads its own runner's flag and draws a run that is not there.
 *
 * - RunStatus: "running" while any of the page's runs is running; "paused" when none is and one of them has made
 *   progress (a block or a stage); "stopped" before the first step and after Reset.
 * - FigureMotion: "run" while the run runs; "step" after a Step, when the figures play that one step's motion and
 *   stop; "still" otherwise, and always when the reader asks for reduced motion.
 *
 * GatedLoop is the animation-frame loop of the figures drawn frame by frame (the layered figure's Canvas, the 3D
 * sketch): it asks for frames only while the motion allows them and its element is on screen, and counts the
 * frames it draws, so that a test can hold a figure that is not running to drawing none.
 */

export type RunStatus = "running" | "paused" | "stopped";
/** What the reader pressed last on the page's run bar. */
export type RunAction = "run" | "pause" | "step" | "reset";
export type FigureMotion = "run" | "step" | "still";

/** One of the page's runs: whether its clock is running, and how far it got since it was last reset. */
export interface RunPart {
  running: boolean;
  progress: number;
}

export function pageRunStatus(parts: readonly RunPart[]): RunStatus {
  if (parts.some((p) => p.running)) return "running";
  if (parts.some((p) => p.progress > 0)) return "paused";
  return "stopped";
}

export function figureMotion(status: RunStatus, last: RunAction, reducedMotion: boolean): FigureMotion {
  if (reducedMotion) return "still";
  if (status === "running") return "run";
  if (status === "paused" && last === "step") return "step";
  return "still";
}

/**
 * A tab's status line: "Running — block 12", "Paused at block 12", "Stopped". `at` is where the tab's own run stands
 * ("block 12", "cycle 2, stage 3 of 8: ..."), null before its first step; `error` is why its run stopped, if it did.
 */
export function runStatusLine(status: RunStatus, at: string | null, error: string | null = null): string {
  if (error) return `Stopped${at ? ` at ${at}` : ""}: ${error}`;
  if (status === "running") return at ? `Running — ${at}` : "Running — starting";
  if (status === "paused") return at ? `Paused at ${at}` : "Paused, before this tab's first step";
  return "Stopped. Press Run or Step.";
}

/** A CSS transition while the figure may move, none while it may not: a running transition is then cancelled and
 * its element shows the value it was going to, and a value that changes later changes at once. */
export function transitionFor(motion: FigureMotion, css: string): string {
  return motion === "still" ? "none" : css;
}

/** The share of a run's period a figure's motion takes: what CvQkdRunSvg has used since it was written. */
export function motionSpanMs(periodMs: number): number {
  return Math.max(200, Math.min(periodMs, 2400) * 0.8);
}

export interface FrameClock {
  request(draw: (now: number) => void): number;
  cancel(handle: number): void;
  now(): number;
}

export const BROWSER_FRAMES: FrameClock = {
  request: (draw) => requestAnimationFrame(draw),
  cancel: (handle) => cancelAnimationFrame(handle),
  now: () => performance.now(),
};

/**
 * An animation-frame loop that draws only while its figure may move: always under "run", for one period after
 * each step under "step" (the step's motion, played once), never under "still"; and only while its element is on
 * screen. Each drawn frame gets the time since the frame before it (at most 0.1 s), and a frame drawn to show the
 * figure as it stands (`still`) gets 0, so whatever the figure moves by that time stays where it is.
 */
export class GatedLoop {
  /** Frames drawn since the loop was made, still frames included. */
  frames = 0;
  private mode: FigureMotion = "still";
  private periodMs = 1000;
  private stepUntil = -Infinity;
  private visible = true;
  private handle: number | null = null;
  private last: number | null = null;
  private disposed = false;

  constructor(private readonly clock: FrameClock, private readonly draw: (dt: number, now: number) => void,
              private readonly onFrames: (frames: number, moving: boolean) => void = () => {}) {}

  /** Whether a frame drawn now would move the figure. */
  moving(now = this.clock.now()): boolean {
    return this.visible && (this.mode === "run" || (this.mode === "step" && now < this.stepUntil));
  }

  /** The figure's motion, its run's period, and whether a step was taken just now (under "step", its motion plays). */
  setMotion(mode: FigureMotion, periodMs: number, stepped = false): void {
    this.mode = mode;
    this.periodMs = periodMs;
    if (mode === "step" && stepped) this.stepUntil = this.clock.now() + periodMs;
    if (mode !== "step") this.stepUntil = -Infinity;
    this.kick();
  }

  setVisible(visible: boolean): void {
    this.visible = visible;
    this.kick();
  }

  /** Draws the figure once as it stands, moving nothing: after a reset, a resize, or when it is first shown. */
  still(): void {
    if (this.disposed) return;
    this.draw(0, this.clock.now());
    this.frames++;
    this.onFrames(this.frames, false);
  }

  dispose(): void {
    this.disposed = true;
    if (this.handle !== null) this.clock.cancel(this.handle);
    this.handle = null;
  }

  private kick(): void {
    if (this.disposed) return;
    if (this.moving()) {
      if (this.handle === null) { this.last = null; this.handle = this.clock.request((t) => this.frame(t)); }
    } else if (this.handle !== null) {
      this.clock.cancel(this.handle);
      this.handle = null;
      this.onFrames(this.frames, false);
    }
  }

  private frame(now: number): void {
    this.handle = null;
    if (this.disposed) return;
    if (!this.moving(now)) { this.last = null; this.onFrames(this.frames, false); return; }
    const dt = this.last === null ? 0 : Math.min(0.1, Math.max(0, (now - this.last) / 1000));
    this.last = now;
    this.draw(dt, now);
    this.frames++;
    this.onFrames(this.frames, true);
    this.handle = this.clock.request((t) => this.frame(t));
  }
}
