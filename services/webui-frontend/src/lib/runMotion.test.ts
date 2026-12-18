/**
 * The page's one run status and what its figures may move (lib/runMotion.ts): the status from the runs, the motion from
 * the status, the last button and reduced motion, the status line, and the frame loop of the figures drawn frame by
 * frame, which draws nothing, and so counts nothing, unless the run runs or a Step has just been taken.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  GatedLoop, figureMotion, motionSpanMs, pageRunStatus, runStatusLine, transitionFor, type FrameClock,
} from "./runMotion";

/** A clock whose frames the test draws one at a time. */
class FakeFrames implements FrameClock {
  t = 0;
  private next = 1;
  waiting = new Map<number, (now: number) => void>();
  request(draw: (now: number) => void) { const id = this.next++; this.waiting.set(id, draw); return id; }
  cancel(handle: number) { this.waiting.delete(handle); }
  now() { return this.t; }
  /** Advances the time by `ms` and draws every frame asked for. */
  frame(ms = 16) {
    this.t += ms;
    const due = [...this.waiting.values()];
    this.waiting.clear();
    for (const d of due) d(this.t);
  }
}

function loop() {
  const clock = new FakeFrames();
  const drawn: number[] = [];
  const counts: [number, boolean][] = [];
  const l = new GatedLoop(clock, (dt) => drawn.push(dt), (n, moving) => counts.push([n, moving]));
  return { clock, drawn, counts, l };
}

describe("the page's one status", () => {
  it("is running while any run runs, paused once one has gone a step, and stopped before and after", () => {
    expect(pageRunStatus([{ running: false, progress: 0 }, { running: false, progress: 0 }])).toBe("stopped");
    expect(pageRunStatus([{ running: true, progress: 0 }, { running: false, progress: 0 }])).toBe("running");
    expect(pageRunStatus([{ running: false, progress: 3 }, { running: false, progress: 0 }])).toBe("paused");
    expect(pageRunStatus([{ running: true, progress: 3 }, { running: false, progress: 2 }])).toBe("running");
  });

  it("lets the figures move while running, once after a Step, and never with reduced motion", () => {
    expect(figureMotion("running", "run", false)).toBe("run");
    expect(figureMotion("paused", "step", false)).toBe("step");
    expect(figureMotion("paused", "pause", false)).toBe("still");
    expect(figureMotion("stopped", "reset", false)).toBe("still");
    expect(figureMotion("stopped", "step", false)).toBe("still");
    for (const s of ["running", "paused", "stopped"] as const) expect(figureMotion(s, "step", true)).toBe("still");
  });

  it("writes the status line as the owner asked for it", () => {
    expect(runStatusLine("running", "block 12")).toBe("Running — block 12");
    expect(runStatusLine("paused", "block 12")).toBe("Paused at block 12");
    expect(runStatusLine("stopped", null)).toMatch(/^Stopped/);
    expect(runStatusLine("paused", null)).toMatch(/^Paused/);
    expect(runStatusLine("running", "block 3", "the worker failed")).toBe("Stopped at block 3: the worker failed");
  });

  it("gives a figure no transition while it may not move, and its own while it may", () => {
    expect(transitionFor("still", "opacity 1s")).toBe("none");
    expect(transitionFor("run", "opacity 1s")).toBe("opacity 1s");
    expect(transitionFor("step", "opacity 1s")).toBe("opacity 1s");
    expect(motionSpanMs(1000)).toBe(800);
    expect(motionSpanMs(100)).toBe(200);
    expect(motionSpanMs(10_000)).toBe(1920);
  });
});

describe("the frame loop", () => {
  it("given a run that is not running, draws no frame and its count does not move", () => {
    const { clock, drawn, l } = loop();
    l.setMotion("still", 1000);
    for (let i = 0; i < 100; i++) clock.frame();
    expect(drawn).toEqual([]);
    expect(l.frames).toBe(0);
    expect(clock.waiting.size).toBe(0);
  });

  it("while running, draws every frame with the time since the one before", () => {
    const { clock, drawn, l } = loop();
    l.setMotion("run", 1000);
    for (let i = 0; i < 10; i++) clock.frame(20);
    expect(l.frames).toBe(10);
    expect(drawn[0]).toBe(0);
    expect(drawn.slice(1).every((dt) => Math.abs(dt - 0.02) < 1e-12)).toBe(true);
  });

  it("paused, stops at once: no frame is asked for, the count holds, and nothing advances", () => {
    const { clock, l, counts } = loop();
    l.setMotion("run", 1000);
    for (let i = 0; i < 5; i++) clock.frame();
    const held = l.frames;
    l.setMotion("still", 1000);
    expect(clock.waiting.size).toBe(0);
    for (let i = 0; i < 100; i++) clock.frame();
    expect(l.frames).toBe(held);
    expect(counts[counts.length - 1]).toEqual([held, false]);
  });

  it("after a Step, plays one period of motion and stops", () => {
    const { clock, l } = loop();
    l.setMotion("step", 1000);
    clock.frame();
    expect(l.frames).toBe(0);
    l.setMotion("step", 1000, true);
    for (let i = 0; i < 200; i++) clock.frame(20);
    // 1000 ms of 20 ms frames: the frame at 1000 ms is past the window
    expect(l.frames).toBe(49);
    expect(clock.waiting.size).toBe(0);
    l.setMotion("step", 1000, true);
    for (let i = 0; i < 200; i++) clock.frame(20);
    expect(l.frames).toBe(98);
  });

  it("off screen, draws nothing even while running, and goes on when it is back", () => {
    const { clock, l } = loop();
    l.setMotion("run", 1000);
    l.setVisible(false);
    for (let i = 0; i < 50; i++) clock.frame();
    expect(l.frames).toBe(0);
    l.setVisible(true);
    clock.frame();
    clock.frame();
    expect(l.frames).toBe(2);
  });

  it("draws a still frame on request, moving nothing, and nothing after it is disposed", () => {
    const { clock, drawn, l } = loop();
    l.still();
    expect([l.frames, drawn]).toEqual([1, [0]]);
    l.setMotion("run", 1000);
    l.dispose();
    for (let i = 0; i < 10; i++) clock.frame();
    l.still();
    expect(l.frames).toBe(1);
    expect(clock.waiting.size).toBe(0);
  });

  it("is the only way the frame-by-frame figures ask for a frame", () => {
    const here = new URL(".", import.meta.url).pathname;
    for (const f of ["../components/QkdnLayersFigure.tsx", "../components/TwoWay3dView.tsx"]) {
      const src = readFileSync(join(here, f), "utf8");
      expect(src, f).toContain("new GatedLoop(BROWSER_FRAMES");
      expect(src, f).not.toMatch(/requestAnimationFrame|setInterval|setTimeout/);
    }
  });
});
