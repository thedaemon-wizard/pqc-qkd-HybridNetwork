/**
 * What Play, Pause, Step and Reset do to a replay, without a browser: a new run is shown
 * whole, Play from the end starts again and stops at the last step, Step stops a replay
 * and wraps, Reset shows nothing, and a tick does nothing unless the replay plays.
 */
import { describe, expect, it } from "vitest";
import { initialReplay, replay, replayLine, type ReplayAction, type ReplayState, type ReplayStep } from "./replay";

const run = (s: ReplayState, ...actions: ReplayAction[]) => actions.reduce(replay, s);
const step = (text: string): ReplayStep => ({ label: text, text, lights: [] });

describe("a replay of four steps", () => {
  const whole = initialReplay(4);

  it("is shown whole when it is loaded, not playing", () => {
    expect(whole).toEqual({ count: 4, cursor: 3, playing: false });
    expect(run({ count: 2, cursor: -1, playing: true }, { type: "load", count: 4 })).toEqual(whole);
  });

  it("Play from the end starts again at the first step, ticks to the last, and stops there", () => {
    const states = [run(whole, { type: "play" })];
    for (let i = 0; i < 5; i++) states.push(replay(states[states.length - 1], { type: "tick" }));
    expect(states.map((s) => [s.cursor, s.playing])).toEqual([[0, true], [1, true], [2, true], [3, false], [3, false], [3, false]]);
  });

  it("Pause holds the step, and Play goes on from it", () => {
    const paused = run(whole, { type: "play" }, { type: "tick" }, { type: "pause" });
    expect(paused).toEqual({ count: 4, cursor: 1, playing: false });
    expect(run(paused, { type: "tick" })).toEqual(paused);
    expect(run(paused, { type: "play" })).toEqual({ count: 4, cursor: 2, playing: true });
  });

  it("Step shows one more and stops a replay; from the last step it wraps to the first", () => {
    expect(run(whole, { type: "play" }, { type: "step" })).toEqual({ count: 4, cursor: 1, playing: false });
    expect(run(whole, { type: "step" })).toEqual({ count: 4, cursor: 0, playing: false });
  });

  it("Reset shows nothing, and Step then shows the first step", () => {
    const reset = run(whole, { type: "play" }, { type: "reset" });
    expect(reset).toEqual({ count: 4, cursor: -1, playing: false });
    expect(run(reset, { type: "step" }).cursor).toBe(0);
    expect(run(reset, { type: "play" })).toEqual({ count: 4, cursor: 0, playing: true });
  });

  it("an empty run neither plays nor steps", () => {
    const empty = initialReplay(0);
    expect(run(empty, { type: "play" }, { type: "step" }, { type: "tick" })).toEqual(empty);
  });

  it("reads a cursor left by a longer run as this run's last step, and does not throw", () => {
    const three = ["one", "two", "three"].map(step);
    expect(replayLine(three, { count: 15, cursor: 14, playing: false })).toBe("Step 3 of 3: three");
    expect(replayLine([], { count: 15, cursor: 14, playing: false })).toBe("Before the first step: press Play or Step.");
  });

  it("says the step reached, or what to press", () => {
    const steps = ["one", "two", "three", "four"].map(step);
    expect(replayLine(steps, whole)).toBe("Step 4 of 4: four");
    expect(replayLine(steps, run(whole, { type: "reset" }))).toBe("Before the first step: press Play or Step.");
  });
});
