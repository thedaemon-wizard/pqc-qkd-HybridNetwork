/**
 * Run, Pause, Step and Reset of /bb84's engine (bb84Sim.ts), which the page's buttons
 * call since 2026-12-13: what each asks of the engine in use, and that none of them
 * changes a round.
 *
 * The engine is the real one. What stands in is the browser around it: a Worker that
 * records what it is sent and answers when the test says so, and timers the test fires.
 * There is no WebGPU and no document here, so the first two tiers record that and the
 * third, the WASM kernel, runs for real: with the page opened at ?seed=42 its rounds are
 * a function of the seed, and the test computes the same rounds from the kernel itself
 * to compare. That is the page's claim for Step and Reset in one place: a stepped round
 * is the loop's next round, and after Reset the same seed gives the same rounds again.
 *
 * Since 2026-12-14 round i of the run is drawn from roundSeed(42, i) whichever tier runs
 * it, counted over the tiers: the worker is told the seed, the round and the pool to go on
 * from ("resume") and numbers the rounds it posts, and the kernel adopted after the
 * worker's round 0 runs round 1 next. Until then the kernel alone drew from the seed, from
 * its own round 0, and the worker from the clock.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { advanceKeyPool, KEY_POOL_CAPACITY } from "./bb84Channel";
import { Bb84Engine, type Bb84Update } from "./bb84Sim";
import { Bb84Wasm, framesFromWorkerRound } from "./bb84Wasm";
import { bb84KernelWasm, BB84_KERNEL_WASM_BYTES } from "./generated/bb84KernelWasm";
import { BUNDLED_PARAMS, bundledChannel } from "./keyrate";
import { roundSeed } from "./runSeed";

const WASM_TIER = `WASM (Rust, ${BB84_KERNEL_WASM_BYTES} B)`;
const ABORT = BUNDLED_PARAMS.qberThresholdAbort;
/**
 * The bundled channel in rounds of 20,000 pulses, not the page's million: a round then adds some 85 bits to the
 * pool where a million fill it at once, so the pool a tier starts from shows in every number after it.
 */
const CFG = { ...bundledChannel(), eveOn: false, eveProb: 1.0, pulsesPerRound: 20_000, qberAbort: ABORT };

type Sent = { type: string; params?: unknown; base?: number; from?: number; pool?: number };
class FakeWorker {
  static made: FakeWorker[] = [];
  sent: Sent[] = [];
  terminated = false;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  private next = 0;
  private base = 0;
  constructor() { FakeWorker.made.push(this); }
  postMessage(m: Sent) {
    this.sent.push(m);
    if (m.type === "resume") { this.base = m.base!; this.next = m.from!; }
  }
  terminate() { this.terminated = true; }
  /** The worker's answer to a round: what bb84.worker.ts posts, numbered and seeded as it numbers and seeds them. */
  answer(qber: number | null, pool: number, pulsesPerSec = 5e7) {
    const round = this.next++;
    this.onmessage?.({ data: { type: "frames", qber, pool_size: pool, frames: [], pulsesPerSec, engine: "Worker (CPU)",
                               round, seed: roundSeed(this.base, round) } });
  }
  types() { return this.sent.map((m) => m.type); }
  resumed() { return this.sent.find((m) => m.type === "resume"); }
}

/** window.setTimeout and clearTimeout, fired by hand. A handle that is not one of these is the test runner's own. */
const realClearTimeout = globalThis.clearTimeout;
class Timers {
  private next = 1;
  pending = new Map<number, { fn: () => void; ms: number }>();
  setTimeout = (fn: () => void, ms: number) => { const id = this.next++; this.pending.set(id, { fn, ms }); return id; };
  clearTimeout = (id: unknown) => {
    if (typeof id === "number" && this.pending.delete(id)) return;
    realClearTimeout(id as Parameters<typeof realClearTimeout>[0]);
  };
  /** Fire every timer set for `ms`, once. */
  fire(ms: number) {
    for (const [id, t] of [...this.pending]) if (t.ms === ms) { this.pending.delete(id); t.fn(); }
  }
  delays() { return [...this.pending.values()].map((t) => t.ms).sort((a, b) => a - b); }
}

let timers: Timers;
function engine(search = "") {
  const updates: Bb84Update[] = [];
  vi.stubGlobal("window", { setTimeout: timers.setTimeout, location: { search } });
  const eng = new Bb84Engine((u) => updates.push(u));
  eng.setConfig(CFG);
  return { eng, updates };
}
const until = async (what: () => boolean) => {
  for (let i = 0; i < 400 && !what(); i++) await new Promise((r) => setTimeout(r, 5));
  expect(what(), "waited two seconds").toBe(true);
};

beforeEach(() => {
  timers = new Timers();
  FakeWorker.made = [];
  vi.stubGlobal("Worker", FakeWorker);
  vi.stubGlobal("clearTimeout", timers.clearTimeout);
  vi.spyOn(console, "info").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("before Run or Step", () => {
  it("nothing is asked for: no worker, no timer, no update", () => {
    const { updates } = engine();
    expect(FakeWorker.made).toHaveLength(0);
    expect(timers.pending.size).toBe(0);
    expect(updates).toHaveLength(0);
  });
});

describe("Run and Pause, on the CPU worker", () => {
  it("Run starts the worker's loop and sets the one trial of the faster tiers", () => {
    const { eng } = engine();
    eng.start();
    expect(FakeWorker.made).toHaveLength(1);
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "start"]);
    expect(FakeWorker.made[0].sent[0].params).toEqual(CFG);
    // The run's seed, its first round and an empty pool: the page passes no seed and the address has none, so one is drawn.
    expect(FakeWorker.made[0].resumed()).toMatchObject({ from: 0, pool: 0 });
    expect(FakeWorker.made[0].resumed()!.base).toBe(eng.seed);
    expect(timers.delays()).toEqual([1300]);
    eng.start(); // already running: nothing more
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "start"]);
    expect(timers.delays()).toEqual([1300]);
  });

  it("a round the worker answers reaches the page as it is, with the tiers' record", () => {
    const { eng, updates } = engine();
    eng.start();
    FakeWorker.made[0].answer(0.0152, 1234, 6e7);
    expect(updates).toEqual([{ qber: 0.0152, pool_size: 1234, frames: [], engine: "Worker (CPU)", pulsesPerSec: 6e7,
                               round: 0, roundSeed: roundSeed(eng.seed, 0), tierTrials: [], workerPulsesPerSec: 6e7 }]);
  });

  it("Pause stops the loop, cancels a trial not yet made, and keeps the worker and its pool", () => {
    const { eng, updates } = engine();
    eng.start();
    FakeWorker.made[0].answer(0.015, 4096);
    eng.pause();
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "start", "stop"]);
    expect(FakeWorker.made[0].terminated).toBe(false);
    expect(timers.pending.size).toBe(0);
    // A round the worker was computing when it was told to stop still arrives.
    FakeWorker.made[0].answer(0.016, 4096);
    expect(updates).toHaveLength(2);
    eng.pause(); // already paused: nothing more
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "start", "stop"]);
    // Run goes on with the same worker, and the trial is set again.
    eng.start();
    expect(FakeWorker.made).toHaveLength(1);
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "start", "stop", "start"]);
    expect(timers.delays()).toEqual([1300]);
  });

  it("a new Eve setting reaches the worker whether it runs or not", () => {
    const { eng } = engine();
    eng.step();
    eng.setConfig({ eveOn: true, eveProb: 0.5 });
    expect(FakeWorker.made[0].sent.at(-1)).toEqual({ type: "config", params: { ...CFG, eveOn: true, eveProb: 0.5 } });
  });
});

describe("Step, on the CPU worker", () => {
  it("makes the worker when there is none and asks it for one round, starting no loop and no trial", () => {
    const { eng, updates } = engine();
    eng.step();
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "step"]);
    expect(timers.pending.size).toBe(0);
    FakeWorker.made[0].answer(0.0148, 4096);
    expect(updates).toHaveLength(1);
  });

  it("asks for nothing while the round it asked for is not back, and for one more once it is", () => {
    const { eng } = engine();
    eng.step();
    eng.step();
    eng.step();
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "step"]);
    FakeWorker.made[0].answer(0.0148, 4096);
    eng.step();
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "step", "step"]);
  });

  it("pauses a running run first", () => {
    const { eng } = engine();
    eng.start();
    eng.step();
    expect(FakeWorker.made[0].types()).toEqual(["config", "resume", "start", "stop", "step"]);
    expect(timers.pending.size).toBe(0);
  });
});

describe("Reset, on the CPU worker", () => {
  it("ends the worker with its pool, drops what it still says, and the next Step makes another", () => {
    const { eng, updates } = engine();
    eng.start();
    const first = FakeWorker.made[0];
    first.answer(0.015, 4096);
    eng.reset();
    expect(first.terminated).toBe(true);
    expect(timers.pending.size).toBe(0);
    first.answer(0.015, 4096); // a round that was on its way
    expect(updates).toHaveLength(1);
    eng.step();
    expect(FakeWorker.made).toHaveLength(2);
    expect(FakeWorker.made[1].types()).toEqual(["config", "resume", "step"]);
    // From round 0 of the same seed, and an empty pool.
    expect(FakeWorker.made[1].resumed()).toEqual({ type: "resume", base: eng.seed, from: 0, pool: 0 });
    FakeWorker.made[1].answer(0.015, 3000);
    expect(updates).toHaveLength(2);
    expect(updates.map((u) => u.round)).toEqual([0, 0]);
  });

  it("forgets a Step that was not answered, so the next one is asked of the new worker", () => {
    const { eng } = engine();
    eng.step();
    eng.reset();
    eng.step();
    expect(FakeWorker.made).toHaveLength(2);
    expect(FakeWorker.made[1].types()).toEqual(["config", "resume", "step"]);
  });
});

describe("with the WASM kernel adopted (?seed=42), the rounds are the kernel's own", () => {
  /**
   * The rounds the adopted tier must give: the kernel, the run's seeds from round `from` and the shared pool rule,
   * from `pool` on, with the worker's photon table for the same seed (the kernel runs the worker's generator).
   */
  async function expected(n: number, pool: number, from = 1) {
    const wasm = new Bb84Wasm();
    expect(await wasm.init(bb84KernelWasm())).toBe(true);
    return Array.from({ length: n }, (_, k) => {
      const round = from + k;
      const seed = roundSeed(42, round);
      const r = wasm.runRound(seed, CFG);
      pool = advanceKeyPool(pool, r.sifted, r.qber, ABORT);
      return { qber: r.qber, pool_size: pool, frames: framesFromWorkerRound(seed, CFG, 16), engine: WASM_TIER, round, roundSeed: seed };
    });
  }
  const numbers = (u: Bb84Update) => ({ qber: u.qber, pool_size: u.pool_size, frames: u.frames, engine: u.engine,
                                        round: u.round, roundSeed: u.roundSeed });

  /** An engine whose worker reported one slow round, so that the kernel wins the trial and is adopted. */
  async function adopted() {
    const made = engine("?seed=42");
    made.eng.start();
    FakeWorker.made[0].answer(0.015, 100, 1); // one pulse a second: any tier is faster
    timers.fire(1300);
    await until(() => made.updates.length === 2);
    return made;
  }

  it("the kernel is adopted, the other two tiers are recorded as they went, and the worker is ended", async () => {
    const { updates } = await adopted();
    expect(FakeWorker.made[0].terminated).toBe(true);
    const trials = updates[1].tierTrials;
    expect(trials.map((t) => [t.tier, t.adopted])).toEqual([
      ["WebGPU (compute shader)", false], ["WebGL2 (GPGPU)", false], [WASM_TIER, true]]);
    expect(trials[0].error).toBe("not available in this browser");
    expect(trials[1].error).toMatch(/document/); // no document here: the tier threw, and says so
    // Its first round goes on from the pool the worker reached, as an adoption must.
    expect(numbers(updates[1])).toEqual((await expected(1, 100))[0]);
    expect(updates[1].pool_size).toBeGreaterThan(100);
    expect(updates[1].pool_size).toBeLessThan(KEY_POOL_CAPACITY);
  });

  it("Run goes on round by round; Pause stops it; Step is the next round of the same sequence", async () => {
    const { eng, updates } = await adopted();
    expect(timers.delays()).toEqual([250]);
    timers.fire(250);
    expect(updates).toHaveLength(3);
    eng.pause();
    expect(timers.pending.size).toBe(0);
    eng.step();
    eng.step();
    expect(updates).toHaveLength(5);
    expect(timers.pending.size).toBe(0);
    expect(updates.slice(1).map(numbers)).toEqual(await expected(4, 100));
    // Run after the pause goes on in the kernel, at once, and tries no tier again.
    eng.start();
    expect(updates).toHaveLength(6);
    expect(timers.delays()).toEqual([250]);
    expect(FakeWorker.made).toHaveLength(1);
    expect(numbers(updates[5])).toEqual((await expected(5, 100))[4]);
  });

  it("Reset goes back to before the first round: the pool from nothing, the same seeds, the same rounds", async () => {
    const { eng, updates } = await adopted();
    timers.fire(250);
    eng.reset();
    expect(timers.pending.size).toBe(0);
    eng.step();
    eng.step();
    eng.step();
    const again = updates.slice(3).map(numbers);
    // Rounds 0, 1 and 2 of the seed: round 0 is the kernel's now, where it was the worker's before the reset.
    expect(again).toEqual(await expected(3, 0, 0));
    // From nothing, not from where the pool stood: the first round after the reset is below the round before it.
    expect(again[0].pool_size).toBeLessThan(updates[2].pool_size);
    expect(again.at(-1)!.pool_size).toBeLessThan(KEY_POOL_CAPACITY);
    // Rounds 1 and 2 again, on the same tier, from the same seeds: the same QBERs and the same pulses as before the
    // reset; the kernel is still the engine and its record is kept.
    expect(again.slice(1, 3).map((u) => [u.round, u.qber, u.frames])).toEqual(updates.slice(1, 3).map((u) => [u.round, u.qber, u.frames]));
    expect(updates[5].tierTrials.at(-1)).toMatchObject({ tier: WASM_TIER, adopted: true });
  });

  it("leaving the page ends it: no timer is left, and Run and Step ask for nothing after", async () => {
    const { eng, updates } = await adopted();
    eng.dispose();
    expect(timers.pending.size).toBe(0);
    eng.start();
    eng.step();
    expect(updates).toHaveLength(2);
    expect(FakeWorker.made).toHaveLength(1);
    expect(timers.pending.size).toBe(0);
  });

  it("a tier still being tried when the page is left starts nothing after it", async () => {
    const { eng, updates } = engine("?seed=42");
    eng.start();
    FakeWorker.made[0].answer(0.015, 100, 1);
    timers.fire(1300); // the trial starts, and the page is left before it ends
    eng.dispose();
    // The WebGL2 tier's failure is logged just before the kernel is tried; the kernel's instantiation follows.
    await until(() => (console.warn as unknown as { mock: { calls: unknown[] } }).mock.calls.length > 0);
    await new Promise((r) => setTimeout(r, 100));
    expect(updates).toHaveLength(1);
    expect(timers.pending.size).toBe(0);
  });
});
