/**
 * Run, Pause, Step and Reset of /bb84's engine while its WebGPU tier is the engine in
 * use. A WebGPU round is asked for and comes back later, which the other tiers' rounds do
 * not, so this is where a control can cross a round on its way: a Step while one is out,
 * a Reset before it is back, a Run pressed during a stepped round.
 *
 * There is no WebGPU in the test runner, and the headless Chrome of the every-tab gate
 * has none either, so the tier here is a stand-in with the real one's interface
 * (bb84Gpu.ts: init, runRound, seedPool, dispose) whose rounds come back when the test
 * says. Its arithmetic is deliberately not BB84's: each round adds ten bits to its pool,
 * so a round counted twice, dropped, or added to the wrong pool shows as a number. What
 * is held is the engine's control (bb84Sim.ts), not a round's numbers, which
 * scripts/bb84_shader_replay_check.py holds for the shader itself.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

interface FakeGpu {
  pool: number; disposed: boolean; asked: number;
  land(): void; fail(message: string): void;
}
const made: FakeGpu[] = [];

vi.mock("./bb84Gpu", () => {
  class Bb84Gpu implements FakeGpu {
    pool = 0;
    disposed = false;
    asked = 0;
    private waiting: { resolve: (r: unknown) => void; reject: (e: Error) => void }[] = [];
    constructor() { made.push(this); }
    async init() { return true; }
    runRound() {
      this.asked++;
      return new Promise((resolve, reject) => this.waiting.push({ resolve, reject }));
    }
    /** The oldest round out comes back: the pool moves when the counts arrive, as the real tier's does. */
    land() {
      const w = this.waiting.shift()!;
      this.pool += 10;
      w.resolve({ qber: 0.015, pool_size: this.pool, pulsesPerSec: 1e9, frames: [] });
    }
    fail(message: string) { this.waiting.shift()!.reject(new Error(message)); }
    seedPool(bits: number) { this.pool = bits; }
    dispose() { this.disposed = true; }
  }
  return { Bb84Gpu, BB84_GPU_THREADS: 16384, BB84_WGSL: "" };
});

import { Bb84Engine, type Bb84Update } from "./bb84Sim";

const GPU = "WebGPU (compute shader)";

class FakeWorker {
  static made: FakeWorker[] = [];
  sent: string[] = [];
  terminated = false;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  constructor() { FakeWorker.made.push(this); }
  postMessage(m: { type: string }) { this.sent.push(m.type); }
  terminate() { this.terminated = true; }
  answer(pool: number, pulsesPerSec: number) {
    this.onmessage?.({ data: { type: "frames", qber: 0.015, pool_size: pool, frames: [], pulsesPerSec, engine: "Worker (CPU)" } });
  }
}

const realClearTimeout = globalThis.clearTimeout;
let pending: Map<number, { fn: () => void; ms: number }>;
let nextTimer: number;
const fire = (ms: number) => { for (const [id, t] of [...pending]) if (t.ms === ms) { pending.delete(id); t.fn(); } };
const delays = () => [...pending.values()].map((t) => t.ms);
/** Let the engine's awaits run: a round that landed is emitted a few microtasks later. */
const settle = async () => { for (let i = 0; i < 12; i++) await Promise.resolve(); };

/** An engine whose WebGPU tier won its trial against one slow worker round at pool 100, with its first round out. */
async function adopted() {
  const updates: Bb84Update[] = [];
  const eng = new Bb84Engine((u) => updates.push(u));
  eng.start();
  FakeWorker.made[0].answer(100, 1);
  fire(1300);
  await settle();
  const gpu = made[0];
  gpu.land(); // the trial's round: the tier is adopted, seeded with the worker's pool, and asked for its first round
  await settle();
  return { eng, updates, gpu };
}

beforeEach(() => {
  made.length = 0;
  FakeWorker.made = [];
  pending = new Map();
  nextTimer = 1;
  vi.stubGlobal("Worker", FakeWorker);
  vi.stubGlobal("window", {
    setTimeout: (fn: () => void, ms: number) => { const id = nextTimer++; pending.set(id, { fn, ms }); return id; },
    location: { search: "" },
  });
  vi.stubGlobal("clearTimeout", (id: unknown) => {
    if (typeof id === "number" && pending.delete(id)) return;
    realClearTimeout(id as Parameters<typeof realClearTimeout>[0]);
  });
  vi.spyOn(console, "info").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("the tier adopted", () => {
  it("goes on from the worker's pool, ends the worker, and runs one round at a time", async () => {
    const { updates, gpu } = await adopted();
    expect(FakeWorker.made[0].terminated).toBe(true);
    expect(updates).toHaveLength(1); // the worker's; the trial's round is not a round of the run
    expect(gpu.pool).toBe(100);
    expect(gpu.asked).toBe(2);
    gpu.land();
    await settle();
    expect(updates[1]).toMatchObject({ engine: GPU, pool_size: 110 });
    expect(updates[1].tierTrials).toEqual([{ tier: GPU, pulsesPerSec: 1e9, adopted: true }]);
    expect(delays()).toEqual([250]);
    expect(gpu.asked).toBe(2); // the next is asked for when the timer fires, not before
    fire(250);
    expect(gpu.asked).toBe(3);
  });
});

describe("a control that crosses a round on its way", () => {
  it("Pause: the round out still arrives, and no other is asked for", async () => {
    const { eng, updates, gpu } = await adopted();
    eng.pause();
    gpu.land();
    await settle();
    expect(updates).toHaveLength(2);
    expect(pending.size).toBe(0);
    expect(gpu.asked).toBe(2);
  });

  it("Step: asks for nothing while a round is out, and for one once it is back", async () => {
    const { eng, updates, gpu } = await adopted();
    eng.step(); // pauses; the loop's round is out and becomes the round the reader sees
    eng.step();
    expect(gpu.asked).toBe(2);
    gpu.land();
    await settle();
    expect(updates).toHaveLength(2);
    eng.step();
    expect(gpu.asked).toBe(3);
    gpu.land();
    await settle();
    expect(updates.map((u) => u.pool_size)).toEqual([100, 110, 120]);
    expect(pending.size).toBe(0); // a stepped round starts no loop
  });

  it("Run during a stepped round: one loop, started when that round is back", async () => {
    const { eng, updates, gpu } = await adopted();
    eng.pause();
    gpu.land();
    await settle();
    eng.step();
    eng.start(); // the tier is busy with the stepped round
    expect(gpu.asked).toBe(3);
    gpu.land();
    await settle();
    expect(updates).toHaveLength(3);
    expect(gpu.asked).toBe(4); // the loop's first round, asked for at once, and only one
    gpu.land();
    await settle();
    expect(delays()).toEqual([250]);
    expect(updates.map((u) => u.pool_size)).toEqual([100, 110, 120, 130]);
  });

  it("Run, Pause, Run while one round is out: still one loop", async () => {
    const { eng, gpu } = await adopted();
    eng.pause();
    eng.start();
    eng.pause();
    eng.start();
    expect(gpu.asked).toBe(2);
    gpu.land();
    await settle();
    expect(delays()).toEqual([250]);
    fire(250);
    expect(gpu.asked).toBe(3);
  });

  it("Reset: the round out is dropped when it comes back, and it does not count in the pool that starts again", async () => {
    const { eng, updates, gpu } = await adopted();
    gpu.land();
    await settle();
    fire(250); // a round is out, from a pool of 110
    eng.reset();
    expect(gpu.pool).toBe(0);
    gpu.land(); // it comes back after the reset
    await settle();
    expect(updates).toHaveLength(2);
    expect(gpu.pool).toBe(0);
    expect(pending.size).toBe(0);
    eng.step();
    gpu.land();
    await settle();
    expect(updates[2]).toMatchObject({ engine: GPU, pool_size: 10 });
    // The tier is still the engine in use, and its record is kept.
    expect(updates[2].tierTrials).toEqual([{ tier: GPU, pulsesPerSec: 1e9, adopted: true }]);
    expect(FakeWorker.made).toHaveLength(1);
  });
});

describe("a tier that throws", () => {
  it("while the run runs: the record says it reverted, and the worker's loop takes over", async () => {
    const { updates, gpu } = await adopted();
    gpu.fail("device lost");
    await settle();
    expect(gpu.disposed).toBe(true);
    expect(FakeWorker.made).toHaveLength(2);
    expect(FakeWorker.made[1].sent).toEqual(["config", "start"]);
    FakeWorker.made[1].answer(0, 5e7);
    expect(updates[1].engine).toBe("Worker (CPU)");
    expect(updates[1].tierTrials[0]).toMatchObject({ tier: GPU, adopted: false });
    expect(updates[1].tierTrials[0].error).toMatch(/adopted, then failed mid-run and reverted to the CPU worker: Error: device lost/);
  });

  it("on a Step: the worker is asked for the round the tier owed, and starts no loop", async () => {
    const { eng, gpu } = await adopted();
    eng.pause();
    gpu.land();
    await settle();
    eng.step();
    gpu.fail("device lost");
    await settle();
    expect(FakeWorker.made).toHaveLength(2);
    expect(FakeWorker.made[1].sent).toEqual(["config", "step"]);
    expect(pending.size).toBe(0);
  });
});

describe("leaving the page", () => {
  it("while the tier is being tried: it is disposed of, not adopted, and no round is asked of it", async () => {
    const updates: Bb84Update[] = [];
    const eng = new Bb84Engine((u) => updates.push(u));
    eng.start();
    FakeWorker.made[0].answer(100, 1);
    fire(1300);
    await settle();
    eng.dispose();
    made[0].land(); // the trial's round comes back to a page that has gone
    await settle();
    expect(made[0].disposed).toBe(true);
    expect(made[0].asked).toBe(1);
    expect(updates).toHaveLength(1);
    expect(pending.size).toBe(0);
  });

  it("with a round out: nothing is reported when it comes back", async () => {
    const { eng, updates, gpu } = await adopted();
    eng.dispose();
    gpu.land();
    await settle();
    expect(updates).toHaveLength(1);
    expect(gpu.disposed).toBe(true);
    expect(pending.size).toBe(0);
  });
});
