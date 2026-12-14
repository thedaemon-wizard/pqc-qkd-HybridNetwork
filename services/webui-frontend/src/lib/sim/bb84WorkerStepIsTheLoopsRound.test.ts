/**
 * A stepped round of /bb84's CPU worker is the round its loop runs, asked for once.
 *
 * The page's Step (2026-12-13) sends the worker a "step" message. The worker was a loop
 * and nothing else until then, so the question a reader of the diff should be able to
 * answer without reading it is whether a stepped round is computed any differently from
 * a tick of the loop. It is not, and this holds it: the worker module itself is loaded
 * here, with a scope that records what it posts, the test's clock and the test's timers.
 *
 * Since 2026-12-14 the worker draws round i of the run from `roundSeed(base, i)`
 * (runSeed.ts), told the base seed, the round it starts at and its pool by the engine's
 * "resume" message; until then it seeded its generator from the clock when it loaded and
 * ran on, and the page's `?seed=` did not reach it. Here the worker is told the base the
 * page's `?seed=12345` gives, so its first round is round 0 of that run: drawn from
 * roundSeed(12345, 0) = 2258480790, it sifts 9507 bits with 145 errors on the baseline
 * channel of wasmAgreesWithWorker.test.ts, and with `?seed=999` and Eve at 1.0, from
 * roundSeed(999, 0) = 3452913412, 2399 and 630. Those are the new numbers of a stepped
 * round; the clock-seeded worker of before gave 9537 and 138, and 2424 and 647, for
 * generators started at 12345 and 999 themselves. A stepped round must give exactly
 * these, as a tick does.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { advanceKeyPool, KEY_POOL_DRAIN_PER_ROUND } from "./bb84Channel";
import { framesFromWorkerRound, referenceRound } from "./bb84Wasm";
import { roundSeed } from "./runSeed";

const ABORT = 0.11;
const BASELINE = { etaTotal: 0.2, mu: 0.5, eD: 0.015, Y0: 1e-6, eveOn: false, eveProb: 0, pulsesPerRound: 200_000, qberAbort: ABORT };
const EVE = { etaTotal: 0.05, mu: 0.5, eD: 0.03, Y0: 1e-5, eveOn: true, eveProb: 1.0, pulsesPerRound: 200_000, qberAbort: ABORT };

interface Posted {
  type: string; qber: number | null; pool_size: number; engine: string; pulsesPerSec: number;
  round: number; seed: number;
  frames: { i: number; alice_bit: number; alice_basis: number; bob_basis: number; bob_bit: number; basis_match: boolean }[];
}

/** The worker module, loaded anew and told the run's base seed `base`, as the engine tells it: from round 0, pool empty. */
async function worker(base: number) {
  vi.resetModules();
  const posted: Posted[] = [];
  const scope: { postMessage: (m: Posted) => void; onmessage: ((ev: { data: unknown }) => void) | null } = {
    postMessage: (m) => posted.push(m), onmessage: null,
  };
  vi.stubGlobal("self", scope);
  await import("./bb84.worker");
  expect(scope.onmessage, "the worker set no message handler").toBeTypeOf("function");
  const send = (data: unknown) => scope.onmessage!({ data });
  send({ type: "resume", base, from: 0, pool: 0 });
  return { posted, send };
}
/** What the page keeps of a round: everything but the time it took. */
const numbers = (m: Posted) => ({ qber: m.qber, pool_size: m.pool_size, frames: m.frames, engine: m.engine,
                                  round: m.round, seed: m.seed });

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("a stepped round", () => {
  it("is round 0 of the run's seed, with the counts recorded for it", async () => {
    const w = await worker(12345);
    w.send({ type: "config", params: BASELINE });
    w.send({ type: "step" });
    expect(w.posted).toHaveLength(1);
    const [m] = w.posted;
    expect(m.type).toBe("frames");
    expect(m.engine).toBe("Worker (CPU)");
    expect(m.round).toBe(0);
    expect(m.seed).toBe(roundSeed(12345, 0));
    expect(m.seed).toBe(2258480790);
    // 9507 sifted, 145 errors: the reference loop's own count for that seed, which the WASM kernel gives too.
    expect(referenceRound(m.seed, BASELINE)).toMatchObject({ sifted: 9507, errors: 145 });
    expect(m.qber).toBe(145 / 9507);
    expect(m.pool_size).toBe(advanceKeyPool(0, 9507, 145 / 9507, ABORT));
    expect(m.frames).toHaveLength(16);
    // The pulses the WASM tier's table shows for the same seed are these.
    expect(m.frames).toEqual(framesFromWorkerRound(m.seed, BASELINE, 16));
    for (const f of m.frames) expect(f.basis_match).toBe(f.alice_basis === f.bob_basis);
  });

  it("is the round a tick of the loop gives a worker told the same seed", async () => {
    const stepped = await worker(12345);
    stepped.send({ type: "config", params: BASELINE });
    stepped.send({ type: "step" });

    const looped = await worker(12345);
    looped.send({ type: "config", params: BASELINE });
    looped.send({ type: "start" });
    expect(looped.posted).toHaveLength(0); // the loop's first round is a tick away
    vi.advanceTimersByTime(250);
    expect(looped.posted).toHaveLength(1);
    expect(numbers(looped.posted[0])).toEqual(numbers(stepped.posted[0]));
  });

  it("draws the loop's rounds and adds to the loop's pool: step, step is tick, tick", async () => {
    const stepped = await worker(2026);
    stepped.send({ type: "config", params: BASELINE });
    stepped.send({ type: "step" });
    stepped.send({ type: "step" });

    const looped = await worker(2026);
    looped.send({ type: "config", params: BASELINE });
    looped.send({ type: "start" });
    vi.advanceTimersByTime(500);

    expect(stepped.posted).toHaveLength(2);
    expect(looped.posted.map(numbers)).toEqual(stepped.posted.map(numbers));
    // Two rounds, not one round twice: the second is round 1 of the seed, and the pool goes on from the first.
    expect(stepped.posted.map((m) => [m.round, m.seed])).toEqual([[0, roundSeed(2026, 0)], [1, roundSeed(2026, 1)]]);
    expect(stepped.posted[1].frames).not.toEqual(stepped.posted[0].frames);
    expect(stepped.posted[1].pool_size).toBeGreaterThan(stepped.posted[0].pool_size);
  });

  it("and a step between ticks is the round the next tick would have been", async () => {
    const mixed = await worker(7);
    mixed.send({ type: "config", params: BASELINE });
    mixed.send({ type: "start" });
    vi.advanceTimersByTime(250);
    mixed.send({ type: "stop" });
    mixed.send({ type: "step" });
    mixed.send({ type: "start" });
    vi.advanceTimersByTime(250);
    // Stopped before the next worker is loaded: the two share this test's timers and its `self`.
    mixed.send({ type: "stop" });
    const got = mixed.posted.map(numbers);

    const looped = await worker(7);
    looped.send({ type: "config", params: BASELINE });
    looped.send({ type: "start" });
    vi.advanceTimersByTime(750);

    expect(got).toHaveLength(3);
    expect(got).toEqual(looped.posted.map(numbers));
  });

  it("starts no loop: after it nothing more is posted", async () => {
    const w = await worker(12345);
    w.send({ type: "config", params: BASELINE });
    w.send({ type: "step" });
    vi.advanceTimersByTime(5000);
    expect(w.posted).toHaveLength(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("above the abort ceiling adds nothing to the pool, as a tick's does not", async () => {
    const w = await worker(999);
    w.send({ type: "config", params: EVE });
    w.send({ type: "step" });
    // 2399 sifted, 630 errors with Eve at 1.0: round 0 of ?seed=999, from roundSeed(999, 0) = 3452913412.
    expect(w.posted[0].seed).toBe(3452913412);
    expect(referenceRound(3452913412, EVE)).toMatchObject({ sifted: 2399, errors: 630 });
    expect(w.posted[0].qber).toBe(630 / 2399);
    expect(w.posted[0].qber!).toBeGreaterThan(ABORT);
    expect(w.posted[0].pool_size).toBe(0);
    expect(advanceKeyPool(1000, 2424, 647 / 2424, ABORT)).toBe(1000 - KEY_POOL_DRAIN_PER_ROUND);
  });
});

describe("the run's seed reaches the worker", () => {
  it("the same seed gives the same rounds on a second visit, and another seed other rounds", async () => {
    const twice = async (base: number) => {
      const w = await worker(base);
      w.send({ type: "config", params: BASELINE });
      w.send({ type: "step" });
      w.send({ type: "step" });
      return w.posted.map(numbers);
    };
    const first = await twice(7);
    expect(await twice(7)).toEqual(first);
    const other = await twice(8);
    expect(other.map((m) => m.qber)).not.toEqual(first.map((m) => m.qber));
    expect(other.map((m) => m.frames)).not.toEqual(first.map((m) => m.frames));
  });

  it("whatever the clock: the clock no longer seeds a round", async () => {
    vi.setSystemTime(1);
    const a = await worker(7);
    a.send({ type: "config", params: BASELINE });
    a.send({ type: "step" });
    vi.setSystemTime(2_000_000_000_000);
    const b = await worker(7);
    b.send({ type: "config", params: BASELINE });
    b.send({ type: "step" });
    expect(numbers(b.posted[0])).toEqual(numbers(a.posted[0]));
  });

  it("a worker made after other rounds goes on from the round and the pool it is told", async () => {
    // As a worker made when an adopted tier threw mid-run: round 5 next, the pool where the tier left it.
    const w = await worker(7);
    w.send({ type: "config", params: BASELINE });
    w.send({ type: "resume", base: 7, from: 5, pool: 1000 });
    w.send({ type: "step" });
    const [m] = w.posted;
    const want = referenceRound(roundSeed(7, 5), BASELINE);
    expect([m.round, m.seed]).toEqual([5, roundSeed(7, 5)]);
    expect(m.qber).toBe(want.qber);
    expect(m.pool_size).toBe(advanceKeyPool(1000, want.sifted, want.qber, ABORT));
  });
});

describe("the loop, as it was", () => {
  it("runs a round on each tick while it is started, and none once it is stopped", async () => {
    const w = await worker(12345);
    w.send({ type: "config", params: BASELINE });
    w.send({ type: "start" });
    w.send({ type: "start" }); // a second start sets no second interval
    vi.advanceTimersByTime(1000);
    expect(w.posted).toHaveLength(4);
    w.send({ type: "stop" });
    vi.advanceTimersByTime(1000);
    expect(w.posted).toHaveLength(4);
    expect(vi.getTimerCount()).toBe(0);
  });
});
