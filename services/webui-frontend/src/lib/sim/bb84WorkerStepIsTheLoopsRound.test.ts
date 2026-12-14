/**
 * A stepped round of /bb84's CPU worker is the round its loop runs, asked for once.
 *
 * The page's Step (2026-12-13) sends the worker a "step" message. The worker was a loop
 * and nothing else until then, so the question a reader of the diff should be able to
 * answer without reading it is whether a stepped round is computed any differently from
 * a tick of the loop. It is not, and this holds it: the worker module itself is loaded
 * here, with a scope that records what it posts, the test's clock and the test's timers.
 *
 * The worker seeds its generator from the clock when it loads, so a clock set here pins
 * the seed, and its first round can be compared with numbers that were measured before
 * Step existed: wasmAgreesWithWorker.test.ts records, for seed 12345 on its baseline
 * channel, 9537 sifted bits and 138 errors, and for seed 999 with Eve at 1.0, 2424 and
 * 647. A stepped round must give exactly those, as a tick does.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { advanceKeyPool, KEY_POOL_DRAIN_PER_ROUND } from "./bb84Channel";
import { referenceRound } from "./bb84Wasm";

/** The constant the worker mixes into the clock for its seed (bb84.worker.ts). */
const SEED_MIX = 0x9e3779b9;
/** A clock whose low 32 bits give the worker this seed. */
const clockFor = (seed: number) => (seed ^ SEED_MIX) >>> 0;

const ABORT = 0.11;
const BASELINE = { etaTotal: 0.2, mu: 0.5, eD: 0.015, Y0: 1e-6, eveOn: false, eveProb: 0, pulsesPerRound: 200_000, qberAbort: ABORT };
const EVE = { etaTotal: 0.05, mu: 0.5, eD: 0.03, Y0: 1e-5, eveOn: true, eveProb: 1.0, pulsesPerRound: 200_000, qberAbort: ABORT };

interface Posted {
  type: string; qber: number | null; pool_size: number; engine: string; pulsesPerSec: number;
  frames: { i: number; alice_bit: number; alice_basis: number; bob_basis: number; bob_bit: number; basis_match: boolean }[];
}

/** The worker module, loaded anew with its generator seeded from `seed`. */
async function worker(seed: number) {
  vi.resetModules();
  const posted: Posted[] = [];
  const scope: { postMessage: (m: Posted) => void; onmessage: ((ev: { data: unknown }) => void) | null } = {
    postMessage: (m) => posted.push(m), onmessage: null,
  };
  vi.stubGlobal("self", scope);
  vi.setSystemTime(clockFor(seed));
  await import("./bb84.worker");
  expect(scope.onmessage, "the worker set no message handler").toBeTypeOf("function");
  return { posted, send: (data: unknown) => scope.onmessage!({ data }) };
}
/** What the page keeps of a round: everything but the time it took. */
const numbers = (m: Posted) => ({ qber: m.qber, pool_size: m.pool_size, frames: m.frames, engine: m.engine });

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("a stepped round", () => {
  it("is one round, with the counts measured for its seed before Step existed", async () => {
    const w = await worker(12345);
    w.send({ type: "config", params: BASELINE });
    w.send({ type: "step" });
    expect(w.posted).toHaveLength(1);
    const [m] = w.posted;
    expect(m.type).toBe("frames");
    expect(m.engine).toBe("Worker (CPU)");
    // 9537 sifted, 138 errors: the header of wasmAgreesWithWorker.test.ts, and the reference loop's own count.
    expect(referenceRound(12345, BASELINE)).toMatchObject({ sifted: 9537, errors: 138 });
    expect(m.qber).toBe(138 / 9537);
    expect(m.pool_size).toBe(advanceKeyPool(0, 9537, 138 / 9537, ABORT));
    expect(m.frames).toHaveLength(16);
    for (const f of m.frames) expect(f.basis_match).toBe(f.alice_basis === f.bob_basis);
  });

  it("is the round a tick of the loop gives a worker loaded at the same clock", async () => {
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

  it("draws from the loop's generator and adds to the loop's pool: step, step is tick, tick", async () => {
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
    // Two rounds, not one round twice: the second goes on in the stream, and the pool goes on from the first.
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
    // 2424 sifted, 647 errors with Eve at 1.0: the same header.
    expect(w.posted[0].qber).toBe(647 / 2424);
    expect(w.posted[0].qber!).toBeGreaterThan(ABORT);
    expect(w.posted[0].pool_size).toBe(0);
    expect(advanceKeyPool(1000, 2424, 647 / 2424, ABORT)).toBe(1000 - KEY_POOL_DRAIN_PER_ROUND);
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
