/**
 * The clock and the memory of /cv-qkd's run: Run, Pause, Step and Reset, one interval at
 * most, no block queued behind another, a stale block dropped, and a store that counts.
 * The blocks are runBlock's own, computed here on the test's thread, and the timers are
 * the test's, so each tick is one the test fires.
 */
import { describe, expect, it } from "vitest";

import { KEY_BITS, RUN_DEFAULTS, linkAt, runBlock, type BlockResult, type RunSettings } from "./cvqkdRun";
import { CvRunner, EMPTY_RUN, HISTORY_BLOCKS, type Compute, type RunRequest, type RunState, type Timers } from "./cvqkdRunner";
import { PAGE_DEFAULTS, PAGE_LENGTH_KM } from "./cvqkdWdm";

const LINK = linkAt(PAGE_DEFAULTS, PAGE_LENGTH_KM, true);
const SEED = 20261213;

class FakeTimers implements Timers {
  ticks = new Map<number, { tick: () => void; ms: number }>();
  private next = 1;
  set = 0;
  cleared = 0;
  setInterval(tick: () => void, ms: number) { this.set++; const id = this.next++; this.ticks.set(id, { tick, ms }); return id; }
  clearInterval(handle: unknown) { this.cleared++; this.ticks.delete(handle as number); }
  fire() { for (const t of [...this.ticks.values()]) t.tick(); }
}

/** A runner whose blocks are computed at once, and one whose blocks wait to be released. */
function runner(settings: RunSettings = RUN_DEFAULTS, held = false) {
  const timers = new FakeTimers();
  const states: RunState[] = [];
  const asked: RunRequest[] = [];
  const waiting: { request: RunRequest; resolve: (b: BlockResult) => void; reject: (e: Error) => void }[] = [];
  const compute: Compute = (request) => {
    asked.push(request);
    if (!held) return Promise.resolve(runBlock(request.link, request.settings, request.seed, request.index));
    return new Promise((resolve, reject) => waiting.push({ request, resolve, reject }));
  };
  const r = new CvRunner(compute, (s) => states.push(s), timers);
  r.configure(LINK, settings, SEED);
  const release = (i = 0) => {
    const w = waiting.splice(i, 1)[0];
    w.resolve(runBlock(w.request.link, w.request.settings, w.request.seed, w.request.index));
  };
  return { r, timers, states, asked, waiting, release };
}
const settle = () => new Promise<void>((resolve) => { queueMicrotask(() => queueMicrotask(resolve)); });

describe("Run, Pause, Step and Reset", () => {
  it("starts with nothing: no block, no bit, not running", () => {
    const { r } = runner();
    expect(r.snapshot).toEqual(EMPTY_RUN);
    expect(EMPTY_RUN).toMatchObject({ running: false, blocks: 0, storeBits: 0, keys: 0, last: null, error: null });
  });

  it("Run computes a block at once and one more per tick, on one interval", async () => {
    const { r, timers } = runner();
    r.run(1000);
    expect(r.snapshot.running).toBe(true);
    await settle();
    expect(r.snapshot.blocks).toBe(1);
    timers.fire();
    await settle();
    timers.fire();
    await settle();
    expect(r.snapshot.blocks).toBe(3);
    expect(r.snapshot.history.map((h) => h.n)).toEqual([1, 2, 3]);
    r.run(1000);
    r.run(250);
    expect([timers.set, timers.ticks.size]).toEqual([1, 1]);
  });

  it("Pause clears the interval and keeps what was computed; Step computes one block and leaves the run paused", async () => {
    const { r, timers } = runner();
    r.run(1000);
    await settle();
    r.pause();
    expect([r.snapshot.running, timers.ticks.size, r.snapshot.blocks]).toEqual([false, 0, 1]);
    timers.fire();
    await settle();
    expect(r.snapshot.blocks).toBe(1);
    r.step();
    await settle();
    expect([r.snapshot.running, r.snapshot.blocks, timers.ticks.size]).toEqual([false, 2, 0]);
  });

  it("Reset goes back to before block 1, and the same seed then gives the same blocks", async () => {
    const { r } = runner();
    r.step();
    await settle();
    r.step();
    await settle();
    const before = r.snapshot.history.map((h) => [h.n, h.transmittance, h.xi, h.finalBits]);
    r.reset();
    expect(r.snapshot).toEqual(EMPTY_RUN);
    r.step();
    await settle();
    r.step();
    await settle();
    expect(r.snapshot.history.map((h) => [h.n, h.transmittance, h.xi, h.finalBits])).toEqual(before);
  });

  it("a change of speed changes the interval and nothing else", async () => {
    const { r, timers } = runner();
    r.setPeriod(250);
    expect(timers.set).toBe(0);
    r.run(1000);
    await settle();
    r.setPeriod(250);
    expect([...timers.ticks.values()].map((t) => t.ms)).toEqual([250]);
    expect([r.snapshot.running, r.snapshot.blocks]).toEqual([true, 1]);
  });

  it("a new link, block or seed starts over at block 1 and goes on running if it was", async () => {
    const { r, timers, asked } = runner();
    r.run(1000);
    await settle();
    timers.fire();
    await settle();
    r.configure({ ...LINK, vA: 5 }, RUN_DEFAULTS, SEED);
    expect([r.snapshot.running, r.snapshot.blocks, r.snapshot.storeBits, timers.ticks.size]).toEqual([true, 0, 0, 1]);
    timers.fire();
    await settle();
    expect(asked[asked.length - 1]).toMatchObject({ index: 0, link: { vA: 5 } });
    expect(r.snapshot.history.map((h) => h.n)).toEqual([1]);
  });

  it("dispose clears the interval, and nothing is computed or reported after it", async () => {
    const { r, timers, states, asked } = runner();
    r.run(1000);
    await settle();
    const [reported, computed] = [states.length, asked.length];
    r.dispose();
    expect(timers.ticks.size).toBe(0);
    r.run(1000);
    r.step();
    timers.fire();
    await settle();
    expect([states.length, asked.length, timers.set]).toEqual([reported, computed, 1]);
  });
});

describe("a block that takes longer than a tick", () => {
  it("is not queued behind: a tick while one is being computed asks for nothing", async () => {
    const { r, timers, asked, release } = runner(RUN_DEFAULTS, true);
    r.run(250);
    timers.fire();
    timers.fire();
    expect(asked.length).toBe(1);
    release();
    await settle();
    expect(r.snapshot.blocks).toBe(1);
    timers.fire();
    expect(asked.map((a) => a.index)).toEqual([0, 1]);
  });

  it("is dropped if the run was reset or set anew while it was being computed", async () => {
    const { r, asked, release } = runner(RUN_DEFAULTS, true);
    r.step();
    r.reset();
    r.step();
    expect(asked.map((a) => a.index)).toEqual([0, 0]);
    release(0);
    await settle();
    expect(r.snapshot.blocks).toBe(0);
    release(0);
    await settle();
    expect(r.snapshot.blocks).toBe(1);
  });

  it("is dropped at Pause, so nothing arrives after it, and the next Step asks for that same block", async () => {
    const { r, asked, release, waiting } = runner(RUN_DEFAULTS, true);
    r.run(1000);
    expect(asked.map((a) => a.index)).toEqual([0]);
    r.pause();
    release(0);
    await settle();
    expect([r.snapshot.blocks, r.snapshot.running]).toEqual([0, false]);
    r.step();
    expect(asked.map((a) => a.index)).toEqual([0, 0]);
    release(waiting.length - 1);
    await settle();
    expect(r.snapshot.blocks).toBe(1);
  });

  it("stops the run and says why if it cannot be computed", async () => {
    const { r, timers, waiting } = runner(RUN_DEFAULTS, true);
    r.run(1000);
    waiting[0].reject(new Error("the worker failed"));
    await settle();
    expect(r.snapshot).toMatchObject({ running: false, error: "the worker failed", blocks: 0 });
    expect(timers.ticks.size).toBe(0);
    r.run(1000);
    expect(r.snapshot.error).toBeNull();
  });
});

describe("what it keeps", () => {
  it("counts each block's bits into the store, and the keys of 256 bits they would fill", async () => {
    const { r } = runner();
    let bits = 0;
    for (let i = 0; i < 4; i++) {
      r.step();
      await settle();
      bits += r.snapshot.last!.finalBits;
      expect(r.snapshot.last!.finalBits).toBeGreaterThan(0);
    }
    expect(r.snapshot.storeBits).toBe(bits);
    expect(r.snapshot.keys).toBe(Math.floor(bits / KEY_BITS));
    expect([r.snapshot.blocks, r.snapshot.keyed]).toEqual([4, 4]);
  });

  it("counts a block without key as a block, and adds nothing for it", async () => {
    const { r } = runner({ ...RUN_DEFAULTS, blockSymbols: 1e5 });
    r.step();
    await settle();
    expect(r.snapshot).toMatchObject({ blocks: 1, keyed: 0, storeBits: 0, keys: 0 });
    expect(r.snapshot.history[0]).toMatchObject({ n: 1, rate: 0, finalBits: 0, reason: "rate" });
  });

  it("pools every block's disclosed pairs, so the pooled bounds narrow as the blocks add up", async () => {
    const { r } = runner();
    const widths: number[] = [];
    for (let i = 0; i < 9; i++) {
      r.step();
      await settle();
      const p = r.snapshot.pooled!;
      expect(p.pairs).toBe((i + 1) * 5e7);
      widths.push(p.xiMax! - p.xiMin!);
    }
    for (let i = 1; i < widths.length; i++) expect(widths[i]).toBeLessThan(widths[i - 1]);
    // Nine blocks' pairs: a third of one block's width, to the few per cent the estimates move it.
    expect(widths[8] / widths[0]).toBeGreaterThan(0.31);
    expect(widths[8] / widths[0]).toBeLessThan(0.36);
    const last = r.snapshot.history[8];
    expect([last.pooledXi, last.pooledXiMax]).toEqual([r.snapshot.pooled!.xi, r.snapshot.pooled!.xiMax]);
  });

  it(`keeps the last ${HISTORY_BLOCKS} blocks for the figures and counts them all`, async () => {
    const { r } = runner({ ...RUN_DEFAULTS, blockSymbols: 1e10 });
    for (let i = 0; i < HISTORY_BLOCKS + 5; i++) {
      r.step();
      await settle();
    }
    expect(r.snapshot.blocks).toBe(HISTORY_BLOCKS + 5);
    expect(r.snapshot.history.length).toBe(HISTORY_BLOCKS);
    expect([r.snapshot.history[0].n, r.snapshot.history[HISTORY_BLOCKS - 1].n]).toEqual([6, HISTORY_BLOCKS + 5]);
  });
});
