/**
 * `/bb84?seed=N` gives the same rounds on every visit, on every tier.
 *
 * Until 2026-12-14 it did on one tier of four. The engine drew the run's seeds and handed
 * them to the WASM kernel alone: the CPU worker seeded its generator from the clock when it
 * loaded, and both GPU tiers drew a seed from Math.random() for every round, so the same
 * address gave another QBER on each visit on those three (`?seed=7`, one Step on the
 * worker: 1.39 % on one visit and 1.53 % on the next) while the page said
 * `reproducible: true`. Round i of the run is now drawn from roundSeed(seed, i) whichever
 * tier runs it.
 *
 * Each tier is run here as the page runs it, through the engine (bb84Sim.ts), on two
 * "visits": two engines made anew for the same seed, whose rounds must be the same, and a
 * third for another seed, whose rounds must not.
 *
 *   - The worker is the worker module itself (bb84.worker.ts), loaded anew for each
 *     visit, with a scope that hands its messages to the engine.
 *   - The WASM kernel is the real one.
 *   - There is no WebGPU and no WebGL2 in the test runner, so each GPU tier is the real
 *     class (bb84Gpu.ts, bb84Gl.ts) on a stand-in device that computes what the shader
 *     computes by the CPU replay (bb84Channel.ts, countsFromGpuRound and
 *     countsFromGlRound) from the uniforms the class writes. That the replay IS the
 *     shader, for the seed it is given, is what scripts/bb84_shader_replay_check.py holds
 *     in a browser; what is held here is that the class and the engine hand the shader
 *     the run's seed and nothing else.
 *
 * Across tiers: the worker and the kernel run the same generator, so their rounds for a
 * seed are the same, number for number and pulse for pulse. A GPU tier runs another
 * generator: its rounds are another sample of the same channel, the same in expectation
 * (bb84Channel.test.ts holds the statistics) and not in value.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  advanceKeyPool, countsFromGlRound, countsFromGpuRound, f32Thresholds, framesFromGlRound, framesFromGpuRound,
  roundQber, type ChannelCfg,
} from "./bb84Channel";
import { Bb84Gl } from "./bb84Gl";
import { BB84_GPU_THREADS, Bb84Gpu } from "./bb84Gpu";
import { Bb84Engine, type Bb84Update } from "./bb84Sim";
import { framesFromWorkerRound, referenceRound } from "./bb84Wasm";
import { BB84_KERNEL_WASM_BYTES } from "./generated/bb84KernelWasm";
import { BUNDLED_PARAMS, bundledChannel } from "./keyrate";
import { roundSeed } from "./runSeed";

const ABORT = BUNDLED_PARAMS.qberThresholdAbort;
/** The bundled channel in rounds of 20,000 pulses: small enough to replay a GPU round on the CPU in a test. */
const CFG = { ...bundledChannel(), eveOn: false, eveProb: 1.0, pulsesPerRound: 20_000, qberAbort: ABORT };
const WASM_TIER = `WASM (Rust, ${BB84_KERNEL_WASM_BYTES} B)`;
const GPU_TIER = "WebGPU (compute shader)";
const GL_TIER = "WebGL2 (GPGPU)";

/** The numbers a reader sees of a round: everything but its speed and the record of the tiers. */
const numbers = (u: Bb84Update) => ({ qber: u.qber, pool_size: u.pool_size, frames: u.frames, engine: u.engine,
                                      round: u.round, roundSeed: u.roundSeed });
const settle = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };

/** window.setTimeout, fired by hand: the engine's loop and its trial of the tiers wait on it. */
let pending: Map<number, { fn: () => void; ms: number }>;
let nextTimer: number;
const fire = (ms: number) => { for (const [id, t] of [...pending]) if (t.ms === ms) { pending.delete(id); t.fn(); } };
const realClearTimeout = globalThis.clearTimeout;

/**
 * The worker module as the page's Worker: each `new Worker` loads bb84.worker.ts anew, its
 * posts reach the engine's onmessage, and the engine's posts reach its handler, in order and
 * at once once it has loaded. The module keeps its state in module scope, so it is loaded
 * anew for every worker the engine makes. `slow` reports a speed of one pulse a second, so
 * that any tier tried beats it. The loop's own interval is the test's to fire, and never is
 * here: a round of the worker is a Step's.
 */
async function workerClass(slow = false) {
  const loads: Promise<unknown>[] = [];
  class ModuleWorker {
    onmessage: ((ev: { data: unknown }) => void) | null = null;
    terminated = false;
    private send: ((data: unknown) => void) | null = null;
    private queue: unknown[] = [];
    constructor() {
      const scope: { postMessage: (m: Record<string, unknown>) => void; onmessage: ((ev: { data: unknown }) => void) | null } = {
        postMessage: (m) => {
          if (!this.terminated) this.onmessage?.({ data: slow ? { ...m, pulsesPerSec: 1 } : m });
        },
        onmessage: null,
      };
      loads.push((async () => {
        vi.resetModules();
        vi.stubGlobal("self", scope);
        await import("./bb84.worker");
        this.send = (data: unknown) => scope.onmessage!({ data });
        for (const m of this.queue.splice(0)) this.send(m);
      })());
    }
    postMessage(m: unknown) {
      if (this.terminated) return;
      if (this.send) this.send(m); else this.queue.push(m);
    }
    /** Ends it as a Worker is ended: nothing it was sent after is run, and nothing it posts after arrives. */
    terminate() { this.terminated = true; }
  }
  return { ModuleWorker, loaded: () => Promise.all(loads) };
}

/** A GPUBuffer: its bytes, mapped when read. */
class FakeBuffer {
  bytes: Uint8Array;
  constructor(size: number) { this.bytes = new Uint8Array(size); }
  async mapAsync() {}
  getMappedRange() { return this.bytes.buffer.slice(0); }
  unmap() {}
}

/**
 * A WebGPU device that runs BB84_WGSL by its CPU replay: a dispatch reads the uniforms the
 * class wrote (the thresholds, e_d, Eve's probability, the pulses per invocation and the
 * seed), checks they are the channel's, and adds what countsFromGpuRound gives for that
 * seed to the counters. The seed of every dispatch is recorded.
 */
function fakeGpuDevice(cfg: ChannelCfg, seeds: number[]) {
  const t = f32Thresholds(cfg);
  const device = {
    createShaderModule: () => ({}),
    createComputePipeline: () => ({ getBindGroupLayout: () => ({}) }),
    createBuffer: ({ size }: { size: number }) => new FakeBuffer(size),
    createBindGroup: ({ entries }: { entries: { binding: number; resource: { buffer: FakeBuffer } }[] }) => ({ entries }),
    queue: {
      writeBuffer: (buf: FakeBuffer, offset: number, data: ArrayBuffer | ArrayBufferView) => {
        const src = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        buf.bytes.set(src, offset);
      },
      submit: (cmds: { run: () => void }[]) => { for (const c of cmds) c.run(); },
    },
    createCommandEncoder: () => {
      const ops: (() => void)[] = [];
      let bind: { entries: { binding: number; resource: { buffer: FakeBuffer } }[] } | null = null;
      return {
        beginComputePass: () => ({
          setPipeline: () => {},
          setBindGroup: (_: number, g: typeof bind) => { bind = g; },
          dispatchWorkgroups: (groups: number) => ops.push(() => {
            const params = bind!.entries.find((e) => e.binding === 0)!.resource.buffer.bytes.buffer;
            const counters = bind!.entries.find((e) => e.binding === 1)!.resource.buffer;
            const f = new Float32Array(params, 0, 4);
            const [ppt, seed] = new Uint32Array(params, 16, 2);
            expect([f[0], f[1], f[2], f[3]]).toEqual([t.signal, Math.fround(cfg.eD), t.click, Math.fround(cfg.eveOn ? cfg.eveProb : 0)]);
            seeds.push(seed);
            const c = countsFromGpuRound(cfg, seed, ppt, groups * 64);
            const u = new Uint32Array(counters.bytes.buffer);
            u[0] += c.sifted; u[1] += c.errors;
          }),
          end: () => {},
        }),
        copyBufferToBuffer: (src: FakeBuffer, so: number, dst: FakeBuffer, d: number, size: number) =>
          ops.push(() => dst.bytes.set(src.bytes.subarray(so, so + size), d)),
        finish: () => ({ run: () => { for (const op of ops) op(); } }),
      };
    },
    destroy: () => {},
  };
  return device;
}

/**
 * A WebGL2 context that runs BB84_GLSL_VS by its CPU replay: a draw of vertices `first` to
 * `first + count - 1` adds what countsFromGlRound gives for the uniform seed to the first
 * bin, and readPixels reads the bins back. The seed of every draw is recorded.
 */
function fakeGl(cfg: ChannelCfg, seeds: number[]) {
  const t = f32Thresholds(cfg);
  const uniforms: Record<string, number> = {};
  let bins: { sifted: number; errors: number } = { sifted: 0, errors: 0 };
  const C = { VERTEX_SHADER: 1, FRAGMENT_SHADER: 2, COMPILE_STATUS: 3, LINK_STATUS: 4, TEXTURE_2D: 5, RGBA32F: 6, RGBA: 7,
              FLOAT: 8, TEXTURE_MIN_FILTER: 9, TEXTURE_MAG_FILTER: 10, NEAREST: 11, FRAMEBUFFER: 12, COLOR_ATTACHMENT0: 13,
              FRAMEBUFFER_COMPLETE: 14, COLOR_BUFFER_BIT: 15, BLEND: 16, ONE: 17, POINTS: 18 };
  return {
    ...C,
    getExtension: () => ({}),
    createShader: () => ({}), shaderSource: () => {}, compileShader: () => {}, getShaderParameter: () => true,
    createProgram: () => ({}), attachShader: () => {}, linkProgram: () => {}, getProgramParameter: () => true,
    getUniformLocation: (_: unknown, name: string) => name,
    createTexture: () => ({}), bindTexture: () => {}, texImage2D: () => {}, texParameteri: () => {},
    createFramebuffer: () => ({}), bindFramebuffer: () => {}, framebufferTexture2D: () => {},
    checkFramebufferStatus: () => C.FRAMEBUFFER_COMPLETE,
    viewport: () => {}, clearColor: () => {}, clear: () => { bins = { sifted: 0, errors: 0 }; },
    useProgram: () => {}, enable: () => {}, disable: () => {}, blendFunc: () => {},
    uniform1ui: (loc: string, v: number) => { uniforms[loc] = v; },
    uniform1f: (loc: string, v: number) => { uniforms[loc] = Math.fround(v); },
    drawArrays: (_mode: number, first: number, count: number) => {
      expect([uniforms.uSignal, uniforms.uClick, uniforms.uED, uniforms.uEveProb])
        .toEqual([t.signal, t.click, Math.fround(cfg.eD), Math.fround(cfg.eveOn ? cfg.eveProb : 0)]);
      seeds.push(uniforms.uSeed);
      const c = countsFromGlRound(cfg, uniforms.uSeed, count, first);
      bins = { sifted: bins.sifted + c.sifted, errors: bins.errors + c.errors };
    },
    readPixels: (_x: number, _y: number, _w: number, _h: number, _f: number, _ty: number, out: Float32Array) => {
      out.fill(0);
      out[0] = bins.sifted; out[1] = bins.errors;
    },
    deleteProgram: () => {}, deleteFramebuffer: () => {}, deleteTexture: () => {},
  };
}

type Tier = "worker" | "wasm" | "webgpu" | "webgl2";

/**
 * One visit to `/bb84?seed=<seed>`: an engine made anew, on the tier asked for, and `steps`
 * Steps once that tier runs the rounds. For the three tiers that are adopted, a Step has the
 * worker run round 0 at a speed any tier beats, Run starts the run and the tiers' trial is
 * fired, the tier is adopted and runs round 1; Pause then stops the loop, and the Steps
 * follow.
 */
async function visit(tier: Tier, seed: number, steps: number) {
  pending = new Map();
  nextTimer = 1;
  const gpuSeeds: number[] = [];
  const glSeeds: number[] = [];
  const workers = await workerClass(tier !== "worker");
  vi.stubGlobal("Worker", workers.ModuleWorker);
  vi.stubGlobal("window", {
    setTimeout: (fn: () => void, ms: number) => { const id = nextTimer++; pending.set(id, { fn, ms }); return id; },
    location: { search: `?seed=${seed}` },
  });
  vi.stubGlobal("clearTimeout", (id: unknown) => {
    if (typeof id === "number" && pending.delete(id)) return;
    realClearTimeout(id as Parameters<typeof realClearTimeout>[0]);
  });
  // The worker's loop: set, and never fired here.
  vi.stubGlobal("setInterval", () => 1);
  vi.stubGlobal("clearInterval", () => {});
  if (tier === "webgpu") {
    vi.stubGlobal("navigator", { gpu: { requestAdapter: async () => ({ requestDevice: async () => fakeGpuDevice(CFG, gpuSeeds) }) } });
    vi.stubGlobal("GPUBufferUsage", { UNIFORM: 1, COPY_DST: 2, STORAGE: 4, COPY_SRC: 8, MAP_READ: 16 });
    vi.stubGlobal("GPUMapMode", { READ: 1 });
  }
  if (tier === "webgl2") {
    vi.stubGlobal("document", { createElement: () => ({ width: 0, height: 0, getContext: () => fakeGl(CFG, glSeeds) }) });
  }
  // A GPU tier that wins its trial is adopted before the WASM kernel is tried, and the kernel is adopted only when
  // neither GPU tier can be made, as here when the test makes neither.
  const updates: Bb84Update[] = [];
  const eng = new Bb84Engine((u) => updates.push(u));
  eng.setConfig(CFG);
  const until = async (n: number) => {
    for (let k = 0; k < 400 && updates.length < n; k++) { await settle(); await new Promise((r) => setTimeout(r, 2)); }
    expect(updates.length, `round ${n} did not arrive`).toBeGreaterThanOrEqual(n);
  };
  eng.step();
  await workers.loaded();
  await until(1);
  if (tier === "worker") {
    for (let i = 1; i < steps; i++) { eng.step(); await until(i + 1); }
  } else {
    eng.start();
    fire(1300);
    await until(2);
    eng.pause();
    for (let i = 0; i < steps; i++) { eng.step(); await until(3 + i); }
  }
  eng.dispose();
  vi.unstubAllGlobals();
  return { updates, gpuSeeds, glSeeds, seed: eng.seed };
}

beforeEach(() => {
  vi.spyOn(console, "info").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("the CPU worker", () => {
  it("?seed=7, Step twice: the same two rounds on a second visit, and other rounds with ?seed=8", async () => {
    const a = await visit("worker", 7, 2);
    const b = await visit("worker", 7, 2);
    const c = await visit("worker", 8, 2);
    expect(a.updates.map((u) => u.engine)).toEqual(["Worker (CPU)", "Worker (CPU)"]);
    expect(b.updates.map(numbers)).toEqual(a.updates.map(numbers));
    expect(c.updates.map((u) => u.qber)).not.toEqual(a.updates.map((u) => u.qber));
    expect(c.updates.map((u) => u.frames)).not.toEqual(a.updates.map((u) => u.frames));
    // Rounds 0 and 1 of the seed, each the reference loop's round for its seed.
    expect(a.updates.map((u) => [u.round, u.roundSeed])).toEqual([[0, roundSeed(7, 0)], [1, roundSeed(7, 1)]]);
    let pool = 0;
    for (const u of a.updates) {
      const r = referenceRound(u.roundSeed, CFG);
      pool = advanceKeyPool(pool, r.sifted, r.qber, ABORT);
      expect([u.qber, u.pool_size]).toEqual([r.qber, pool]);
      expect(u.frames).toEqual(framesFromWorkerRound(u.roundSeed, CFG, 16));
    }
  });
});

describe("the WASM kernel", () => {
  it("adopted after the worker's round 0: rounds 1 to 3 the same on a second visit, other rounds with another seed", async () => {
    const a = await visit("wasm", 7, 2);
    const b = await visit("wasm", 7, 2);
    const c = await visit("wasm", 8, 2);
    expect(a.updates.map((u) => u.engine)).toEqual(["Worker (CPU)", WASM_TIER, WASM_TIER, WASM_TIER]);
    expect(b.updates.map(numbers)).toEqual(a.updates.map(numbers));
    expect(c.updates.slice(1).map((u) => u.qber)).not.toEqual(a.updates.slice(1).map((u) => u.qber));
    expect(a.updates.map((u) => u.round)).toEqual([0, 1, 2, 3]);
  });

  it("gives the round the worker gives for the same seed, number for number and pulse for pulse", async () => {
    const wasm = await visit("wasm", 7, 2);
    const worker = await visit("worker", 7, 4);
    // The pools differ only in where each run's rounds began, so the rounds are compared as rounds.
    const round = (u: Bb84Update) => ({ qber: u.qber, frames: u.frames, round: u.round, roundSeed: u.roundSeed });
    expect(wasm.updates.map(round)).toEqual(worker.updates.map(round));
    expect(wasm.updates.map((u) => u.pool_size)).toEqual(worker.updates.map((u) => u.pool_size));
  });
});

describe("the WebGPU tier, on a device that runs the shader by its CPU replay", () => {
  it("is handed the run's seed for each round, and gives the same rounds on a second visit", async () => {
    const a = await visit("webgpu", 7, 2);
    const b = await visit("webgpu", 7, 2);
    const c = await visit("webgpu", 8, 2);
    expect(a.updates.map((u) => u.engine)).toEqual(["Worker (CPU)", GPU_TIER, GPU_TIER, GPU_TIER]);
    expect(b.updates.map(numbers)).toEqual(a.updates.map(numbers));
    expect(c.updates.slice(1).map((u) => u.qber)).not.toEqual(a.updates.slice(1).map((u) => u.qber));
    // The dispatches: the trial's probe, no round of the run, and then rounds 1, 2 and 3 of the seed.
    expect(a.gpuSeeds.slice(1)).toEqual([1, 2, 3].map((i) => roundSeed(7, i)));
    expect(a.gpuSeeds[0]).not.toBe(b.gpuSeeds[0]);
    // Each round is the replay of its seed: the counters' QBER, and the frames of invocation 0.
    const ppt = Math.max(1, Math.floor(CFG.pulsesPerRound / BB84_GPU_THREADS));
    for (const u of a.updates.slice(1)) {
      const c0 = countsFromGpuRound(CFG, u.roundSeed, ppt, BB84_GPU_THREADS);
      expect(u.qber).toBe(roundQber(c0.sifted, c0.errors));
      expect(u.frames).toEqual(framesFromGpuRound(CFG, u.roundSeed, ppt, 16));
    }
  });

  it("the class's own round: the same seed twice gives the same round, and another seed another", async () => {
    const seeds: number[] = [];
    vi.stubGlobal("navigator", { gpu: { requestAdapter: async () => ({ requestDevice: async () => fakeGpuDevice(CFG, seeds) }) } });
    vi.stubGlobal("GPUBufferUsage", { UNIFORM: 1, COPY_DST: 2, STORAGE: 4, COPY_SRC: 8, MAP_READ: 16 });
    vi.stubGlobal("GPUMapMode", { READ: 1 });
    const gpu = new Bb84Gpu();
    expect(await gpu.init()).toBe(true);
    const one = await gpu.runRound(CFG, roundSeed(7, 0));
    const again = await gpu.runRound(CFG, roundSeed(7, 0));
    const other = await gpu.runRound(CFG, roundSeed(7, 1));
    expect(seeds).toEqual([roundSeed(7, 0), roundSeed(7, 0), roundSeed(7, 1)]);
    expect([again.qber, again.frames]).toEqual([one.qber, one.frames]);
    expect([other.qber, other.frames]).not.toEqual([one.qber, one.frames]);
  });
});

describe("the WebGL2 tier, on a context that runs the shader by its CPU replay", () => {
  it("is handed the run's seed for each round, and gives the same rounds on a second visit", async () => {
    const a = await visit("webgl2", 7, 2);
    const b = await visit("webgl2", 7, 2);
    const c = await visit("webgl2", 8, 2);
    expect(a.updates.map((u) => u.engine)).toEqual(["Worker (CPU)", GL_TIER, GL_TIER, GL_TIER]);
    expect(b.updates.map(numbers)).toEqual(a.updates.map(numbers));
    expect(c.updates.slice(1).map((u) => u.qber)).not.toEqual(a.updates.slice(1).map((u) => u.qber));
    expect(a.glSeeds.slice(1)).toEqual([1, 2, 3].map((i) => roundSeed(7, i)));
    for (const u of a.updates.slice(1)) {
      const c0 = countsFromGlRound(CFG, u.roundSeed, CFG.pulsesPerRound);
      expect(u.qber).toBe(roundQber(c0.sifted, c0.errors));
      expect(u.frames).toEqual(framesFromGlRound(CFG, u.roundSeed, CFG.pulsesPerRound, 16));
    }
  });

  it("the class's own round: the same seed twice gives the same round, and another seed another", () => {
    const seeds: number[] = [];
    vi.stubGlobal("document", { createElement: () => ({ width: 0, height: 0, getContext: () => fakeGl(CFG, seeds) }) });
    const gl = new Bb84Gl();
    expect(gl.init()).toBe(true);
    const one = gl.runRound(CFG, roundSeed(7, 0));
    const again = gl.runRound(CFG, roundSeed(7, 0));
    const other = gl.runRound(CFG, roundSeed(7, 1));
    expect(seeds).toEqual([roundSeed(7, 0), roundSeed(7, 0), roundSeed(7, 1)]);
    expect([again.qber, again.frames]).toEqual([one.qber, one.frames]);
    expect([other.qber, other.frames]).not.toEqual([one.qber, one.frames]);
  });
});

describe("without ?seed=", () => {
  it("each visit draws its own seed, so two visits give other rounds, as before", async () => {
    const run = async () => {
      const workers = await workerClass();
      vi.stubGlobal("Worker", workers.ModuleWorker);
      vi.stubGlobal("window", { setTimeout: () => 0, location: { search: "" } });
      const updates: Bb84Update[] = [];
      const eng = new Bb84Engine((u) => updates.push(u));
      eng.setConfig(CFG);
      eng.step();
      await workers.loaded();
      for (let k = 0; k < 20 && updates.length < 1; k++) await new Promise((r) => setTimeout(r, 5));
      eng.dispose();
      vi.unstubAllGlobals();
      return { seed: eng.seed, u: updates[0] };
    };
    const a = await run();
    const b = await run();
    expect(a.seed).not.toBe(b.seed);
    expect(a.u.roundSeed).toBe(roundSeed(a.seed, 0));
    expect(b.u.frames).not.toEqual(a.u.frames);
  });
});
