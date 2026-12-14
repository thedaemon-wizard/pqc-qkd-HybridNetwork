/**
 * BB84 Monte-Carlo on WebGPU — optional GPU accelerator for the
 * per-pulse simulation. A WGSL compute shader runs millions of pulses in
 * parallel, accumulating sifted/error counts with atomicAdd. Falls back to the
 * CPU Web Worker (bb84.worker.ts) when WebGPU is unavailable. Per the
 * diagnose-before-fallback protocol, init() distinguishes "no GPU" (expected →
 * caller uses the Worker) from an implementation error (thrown → investigate).
 *
 * The shader returns counts only, so the photon table is reconstructed by
 * replaying invocation 0 of the same round on the CPU (bb84Channel.ts). Those
 * are the pulses the GPU actually simulated; it previously showed an unrelated
 * Math.random() sample instead.
 */
import { advanceKeyPool, f32Thresholds, framesFromGpuRound, type ChannelCfg, roundQber } from "./bb84Channel";
export interface Bb84Cfg {
  /** eta_total, and the signal's mean photon number mu (source.intensity_signal_mu). */
  etaTotal: number; mu: number; eD: number; Y0: number;
  eveOn: boolean; eveProb: number; pulsesPerRound: number;
  /** protocol.qber_threshold_abort: rounds above it distil no key. */
  qberAbort: number;
}
export interface RoundResult {
  qber: number | null; pool_size: number; pulsesPerSec: number;
  frames: { i: number; alice_bit: number; alice_basis: number;
            bob_basis: number; bob_bit: number; basis_match: boolean }[];
}

/**
 * The compute shader. Exported for `scripts/bb84_shader_replay_check.py`,
 * which runs this exact text in a browser and compares its counters with the
 * replay in bb84Channel.ts.
 *
 * `pSignal` is 1 - exp(-eta mu) and `pClick` that plus Y0 (Q_mu, docs/keyrate.md
 * section 2), both computed on the CPU in f64 by `clickThresholds` and rounded
 * once to f32 by the uniform write, so the shader does no arithmetic on them.
 */
export const BB84_WGSL = /* wgsl */ `
struct Params {
  pSignal  : f32,        // 1 - exp(-eta mu)
  eD       : f32,
  pClick   : f32,        // pSignal + Y0
  eveProb  : f32,        // 0 when Eve is off
  pulsesPerThread : u32,
  seed     : u32,
};
@group(0) @binding(0) var<uniform> P : Params;
@group(0) @binding(1) var<storage, read_write> counters : array<atomic<u32>, 2>; // [sifted, errors]

// xorshift32 PRNG state per invocation
fn nextu(state: ptr<function, u32>) -> u32 {
  var x = *state;
  x = x ^ (x << 13u);
  x = x ^ (x >> 17u);
  x = x ^ (x << 5u);
  *state = x;
  return x;
}
fn nextf(state: ptr<function, u32>) -> f32 {
  return f32(nextu(state)) / 4294967296.0;
}
fn nextbit(state: ptr<function, u32>) -> u32 {
  return select(0u, 1u, nextf(state) < 0.5);
}

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid : vec3<u32>) {
  var state : u32 = P.seed ^ (gid.x * 2654435761u + 1u);
  if (state == 0u) { state = 1u; }
  var sifted : u32 = 0u;
  var errors : u32 = 0u;
  for (var i : u32 = 0u; i < P.pulsesPerThread; i = i + 1u) {
    let u = nextf(&state);
    if (u >= P.pClick) { continue; }
    let aBit = nextbit(&state);
    let aBasis = nextbit(&state);
    var bBasis : u32;
    var bBit : u32;
    if (u >= P.pSignal) {
      // background click: Bob's own random bit, e0 = 1/2
      bBasis = nextbit(&state);
      bBit = nextbit(&state);
    } else {
      var carriedBit = aBit;
      var carriedBasis = aBasis;
      if (P.eveProb > 0.0 && nextf(&state) < P.eveProb) {
        let eBasis = nextbit(&state);
        var eBit = aBit;
        if (eBasis != aBasis) { eBit = nextbit(&state); }
        carriedBit = eBit;
        carriedBasis = eBasis;
      }
      bBasis = nextbit(&state);
      if (bBasis == carriedBasis) {
        if (nextf(&state) < P.eD) { bBit = carriedBit ^ 1u; } else { bBit = carriedBit; }
      } else {
        bBit = nextbit(&state);
      }
    }
    if (aBasis == bBasis) {
      sifted = sifted + 1u;
      if (aBit != bBit) { errors = errors + 1u; }
    }
  }
  atomicAdd(&counters[0], sifted);
  atomicAdd(&counters[1], errors);
}
`;

export const BB84_GPU_THREADS = 16384;   // 256 workgroups × 64 — millions of pulses/dispatch
const THREADS = BB84_GPU_THREADS;

export class Bb84Gpu {
  private device: GPUDevice | null = null;
  private pipeline: GPUComputePipeline | null = null;
  private paramBuf!: GPUBuffer;
  private countBuf!: GPUBuffer;
  private readBuf!: GPUBuffer;
  private bind!: GPUBindGroup;
  private pool = 0;

  /** Returns true if WebGPU initialised; false if unavailable (use the Worker).
   *  Throws on an actual implementation error (per diagnose-before-fallback). */
  async init(): Promise<boolean> {
    const gpu = (navigator as any).gpu as GPU | undefined;
    if (!gpu) return false;                       // capability miss → caller uses Worker
    const adapter = await gpu.requestAdapter();
    if (!adapter) return false;
    this.device = await adapter.requestDevice();  // errors here propagate (real failure)
    const mod = this.device.createShaderModule({ code: BB84_WGSL });
    this.pipeline = this.device.createComputePipeline({
      layout: "auto", compute: { module: mod, entryPoint: "main" } });
    this.paramBuf = this.device.createBuffer({
      size: 24, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
    this.countBuf = this.device.createBuffer({
      size: 8, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST });
    this.readBuf = this.device.createBuffer({
      size: 8, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
    this.bind = this.device.createBindGroup({
      layout: this.pipeline.getBindGroupLayout(0),
      entries: [
        { binding: 0, resource: { buffer: this.paramBuf } },
        { binding: 1, resource: { buffer: this.countBuf } },
      ] });
    return true;
  }

  /**
   * One dispatch of the shader with an explicit seed, returning its counters.
   *
   * `runRound` is this with the round's seed. Public so that
   * `scripts/bb84_shader_replay_check.py` can run the shader through this
   * same uniform layout and compare it with `countsFromGpuRound`.
   */
  async countsForSeed(cfg: Bb84Cfg, seed: number, pulsesPerThread: number):
    Promise<{ sifted: number; errors: number }> {
    const d = this.device!;
    // uniforms: 3×f32 + f32 + u32 + u32. The Float32Array is the one rounding
    // of each threshold to f32, the same `f32Thresholds` the replay uses.
    const t = f32Thresholds(cfg);
    const ab = new ArrayBuffer(24);
    new Float32Array(ab, 0, 4).set([t.signal, cfg.eD, t.click, cfg.eveOn ? cfg.eveProb : 0]);
    new Uint32Array(ab, 16, 2).set([pulsesPerThread, seed >>> 0]);
    d.queue.writeBuffer(this.paramBuf, 0, ab);
    d.queue.writeBuffer(this.countBuf, 0, new Uint32Array([0, 0]));

    const enc = d.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(this.pipeline!);
    pass.setBindGroup(0, this.bind);
    pass.dispatchWorkgroups(THREADS / 64);
    pass.end();
    enc.copyBufferToBuffer(this.countBuf, 0, this.readBuf, 0, 8);
    d.queue.submit([enc.finish()]);
    await this.readBuf.mapAsync(GPUMapMode.READ);
    const [sifted, errors] = new Uint32Array(this.readBuf.getMappedRange().slice(0));
    this.readBuf.unmap();
    return { sifted, errors };
  }

  /**
   * One round, drawn from `seed`: the shader seeds invocation `id`'s generator
   * with `seed ^ (id * 2654435761 + 1)`, so every pulse of the round is a
   * function of the seed, the invocation and its place in that invocation's
   * loop, and nothing else. The engine passes the run's seed for the round
   * (runSeed.ts, `roundSeed`). Until 2026-12-14 this drew its own seed from
   * Math.random(), so a page opened with `?seed=` gave other rounds on this
   * tier on every visit.
   */
  async runRound(cfg: Bb84Cfg, seed: number): Promise<RoundResult> {
    const pulsesPerThread = Math.max(1, Math.floor(cfg.pulsesPerRound / THREADS));
    const totalPulses = pulsesPerThread * THREADS;
    seed >>>= 0;
    const t0 = performance.now();
    const { sifted, errors } = await this.countsForSeed(cfg, seed, pulsesPerThread);
    const dt = Math.max(performance.now() - t0, 1e-3);

    const qber = roundQber(sifted, errors);
    this.pool = advanceKeyPool(this.pool, sifted, qber, cfg.qberAbort);
    return {
      qber, pool_size: this.pool,
      pulsesPerSec: Math.round(totalPulses / (dt / 1000)),
      frames: framesFromGpuRound(cfg as ChannelCfg, seed, pulsesPerThread, 16),
    };
  }

  /** Continue from the pool the previous tier reached, so adoption does not reset it. */
  seedPool(bits: number) { this.pool = bits; }

  dispose() { this.device?.destroy?.(); this.device = null; }
}
