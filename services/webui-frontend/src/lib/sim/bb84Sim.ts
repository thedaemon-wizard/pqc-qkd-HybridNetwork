/**
 * BB84 engine controller. Streams {qber, pool_size, frames} to the
 * page (same shape the old /ws/frames delivered) plus the active engine name and
 * throughput. Engine selection is ADAPTIVE and measured:
 *
 *   1. On Run, start on the CPU Web Worker at once (instant data, never blocks UI).
 *   2. Try the GPU tiers in order — WebGPU (compute) then WebGL2 (GPGPU) — and
 *      benchmark each one round. Adopt a GPU tier ONLY if it is measurably faster
 *      than the CPU Worker (≥15% margin); otherwise keep the Worker.
 *
 * So a missing GPU, or a slow software rasteriser (SwiftShader), never degrades
 * performance — the demo always runs at the fastest available client-side speed.
 * Diagnose-before-fallback: real init/shader errors are logged verbatim.
 *
 * The run is the page's to control, as /cv-qkd's is (2026-12-13): `start` is
 * Run, `pause` stops asking for rounds and keeps the pool, the engine in use
 * and the tiers' record, `step` asks the engine in use for one round, and
 * `reset` goes back to before the first round. None of them touches a round's
 * arithmetic: a stepped round is the loop's round, asked for once.
 *
 * Every round is drawn from the run's seed. Round i of the run (from 0, counted
 * over whichever tiers ran the rounds before it) is drawn from
 * `roundSeed(seed, i)` (runSeed.ts) on every tier: the CPU worker, the WASM
 * kernel and both shaders take that seed and draw nothing else. So the same
 * `?seed=` gives the same rounds on every visit, on the same tier. Until
 * 2026-12-14 only the WASM kernel did: the worker seeded itself from the clock
 * and both shaders from Math.random(), while the page said `reproducible: true`.
 * The worker and the kernel run the same generator and give the same round for
 * the same seed; a shader's round is another sample of the same channel from
 * that seed (bb84Channel.ts).
 */
import { Bb84Gpu, type Bb84Cfg } from "./bb84Gpu";
import { Bb84Gl } from "./bb84Gl";
import { Bb84Wasm, framesFromWorkerRound } from "./bb84Wasm";
import { BB84_KERNEL_WASM_BYTES, bb84KernelWasm } from "./generated/bb84KernelWasm";
import { BUNDLED_PARAMS, bundledChannel } from "./keyrate";
import { drawSeed, roundSeed, seedFromLocation } from "./runSeed";
import { advanceKeyPool, PULSES_PER_ROUND } from "./bb84Channel";

/** The WASM tier's name, with the kernel's size read from the generated module. */
const WASM_TIER = `WASM (Rust, ${BB84_KERNEL_WASM_BYTES} B)`;

export interface Bb84Frame {
  i: number; alice_bit: number; alice_basis: number;
  bob_basis: number; bob_bit: number; basis_match: boolean;
}
/**
 * What happened when a GPU tier was tried.
 *
 * The selection was measured and then thrown away: the outcome went to
 * `console.info` and nowhere else, so the page showed `Worker (CPU)` with
 * nothing to say that WebGPU had been built, initialised and benchmarked.
 * Measured on the deployed demo 2026-08-28, five consecutive rounds:
 *
 *     [bb84] WebGPU 33M/s <= Worker 42M/s -- keeping Worker
 *     [bb84] WebGPU 50M/s <= Worker 61M/s -- keeping Worker
 *
 * A reader with the page open concludes the compute-shader path does not
 * exist. It does, it ran, and it lost on this hardware -- which is a result,
 * not an absence, and exactly the kind of thing this project otherwise puts on
 * screen. The same defect `/benchmarks` had with `skr_provenance`.
 */
export interface TierTrial {
  tier: string;
  /** Benchmarked rate, or null when the tier could not be initialised. */
  pulsesPerSec: number | null;
  adopted: boolean;
  /** Present only when init or the benchmark threw. Never a bare "failed". */
  error?: string;
}

export interface Bb84Update {
  /** Null for a round that sifted nothing: no QBER was measured. */
  qber: number | null; pool_size: number; frames: Bb84Frame[];
  engine: string; pulsesPerSec: number;
  /** The round's place in the run, from 0, and the seed it was drawn from: `roundSeed(run seed, round)`. */
  round: number; roundSeed: number;
  /** Empty until the upgrade pass has run; never undefined. */
  tierTrials: TierTrial[];
  /** The CPU rate the tiers were compared against, once known. */
  workerPulsesPerSec: number | null;
}

// Derived from the one bundled parameter set, not restated. These used to be
// literals describing a channel 6.3x more lossy than the configured one.
const DEFAULT_CFG: Bb84Cfg = {
  ...bundledChannel(),
  eveOn: false, eveProb: 1.0, pulsesPerRound: PULSES_PER_ROUND,
  qberAbort: BUNDLED_PARAMS.qberThresholdAbort,
};
const UPGRADE_MARGIN = 1.15;       // a GPU tier must beat the CPU by ≥15% to be used

export class Bb84Engine {
  private cfg: Bb84Cfg = { ...DEFAULT_CFG };
  private worker: Worker | null = null;
  private gpu: Bb84Gpu | null = null;
  private gl: Bb84Gl | null = null;
  private wasm: Bb84Wasm | null = null;
  private wasmPool = 0;
  /**
   * The pool size last emitted, whichever tier produced it. An adopted tier
   * continues from here: each tier kept its own pool from 0, so adopting a
   * faster one dropped the chart from the worker's value to near zero -- the
   * pool depended on which accelerator won, which it must not.
   */
  private lastPool = 0;
  /**
   * The run's seed: the one the page passes (its `?seed=`, or one it drew for
   * the visit), else the address's, else one drawn here. Round i is drawn from
   * `roundSeed(seed, i)` on whichever tier runs it.
   */
  readonly seed: number;
  /** The next round's place in the run: one more than the last emitted, 0 after a Reset. */
  private round = 0;
  private running = false;
  private upgraded = false;
  /** Every tier tried, in order, with the rate it achieved. Surfaced. */
  private trials: TierTrial[] = [];
  private gpuTimer: number | null = null;
  /** The one delayed call of tryUpgrade, so that Pause can cancel it and a later Run set it again. */
  private upgradeTimer: number | null = null;
  /** True once the tiers have been tried: a Run after a Pause does not try them again. */
  private benchmarked = false;
  /** A WebGPU round is on its way: the tier's buffers serve one round at a time. */
  private gpuBusy = false;
  /** A stepped round has been asked of the worker and is not back: another Step asks for nothing. */
  private stepAwaited = false;
  /** Counts resets, so that a round asked for before one is dropped when it comes back after it. */
  private epoch = 0;
  private disposed = false;
  private workerPps = 0;
  private onUpdate: (u: Bb84Update) => void;

  constructor(onUpdate: (u: Bb84Update) => void, opts: { seed?: number } = {}) {
    this.onUpdate = onUpdate;
    this.seed = (opts.seed ?? seedFromLocation() ?? drawSeed()) >>> 0;
  }

  setConfig(partial: Partial<Bb84Cfg>) {
    this.cfg = { ...this.cfg, ...partial };
    if (this.worker) this.worker.postMessage({ type: "config", params: this.cfg });
  }

  /** Run: the engine in use starts its loop, and the faster tiers are tried once. */
  async start() {
    if (this.running || this.disposed) return;
    this.running = true;
    // The CPU Worker unless a tier was adopted before a Pause: instant data.
    if (this.gpu) this.gpuLoop("WebGPU (compute shader)");
    else if (this.gl) this.glLoop("WebGL2 (GPGPU)");
    else if (this.wasm) this.wasmLoop(WASM_TIER);
    else this.startWorker();
    // After the Worker reports its rate, try to upgrade to a faster GPU tier.
    if (!this.benchmarked && this.upgradeTimer === null) {
      this.upgradeTimer = window.setTimeout(() => { this.upgradeTimer = null; this.tryUpgrade(); }, 1300);
    }
  }

  /**
   * Pause: no further round is asked for. The pool, the engine in use and the
   * tiers' record stay as they are, so Run goes on from here; a round already
   * being computed still arrives.
   */
  pause() {
    if (!this.running) return;
    this.running = false;
    if (this.gpuTimer !== null) { clearTimeout(this.gpuTimer); this.gpuTimer = null; }
    if (this.upgradeTimer !== null) { clearTimeout(this.upgradeTimer); this.upgradeTimer = null; }
    this.worker?.postMessage({ type: "stop" });
  }

  /**
   * Step: one round from the engine in use, with the run paused. It is the
   * round that engine's loop runs, asked for once. A round already on its way
   * is not asked for twice.
   */
  step() {
    if (this.disposed) return;
    this.pause();
    if (this.gpu) {
      // Run pressed while the stepped round is on its way finds the tier busy
      // and starts no loop, so the loop is started when that round is back. A
      // tier that threw has handed the run to the Worker, which owes the round.
      if (!this.gpuBusy) {
        void this.gpuOnce("WebGPU (compute shader)").then((ok) => {
          if (this.running) this.gpuLoop("WebGPU (compute shader)");
          else if (!ok && !this.disposed) this.stepWorker();
        });
      }
    } else if (this.gl) {
      if (!this.glRound("WebGL2 (GPGPU)")) this.stepWorker();
    } else if (this.wasm) {
      if (!this.wasmRound(WASM_TIER)) this.stepWorker();
    } else {
      this.stepWorker();
    }
  }

  /**
   * Reset: back to before the first round, paused. The pool's count starts
   * again from nothing and the rounds from round 0 of the same seed, so the
   * same rounds come again on the same tier; the engine in use and
   * the tiers' record are kept, since the machine is the same. The CPU worker
   * is ended with its pool and whatever round it was computing, and the next
   * Run or Step makes another.
   */
  reset() {
    this.pause();
    this.epoch++;
    this.stopWorker();
    this.lastPool = 0;
    this.wasmPool = 0;
    this.gpu?.seedPool(0);
    this.gl?.seedPool(0);
    this.round = 0;
  }

  /**
   * Record one tier's outcome, at most once.
   *
   * Deduplicated by tier because the failure paths overlap: a `dispose()` that
   * throws after a successful benchmark lands in the same `catch` as an
   * `init()` that threw, and a second push for the same tier both duplicated
   * the React key and showed the reader that tier twice, once with a rate and
   * once with an error.
   */
  private record(t: TierTrial) {
    if (this.trials.some((x) => x.tier === t.tier)) return;
    this.trials.push(t);
  }

  /** Benchmark WebGPU then WebGL2; adopt whichever clearly beats the CPU Worker. */
  private async tryUpgrade() {
    if (!this.running || this.upgraded || this.benchmarked) return;
    this.benchmarked = true;
    const target = Math.max(this.workerPps, 1) * UPGRADE_MARGIN;
    const GPU = "WebGPU (compute shader)";
    const GL = "WebGL2 (GPGPU)";
    const WASM = WASM_TIER;

    try {                                                 // ── WebGPU ──
      const gpu = new Bb84Gpu();
      if (await gpu.init()) {
        // A benchmark probe, from no round of the run: see the WASM probe below.
        const r = await gpu.runRound(this.cfg, drawSeed());
        if (r.pulsesPerSec >= target) {
          this.record({ tier: GPU, pulsesPerSec: r.pulsesPerSec, adopted: true });
          this.adoptGpu(gpu); return;
        }
        this.record({ tier: GPU, pulsesPerSec: r.pulsesPerSec, adopted: false });
        console.info(`[bb84] WebGPU ${fmt(r.pulsesPerSec)} ≤ Worker ${fmt(this.workerPps)} — keeping Worker`);
        gpu.dispose();
      } else {
        // init() returning false is "this browser has no WebGPU", which is a
        // different fact from "the shader threw" and must not read the same.
        this.record({ tier: GPU, pulsesPerSec: null, adopted: false,
                      error: "not available in this browser" });
      }
    } catch (e) {
      this.record({ tier: GPU, pulsesPerSec: null, adopted: false, error: String(e) });
      console.warn("[bb84] WebGPU init/bench failed — investigate before relying on fallback:", e);
    }

    try {                                                 // ── WebGL2 GPGPU ──
      const gl = new Bb84Gl();
      if (gl.init()) {
        const r = gl.runRound(this.cfg, drawSeed());      // one benchmark probe
        if (r.pulsesPerSec >= target) {
          this.record({ tier: GL, pulsesPerSec: r.pulsesPerSec, adopted: true });
          this.adoptGl(gl); return;
        }
        this.record({ tier: GL, pulsesPerSec: r.pulsesPerSec, adopted: false });
        console.info(`[bb84] WebGL ${fmt(r.pulsesPerSec)} ≤ Worker ${fmt(this.workerPps)} — keeping Worker`);
        gl.dispose();
      } else {
        this.record({ tier: GL, pulsesPerSec: null, adopted: false,
                      error: "not available in this browser" });
      }
    } catch (e) {
      this.record({ tier: GL, pulsesPerSec: null, adopted: false, error: String(e) });
      console.warn("[bb84] WebGL init/bench failed — investigate before relying on fallback:", e);
    }

    // ── WASM ──
    //
    // Last, not first. The GPU tiers can win by a large factor when they win at
    // all; WASM competes with an already-JIT-compiled hot loop, so it is the
    // least likely to clear the 15 % margin. Trying it last keeps the common
    // case cheap. It is here because docs/decisions.md rejected WASM on bundle
    // cost without measuring, and the artefact turned out to be 907 bytes
    // (1090 since 2026-12-12).
    try {
      const wasm = new Bb84Wasm();
      if (await wasm.init(bb84KernelWasm())) {
        const t0 = performance.now();
        // Benchmark probe, deliberately NOT a round of the run: it runs a
        // variable number of times depending on which tiers are probed, so
        // drawing it from the run's seeds would make a pinned seed's output
        // depend on the machine's GPU support. The same holds of the two
        // GPU probes above.
        wasm.runRound(drawSeed(), this.cfg);
        const dt = Math.max(performance.now() - t0, 1e-3);
        const pps = Math.round(this.cfg.pulsesPerRound / (dt / 1000));
        if (pps >= target) {
          this.record({ tier: WASM, pulsesPerSec: pps, adopted: true });
          this.adoptWasm(wasm); return;
        }
        this.record({ tier: WASM, pulsesPerSec: pps, adopted: false });
        console.info(`[bb84] WASM ${fmt(pps)} ≤ Worker ${fmt(this.workerPps)} — keeping Worker`);
      } else {
        this.record({ tier: WASM, pulsesPerSec: null, adopted: false,
                      error: "WebAssembly not available in this browser" });
      }
    } catch (e) {
      this.record({ tier: WASM, pulsesPerSec: null, adopted: false, error: String(e) });
      console.warn("[bb84] WASM init/bench failed — investigate before relying on fallback:", e);
    }
    // else: keep the CPU Worker (already running)
  }

  /**
   * Attach the selection record to every update, so the page can show it. The
   * next round is the one after this one, whichever tier runs it.
   */
  private emit(u: Omit<Bb84Update, "tierTrials" | "workerPulsesPerSec">) {
    this.lastPool = u.pool_size;
    this.round = u.round + 1;
    this.onUpdate({ ...u, tierTrials: [...this.trials],
                    workerPulsesPerSec: this.workerPps || null });
  }

  /**
   * A tier that was adopted and then threw mid-run is no longer adopted.
   *
   * The revert path set `upgraded = false` and restarted the CPU worker but
   * left the trial record saying `adopted: true`, so the page rendered
   * "WebGPU (compute shader) 100.0M/s -- adopted" in green next to a badge
   * reading "Worker (CPU)", and the export said the same. `tryUpgrade()` is
   * scheduled once and never re-runs, so that contradiction was permanent for
   * the page load. Precisely the defect this record was added to prevent, with
   * the sign flipped and a citable artefact attached to it.
   */
  private revertTier(tier: string, e: unknown) {
    for (const t of this.trials) {
      if (t.tier === tier && t.adopted) {
        t.adopted = false;
        t.error = `adopted, then failed mid-run and reverted to the CPU worker: ${String(e)}`;
      }
    }
  }

  /**
   * Adopt the WASM tier.
   *
   * Unlike the GPU tiers this one returns only counts, not frames -- the module
   * allocates nothing and owns no memory, which is why it is about a kilobyte. The
   * frame strip is cosmetic (16 rows), so it keeps coming from the worker's
   * last update rather than inventing rows the kernel did not produce.
   */
  private adoptWasm(wasm: Bb84Wasm) {
    if (this.disposed) return;                // the page was left while the tier was tried
    this.upgraded = true; this.wasm = wasm; this.stopWorker();
    this.wasmPool = this.lastPool;
    this.wasmLoop(WASM_TIER);
  }

  private adoptGpu(gpu: Bb84Gpu) {
    if (this.disposed) { gpu.dispose(); return; }
    this.upgraded = true; this.gpu = gpu; this.stopWorker();
    gpu.seedPool(this.lastPool);
    this.gpuLoop("WebGPU (compute shader)");
  }
  private adoptGl(gl: Bb84Gl) {
    if (this.disposed) { gl.dispose(); return; }
    this.upgraded = true; this.gl = gl; this.stopWorker();
    gl.seedPool(this.lastPool);
    this.glLoop("WebGL2 (GPGPU)");
  }

  /**
   * The WASM round loop.
   *
   * Pool advance goes through the SAME `advanceKeyPool` the worker and both GPU
   * tiers use, rather than a local accumulation. A first draft kept its own
   * counter and would have made the key pool depend on which accelerator won a
   * benchmark -- the one number on this page that must not.
   *
   * Frames come from `framesFromWorkerRound`: the kernel returns counts only
   * (that is why it is about a kilobyte and allocates nothing), and it runs the
   * worker's generator pulse for pulse, so the worker's loop for the same seed
   * gives the pulses it simulated. Until 2026-12-14 they were replayed with the
   * shaders' generator, `framesFromGpuRound`, which is not the kernel's: the
   * rows beside a WASM round's QBER were pulses no tier had run.
   */
  private wasmLoop(engine: string) {
    if (!this.running || !this.wasm) return;
    if (!this.wasmRound(engine)) return;
    if (this.running) this.gpuTimer = window.setTimeout(() => this.wasmLoop(engine), 250);
  }

  /** One WASM round, emitted. False when the tier threw and the run went back to the Worker. */
  private wasmRound(engine: string): boolean {
    if (!this.wasm) return false;
    try {
      const round = this.round;
      const seed = roundSeed(this.seed, round);
      const t0 = performance.now();
      const r = this.wasm.runRound(seed, this.cfg);
      const dt = Math.max(performance.now() - t0, 1e-3);
      this.wasmPool = advanceKeyPool(this.wasmPool, r.sifted, r.qber, this.cfg.qberAbort);
      this.emit({
        qber: r.qber,
        pool_size: this.wasmPool,
        frames: framesFromWorkerRound(seed, this.cfg, 16),
        engine,
        pulsesPerSec: Math.round(this.cfg.pulsesPerRound / (dt / 1000)),
        round, roundSeed: seed,
      });
      return true;
    } catch (e) {
      console.warn("[bb84] WASM runRound failed — reverting to Worker:", e);
      this.revertTier(engine, e);
      this.wasm = null; this.upgraded = false; this.startWorker(); return false;
    }
  }

  private async gpuLoop(engine: string) {
    if (!this.running || !this.gpu || this.gpuBusy) return;
    if (!(await this.gpuOnce(engine))) return;
    if (this.running && this.gpu) this.gpuTimer = window.setTimeout(() => this.gpuLoop(engine), 250);
  }

  /**
   * One WebGPU round, emitted. False when the tier threw and the run went back
   * to the Worker. A round that comes back after a Reset is dropped, and the
   * tier's pool is put back to the one last emitted, which that round moved.
   */
  private async gpuOnce(engine: string): Promise<boolean> {
    const gpu = this.gpu;
    if (!gpu) return false;
    const epoch = this.epoch;
    // The round this one is: a round dropped by a Reset is not counted, and the next one is asked for anew.
    const round = this.round;
    const seed = roundSeed(this.seed, round);
    this.gpuBusy = true;
    try {
      const r = await gpu.runRound(this.cfg, seed);
      if (epoch === this.epoch && !this.disposed) this.emit({ ...r, engine, round, roundSeed: seed });
      else gpu.seedPool(this.lastPool);
      return true;
    } catch (e) {
      console.warn("[bb84] WebGPU runRound failed — reverting to Worker:", e);
      this.revertTier("WebGPU (compute shader)", e);
      this.gpu?.dispose(); this.gpu = null; this.upgraded = false; this.startWorker(); return false;
    } finally {
      this.gpuBusy = false;
    }
  }

  private glLoop(engine: string) {
    if (!this.running || !this.gl) return;
    if (!this.glRound(engine)) return;
    if (this.running) this.gpuTimer = window.setTimeout(() => this.glLoop(engine), 250);
  }

  /** One WebGL2 round, emitted. False when the tier threw and the run went back to the Worker. */
  private glRound(engine: string): boolean {
    if (!this.gl) return false;
    try {
      const round = this.round;
      const seed = roundSeed(this.seed, round);
      const r = this.gl.runRound(this.cfg, seed);
      this.emit({ ...r, engine, round, roundSeed: seed });
      return true;
    } catch (e) {
      console.warn("[bb84] WebGL runRound failed — reverting to Worker:", e);
      this.revertTier("WebGL2 (GPGPU)", e);
      this.gl?.dispose(); this.gl = null; this.upgraded = false; this.startWorker(); return false;
    }
  }

  /**
   * The CPU worker, made when it is first needed. It runs nothing until it is
   * asked to. It is told the run's seed, the round it goes on from and the
   * pool it adds to, and computes each round's seed itself (bb84.worker.ts);
   * the rounds it posts name the round, which the engine goes on from. While a
   * worker lives no other tier runs a round, and a round it posts after it is
   * ended is dropped, so the run's rounds are counted once.
   */
  private ensureWorker(): Worker {
    if (this.worker) return this.worker;
    const worker = new Worker(new URL("./bb84.worker.ts", import.meta.url), { type: "module" });
    worker.onmessage = (ev: MessageEvent) => {
      if (this.worker !== worker) return;     // ended by a Reset or an adoption: it says nothing more
      const m = ev.data;
      if (m.type === "frames") {
        this.stepAwaited = false;
        this.workerPps = m.pulsesPerSec;
        this.emit({ qber: m.qber, pool_size: m.pool_size, frames: m.frames,
          engine: m.engine, pulsesPerSec: m.pulsesPerSec, round: m.round, roundSeed: m.seed });
      }
    };
    worker.postMessage({ type: "config", params: this.cfg });
    worker.postMessage({ type: "resume", base: this.seed, from: this.round, pool: this.lastPool });
    this.worker = worker;
    return worker;
  }
  /** The worker takes the run: its loop while the run is running, and nothing while it is paused. */
  private startWorker() {
    const worker = this.ensureWorker();
    if (this.running) worker.postMessage({ type: "start" });
  }
  /** One round from the worker, unless one was asked for and is not back. */
  private stepWorker() {
    if (this.stepAwaited) return;
    this.stepAwaited = true;
    this.ensureWorker().postMessage({ type: "step" });
  }
  private stopWorker() {
    this.stepAwaited = false;                 // a round asked of a worker that is ended will not come
    if (!this.worker) return;
    this.worker.postMessage({ type: "stop" });
    this.worker.terminate();
    this.worker = null;
  }

  stop() {
    this.running = false;
    if (this.gpuTimer !== null) { clearTimeout(this.gpuTimer); this.gpuTimer = null; }
    if (this.upgradeTimer !== null) { clearTimeout(this.upgradeTimer); this.upgradeTimer = null; }
    this.stopWorker();
    // Reset the tier state, so a later start() benchmarks again instead of
    // reporting a stale verdict. Without this, stop() left `upgraded = true`
    // while disposing nothing, and the restart ran the CPU worker while the
    // panel still said "WebGPU -- adopted". Not reachable from the page today,
    // which builds a fresh engine per mount, but this is a public method and
    // the failure is silent.
    this.upgraded = false;
    this.benchmarked = false;
    this.epoch++;
    this.trials = [];
    this.gpu?.dispose(); this.gpu = null;
    this.gl?.dispose(); this.gl = null;
    this.wasm = null;
  }

  dispose() {
    this.disposed = true;
    this.stop();
    this.gpu?.dispose(); this.gpu = null;
    this.gl?.dispose(); this.gl = null;
  }
}

const fmt = (p: number) => `${(p / 1e6).toFixed(0)}M/s`;
