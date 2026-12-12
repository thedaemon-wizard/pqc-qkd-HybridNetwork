/**
 * The BB84 channel model, in one place, shared by the compute tiers.
 *
 * The same per-pulse simulation is expressed three times in this directory: as
 * WGSL in `bb84Gpu.ts`, as GLSL ES in `bb84Gl.ts`, and as TypeScript in
 * `bb84.worker.ts`. That much is unavoidable -- a compute shader cannot import
 * a module. What was avoidable was everything built around them drifting:
 *
 *   - the key-pool update was written out three times, character for character,
 *     with four magic numbers and no name on any of them;
 *   - the GPU tiers displayed a photon table produced by a SEPARATE
 *     `Math.random()` pass, so the frames a viewer read were not the pulses
 *     that produced the QBER printed beside them.
 *
 * Both shaders seed a per-invocation xorshift32 from `(seed, invocationId)` and
 * are otherwise pure, which makes a GPU round exactly reproducible on the CPU.
 * So instead of inventing plausible-looking frames, `framesFromGpuRound` and
 * `framesFromGlRound` REPLAY the first invocations of the round that just ran.
 * The table then shows real pulses from the real run at no readback cost.
 *
 * The click model is the weak-coherent one of docs/keyrate.md section 2 (Ma,
 * Qi, Zhao and Lo, PRA 72, 012326 (2005), arXiv:quant-ph/0503005v5, Eqs. (10)
 * and (11)), in every engine: a pulse of mean photon number mu clicks with
 * probability Q_mu = Y0 + 1 - exp(-eta mu), the signal with 1 - exp(-eta mu)
 * and the background with Y0, and a background click gives Bob a random bit,
 * e0 = 1/2. Until 2026-12-12 each engine clicked with eta + Y0, leaving mu out,
 * and handed a dark count Alice's bit, so the page's QBER never rose with
 * distance where dark counts take over.
 */

export interface ChannelCfg {
  /** Detector efficiency times fibre transmittance. */
  etaTotal: number;
  /** Mean photon number of the signal pulses (source.intensity_signal_mu). */
  mu: number;
  /** Misalignment error probability. */
  eD: number;
  /** Dark-count / background yield per pulse. */
  Y0: number;
  eveOn: boolean;
  /** Intercept-resend probability when Eve is on. */
  eveProb: number;
}

/**
 * The two thresholds one uniform draw is compared with, in double precision.
 *
 * `signal` is 1 - exp(-eta mu), the probability that at least one of the
 * pulse's photons is detected, and `click` is that plus Y0: Q_mu of Ma et al.
 * Eq. (10), the same expression as `gainQmu` in keyrate.ts. A draw below
 * `signal` is a signal click, one in [signal, click) a background click, and
 * one at or above `click` no click at all -- so a pulse costs one draw whether
 * or not it is detected, as before.
 *
 * Computed here, once, in f64, and handed to every engine: the worker and the
 * WASM kernel compare against these values as they are, and the shaders
 * receive them rounded to f32 (`f32Thresholds`). Neither shader computes them,
 * so a GPU's own exp or addition can not move a comparison.
 */
export function clickThresholds(cfg: { etaTotal: number; mu: number; Y0: number }):
  { signal: number; click: number } {
  const signal = 1.0 - Math.exp(-cfg.etaTotal * cfg.mu);
  return { signal, click: signal + cfg.Y0 };
}

/** The thresholds as the shaders hold them: each f64 value rounded once to f32. */
export function f32Thresholds(cfg: { etaTotal: number; mu: number; Y0: number }):
  { signal: number; click: number } {
  const t = clickThresholds(cfg);
  return { signal: Math.fround(t.signal), click: Math.fround(t.click) };
}

export interface ChannelFrame {
  i: number;
  alice_bit: number;
  alice_basis: number;
  bob_basis: number;
  bob_bit: number;
  basis_match: boolean;
}

/** Knuth's multiplicative hash constant, as used in both shaders. */
const HASH = 2654435761;

/**
 * xorshift32, bit-identical to `nextu` in the WGSL and `rng` in the GLSL.
 *
 * Both shaders operate on `u32`. JS bitwise operators yield a SIGNED int32 over
 * the same 32 bits, so the per-step `>>> 0` below is for the reader's benefit --
 * it keeps each line matching its shader counterpart, and the arithmetic is
 * unchanged without it. The coercion that IS load-bearing is the last one,
 * before the value is stored and returned: drop that and the state becomes a
 * negative JS number, which `Math.fround` in `f32()` then turns into a negative
 * draw. Verified by mutation rather than assumed -- removing an intermediate
 * `>>> 0` changes nothing, removing the final one fails the PRNG test.
 */
export class Xorshift32 {
  private s: number;

  constructor(seed: number) {
    const v = seed >>> 0;
    // Both shaders guard the zero state, which is absorbing for xorshift.
    this.s = v === 0 ? 1 : v;
  }

  u32(): number {
    let x = this.s;
    x = (x ^ (x << 13)) >>> 0;
    x = (x ^ (x >>> 17)) >>> 0;
    x = (x ^ (x << 5)) >>> 0;
    this.s = x;
    return x;
  }

  /**
   * `f32(nextu(state)) / 4294967296.0`.
   *
   * `Math.fround` twice is not decoration. The shaders compute in f32: the
   * u32 -> f32 conversion rounds away the low bits of any state above 2^24,
   * and so does the division. JS would do both in f64 and land on a different
   * side of a comparison such as `< eD` often enough to desynchronise the
   * replay from the GPU.
   */
  f32(): number {
    return Math.fround(Math.fround(this.u32()) / 4294967296);
  }

  /** `select(0u, 1u, nextf(state) < 0.5)` -- note 1 when BELOW 0.5. */
  bit(): number {
    return this.f32() < 0.5 ? 1 : 0;
  }
}

/** Seed for shader invocation `id`: `seed ^ (id * HASH + 1)`, all in u32. */
function seedFor(seed: number, id: number): number {
  return ((seed >>> 0) ^ ((Math.imul(id, HASH) + 1) >>> 0)) >>> 0;
}

/**
 * One pulse, in the exact draw order both shaders use.
 *
 * Returns null when the pulse is not detected. The draw order is part of the
 * contract: a lost pulse still consumes exactly one number, and Eve's branch
 * consumes none at all when `eveProb` is zero, because the shaders
 * short-circuit `P.eveProb > 0.0 && nextf(...) < P.eveProb`. Reordering or
 * adding a draw here desynchronises the replay even if the statistics are
 * unchanged.
 *
 * A background click (the first draw in [signal, click)) draws Alice's bit and
 * basis like any other, then Bob's basis and a bit of his own: no photon of
 * Alice's reached him, so Eve has nothing to act on and the bit agrees with
 * Alice's half the time, e0 = 1/2 (Ma et al. Eq. (11)).
 */
function simulatePulse(rng: Xorshift32, cfg: ChannelCfg,
                       t: { signal: number; click: number }): Omit<ChannelFrame, "i"> | null {
  const u = rng.f32();
  if (!(u < t.click)) return null;

  const aBit = rng.bit();
  const aBasis = rng.bit();

  if (!(u < t.signal)) {
    const bBasis = rng.bit();
    const bBit = rng.bit();
    return {
      alice_bit: aBit, alice_basis: aBasis,
      bob_basis: bBasis, bob_bit: bBit,
      basis_match: aBasis === bBasis,
    };
  }

  let carriedBit = aBit;
  let carriedBasis = aBasis;
  const eveProb = cfg.eveOn ? cfg.eveProb : 0;
  if (eveProb > 0 && rng.f32() < eveProb) {
    const eBasis = rng.bit();
    // Eve measuring in Alice's basis learns the bit; otherwise she resends a
    // random one, which is the source of the 25% QBER she introduces.
    const eBit = eBasis === aBasis ? aBit : rng.bit();
    carriedBit = eBit;
    carriedBasis = eBasis;
  }

  const bBasis = rng.bit();
  const bBit = bBasis === carriedBasis
    ? (rng.f32() < cfg.eD ? carriedBit ^ 1 : carriedBit)
    : rng.bit();

  return {
    alice_bit: aBit, alice_basis: aBasis,
    bob_basis: bBasis, bob_bit: bBit,
    basis_match: aBasis === bBasis,
  };
}

/**
 * Replay the WebGPU round: invocation 0 runs `pulsesPerThread` pulses in a loop.
 *
 * These are the first detected pulses that invocation actually simulated, so
 * the table and the counters describe the same round.
 */
export function framesFromGpuRound(
  cfg: ChannelCfg, seed: number, pulsesPerThread: number, n: number,
): ChannelFrame[] {
  const t = f32Thresholds(cfg);
  const rng = new Xorshift32(seedFor(seed, 0));
  const frames: ChannelFrame[] = [];
  for (let i = 1; i <= pulsesPerThread && frames.length < n; i++) {
    const f = simulatePulse(rng, cfg, t);
    if (f) frames.push({ i, ...f });
  }
  return frames;
}

/** Replay the WebGL2 round: one pulse per vertex, each with its own seed. */
export function framesFromGlRound(
  cfg: ChannelCfg, seed: number, vertexCount: number, n: number,
): ChannelFrame[] {
  const t = f32Thresholds(cfg);
  const frames: ChannelFrame[] = [];
  for (let v = 0; v < vertexCount && frames.length < n; v++) {
    const f = simulatePulse(new Xorshift32(seedFor(seed, v)), cfg, t);
    if (f) frames.push({ i: v + 1, ...f });
  }
  return frames;
}

/**
 * The (sifted, errors) counters a WebGPU dispatch of `threads` invocations
 * would sum, replayed in full on the CPU. Not used by the page, which needs
 * only the first frames: it is what `scripts/bb84_shader_replay_check.py`
 * compares with the counters the real shader returns, and what the golden
 * counts in bb84Channel.test.ts were checked against.
 */
export function countsFromGpuRound(
  cfg: ChannelCfg, seed: number, pulsesPerThread: number, threads: number,
): { sifted: number; errors: number } {
  const t = f32Thresholds(cfg);
  let sifted = 0, errors = 0;
  for (let id = 0; id < threads; id++) {
    const rng = new Xorshift32(seedFor(seed, id));
    for (let i = 0; i < pulsesPerThread; i++) {
      const f = simulatePulse(rng, cfg, t);
      if (f && f.basis_match) {
        sifted++;
        if (f.alice_bit !== f.bob_bit) errors++;
      }
    }
  }
  return { sifted, errors };
}

/** The same for a WebGL2 draw of `vertexCount` vertices, one pulse each. */
export function countsFromGlRound(
  cfg: ChannelCfg, seed: number, vertexCount: number, first = 0,
): { sifted: number; errors: number } {
  const t = f32Thresholds(cfg);
  let sifted = 0, errors = 0;
  for (let v = first; v < first + vertexCount; v++) {
    const f = simulatePulse(new Xorshift32(seedFor(seed, v)), cfg, t);
    if (f && f.basis_match) {
      sifted++;
      if (f.alice_bit !== f.bob_bit) errors++;
    }
  }
  return { sifted, errors };
}

/**
 * Key pool, previously three identical copies of
 * `Math.max(0, Math.min(4096, pool + Math.floor(sifted * (1 - 2 * qber) * 0.25) - 64))`.
 *
 * These are illustrative demo constants, not a derived distillation bound --
 * naming them is so a reader can tell that at a glance.
 */
export const KEY_POOL_CAPACITY = 4096;
/** Fraction of sifted bits surviving error correction and privacy amplification. */
export const KEY_POOL_YIELD = 0.25;
/** Bits a notional consumer draws from the pool each round. */
export const KEY_POOL_DRAIN_PER_ROUND = 64;

/**
 * Pulses per Monte-Carlo round, for every tier. One definition: the worker and
 * the engine each carried their own 1_000_000. A round of this size takes tens
 * of milliseconds on the CPU worker, which keeps the 250 ms loop responsive.
 */
export const PULSES_PER_ROUND = 1_000_000;

/**
 * A round's QBER, or null when nothing was sifted.
 *
 * `sifted > 0 ? errors / sifted : 0` reported a round with no sifted bits as
 * QBER 0 -- a perfect link -- at exactly the losses where nothing was measured
 * (about 0.3 detections per round at 300 km). Null is "not measured"; the
 * chart leaves a gap and the log prints n/a.
 */
export function roundQber(sifted: number, errors: number): number | null {
  return sifted > 0 ? errors / sifted : null;
}

/**
 * One round's effect on the pool. `qberAbort` is protocol.qber_threshold_abort:
 * a round above it is aborted and distils nothing, so only the drain applies.
 * A round with no QBER (nothing sifted) distils nothing either.
 *
 * Without that gate the yield factor `1 - 2 QBER` stayed positive up to 50 %,
 * so a round at Eve's 25 % still ADDED key -- the pool grew while the chart
 * beside it showed QBER far above the ceiling it draws.
 */
export function advanceKeyPool(pool: number, sifted: number, qber: number | null, qberAbort: number): number {
  const distilled = qber === null || qber > qberAbort
    ? 0 : Math.floor(sifted * (1 - 2 * qber) * KEY_POOL_YIELD);
  return Math.max(0, Math.min(KEY_POOL_CAPACITY, pool + distilled - KEY_POOL_DRAIN_PER_ROUND));
}
