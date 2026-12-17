/// <reference lib="webworker" />
/**
 * BB84 Monte-Carlo Web Worker — runs the heavy per-pulse simulation
 * OFF the main thread so the UI never blocks.
 *
 * Model per pulse: a weak coherent pulse of mean photon number μ clicks with
 * probability Q_μ = Y0 + 1 − e^(−η_total·μ) (docs/keyrate.md section 2) →
 * Alice random bit+basis → for a signal click, optional Eve intercept-resend
 * (prob p, random basis), then Bob random basis + measurement with
 * misalignment e_d; for a background click, Bob random basis and a random bit
 * (e0 = 1/2) → sift (Alice basis == Bob basis) → QBER. The channel params
 * (η_total, μ, Y0, e_d) are the closed-form ones from keyrate.ts, and the
 * thresholds come from `clickThresholds` in bb84Channel.ts, which every
 * engine shares.
 *
 * Unlike the GPU tiers this loop records its frames inline as it runs, so the
 * photon table is the run by construction. The key-pool model is shared with
 * them via bb84Channel.ts, where it used to be a third verbatim copy.
 *
 * Every round is drawn from its own seed, round i's being `roundSeed(base, i)`
 * (runSeed.ts): the engine tells the worker the run's base seed, the round it
 * starts at and the pool it starts from ("resume"), and each round it posts
 * names the round and the seed it was drawn from. Until 2026-12-14 the generator was seeded once, from the
 * clock, when the worker loaded, and ran on from round to round, so the page's
 * `?seed=` did not reach this tier at all: the same address gave other rounds
 * on every visit. A round's generator is mulberry32 started at its seed, which
 * is what the WASM kernel runs for the same seed (wasmAgreesWithWorker.test.ts),
 * so the two tiers give the same round for the same seed.
 */
import { advanceKeyPool, clickThresholds, PULSES_PER_ROUND, roundQber } from "./bb84Channel";
import { BUNDLED_PARAMS, bundledChannel } from "./keyrate";
import { roundSeed } from "./runSeed";

interface Cfg {
  etaTotal: number; mu: number; eD: number; Y0: number;
  eveOn: boolean; eveProb: number; pulsesPerRound: number;
  qberAbort: number;
}
interface Frame {
  i: number; alice_bit: number; alice_basis: number;
  bob_basis: number; bob_bit: number; basis_match: boolean;
}

// The worker can be asked for a round before /api/sim/params has arrived, so
// whatever is here is what such a round is computed from (the engine sends its
// own configuration when it makes the worker, which until the parameters arrive
// is the same set). It was a hardcoded channel unrelated to the configured one;
// it is now the same bundled set the page falls back to.
let cfg: Cfg = {
  ...bundledChannel(),
  eveOn: false, eveProb: 1.0, pulsesPerRound: PULSES_PER_ROUND,
  qberAbort: BUNDLED_PARAMS.qberThresholdAbort,
};
let running = false;
let pool = 0;
let timer: ReturnType<typeof setInterval> | null = null;

/**
 * The run's base seed and the index of the next round. The engine sends both,
 * with the pool, when it makes the worker; until it does, a round is drawn
 * from a base seed of the worker's own, which is never what a page shows.
 */
let base = (Math.random() * 4294967296) >>> 0;
let round = 0;

// Fast seedable PRNG (mulberry32) — far faster than Math.random in tight loops.
// Started at each round's seed by runRound.
let rngState = 0;
function rnd(): number {
  rngState |= 0; rngState = (rngState + 0x6d2b79f5) | 0;
  let t = Math.imul(rngState ^ (rngState >>> 15), 1 | rngState);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const bit = () => (rnd() < 0.5 ? 0 : 1);

function runRound(): { qber: number | null; pool_size: number; frames: Frame[]; pulses: number;
                       round: number; seed: number } {
  const index = round++;
  const seed = roundSeed(base, index);
  rngState = seed;
  const { eD, eveOn, eveProb, pulsesPerRound } = cfg;
  let sifted = 0, errors = 0;
  const frames: Frame[] = [];
  // Q_mu, split into its signal and background parts (Ma et al. Eq. (10)).
  const { signal, click } = clickThresholds(cfg);
  for (let i = 0; i < pulsesPerRound; i++) {
    const u = rnd();
    if (u >= click) continue;                         // photon lost / no click
    const aBit = bit(), aBasis = bit();
    let bBasis: number, bBit: number;
    if (u >= signal) {                                // background click:
      bBasis = bit(); bBit = bit();                   // Bob's own random bit, e0 = 1/2
    } else {
      let carriedBit = aBit, carriedBasis = aBasis;
      if (eveOn && rnd() < eveProb) {                 // Eve intercept-resend
        const eBasis = bit();
        const eBit = eBasis === aBasis ? aBit : bit(); // wrong basis → random
        carriedBit = eBit; carriedBasis = eBasis;
      }
      bBasis = bit();
      if (bBasis === carriedBasis) {
        bBit = rnd() < eD ? carriedBit ^ 1 : carriedBit; // misalignment error
      } else {
        bBit = bit();                                 // basis mismatch → random
      }
    }
    const match = aBasis === bBasis;                  // sift on Alice/Bob bases
    if (match) {
      sifted++;
      if (aBit !== bBit) errors++;
    }
    if (frames.length < 16) {
      frames.push({ i, alice_bit: aBit, alice_basis: aBasis,
        bob_basis: bBasis, bob_bit: bBit, basis_match: match });
    }
  }
  const qber = roundQber(sifted, errors);
  pool = advanceKeyPool(pool, sifted, qber, cfg.qberAbort);
  return { qber, pool_size: pool, frames, pulses: pulsesPerRound, round: index, seed };
}

/** One round, timed and posted: what the loop does on each tick, and what a Step asks for once. */
function postRound() {
  const t0 = performance.now();
  const r = runRound();
  const dt = Math.max(performance.now() - t0, 1e-3);
  (self as DedicatedWorkerGlobalScope).postMessage({
    type: "frames", qber: r.qber, pool_size: r.pool_size, frames: r.frames,
    pulsesPerSec: Math.round(r.pulses / (dt / 1000)), engine: "Worker (CPU)",
    round: r.round, seed: r.seed,
  });
}

function loop() {
  if (!running) return;
  postRound();
}

self.onmessage = (ev: MessageEvent) => {
  const m = ev.data;
  if (m.type === "config") { cfg = { ...cfg, ...m.params }; }
  else if (m.type === "resume") {
    // The run's base seed, the round this worker's first round is and the pool
    // it adds to: a worker made after another tier ran rounds (one that threw
    // mid-run) goes on from where they left off, and one made after a Reset
    // from round 0 and an empty pool.
    base = m.base >>> 0;
    round = m.from;
    pool = m.pool;
  }
  else if (m.type === "start") {
    running = true;
    if (timer === null) timer = setInterval(loop, 250);
  } else if (m.type === "stop") {
    running = false;
    if (timer !== null) { clearInterval(timer); timer = null; }
  } else if (m.type === "step") {
    // The page's Step: one round of the same loop, whether or not it is
    // running, from the same generator and into the same pool.
    postRound();
  }
};
