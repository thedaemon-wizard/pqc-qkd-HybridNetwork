/**
 * The clock and the memory of /cv-qkd's run: Run, Pause, Step and Reset over blocks that
 * something else computes (cvqkdRun.worker.ts in the browser, runBlock itself in the
 * tests), the last blocks kept for the figures, every block's sums pooled, and the key
 * store's count.
 *
 * No React here and no DOM: the page's hook (components/useCvRun.ts) holds one runner and
 * gives it the Worker; the tests give it a function and timers of their own. The one
 * interval the run uses is set here, cleared by pause, reset and dispose, and never set
 * twice.
 */
import {
  KEY_BITS, addStats, estimate, type BlockResult, type BlockStats, type Estimates, type NoKeyReason, type RunLink,
  type RunSettings,
} from "./cvqkdRun";

/** One block asked of whatever computes it. */
export interface RunRequest {
  id: number;
  link: RunLink;
  settings: RunSettings;
  seed: number;
  index: number;
}

/** The worker's answer. */
export type RunReply =
  | { id: number; ok: true; block: BlockResult }
  | { id: number; ok: false; error: string };

export type Compute = (request: RunRequest) => Promise<BlockResult>;

/** What the figures and the table keep of a block. */
export interface BlockRow {
  /** The block's number in the run, from 1. */
  n: number;
  transmittance: number;
  transmittanceMin: number;
  transmittanceMax: number;
  xi: number;
  xiMin: number | null;
  xiMax: number | null;
  betaIAb: number;
  chiWorst: number | null;
  delta: number;
  rate: number;
  finalBits: number;
  reason: NoKeyReason | null;
  /** The same estimates from every block so far, their disclosed pairs taken together. */
  pooledTransmittance: number;
  pooledTransmittanceMin: number;
  pooledTransmittanceMax: number;
  pooledXi: number;
  pooledXiMin: number | null;
  pooledXiMax: number | null;
  /**
   * The linear-range check and, with the receiver model on, what the channel was and what the
   * block would have counted. Optional so that a row written by hand without it is still a row.
   */
  check?: RowCheck;
  /**
   * The phase model's terms, only with the option on: the residual phase's variance, what it adds
   * at the channel's input and what the channel then carries. Optional as the check is.
   */
  phase?: RowPhase;
}

/** With the phase model on: the residual phase variance (rad^2), its split, the excess noise it adds and the channel's. */
export interface RowPhase {
  vDrift: number;
  vError: number;
  vEst: number;
  xiPhase: number;
  trueXi: number;
}

export interface RowCheck {
  /** Whether the receiver had a limit to check against (the receiver model on). */
  modelled: boolean;
  values: number;
  outside: number;
  flagged: boolean;
  /** With the model on: the channel's excess noise as simulated, and the rate and bits the block's estimates give without the check. */
  trueXi: number | null;
  uncheckedRate: number | null;
  uncheckedBits: number | null;
}

export interface RunState {
  running: boolean;
  /** Blocks computed since the run was last set or reset. */
  blocks: number;
  /** Of them, the blocks that gave key. */
  keyed: number;
  last: BlockResult | null;
  /** The last HISTORY_BLOCKS blocks, oldest first. */
  history: BlockRow[];
  pooled: Estimates | null;
  /** Bits the blocks so far would have left after privacy amplification: a count, no key is held. */
  storeBits: number;
  /** How many keys of KEY_BITS bits that count would fill. */
  keys: number;
  /** Set when a block could not be computed; the run stops. */
  error: string | null;
}

export const HISTORY_BLOCKS = 120;

export const EMPTY_RUN: RunState = Object.freeze({
  running: false, blocks: 0, keyed: 0, last: null, history: [], pooled: null, storeBits: 0, keys: 0, error: null,
});

export interface Timers {
  setInterval(tick: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
}

const BROWSER_TIMERS: Timers = {
  setInterval: (tick, ms) => globalThis.setInterval(tick, ms),
  clearInterval: (handle) => globalThis.clearInterval(handle as ReturnType<typeof globalThis.setInterval>),
};

export class CvRunner {
  private link: RunLink | null = null;
  private settings: RunSettings | null = null;
  private seed = 0;
  private state: RunState = EMPTY_RUN;
  private pooledStats: BlockStats = { pairs: 0, sxx: 0, sxy: 0, syy: 0 };
  private next = 0;
  private lastId = 0;
  /** The request in flight; an answer to any other is dropped. */
  private pending: number | null = null;
  private timer: unknown = null;
  private periodMs = 1000;
  private disposed = false;

  constructor(private readonly compute: Compute, private readonly onChange: (s: RunState) => void,
              private readonly timers: Timers = BROWSER_TIMERS) {}

  get snapshot(): RunState { return this.state; }

  /** A new link, block or seed: the run starts over at block 1, and goes on running if it was. */
  configure(link: RunLink, settings: RunSettings, seed: number): void {
    this.link = link;
    this.settings = settings;
    this.seed = seed;
    this.clear(this.state.running);
  }

  run(periodMs: number): void {
    if (this.disposed || !this.link) return;
    this.periodMs = periodMs;
    if (this.timer !== null) return;
    this.set({ ...this.state, running: true, error: null });
    this.timer = this.timers.setInterval(() => this.tick(), periodMs);
    this.tick();
  }

  /**
   * Holds the run where it is: the interval is cleared, and a block still being computed is dropped, so nothing
   * arrives after Pause. The next Step or Run asks for that block again; the same seed and index give the same block.
   */
  pause(): void {
    this.stopTimer();
    this.pending = null;
    if (this.state.running) this.set({ ...this.state, running: false });
  }

  /** One block, with the run paused. */
  step(): void {
    if (this.disposed || !this.link) return;
    this.pause();
    this.tick();
  }

  /** Back to before block 1, paused; the same seed gives the same blocks again. */
  reset(): void {
    this.stopTimer();
    this.clear(false);
  }

  setPeriod(periodMs: number): void {
    this.periodMs = periodMs;
    if (this.timer === null) return;
    this.stopTimer();
    this.timer = this.timers.setInterval(() => this.tick(), periodMs);
  }

  dispose(): void {
    this.stopTimer();
    this.pending = null;
    this.disposed = true;
  }

  private stopTimer(): void {
    if (this.timer === null) return;
    this.timers.clearInterval(this.timer);
    this.timer = null;
  }

  private clear(running: boolean): void {
    this.pending = null;
    this.next = 0;
    this.pooledStats = { pairs: 0, sxx: 0, sxy: 0, syy: 0 };
    this.set({ ...EMPTY_RUN, running });
  }

  private set(s: RunState): void {
    this.state = s;
    if (!this.disposed) this.onChange(s);
  }

  /** Ask for the next block, unless one is still being computed: a slow machine runs slower, it does not queue. */
  private tick(): void {
    if (this.disposed || this.pending !== null || !this.link || !this.settings) return;
    const id = ++this.lastId;
    const request: RunRequest = { id, link: this.link, settings: this.settings, seed: this.seed, index: this.next };
    this.pending = id;
    this.compute(request).then(
      (block) => { if (this.pending === id) { this.pending = null; this.take(request, block); } },
      (err: unknown) => {
        if (this.pending !== id) return;
        this.pending = null;
        this.stopTimer();
        this.set({ ...this.state, running: false, error: err instanceof Error ? err.message : String(err) });
      },
    );
  }

  private take(request: RunRequest, block: BlockResult): void {
    this.next = request.index + 1;
    this.pooledStats = addStats(this.pooledStats, block.stats);
    const pooled = estimate(this.pooledStats, request.link, request.settings.epsPe);
    const e = block.estimates;
    const row: BlockRow = {
      n: block.index + 1,
      transmittance: e.transmittance, transmittanceMin: e.transmittanceMin, transmittanceMax: e.transmittanceMax,
      xi: e.xi, xiMin: e.xiMin, xiMax: e.xiMax,
      betaIAb: request.link.beta * block.rate.iAb, chiWorst: block.rate.chiWorst, delta: block.rate.delta,
      rate: block.rate.rate, finalBits: block.finalBits, reason: block.rate.reason,
      pooledTransmittance: pooled.transmittance, pooledTransmittanceMin: pooled.transmittanceMin,
      pooledTransmittanceMax: pooled.transmittanceMax, pooledXi: pooled.xi, pooledXiMin: pooled.xiMin, pooledXiMax: pooled.xiMax,
      check: {
        modelled: block.check.modelled, values: block.check.values, outside: block.check.outside, flagged: block.check.flagged,
        trueXi: block.receiver?.trueXi ?? null, uncheckedRate: block.receiver?.unchecked.rate ?? null,
        uncheckedBits: block.receiver?.uncheckedBits ?? null,
      },
      ...(block.phase ? {
        phase: {
          vDrift: block.phase.vDrift, vError: block.phase.vError, vEst: block.phase.vEst,
          xiPhase: block.phase.xiPhase, trueXi: block.phase.trueXi,
        },
      } : {}),
    };
    const storeBits = this.state.storeBits + block.finalBits;
    this.set({
      ...this.state,
      blocks: this.state.blocks + 1, keyed: this.state.keyed + (block.finalBits > 0 ? 1 : 0), last: block,
      history: [...this.state.history, row].slice(-HISTORY_BLOCKS), pooled, storeBits,
      keys: Math.floor(storeBits / KEY_BITS),
    });
  }
}
