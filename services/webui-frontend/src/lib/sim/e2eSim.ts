/**
 * Client-side E2E orchestrator: a 4-step state machine, ported from the former
 * services/webui-backend/app/e2e_orchestrator.py (that module has since been
 * deleted; this is now the only implementation), run in the browser with REAL
 * crypto (HKDF-SHA3-256 + ChaCha20-Poly1305 via @noble).
 *
 * "Step", not "phase": the numbering is this page's own, and "phase" is the
 * word arXiv:2604.05599 and /paper-flow use for a different scheme. The run
 * state, the CSV and the run log all say `step` (EXPORT_SCHEMA_VERSION 3 marks
 * the JSON keys' rename from `current_phase` / `phase_name` / `history[].phase`).
 */
import { chachaEncrypt, deriveHkdfSha3, encodeUtf8, randomBytes, toHex } from "./crypto";
import { dwellDone, dwellMs, LOOP_TICK_MS } from "./pacing";

export type Mode = "A" | "B" | "C";

export interface StepRec {
  step: number; name: string;
  started_at: number; completed_at: number | null;
  detail: Record<string, unknown>;
}

/** An operator action, logged so a run log can say what was done to the run. */
export interface OperatorAction { at: number; action: string; }

export interface E2EState {
  /**
   * `stepped` is a manual single-step advance, distinct from `paused`.
   *
   * `paused` carries a second meaning in this machine: it is the FATALITY
   * verdict. `e2eFailure.test.ts` distinguishes survived-from-halted by
   * comparing against it in five places, so setting it on a manual step would
   * make "the operator stepped" and "the run died" the same state.
   *
   * Before this value existed, `step()` left the badge reading `idle` while
   * the machine advanced. Observed on the deployed build: one Step from idle
   * moved the active step to 2 and ticked step 1 complete, with the badge
   * still showing `idle`.
   */
  status: "idle" | "running" | "paused" | "stepped";
  /** Layer the operator has knocked out, or null. See `injectFailure`. */
  failed_layer: E2ELayer | null;
  /**
   * Whether that failure ends the run, decided by the simulator.
   *
   * Published rather than left for the view to work out. The page originally
   * recomputed it in JSX as "mode C degrades, anything else is fatal", which
   * is wrong for the two cells where a mode never used the failed layer --
   * mode A with PQC down was labelled fatal on screen while the run carried
   * on. One rule, one owner.
   */
  failure_is_fatal: boolean;
  current_step: number;
  step_name: string;
  mode: Mode;
  mode_label: string;
  /** What a missing key does in mode C: arnika's MODE. */
  policy: KeyPolicy;
  completed_cycles: number;
  total_bytes_encrypted: number;
  total_packets: number;
  last_qkd_key_id: string;
  last_psk_prefix_hex: string;
  last_error: string;
  /**
   * Animation-paced byte rate, or null when nothing has been measured yet.
   *
   * Bytes sealed in one cycle, times 8, over that cycle's wall-clock length --
   * and the cycle is almost entirely the fixed UI dwell (`nominal_cycle_ms`).
   * So this is set by the animation's pacing, not by ChaCha20-Poly1305 or by
   * any tunnel. The page labels it so and shows the cycle length beside it.
   *
   * NULLABLE deliberately. This was a non-optional `number` initialised to 0,
   * and `formatRate` renders a dash only for a non-finite value -- so a run
   * that had encrypted nothing showed "Throughput (bps) 0" beside "Packets
   * encrypted 0". Observed on the deployed build after a single Step from
   * idle.
   *
   * A measured zero is unreachable: the assignment below divides a byte count
   * that is only positive when packets were encrypted, by a positive elapsed
   * time. So every 0 this field could show was an absence wearing the shape
   * of a measurement -- the substitution this page's own comments reject for
   * QBER.
   */
  rate_bps: number | null;
  /**
   * The cycle length the animation is paced to, in ms.
   *
   * Beside `rate_bps` so the reader can tell a throttled recording from a slow
   * one: `rate_bps` divides by measured wall-clock, and a hidden tab inflates
   * that denominator. See the comment at the assignment.
   */
  nominal_cycle_ms: number;
  /**
   * Packets sealed in step 4 of each cycle. Set by the operator (bounded by
   * PACKETS_PER_CYCLE_MIN / _MAX); latched when a cycle starts, so one cycle
   * never mixes two settings.
   */
  packets_per_cycle: number;
  /** The last STEP_HISTORY_LIMIT step records; `steps_total` counts them all. */
  history: StepRec[];
  steps_total: number;
  /** The last ACTION_LOG_LIMIT operator actions; `actions_total` counts them all. */
  operator_actions: OperatorAction[];
  actions_total: number;
  engine?: string;
}

const STEP_NAMES: Record<number, string> = {
  1: "Quantum Plane",
  2: "QKD Key IDs (ETSI 014)",
  3: "PQC Handshake (HKDF-SHA3-256)",
  4: "Data Exchange (ChaCha20-Poly1305)",
};
/**
 * A layer the operator can knock out.
 *
 * `/paper-flow` models failure as a cascade down a multi-hop chain, which is
 * what its paper describes. Here the interesting behaviour is different and
 * more to the point of this project: whether a knocked-out layer stops the run
 * depends on the mode and, in mode C, on arnika's MODE. Until 2026-12-29 mode C
 * always went on with the other key, which the running stack does not do.
 */
export type E2ELayer = "qkd" | "pqc" | "data";

/**
 * arnika's MODE values that mix both keys (v2.0.0; its fifth, PqcOnly, is mode B here), each with the keys it cannot go
 * without. When one of those is missing arnika installs a random PSK, which closes the tunnel, and tries again at the next
 * interval. The running stack uses the first. tests/test_e2e_policies_are_arnikas.py reads the rule out of arnika's source.
 */
export const KEY_POLICIES = {
  QkdAndPqcRequired: ["qkd", "pqc"],
  AtLeastPqcRequired: ["pqc"],
  AtLeastQkdRequired: ["qkd"],
  EitherQkdOrPqcRequired: [],
} as const satisfies Record<string, readonly E2ELayer[]>;
export type KeyPolicy = keyof typeof KEY_POLICIES;

const MODE_LABEL: Record<Mode, string> = {
  A: "QKD-only", B: "PQC-only", C: "Hybrid (QKD ‖ PQC)",
};
/** Packets per cycle a fresh page starts with. */
export const DEFAULT_PACKETS_PER_CYCLE = 64;
/**
 * Bounds on the packets-per-cycle input. At least one packet, or step 4 seals
 * nothing and reports a rate over no data. At most 1024: each packet is one
 * ChaCha20-Poly1305 seal on the main thread inside a single 100 ms tick, and
 * the cap keeps a cycle's step 4 well inside that tick.
 */
export const PACKETS_PER_CYCLE_MIN = 1;
export const PACKETS_PER_CYCLE_MAX = 1024;

/** Steps in one cycle. */
export const STEPS_PER_CYCLE = 4;
/** Step records kept in the run state. */
export const STEP_HISTORY_LIMIT = 20;
/** Operator actions kept in the run state. */
export const ACTION_LOG_LIMIT = 50;

/**
 * Dwell per step, chosen so the animation is watchable: five loop ticks (see
 * pacing.ts for why a dwell is a whole number of ticks -- this was 450 ms,
 * which a 100 ms loop can only honour at 500).
 *
 * Exported because the CSV carries the MEASURED wall-clock time each step
 * occupied, and without the nominal value beside it that column reads as a
 * protocol measurement. It is not one: it is this constant, and the browser
 * distorts it. Chrome clamps `setInterval` to roughly 1 Hz in a hidden tab, so
 * a run recorded with the tab in the background reports ~1000 ms per step --
 * observed on the deployed demo, where steps logged 999 ms.
 *
 * Publishing both lets a reader see the distortion instead of plotting it.
 */
export const NOMINAL_STEP_DWELL_MS = dwellMs(5);

/**
 * `/e2e`'s step history as CSV rows.
 *
 * Here, not inside the page component, so a test can call the thing that
 * actually builds the file. While this was a closure over `state` the only
 * symbol a test could reach was the dwell constant, so the guard written to
 * keep `duration_ms` from coming back could not see a single exported column.
 */
export function e2eCsvRows(history: StepRec[]): Record<string, unknown>[] {
  return history.map((h) => ({
    // `step`, the word the page uses for its own scheme (it said `phase`,
    // the paper's word for a different numbering). The CSV carries no schema
    // version -- EXPORT_SCHEMA_VERSION is injected into JSON only -- so the
    // column name is the only signal of the change.
    step: h.step,
    name: h.name,
    started_at: new Date(h.started_at * 1000).toISOString(),
    completed_at: h.completed_at
      ? new Date(h.completed_at * 1000).toISOString() : "",
    // Named for what it is. This is the wall-clock time the UI sat on the
    // step, not a protocol timing: the dwell is a fixed animation constant,
    // and Chrome clamps timers to ~1 Hz in a hidden tab, so a run recorded in
    // a background tab logs ~1000 ms per step -- observed on the deployed
    // demo. Exporting the nominal beside it lets a reader detect that
    // distortion instead of plotting it as a measurement.
    ui_dwell_ms: h.completed_at
      ? Math.round((h.completed_at - h.started_at) * 1000) : "",
    nominal_dwell_ms: NOMINAL_STEP_DWELL_MS,
    // One column per detail key rather than a JSON blob, so the CSV is
    // usable in a spreadsheet without post-processing.
    ...h.detail,
  }));
}

export class E2ESim {
  /** Pool ceiling, so a long run reports a bounded depth rather than a ramp. */
  static readonly KEY_POOL_CAPACITY = 8;

  private s: E2EState;
  private timer: number | null = null;
  private stepStart = 0;
  private cycleStart = 0;
  /** False once a Pause or a Step has touched the cycle: its wall-clock length is then not the paced one. */
  private paced = false;
  /** packets_per_cycle as it was when the current cycle began. */
  private cyclePackets = DEFAULT_PACKETS_PER_CYCLE;
  // Annotated explicitly: `new Uint8Array(0)` infers the narrower
  // Uint8Array<ArrayBuffer>, while @noble's helpers return the general
  // Uint8Array<ArrayBufferLike>, so inference alone makes assignment fail.
  private qkdKey: Uint8Array = new Uint8Array(0);
  /** A simulated key taken from /cv-qkd's Key Lab for the QKD layer, or null for the simulation's own pool. */
  private qkdSource: { keyId: string; key: Uint8Array; bits: number; countedBits: number | null } | null = null;
  private pqcSecret: Uint8Array = new Uint8Array(0);
  private derived: Uint8Array = new Uint8Array(0);
  /** The key step 3 needed and did not have in this cycle. */
  private missing: "qkd" | "pqc" | null = null;
  private keyId = "";
  private cycleBytes = 0;
  /**
   * Depth of Alice's QKD key pool, as a real quantity.
   *
   * Step 1 reported `1 + Math.floor(Math.random() * 8)` here, and that number
   * was surfaced in the step-history table and in the JSON and CSV exports as
   * if it were a measurement. It is now driven by the run: the quantum plane
   * deposits a key each cycle, and the ETSI 014 exchange in step 2 draws one,
   * so the depth reflects what the simulation actually did.
   */
  private alicePool = 0;
  private onState: (s: E2EState) => void;

  constructor(onState: (s: E2EState) => void) {
    this.onState = onState;
    this.s = this.fresh("C");
  }

  private fresh(mode: Mode, packetsPerCycle = DEFAULT_PACKETS_PER_CYCLE, policy: KeyPolicy = "QkdAndPqcRequired"): E2EState {
    return {
      status: "idle", current_step: 0, step_name: "idle", mode, failed_layer: null,
      failure_is_fatal: false,
      mode_label: MODE_LABEL[mode], policy, completed_cycles: 0,
      total_bytes_encrypted: 0, total_packets: 0, last_qkd_key_id: "",
      last_psk_prefix_hex: "", last_error: "", rate_bps: null,
      nominal_cycle_ms: STEPS_PER_CYCLE * NOMINAL_STEP_DWELL_MS,
      packets_per_cycle: packetsPerCycle,
      history: [], steps_total: 0, operator_actions: [], actions_total: 0,
      engine: "client-side (JS + @noble)",
    };
  }

  private emit() {
    this.onState({ ...this.s, history: [...this.s.history],
                   operator_actions: [...this.s.operator_actions] });
  }

  private record(action: string) {
    this.s.operator_actions.push({ at: Date.now() / 1000, action });
    if (this.s.operator_actions.length > ACTION_LOG_LIMIT) this.s.operator_actions.shift();
    this.s.actions_total += 1;
  }

  start() {
    this.record("run");
    this.s.last_error = "";
    this.s.status = "running";
    if (this.s.current_step === 0) this.enter(1);
    this.ensureLoop();
    this.emit();
  }
  /** Freeze the run, keeping all state so resume() can continue it. */
  pause() {
    this.record("pause"); this.paced = false;
    this.s.status = "paused";
    // Stop the timer rather than letting tick() early-return on every fire:
    // a paused simulation should not keep waking the main thread 10x a second.
    this.stopLoop();
    this.emit();
  }

  resume() { this.record("resume"); this.s.status = "running"; this.ensureLoop(); this.emit(); }

  /** Return to the initial state, discarding key material and history. */
  reset() {
    // Stop the loop first. Previously reset() left the interval running, so
    // the next start() found a live timer, ensureLoop() short-circuited, and
    // stepStart/cycleStart were never re-seeded -- making the first step
    // after a reset finish early and the throughput figure meaningless.
    this.stopLoop();
    // Mode, policy and packets per cycle are settings, not run state: they survive.
    this.s = this.fresh(this.s.mode, this.s.packets_per_cycle, this.s.policy);
    this.clearKeyMaterial();
    this.cycleBytes = 0; this.keyId = ""; this.alicePool = 0;
    // The action log restarts with the run it describes, beginning with the reset.
    this.record("reset");
    this.emit();
  }

  /**
   * Stop the run and wipe derived key material, without clearing the counters
   * that record what happened. This is the "stop and leave the evidence"
   * control that Reset deliberately is not.
   */
  abort() {
    this.record("abort");
    this.stopLoop();
    this.s.status = "idle";
    this.s.current_step = 0;
    this.s.step_name = "aborted";
    this.clearKeyMaterial();
    this.cycleBytes = 0; this.keyId = "";
    this.s.last_error = "Run aborted by operator";
    this.emit();
  }
  /**
   * Advance exactly one step.
   *
   * Refuses while running. It previously did not check status, so pressing
   * Step during a run advanced the machine underneath the timer and the badge
   * still read "running" -- two things driving the same state machine.
   */
  step() {
    if (this.s.status === "running") return;
    this.record("step");
    // `stepped`, NOT `paused`. `paused` is the fatality verdict in this
    // machine (see the status field), and five assertions in
    // e2eFailure.test.ts distinguish survived-from-halted by comparing
    // against it, so reusing it here would make "the operator stepped" and
    // "the run died" indistinguishable.
    //
    // A fatal step is the one case that must NOT be relabelled: if the step
    // work below halts the run, `advance()` sets `paused` and that verdict
    // has to survive. So this is set BEFORE the work and only kept if the
    // work did not change it.
    const before = this.s.status;
    this.s.status = "stepped";
    if (this.s.current_step === 0) this.enter(1);
    this.runStepWork();
    this.advance(true);
    // If the work halted the run, `advance` has already set `paused` and that
    // is the honest state. Only restore the manual label when nothing did.
    if (this.s.status === "stepped" && before === "paused") {
      this.s.status = "paused";
    }
    this.emit();
  }
  /**
   * Change the mode, only between cycles. Returns whether it was applied.
   *
   * Refused mid-cycle. The page disabled the buttons only while running, so a
   * Pause or a Step part-way through a cycle let the mode change between
   * step 2 and step 3: a QKD key drawn under C, then HKDF(qkd || pqc) derived
   * with info "mode-B" in a PQC-only mode -- a cycle that was neither mode.
   */
  /**
   * Set where the QKD layer's key comes from: the simulation's own pool (null), or one simulated key taken from
   * /cv-qkd's Key Lab in this tab. Refused mid-cycle, as setMode is, so one cycle never mixes two sources.
   */
  setQkdSource(src: { keyId: string; key: Uint8Array; bits: number; countedBits: number | null } | null): boolean {
    if (this.s.current_step !== 0) return false;
    this.qkdSource = src;
    this.record(src ? `qkd source ${src.keyId}` : "qkd source own pool");
    this.emit();
    return true;
  }

  setMode(m: Mode): boolean {
    if (this.s.current_step !== 0) return false;
    this.record(`mode ${m}`);
    this.s.mode = m;
    this.s.last_error = "";
    this.s.mode_label = MODE_LABEL[m];
    // The same failed layer is fatal in one mode and harmless in another, so
    // the verdict is re-derived here rather than only at injection time.
    this.s.failure_is_fatal = this.failureIsFatal();
    this.emit();
    return true;
  }

  /** Set what a missing key does in mode C. Refused mid-cycle, as setMode is. */
  setPolicy(p: KeyPolicy): boolean {
    if (this.s.current_step !== 0) return false;
    this.record(`policy ${p}`);
    this.s.policy = p;
    this.s.last_error = "";
    this.s.failure_is_fatal = this.failureIsFatal();
    this.emit();
    return true;
  }

  /**
   * Set how many packets step 4 seals per cycle. Takes effect at the next
   * cycle; out-of-range or non-integer values are refused, not clamped, so the
   * page never shows a count the operator did not enter.
   */
  setPacketsPerCycle(n: number): boolean {
    if (!Number.isInteger(n) || n < PACKETS_PER_CYCLE_MIN || n > PACKETS_PER_CYCLE_MAX) return false;
    this.record(`packets per cycle ${n}`);
    this.s.packets_per_cycle = n;
    this.emit();
    return true;
  }

  dispose() { this.stopLoop(); this.clearKeyMaterial(); this.qkdSource?.key.fill(0); }

  private stopLoop() {
    if (this.timer !== null) { clearInterval(this.timer); this.timer = null; }
  }

  /** Drop references to key material. Zero the buffers first: even in a
   *  simulation, leaving derived keys reachable from a live object is a habit
   *  worth not forming. */
  private clearKeyMaterial() {
    this.qkdKey.fill(0); this.pqcSecret.fill(0); this.derived.fill(0);
    this.qkdKey = new Uint8Array(0);
    this.pqcSecret = new Uint8Array(0);
    this.derived = new Uint8Array(0);
    // The RENDERED identifiers too. Zeroing the buffers while leaving these
    // set wiped what nobody could see and left on screen exactly what a reader
    // would call key material: QuantumSecureE2E.tsx:281 renders
    // `last_qkd_key_id`, and the export at :95 prints `last_psk_prefix_hex`
    // with the fallback text "(none - no key material survived)" -- which
    // never appeared, because something always survived.
    //
    // Reset looked correct only because it replaces the whole state object
    // (`this.s = this.fresh(mode)`), so it never exercised this method's gap.
    this.s.last_qkd_key_id = "";
    this.s.last_psk_prefix_hex = "";
  }

  private ensureLoop() {
    if (this.timer !== null) return;
    this.stepStart = performance.now();
    this.cycleStart = performance.now();
    this.timer = window.setInterval(() => this.tick(), LOOP_TICK_MS);
  }

  private tick() {
    if (this.s.status !== "running") return;
    if (dwellDone(performance.now() - this.stepStart, NOMINAL_STEP_DWELL_MS)) {
      this.runStepWork();
      this.advance(false);
      this.emit();
    }
  }

  private enter(step: number) {
    this.s.current_step = step;
    this.s.step_name = STEP_NAMES[step] ?? "idle";
    if (step === 1) {
      this.cycleStart = performance.now(); this.paced = this.s.status === "running"; this.cycleBytes = 0;
      this.cyclePackets = this.s.packets_per_cycle;
    }
    this.s.history.push({ step, name: STEP_NAMES[step] ?? "",
      started_at: Date.now() / 1000, completed_at: null, detail: {} });
    this.s.steps_total += 1;
    if (this.s.history.length > STEP_HISTORY_LIMIT) {
      this.s.history = this.s.history.slice(-STEP_HISTORY_LIMIT);
    }
    this.stepStart = performance.now();
  }

  private exit(detail: Record<string, unknown>) {
    for (let i = this.s.history.length - 1; i >= 0; i--) {
      if (this.s.history[i].step === this.s.current_step
          && this.s.history[i].completed_at === null) {
        this.s.history[i].completed_at = Date.now() / 1000;
        this.s.history[i].detail = detail;
        break;
      }
    }
  }

  /**
   * Knock out a layer, and let the mode decide whether that ends the run.
   *
   * Deliberately not a cascade: on a single tunnel there is nothing to cascade
   * through. In mode C the policy decides: a key that it needs ends the run,
   * another one leaves it on the key that is there. In single-source modes the
   * loss of the only key ends it.
   */
  injectFailure(layer: E2ELayer) {
    this.record(`inject ${layer}`);
    this.s.failed_layer = layer;
    this.s.failure_is_fatal = this.failureIsFatal();
    this.emit();
  }

  clearFailure() {
    this.record("clear failure");
    this.s.failed_layer = null;
    this.s.failure_is_fatal = false;
    this.s.last_error = "";
    this.emit();
  }

  /** True when the run cannot continue: the failed layer is the only source, or one the policy needs. */
  private failureIsFatal(): boolean {
    const f = this.s.failed_layer;
    if (!f) return false;
    if (f === "data") return true;              // AEAD is not duplicated
    if (this.s.mode === "C") return (KEY_POLICIES[this.s.policy] as readonly E2ELayer[]).includes(f);
    if (f === "qkd") return this.s.mode === "A";   // A is QKD-only
    return this.s.mode === "B";                    // f === "pqc"; B is PQC-only
  }

  /** Do the actual crypto/work for the CURRENT step. */
  private runStepWork() {
    const mode = this.s.mode;
    switch (this.s.current_step) {
      case 1:
        if (this.s.failed_layer === "qkd") {
          // No key material is produced at all; the pool cannot grow.
          this.exit({ alice_pool: this.alicePool, failed: "qkd" });
          break;
        }
        // Quantum plane: the QKD device deposits key material into the pool.
        this.alicePool = Math.min(this.alicePool + 1, E2ESim.KEY_POOL_CAPACITY);
        this.exit({ alice_pool: this.alicePool });
        break;
      case 2:
        if (this.s.failed_layer === "qkd") {
          this.qkdKey = new Uint8Array(0);
          this.keyId = "(QKD layer failed)";
          this.exit({ key_id: this.keyId, qkd_key_len: 0, failed: "qkd",
                      alice_pool: this.alicePool });
          break;
        }
        if (mode === "A" || mode === "C") {
          if (this.qkdSource) {
            this.qkdKey = this.qkdSource.key.slice();
            this.keyId = this.qkdSource.keyId;
          } else {
            this.qkdKey = randomBytes(32);
            this.keyId = crypto.randomUUID();
          }
          // The ETSI 014 exchange consumes one key from the pool. Modes that
          // use no QKD key draw nothing, which is why the depth differs
          // between modes rather than drifting the same way in all of them.
          this.alicePool = Math.max(0, this.alicePool - 1);
        } else { this.qkdKey = new Uint8Array(0); this.keyId = "(PQC-only mode)"; }
        this.exit({ key_id: this.keyId, qkd_key_len: this.qkdKey.length,
                    alice_pool: this.alicePool,
                    cv_counted_bits: this.qkdSource ? this.qkdSource.countedBits : null });
        break;
      case 3: {
        this.pqcSecret = (this.s.failed_layer === "pqc" || mode === "A")
          ? new Uint8Array(0)
          : randomBytes(32);
        // Decided by the keys this cycle has, not by the layer that is down now: a failure can come or go between two steps.
        const has = { qkd: this.qkdKey.length > 0, pqc: this.pqcSecret.length > 0 };
        const needs = mode === "A" ? ["qkd"] as const : mode === "B" ? ["pqc"] as const : KEY_POLICIES[this.s.policy];
        this.missing = needs.find((k) => !has[k]) ?? (has.qkd || has.pqc ? null : "qkd");
        // With no key at all HKDF would not say so: over a zero-length IKM it returns a value fixed entirely by the public salt
        // and info, identical on every run, and the page once showed its prefix as the PSK. See e2eEmptyIkm.test.ts.
        if (this.missing) {
          this.derived = new Uint8Array(0);
          this.s.last_psk_prefix_hex = "";
          this.exit({
            psk_prefix: null, qkd_bytes: this.qkdKey.length, pqc_bytes: this.pqcSecret.length, failed: this.missing,
            note: mode === "C"
              ? `${this.s.policy} needs the missing key; arnika installs a random PSK, which closes the tunnel`
              : "no key material survived; HKDF over an empty IKM would return a fixed public constant, not a secret",
          });
          break;
        }
        this.derived = deriveHkdfSha3(this.qkdKey, this.pqcSecret, mode);
        this.s.last_psk_prefix_hex = toHex(this.derived).slice(0, 16);
        this.exit({ psk_prefix: this.s.last_psk_prefix_hex,
          qkd_bytes: this.qkdKey.length, pqc_bytes: this.pqcSecret.length, ...(has.pqc || mode === "A" ? {} : { failed: "pqc" }) });
        break;
      }
      case 4: {
        if (this.s.failed_layer === "data" || this.derived.length === 0) {
          // Nothing survives to key the tunnel. Stop, and say which layer and
          // why -- a run that silently produced no bytes would look like the
          // simulator had hung.
          const f = this.s.failed_layer;
          this.s.last_error = f === "data"
            ? "Data layer failed: AEAD cannot encrypt (no fallback exists)"
            : f && f === this.missing
              ? mode === "C"
                ? `${f.toUpperCase()} layer failed and ${this.s.policy} needs its key: arnika installs a random PSK, which closes the tunnel`
                : `${f.toUpperCase()} layer failed and mode ${mode} has no other key source`
            : "Step 3 of this cycle derived no key, so there is nothing to encrypt with";
          this.s.status = "paused";
          this.stopLoop();
          this.exit({ packets: 0, bytes: 0, failed: f === "data" ? f : this.missing, fatal: true });
          this.emit();
          break;
        }
        let bytes = 0;
        const packets = this.cyclePackets;
        for (let i = 0; i < packets; i++) {
          const payload = encodeUtf8(`PING ${i} Alice->Bob over Quantum-Secure VPN`);
          const { ctLen, nonceLen } = chachaEncrypt(this.derived, payload);
          bytes += ctLen + nonceLen;
        }
        this.cycleBytes = bytes;
        const elapsed = Math.max((performance.now() - this.cycleStart) / 1000, 1e-3);
        this.s.total_bytes_encrypted += bytes;
        this.s.total_packets += packets;
        this.s.completed_cycles += 1;
        this.s.last_qkd_key_id = this.keyId;
        // Bits per second over WALL-CLOCK, which the animation sets.
        //
        // The arithmetic and the units are right -- bytes x 8 / seconds -- but
        // the denominator is the cycle, and the cycle is four fixed UI dwells:
        // the seals themselves take a negligible share of it. So this figure
        // is set by NOMINAL_STEP_DWELL_MS and says nothing about the cipher or
        // a tunnel; the page labels it "animation-paced". About 17.9 kbps in a
        // foreground tab (64 packets, 4470 bytes over a 2.0 s cycle).
        //
        // It also moves with the browser: Chrome clamps timers to about 1 Hz
        // in a hidden tab. Measured on the demo: 4470 bytes reported at
        // 8952 bps, implying 3.995 s for one cycle. `nominal_cycle_ms` is
        // published beside it for the same reason `nominal_dwell_ms` is
        // published beside `ui_dwell_ms`: a reader can compare the two and see
        // whether the recording was throttled.
        this.s.rate_bps = this.paced ? (bytes * 8.0) / elapsed : null;
        this.s.nominal_cycle_ms = STEPS_PER_CYCLE * NOMINAL_STEP_DWELL_MS;
        // Of this cycle's keys, and only in mode C: the other modes use one key by design.
        const without = this.qkdKey.length === 0 ? "QKD" : this.pqcSecret.length === 0 ? "PQC" : "";
        this.s.last_error = mode === "C" && without
          ? `Degraded: ${without} layer failed; mode ${mode} continued on the other key, as ${this.s.policy} allows` : "";
        this.exit({ packets, bytes, animation_paced_mbps: this.paced ? (bytes * 8.0) / elapsed / 1e6 : null });
        break;
      }
    }
  }

  /** Move to the next step (or finish a cycle). */
  private advance(stepping: boolean) {
    const cur = this.s.current_step;
    if (cur >= STEPS_PER_CYCLE) {
      this.s.current_step = 0;
      this.s.step_name = "idle";
      if (this.s.status === "running" && !stepping) this.enter(1);   // loop
    } else {
      this.enter(cur + 1);
    }
  }
}
