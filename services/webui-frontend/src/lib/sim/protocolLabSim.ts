/**
 * Client-side Protocol Lab simulator: trusted-node key relay over a published
 * topology, with this repository's ETSI GS QKD 014 message shapes per hop and
 * a simulated ETSI GS QKD 004 V2.1.1 stream end to end.
 *
 * SIMULATION. Every value is computed in the browser from the published
 * numbers in protocolLab/publishedNetworks.ts; nothing is observed from the
 * running stack, which keys each hop independently and relays nothing.
 *
 * Four accounting modes, chosen by the preset or scenario, each saying what it
 * counts:
 *   keys           -- free play. Each link generates at its REPORTED rate into
 *                     a buffer following this repository's KeyPool rules
 *                     (unit out_bits_per_key; production pauses at
 *                     pool_low_watermark; hard bound pool_max_size), and a
 *                     relayed key costs one key on every hop.
 *   stores         -- SECOQC: the cited per-link stores and threshold, in bits.
 *   service-buffer -- Cambridge: the cited 1000-key global store refilled by
 *                     relay when it falls to 800.
 *   route-only     -- rates or stores not available: routes chosen by which
 *                     links are up; nothing counted.
 *
 * Status and step semantics are PaperSim's, and paperStepIsNotIdle.test.ts
 * holds the three simulators to one status union.
 */
import { BUNDLED_PARAMS } from "./keyrate";
import { randomBytes, toHex } from "./crypto";
import { RunSeeds } from "./runSeed";
import {
  presetById, scenarioById, quantityValue,
  type FailureTarget, type PresetLink, type Scenario, type TopologyPreset,
} from "./protocolLab/publishedNetworks";
import {
  ROUTING_POLICY, routeKey, selectRoute,
  type LinkView, type RouteChoice, type RouteGraph,
} from "./protocolLab/routing";
import {
  EMPTY_QOS, INDEX_ORIGIN, Km004, SPEC_VERSION, statusById, statusCode,
  type CallResult, type StatusId,
} from "./protocolLab/etsi004";
import { ETSI014_THIS_REPO } from "./protocolLab/etsi014Shapes";
import { dwellDone, dwellMs, LOOP_TICK_MS } from "./pacing";

/**
 * UI dwell per simulated tick: three loop ticks (pacing.ts says why a dwell is
 * a whole number of them; this was 250 ms, which a 100 ms loop honoured at
 * 300). Distinct from /e2e (500) and /paper-flow (400), and exported in the
 * CSV as `nominal_dwell_ms` for the same reason as theirs: the measured dwell
 * is wall-clock and a hidden tab throttles it.
 */
export const NOMINAL_TICK_DWELL_MS = dwellMs(3);
/**
 * The speeds the page offers, as dwells per simulated tick. A dwell is a pace
 * for the eye and never enters a result: the engine's numbers are the same at
 * every speed. Each is a whole number of loop ticks (pacing.ts), and none is
 * the /e2e or /paper-flow dwell, for the reason NOMINAL_TICK_DWELL_MS gives.
 */
export const TICK_PACES = [
  { id: "slow", label: "Slow (2.4 s per tick)", ms: dwellMs(24) },
  { id: "normal", label: "Normal (1.2 s per tick)", ms: dwellMs(12) },
  { id: "fast", label: "Fast (0.3 s per tick)", ms: NOMINAL_TICK_DWELL_MS },
] as const;
/** What the page starts at: slow enough to follow one relay hop by hop. */
export const DEFAULT_PACE_MS: number = dwellMs(12);
/** Free play's tick: a resolution, not physics. */
export const FREE_PLAY_TICK_S = 1;
/** Covers the 180-tick SECOQC replay with room to spare. */
export const HISTORY_LIMIT = 500;
export const MESSAGE_LIMIT = 60;
/** Characters of hex kept from any key or pad: a fingerprint, never the key. */
export const PREFIX_HEX = 16;

export type Accounting = "keys" | "stores" | "service-buffer" | "route-only";
export type SimStatus = ProtocolLabState["status"];

/** Whether an accounting mode counts discrete key requests at all. */
export function countsRequests(a: Accounting): boolean {
  return a === "keys" || a === "service-buffer";
}

export interface LinkState {
  id: string;
  a: string;
  b: string;
  kind: PresetLink["kind"];
  down: boolean;
  downReason: "outage" | "qber-alarm" | "node-down" | null;
  notInRun: boolean;
  /** Reported rate in bit/s, or null. */
  genBps: number | null;
  genNote: string | null;
  /** Whether this run has the link make key while it is up. */
  makesKey: boolean;
  /** keys accounting */
  storedKeys: number | null;
  fillToKeys: number | null;
  maxKeys: number | null;
  /**
   * keys accounting: how much of its next whole key the link has generated, 0
   * up to 1, at its reported rate. null while it makes none: no rate, down, or
   * paused with its store at pool_low_watermark.
   */
  nextKeyFraction: number | null;
  /** stores accounting */
  storedBits: number | null;
  thresholdBits: number | null;
}

export interface TimelineMessage {
  t_s: number;
  lane: "014" | "004";
  text: string;
  status?: number | null;
  http?: number;
  transition?: string;
}

/** One part of a tick, as it happened. The parts are TICK_PIPELINE's. */
export type TickStepId = "generate" | "stream" | "route" | "relay" | "deliver";
/**
 * ok: it did its work. wait: blocked on key that will come. fail: refused or
 * impossible now. idle: nothing was due this tick.
 */
export type StepOutcome = "ok" | "wait" | "fail" | "idle";
export interface TickStep { id: TickStepId; outcome: StepOutcome; detail: string }

/**
 * What one tick did, part by part, recorded by the engine as it did it, so
 * the page draws what happened rather than guessing it from two snapshots. It
 * changes nothing the engine computes.
 */
export interface TickTrace {
  tick: number;
  t_s: number;
  steps: TickStep[];
  /** What crossed the route this tick; null when nothing did. */
  relay: { nodes: string[]; linkIds: string[]; amount: string } | null;
  /** The hop whose empty store held the relay up this tick, so that it relayed nothing; else null. */
  waitingOn: string | null;
}

/**
 * What a tick does in each accounting mode, in the order advance() does it.
 * Every TickTrace holds exactly these, in this order. Called neither phases nor
 * stages, which name other things here (docs/decisions.md).
 */
export const TICK_PIPELINE: Record<Accounting, readonly { id: TickStepId; label: string }[]> = {
  keys: [
    { id: "generate", label: "Generate keys" },
    { id: "stream", label: "ETSI 004 stream" },
    { id: "route", label: "Select route" },
    { id: "relay", label: "Relay, one pad per hop" },
    { id: "deliver", label: "GET_KEY on both ends" },
  ],
  stores: [
    { id: "generate", label: "Generate, as cited" },
    { id: "route", label: "Select route above threshold" },
    { id: "relay", label: "Draw from each hop's store" },
    { id: "deliver", label: "Deliver" },
  ],
  "service-buffer": [
    { id: "deliver", label: "Serve from the key store" },
    { id: "route", label: "Select route" },
    { id: "relay", label: "Refill by relay" },
  ],
  "route-only": [
    { id: "route", label: "Select route" },
  ],
};

export interface TickRec {
  tick: number;
  sim_time_s: number;
  started_at: number;
  ui_dwell_ms: number | "";
  /** The dwell asked for when this tick ran: the page's speed can change mid-run. */
  nominal_dwell_ms: number;
  route: string;
  relays: number | "";
  delivered_bits: number;
  unmet_bits: number;
  event: string;
  buffers: Record<string, number | null>;
}

export interface Reroute {
  t_s: number;
  from: string[] | null;
  to: string[] | null;
  reason: "start" | "threshold" | "link-down" | "node-down" | "qber-alarm" | "recovered" | "no-route";
}

export interface ProtocolLabState {
  status: "idle" | "running" | "paused" | "stepped";
  preset_id: string;
  scenario_id: string | null;
  accounting: Accounting;
  accounting_why: string;
  tick: number;
  tick_s: number;
  sim_time_s: number;
  demand: { from: string; to: string; label: string; source: string;
            bps: number | null; keysPerS: number | null };
  links: LinkState[];
  down_nodes: string[];
  route: RouteChoice | null;
  route_none: string | null;
  alternatives: RouteChoice[];
  rejected: { route: RouteChoice; why: string }[];
  reroutes: Reroute[];
  delivered_bits: number;
  unmet_bits: number;
  /**
   * Key requests served / refused. `null` under "stores" and "route-only"
   * accounting, which count delivered bits and route choices, not discrete
   * requests: a `0 / 0` there read as "nothing was asked" while bits flowed.
   */
  requests_ok: number | null;
  requests_failed: number | null;
  service: { stored: number; capacity: number; refillAt: number; refillTo: number;
             refills: number; failedRefills: number; readingNote: string } | null;
  stream: { ksid: string | null; state: string; next_index: number; undelivered: number;
            delivered: number; key_chunk_bytes: number; last_status: number | null } | null;
  messages: TimelineMessage[];
  last_relay: { hops: number; key_prefix: string; pad_prefixes: string[];
                recovered_equals_sent: boolean } | null;
  /** The latest tick, part by part; null before the first. */
  last_tick: TickTrace | null;
  history: TickRec[];
  published: Scenario["published"] | null;
  limits: string[];
  policy: string;
  key_bits: number;
  key_bits_source: string;
  seed: number | null;
  seed_pinned: boolean;
  nominal_dwell_ms: number;
  engine: string;
  spec: string;
}

/** CSV rows for the export. `nominal_dwell_ms` beside the measured dwell. */
export function protocolLabCsvRows(state: ProtocolLabState): Record<string, unknown>[] {
  return state.history.map((h) => {
    const row: Record<string, unknown> = {
      tick: h.tick, sim_time_s: h.sim_time_s,
      started_at: new Date(h.started_at).toISOString(),
      ui_dwell_ms: h.ui_dwell_ms, nominal_dwell_ms: h.nominal_dwell_ms,
      preset: state.preset_id, scenario: state.scenario_id ?? "",
      accounting: state.accounting,
      demand: `${state.demand.from}->${state.demand.to}`,
      route: h.route, relays: h.relays,
      delivered_bits: h.delivered_bits, unmet_bits: h.unmet_bits, event: h.event,
    };
    // The unit is in the name: keys in free play, bits in a replay of cited stores, nothing where the source gives no store.
    const unit = state.accounting === "keys" ? "_keys" : state.accounting === "stores" ? "_bits" : "";
    for (const [id, v] of Object.entries(h.buffers)) row[`buf_${id}${unit}`] = v ?? "";
    return row;
  });
}

const KEY_BITS: number = BUNDLED_PARAMS.outBitsPerKey;
const KEY_BYTES = KEY_BITS / 8;
const LOW_WM: number = BUNDLED_PARAMS.poolLowWatermark;
const MAX_KEYS: number = BUNDLED_PARAMS.poolMaxSize;
/** The most key requests a second the page takes: 125 rounds of the stores in one tick. */
export const KEY_REQUESTS_MAX = 1000;
const KEY_BITS_SOURCE = "protocol.out_bits_per_key (this project's config)";

const reasonFor = (l: LinkState): Reroute["reason"] =>
  l.downReason === "qber-alarm" ? "qber-alarm" : l.downReason === "node-down" ? "node-down" : "link-down";

/** What the requests of a tick, or of a part of it, got. */
interface Served {
  delivered: number; unmet: number; requested: number; served: number;
  /** The indices of the first and the last key served, -1 for none. */
  first: number; last: number;
  why: string | null; fail: CallResult | null;
}

export class ProtocolLabSim {
  private status: SimStatus = "idle";
  private readonly onState: (s: ProtocolLabState) => void;
  private readonly seeds: RunSeeds;
  private readonly newKsid: () => string;
  private timer: number | null = null;
  private lastAdvance = 0;
  private lastTickStart: number | null = null;

  private preset!: TopologyPreset;
  private scenario: Scenario | null = null;
  private accounting: Accounting = "keys";
  private tickS = FREE_PLAY_TICK_S;
  private tickN = 0;
  private links: LinkState[] = [];
  private downNodes = new Set<string>();
  private credit = new Map<string, number>();
  private demandFrom = "";
  private demandTo = "";
  private keysPerS: number | null = 1;
  private demandCredit = 0;
  private route: RouteChoice | null = null;
  private routeNone: string | null = null;
  private alternatives: RouteChoice[] = [];
  private rejected: { route: RouteChoice; why: string }[] = [];
  private reroutes: Reroute[] = [];
  private delivered = 0;
  private unmet = 0;
  private ok = 0;
  private failed = 0;
  private service: ProtocolLabState["service"] = null;
  private km!: Km004;
  private ksid: string | null = null;
  private lastStatus: number | null = null;
  private messages: TimelineMessage[] = [];
  private lastRelay: ProtocolLabState["last_relay"] = null;
  private history: TickRec[] = [];
  private pendingEvent: string[] = [];
  private paceMs: number = NOMINAL_TICK_DWELL_MS;
  private lastTick: TickTrace | null = null;
  private traceSteps: TickStep[] = [];
  private traceRelay: TickTrace["relay"] = null;
  private traceWaitingOn: string | null = null;

  constructor(onState: (s: ProtocolLabState) => void,
              opts: { seeds?: RunSeeds; newKsid?: () => string; presetId?: string; paceMs?: number } = {}) {
    this.onState = onState;
    if (opts.paceMs !== undefined) this.paceMs = opts.paceMs;
    this.seeds = opts.seeds ?? RunSeeds.fromLocation();
    this.newKsid = opts.newKsid ?? (() => crypto.randomUUID());
    this.load(opts.presetId ?? "cambridge-2019", null);
    this.emit();
  }

  // ---- public controls ---------------------------------------------------
  snapshot(): ProtocolLabState {
    const stream = this.ksid === null ? null : (() => {
      const s = this.km.list().find((x) => x.ksid === this.ksid);
      return s ? {
        ksid: this.ksid, state: s.state, next_index: INDEX_ORIGIN + s.delivered.A,
        undelivered: s.chunks - s.delivered.A, delivered: s.delivered.A,
        key_chunk_bytes: this.km.chunkBytes(this.ksid) ?? KEY_BYTES, last_status: this.lastStatus,
      } : null;
    })();
    const d = this.scenario?.demand;
    return {
      status: this.status,
      preset_id: this.preset.meta.id,
      scenario_id: this.scenario?.id ?? null,
      accounting: this.accounting,
      accounting_why: this.scenario ? this.scenario.summary : this.preset.freePlay.why,
      tick: this.tickN, tick_s: this.tickS, sim_time_s: this.tickN * this.tickS,
      demand: {
        from: this.demandFrom, to: this.demandTo,
        // A missing rate is said to be missing, not labelled "0 key requests/s".
        label: d ? `${d.rate.qualifier ? d.rate.qualifier + " " : ""}${d.rate.printed} ${d.rate.unit}`
          : this.keysPerS === null ? "no key-request rate set" : `${this.keysPerS} key requests/s`,
        source: d ? d.rate.ref : "set on this page; not from the source",
        bps: d && d.rate.unit !== "keys/s" ? quantityValue(d.rate) : null,
        keysPerS: d && d.rate.unit === "keys/s" ? quantityValue(d.rate) : (d ? null : this.keysPerS),
      },
      links: this.links.map((l) => ({ ...l })),
      down_nodes: [...this.downNodes],
      route: this.route, route_none: this.routeNone,
      alternatives: this.alternatives, rejected: this.rejected,
      reroutes: [...this.reroutes],
      delivered_bits: this.delivered, unmet_bits: this.unmet,
      requests_ok: countsRequests(this.accounting) ? this.ok : null,
      requests_failed: countsRequests(this.accounting) ? this.failed : null,
      service: this.service ? { ...this.service } : null,
      stream,
      messages: [...this.messages],
      last_relay: this.lastRelay ? { ...this.lastRelay, pad_prefixes: [...this.lastRelay.pad_prefixes] } : null,
      last_tick: this.lastTick,
      history: [...this.history],
      published: this.scenario?.published ?? null,
      limits: this.scenario?.limits ?? [],
      policy: ROUTING_POLICY,
      key_bits: KEY_BITS, key_bits_source: KEY_BITS_SOURCE,
      seed: this.seeds.value, seed_pinned: this.seeds.pinned,
      nominal_dwell_ms: this.paceMs,
      engine: "client-side (JS)",
      spec: SPEC_VERSION,
    };
  }

  start() { this.status = "running"; this.ensureLoop(); this.emit(); }
  pause() { this.status = "paused"; this.stopLoop(); this.emit(); }
  resume() { this.status = "running"; this.ensureLoop(); this.emit(); }

  /** One tick, from idle or paused. Refuses while running, as PaperSim does. */
  step() {
    if (this.status === "running") return;
    const before = this.status;
    this.status = "stepped";
    this.advance();
    if (before === "paused") this.status = "paused";
    this.emit();
  }

  reset() {
    this.stopLoop();
    this.status = "idle";
    this.load(this.preset.meta.id, this.scenario?.id ?? null);
    this.emit();
  }

  dispose() { this.stopLoop(); this.clearKeyMaterial(); }

  /** How long the page dwells on each tick. Takes effect from the next one. */
  setPace(ms: number) {
    if (!TICK_PACES.some((p) => p.ms === ms)) return;
    this.paceMs = ms;
    this.emit();
  }

  loadPreset(presetId: string, scenarioId: string | null) {
    this.stopLoop();
    this.status = "idle";
    this.load(presetId, scenarioId);
    this.emit();
  }

  /** Free play only: the endpoints and the request rate. */
  setDemand(from: string, to: string, keysPerS: number) {
    if (this.scenario) return;
    this.demandFrom = from; this.demandTo = to;
    this.keysPerS = Number.isFinite(keysPerS) && keysPerS >= 0 ? Math.min(keysPerS, KEY_REQUESTS_MAX) : 0;
    this.stopLoop();
    this.status = "idle";
    this.load(this.preset.meta.id, null, { from, to, keysPerS: this.keysPerS });
    this.emit();
  }

  injectFailure(t: FailureTarget) {
    if (t.kind === "link") {
      const l = this.links.find((x) => x.id === t.id);
      if (!l) return;
      l.down = true; l.downReason = t.reason ?? "outage";
      this.pendingEvent.push(`${l.id} ${l.downReason}`);
    } else {
      this.downNodes.add(t.id);
      for (const l of this.links) if (l.a === t.id || l.b === t.id) { l.down = true; l.downReason = "node-down"; }
      this.pendingEvent.push(`node ${t.id} down`);
    }
    this.chooseRoute();
    this.emit();
  }

  clearFailure(t?: FailureTarget) {
    if (!t) {
      for (const l of this.links) { l.down = false; l.downReason = null; }
      this.downNodes.clear();
      this.pendingEvent.push("all failures cleared");
    } else if (t.kind === "link") {
      const l = this.links.find((x) => x.id === t.id);
      if (!l) return;
      l.down = this.downNodes.has(l.a) || this.downNodes.has(l.b);
      l.downReason = l.down ? "node-down" : null;
      this.pendingEvent.push(`${t.id} restored`);
    } else {
      this.downNodes.delete(t.id);
      for (const l of this.links) {
        if ((l.a === t.id || l.b === t.id) && l.downReason === "node-down"
            && !this.downNodes.has(l.a) && !this.downNodes.has(l.b)) { l.down = false; l.downReason = null; }
      }
      this.pendingEvent.push(`node ${t.id} restored`);
    }
    this.chooseRoute();
    this.emit();
  }

  /** A pseudo-random link outage; `?seed=` pins which. */
  injectRandomFailure(): FailureTarget | null {
    const candidates = this.links.filter((l) => l.kind === "qkd" && !l.down && !l.notInRun);
    const seed = this.seeds.next();
    if (candidates.length === 0) return null;
    const pick = candidates[seed % candidates.length];
    const t: FailureTarget = { kind: "link", id: pick.id, reason: "outage" };
    this.injectFailure(t);
    return t;
  }

  // ---- setup --------------------------------------------------------------
  private load(presetId: string, scenarioId: string | null,
               free?: { from: string; to: string; keysPerS: number }) {
    this.clearKeyMaterial();
    this.preset = presetById(presetId);
    this.scenario = scenarioId ? scenarioById(scenarioId) : null;
    if (this.scenario && this.scenario.presetId !== presetId) {
      throw new Error(`scenario ${scenarioId} belongs to ${this.scenario.presetId}`);
    }
    const sc = this.scenario;
    this.accounting = sc ? sc.accounting : this.preset.freePlay.accounting;
    this.tickS = sc ? sc.tick.seconds : FREE_PLAY_TICK_S;
    this.tickN = 0;
    this.demandFrom = sc ? sc.demand.from : free?.from ?? this.preset.defaultDemand.from;
    this.demandTo = sc ? sc.demand.to : free?.to ?? this.preset.defaultDemand.to;
    if (free) this.keysPerS = free.keysPerS;
    this.demandCredit = 0;
    this.downNodes = new Set();
    this.credit = new Map();
    this.route = null; this.routeNone = null; this.alternatives = []; this.rejected = [];
    this.reroutes = []; this.delivered = 0; this.unmet = 0; this.ok = 0; this.failed = 0;
    this.messages = []; this.history = []; this.pendingEvent = []; this.lastRelay = null;
    this.lastTick = null; this.traceSteps = []; this.traceRelay = null; this.traceWaitingOn = null;
    this.lastStatus = null; this.lastTickStart = null;
    this.seeds.reset();

    const notInRun = new Set(sc?.notInRun?.linkIds ?? []);
    this.links = this.preset.links.map((l) => {
      const genBps = l.rate ? quantityValue(l.rate) : null;
      const st: LinkState = {
        id: l.id, a: l.a, b: l.b, kind: l.kind, down: false, downReason: null,
        notInRun: notInRun.has(l.id),
        genBps,
        genNote: l.kind !== "qkd" ? "keystore hop (pre-shared keys, not live QKD): never routed"
          : genBps === null ? "no single reported rate: generates nothing here" : null,
        makesKey: l.kind === "qkd" && genBps !== null && this.accounting !== "route-only" && !notInRun.has(l.id),
        storedKeys: null, fillToKeys: null, maxKeys: null, nextKeyFraction: null,
        storedBits: null, thresholdBits: null,
      };
      if (this.accounting === "keys" && l.kind === "qkd") {
        st.storedKeys = 0; st.fillToKeys = LOW_WM; st.maxKeys = MAX_KEYS;
        st.nextKeyFraction = genBps === null ? null : 0;
      }
      if (sc?.accounting === "stores") {
        const init = sc.stores[l.id];
        st.storedBits = init ? quantityValue(init) : null;
        st.thresholdBits = init ? quantityValue(sc.threshold) : null;
        const g = sc.generation[l.id];
        st.makesKey = !!g && g.kind !== "none";
        st.genNote = !g ? (st.notInRun ? "not part of the cited run" : "no store in the cited run")
          : g.kind === "equals-demand" ? `generates as fast as the demand for the first ${g.until.printed} ${g.until.unit} (${g.until.ref})`
          : g.kind === "none" ? "not generating (source)"
          : "generating, rate not given by the source: replayed as zero, so its route lifetime is a lower bound";
      }
      return st;
    });

    this.service = sc?.accounting === "service-buffer" ? {
      stored: quantityValue(sc.serviceBuffer.capacity),
      capacity: quantityValue(sc.serviceBuffer.capacity),
      refillAt: quantityValue(sc.serviceBuffer.refillAt),
      refillTo: quantityValue(sc.serviceBuffer.refillTo),
      refills: 0, failedRefills: 0, readingNote: sc.serviceBuffer.readingNote,
    } : null;

    this.km = new Km004({
      keyChunkBytes: KEY_BYTES,
      routeUp: () => this.route !== null,
      capacity: () => ({ bps: this.route?.bottleneckBps ?? null, basis: "reported rates, bottleneck of the current route" }),
      now: () => this.tickN * this.tickS * 1000,
      newKsid: this.newKsid,
    });
    this.ksid = null;
    this.chooseRoute();
    if (this.accounting === "keys") this.openStream();
  }

  // ---- the tick -------------------------------------------------------------
  private advance() {
    const now = Date.now();
    const dwell: number | "" = this.lastTickStart === null ? "" : now - this.lastTickStart;
    this.lastTickStart = now;
    this.tickN += 1;
    const t = this.tickN * this.tickS;
    const events = this.pendingEvent.splice(0);
    let deliveredNow = 0;
    let unmetNow = 0;
    this.traceSteps = [];
    this.traceRelay = null;
    this.traceWaitingOn = null;

    if (this.accounting === "keys") {
      // A store is filled only up to the low watermark, so one round of make, relay and serve moves at most that many
      // keys. A tick with more requests is that many rounds: until 2026-12-29 it was one, and 8 keys/s the most any link gave.
      const rounds = Math.max(1, Math.ceil(((this.keysPerS ?? 0) * this.tickS) / LOW_WM));
      const made = this.generateKeys(rounds);
      if (this.ksid === null || !this.km.isEstablished(this.ksid)) this.openStream();
      const established = this.ksid !== null && this.km.isEstablished(this.ksid);
      this.traceStep("stream", established ? "ok" : "fail", established ? "ESTABLISHED"
        : this.demandFrom === this.demandTo ? "source and destination are one node" : "OPEN_CONNECT refused");
      this.chooseRoute();
      this.traceRoute();
      const refill = this.refillStream();
      const r = this.consumeStream(rounds);
      for (let i = 1; i < rounds; i++) {
        const more = this.generateKeys(rounds);
        made.keys += more.keys; made.links = Math.max(made.links, more.links);
        const again = this.refillStream();
        refill.relayed += again.relayed; refill.waiting = again.waiting; refill.waitingOn = again.waitingOn;
        const got = this.consumeStream(rounds);
        r.delivered += got.delivered; r.unmet += got.unmet; r.requested += got.requested; r.served += got.served;
        r.why = got.why ?? r.why; r.fail = got.fail ?? r.fail;
        if (got.served > 0) { r.first = r.first < 0 ? got.first : r.first; r.last = got.last; }
      }
      this.traceSteps.unshift({ id: "generate", outcome: made.keys > 0 ? "ok" : "idle",
        detail: made.keys > 0 ? `+${made.keys} key(s) on ${made.links} link(s)` : "no whole key this tick" });
      this.logRefill(refill);
      this.logServed(r);
      if (refill.relayed > 0 && this.route) {
        this.traceStep("relay", "ok", `${refill.relayed} key(s) over ${this.route.hops} hop(s)`);
        this.traceRelayOver(`${refill.relayed} key(s)`);
      } else if (refill.waiting) {
        this.traceStep("relay", "wait", refill.waiting);
        // Only a relay that waited and moved nothing names its hop: a tick that
        // relayed and then ran short is not waiting, and says "delivering".
        this.traceWaitingOn = refill.waitingOn;
      } else if (!this.route || !established) {
        this.traceStep("relay", "fail", this.route ? "no stream to relay into" : "no route");
      } else {
        this.traceStep("relay", "idle", "the stream holds enough keys");
      }
      deliveredNow = r.delivered; unmetNow = r.unmet;
      if (r.requested === 0) this.traceStep("deliver", "idle", "no request due this tick");
      else if (r.served === r.requested) this.traceStep("deliver", "ok", `${r.served} key(s) delivered`);
      else if (r.served > 0) this.traceStep("deliver", "wait", `${r.served} of ${r.requested}: ${r.why}`);
      else this.traceStep("deliver", "fail", r.why ?? "refused");
    } else if (this.accounting === "stores") {
      const sc = this.scenario as Extract<Scenario, { accounting: "stores" }>;
      const need = quantityValue(sc.demand.rate) * this.tickS;
      const generating: string[] = [];
      for (const l of this.links) {
        const g = sc.generation[l.id];
        if (g?.kind === "equals-demand" && t <= quantityValue(g.until) && l.storedBits !== null) {
          l.storedBits += need;
          generating.push(l.id);
        }
      }
      this.traceStep("generate", generating.length ? "ok" : "idle",
        generating.length ? `${generating.join(", ")}, as fast as the demand` : "no store generating now");
      this.chooseRoute(need);
      this.traceRoute();
      if (this.route) {
        for (const id of this.route.linkIds) {
          const l = this.links.find((x) => x.id === id)!;
          l.storedBits = (l.storedBits ?? 0) - need;
        }
        deliveredNow = need;
        this.relaySample();
        this.log("014", `per hop over ${routeKey(this.route.nodes)}: enc_keys/dec_keys for ${need} bits (${ETSI014_THIS_REPO.sizeUnit})`);
        this.traceStep("relay", "ok", `${need} bits from each of ${this.route.hops} store(s)`);
        this.traceRelayOver(`${need} bits`);
        this.traceStep("deliver", "ok", `${need} bits delivered`);
      } else {
        unmetNow = need;
        this.log("004", "GET_KEY: no route of stores above threshold", this.km4Status("NO_QKD_CONNECTION"));
        this.traceStep("relay", "fail", "no route of stores above threshold");
        this.traceStep("deliver", "fail", `${need} bits unmet`);
      }
    } else if (this.accounting === "service-buffer") {
      const sc = this.scenario as Extract<Scenario, { accounting: "service-buffer" }>;
      const svc = this.service!;
      const draw = quantityValue(sc.demand.rate) * this.tickS;
      this.demandCredit += draw;
      const whole = Math.floor(this.demandCredit);
      this.demandCredit -= whole;
      const served = Math.min(whole, svc.stored);
      svc.stored -= served;
      this.ok += served; this.failed += whole - served;
      deliveredNow = served * KEY_BITS; unmetNow = (whole - served) * KEY_BITS;
      this.traceStep("deliver", whole === 0 ? "idle" : served === whole ? "ok" : served > 0 ? "wait" : "fail",
        whole === 0 ? "no key due this tick" : `${served} of ${whole} key(s) served`);
      if (svc.stored <= svc.refillAt) {
        const keys = svc.refillTo - svc.stored;
        this.chooseRoute(keys * KEY_BITS);
        this.traceRoute();
        if (this.route) {
          svc.stored = svc.refillTo; svc.refills += 1;
          this.relaySample();
          this.log("014", `refill ${keys} keys over ${routeKey(this.route.nodes)} (one-time-pad tunnels; ${keys * KEY_BITS} bits at ${KEY_BITS} bits per key from ${KEY_BITS_SOURCE})`);
          this.traceStep("relay", "ok", `refilled ${keys} key(s)`);
          this.traceRelayOver(`${keys} key(s)`);
        } else {
          svc.failedRefills += 1;
          this.log("014", `refill of ${keys} keys failed: ${this.routeNone ?? "no route"}`);
          this.traceStep("relay", "fail", `refill of ${keys} key(s) failed`);
        }
      } else {
        this.chooseRoute(0);
        this.traceRoute();
        this.traceStep("relay", "idle", `the store is above ${svc.refillAt} keys`);
      }
    } else {
      this.chooseRoute();
      this.traceRoute();
    }

    this.delivered += deliveredNow;
    this.unmet += unmetNow;
    const rec: TickRec = {
      tick: this.tickN, sim_time_s: t, started_at: now, ui_dwell_ms: dwell,
      nominal_dwell_ms: this.paceMs,
      route: this.route ? routeKey(this.route.nodes) : "",
      relays: this.route ? this.route.relays : "",
      delivered_bits: deliveredNow, unmet_bits: unmetNow,
      event: events.join("; "),
      buffers: Object.fromEntries(this.links.map((l) => [l.id,
        this.accounting === "stores" ? l.storedBits : this.accounting === "keys" ? l.storedKeys : null])),
    };
    this.history.push(rec);
    if (this.history.length > HISTORY_LIMIT) this.history.shift();
    this.lastTick = { tick: this.tickN, t_s: t, steps: this.traceSteps, relay: this.traceRelay, waitingOn: this.traceWaitingOn };

    // The cited SECOQC run ends when no route is left: halt there, the way
    // PaperSim reports a halted run.
    if (this.accounting === "stores" && this.route === null && this.status === "running") {
      this.status = "paused";
      this.stopLoop();
    }
  }

  private traceStep(id: TickStepId, outcome: StepOutcome, detail: string) {
    this.traceSteps.push({ id, outcome, detail });
  }

  private traceRoute() {
    if (this.route) this.traceStep("route", "ok", this.route.nodes.join(" > "));
    else this.traceStep("route", "fail", this.routeNone ?? "no route");
  }

  private traceRelayOver(amount: string) {
    if (this.route) this.traceRelay = { nodes: [...this.route.nodes], linkIds: [...this.route.linkIds], amount };
  }

  /** What the links make in one of the `rounds` a tick is split into. */
  private generateKeys(rounds: number): { keys: number; links: number } {
    let keys = 0;
    let links = 0;
    for (const l of this.links) {
      if (l.kind !== "qkd" || l.down || l.genBps === null || l.storedKeys === null) {
        if (l.storedKeys !== null) l.nextKeyFraction = null;
        continue;
      }
      // KeyPool's producer gate: production runs only below the low watermark
      // (services/bb84-kme/app/keypool.py), so credit does not bank while full.
      if (l.storedKeys >= LOW_WM) { this.credit.set(l.id, 0); l.nextKeyFraction = null; continue; }
      const c = (this.credit.get(l.id) ?? 0) + (l.genBps * this.tickS) / KEY_BITS / rounds;
      const made = Math.min(Math.floor(c), LOW_WM - l.storedKeys, MAX_KEYS - l.storedKeys);
      l.storedKeys += made;
      this.credit.set(l.id, l.storedKeys >= LOW_WM ? 0 : c - made);
      l.nextKeyFraction = l.storedKeys >= LOW_WM ? null : c - made;
      if (made > 0) { keys += made; links += 1; }
    }
    return { keys, links };
  }

  private openStream() {
    if (this.demandFrom === this.demandTo) return;
    const src = `qkd://${this.demandFrom}/app`, dst = `qkd://${this.demandTo}/app`;
    const a = this.km.openConnect("A", src, dst, { ...EMPTY_QOS }, null);
    this.log004("OPEN_CONNECT (A, Key_stream_ID null)", a);
    if (a.status !== this.km4Status("PEER_NOT_CONNECTED") || !a.Key_stream_ID) return;
    this.ksid = a.Key_stream_ID;
    const b = this.km.openConnect("B", dst, src, { ...EMPTY_QOS }, this.ksid);
    this.log004("OPEN_CONNECT (B, same Key_stream_ID)", b);
  }

  /** Relay keys into the 004 stream until it holds pool_low_watermark undelivered chunks. */
  private refillStream(): { relayed: number; waiting: string | null; waitingOn: string | null } {
    if (this.ksid === null || !this.km.isEstablished(this.ksid) || !this.route) return { relayed: 0, waiting: null, waitingOn: null };
    let relayed = 0;
    let waiting: string | null = null;
    let waitingOn: string | null = null;
    while (this.km.undelivered(this.ksid, "A") < LOW_WM) {
      this.chooseRoute();
      if (!this.route) break;
      if ((this.route.bottleneckBits ?? 0) < KEY_BITS) {
        const empty = this.route.linkIds.find((id) => (this.links.find((x) => x.id === id)!.storedKeys ?? 0) < 1);
        waiting = `waiting for key on ${empty}`;
        waitingOn = empty ?? null;
        break;
      }
      for (const id of this.route.linkIds) {
        const l = this.links.find((x) => x.id === id)!;
        l.storedKeys = (l.storedKeys ?? 0) - 1;
      }
      const key = this.relaySample();
      this.km.supply(this.ksid, key, this.route.relays);
      key.fill(0);
      relayed += 1;
    }
    return { relayed, waiting, waitingOn };
  }

  private logRefill({ relayed, waiting }: { relayed: number; waiting: string | null }) {
    if (this.ksid === null || !this.km.isEstablished(this.ksid)) return;
    if (relayed > 0 && this.route) {
      this.log("014", `${relayed} key(s) relayed over ${routeKey(this.route.nodes)}: per hop enc_keys + dec_keys, size ${KEY_BITS} ${ETSI014_THIS_REPO.sizeUnit}`);
    } else if (waiting) {
      this.log("014", `no relay this tick: ${waiting} (enc_keys on an empty pool is HTTP ${ETSI014_THIS_REPO.http.poolEmpty} on this stack)`);
    } else if (this.route === null && this.routeNone) {
      this.log("014", `no relay: ${this.routeNone} (a KME with an empty pool answers enc_keys with HTTP ${ETSI014_THIS_REPO.http.poolEmpty})`);
    }
  }

  private consumeStream(rounds: number): Served {
    this.demandCredit += ((this.keysPerS ?? 0) * this.tickS) / rounds;
    const n = Math.floor(this.demandCredit + 1e-9);
    this.demandCredit -= n;
    const r: Served = { delivered: 0, unmet: 0, requested: n, served: 0, first: -1, last: -1, why: null, fail: null };
    if (n === 0) return r;
    if (this.ksid === null) {
      this.failed += n;
      this.lastStatus = this.km4Status("NO_QKD_CONNECTION");
      return { ...r, unmet: n * KEY_BITS, why: "no stream" };
    }
    for (let i = 0; i < n; i++) {
      const a = this.km.getKey("A", this.ksid, null, 0);
      if (a.status !== this.km4Status("SUCCESSFUL")) { r.fail = a; break; }
      const b = this.km.getKey("B", this.ksid, a.index ?? null, 0);
      a.Key_buffer?.fill(0); b.Key_buffer?.fill(0);
      if (b.status !== this.km4Status("SUCCESSFUL")) { r.fail = b; break; }
      r.served += 1; if (r.first < 0) r.first = a.index ?? -1; r.last = a.index ?? -1;
    }
    const bits = (this.km.chunkBytes(this.ksid) ?? KEY_BYTES) * 8;
    this.ok += r.served; this.failed += n - r.served;
    this.lastStatus = r.fail ? r.fail.status : this.km4Status("SUCCESSFUL");
    r.delivered = r.served * bits; r.unmet = (n - r.served) * bits;
    r.why = r.fail ? r.fail.detail ?? statusById(r.fail.status ?? 0).paraphrase : null;
    return r;
  }

  private logServed(r: Served) {
    if (r.requested === 0) return;
    if (this.ksid === null) {
      this.log("004", `GET_KEY x${r.requested}: no stream (OPEN_CONNECT has not succeeded)`, this.km4Status("NO_QKD_CONNECTION"));
      return;
    }
    if (r.served > 0) {
      this.log("004", `GET_KEY x${r.served} on both sides, index ${r.first}..${r.last}, Key_chunk_size ${this.km.chunkBytes(this.ksid) ?? KEY_BYTES} bytes, metadata hops ${this.route?.relays ?? 0}`, this.km4Status("SUCCESSFUL"), "T11");
    }
    if (r.fail) this.log("004", `GET_KEY x${r.requested - r.served} failed: ${r.why}`, r.fail.status, r.fail.transition);
  }

  // ---- routing ----------------------------------------------------------------
  private graph(): RouteGraph {
    return {
      nodes: this.preset.nodes.map((n) => n.id),
      links: this.links.filter((l) => l.kind === "qkd" && !l.notInRun).map((l) => ({ id: l.id, a: l.a, b: l.b })),
    };
  }

  private view(needBits: number): (id: string) => LinkView {
    return (id) => {
      const l = this.links.find((x) => x.id === id)!;
      if (l.down) return { up: false, usable: false, why: l.downReason ?? "down", availableBits: null, rateBps: l.genBps };
      if (this.accounting === "route-only") {
        return { up: true, usable: true, availableBits: null, rateBps: l.genBps };
      }
      if (this.accounting === "stores") {
        if (l.storedBits === null || l.thresholdBits === null) {
          return { up: true, usable: false, why: "no store in the cited run", availableBits: null, rateBps: l.genBps };
        }
        const avail = l.storedBits - l.thresholdBits;
        return avail >= needBits
          ? { up: true, usable: true, availableBits: avail, rateBps: l.genBps }
          : { up: true, usable: false, why: "store at its minimum threshold", availableBits: avail, rateBps: l.genBps };
      }
      if (this.accounting === "service-buffer") {
        // Stores not stated: usable while up and the reported average rate
        // covers the transfer within one tick.
        if (l.genBps === null) return { up: true, usable: false, why: "no reported rate", availableBits: null, rateBps: null };
        const cap = l.genBps * this.tickS;
        return cap >= needBits
          ? { up: true, usable: true, availableBits: null, rateBps: l.genBps }
          : { up: true, usable: false, why: "reported rate cannot cover the refill in one tick", availableBits: null, rateBps: l.genBps };
      }
      // keys: a link that can generate is a candidate even while its buffer
      // is momentarily empty -- that is "waiting for key", not a failed link,
      // and treating it as a failure made the route flap every tick on slow
      // links. refillStream() relays only when the bottleneck holds a key.
      const keys = l.storedKeys ?? 0;
      if (l.genBps === null && keys === 0) {
        return { up: true, usable: false, why: "no reported rate", availableBits: 0, rateBps: null };
      }
      return { up: true, usable: true, availableBits: keys * KEY_BITS, rateBps: l.genBps };
    };
  }

  private chooseRoute(needBits = KEY_BITS) {
    const prev = this.route;
    const sel = selectRoute(this.graph(), this.demandFrom, this.demandTo, this.view(needBits), {
      downNodes: this.downNodes, preferred: this.scenario?.preferredRoute?.nodes,
    });
    // Sticky among routes of equal length: keep the current route while it
    // can still carry the request, so draining buffers do not make equal-hop
    // routes alternate tick by tick. A route with FEWER hops, or the
    // scenario's preferred route, still wins at once -- that is the switch
    // back after a repair.
    let chosen = sel.chosen;
    if (prev && chosen) {
      const still = sel.ranked.find((r) => routeKey(r.nodes) === routeKey(prev.nodes));
      const preferred = this.scenario?.preferredRoute
        && routeKey(chosen.nodes) === routeKey(this.scenario.preferredRoute.nodes);
      if (still && chosen.hops >= still.hops && !preferred) chosen = still;
    }
    this.route = chosen;
    this.routeNone = sel.none ?? null;
    this.alternatives = sel.ranked;
    this.rejected = sel.rejected;
    const t = this.tickN * this.tickS;
    const was = prev ? routeKey(prev.nodes) : null;
    const now = this.route ? routeKey(this.route.nodes) : null;
    if (this.reroutes.length === 0 && now !== null) {
      this.reroutes.push({ t_s: t, from: null, to: this.route!.nodes, reason: "start" });
      return;
    }
    if (was === now) return;
    let reason: Reroute["reason"];
    if (now === null) reason = "no-route";
    else if (prev === null) reason = "recovered";
    else {
      const broken = prev.linkIds.map((id) => this.links.find((l) => l.id === id)!).find((l) => l.down);
      if (broken) reason = reasonFor(broken);
      else if (this.route!.hops < prev.hops
               || this.scenario?.preferredRoute && now === routeKey(this.scenario.preferredRoute.nodes)) reason = "recovered";
      else reason = "threshold";
    }
    this.reroutes.push({ t_s: t, from: prev?.nodes ?? null, to: this.route?.nodes ?? null, reason });
    if (this.reroutes.length > HISTORY_LIMIT) this.reroutes.shift();
  }

  // ---- relay sample -----------------------------------------------------------
  /**
   * Relay one key across the route with real one-time pads: node i sends
   * key XOR pad_i over hop i, node i+1 removes pad_i and re-pads for the next
   * hop. Returns the key; only 16-hex-character prefixes are kept in state.
   */
  private relaySample(): Uint8Array {
    const key = randomBytes(KEY_BYTES);
    const hops = this.route?.hops ?? 0;
    const pads = Array.from({ length: hops }, () => randomBytes(KEY_BYTES));
    let carried = key.slice();
    for (const pad of pads) {
      const onWire = carried.map((b, i) => b ^ pad[i]);
      carried = onWire.map((b, i) => b ^ pad[i]);
      onWire.fill(0);
    }
    const equal = carried.every((b, i) => b === key[i]);
    this.lastRelay = {
      hops,
      key_prefix: toHex(key).slice(0, PREFIX_HEX),
      pad_prefixes: pads.map((p) => toHex(p).slice(0, PREFIX_HEX)),
      recovered_equals_sent: equal,
    };
    for (const p of pads) p.fill(0);
    carried.fill(0);
    return key;
  }

  private clearKeyMaterial() {
    this.lastRelay = null;
    this.km?.clear();
  }

  // ---- timeline ---------------------------------------------------------------
  private km4Status(id: StatusId): number {
    return statusCode(id);
  }

  private log(lane: "014" | "004", text: string, status?: number | null, transition?: string) {
    this.messages.push({ t_s: this.tickN * this.tickS, lane, text, status, transition });
    if (this.messages.length > MESSAGE_LIMIT) this.messages.shift();
  }

  private log004(call: string, r: CallResult) {
    this.messages.push({ t_s: this.tickN * this.tickS, lane: "004",
      text: `${call}: ${r.http ? `HTTP ${r.http}` : `status ${r.status}`}${r.detail ? ` (${r.detail})` : ""}`,
      status: r.status, http: r.http, transition: r.transition });
    if (this.messages.length > MESSAGE_LIMIT) this.messages.shift();
  }

  // ---- loop ---------------------------------------------------------------
  private emit() { this.onState(this.snapshot()); }

  private ensureLoop() {
    if (this.timer !== null) return;
    this.lastAdvance = performance.now();
    this.timer = window.setInterval(() => this.onTimer(), LOOP_TICK_MS);
  }

  private stopLoop() {
    if (this.timer !== null) { clearInterval(this.timer); this.timer = null; }
  }

  private onTimer() {
    if (this.status !== "running") return;
    if (!dwellDone(performance.now() - this.lastAdvance, this.paceMs)) return;
    this.lastAdvance = performance.now();
    this.advance();
    this.emit();
  }
}

