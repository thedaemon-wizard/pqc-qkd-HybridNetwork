import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";
import PageHeader from "../components/PageHeader";
import ExportToolbar from "../components/ExportToolbar";
import KPI from "../components/KPI";
import LabelRow from "../components/LabelRow";
import Panel from "../components/Panel";
import Button from "../components/Button";
import ScrollRegion from "../components/ScrollRegion";
import E2eArchSvg, { MODE_COLOR } from "../components/E2eArchSvg";
import UsersOutsidePanel from "../components/UsersOutsidePanel";
import { colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  DEFAULT_PACKETS_PER_CYCLE, E2ESim, e2eCsvRows, KEY_POLICIES, PACKETS_PER_CYCLE_MAX, PACKETS_PER_CYCLE_MIN, type E2ELayer, type E2EState, type KeyPolicy,
} from "../lib/sim/e2eSim";
import { formatRate } from "../lib/formatRate";
import { bytesOf, consumeKey, liveKeys, type PoolKey } from "../lib/sim/keyLab";
import { getKeyLabState, subscribeKeyLab, updateKeyLab } from "../lib/sim/keyLabStore";
import { E2E_GUIDE, KIND_COLOR, KIND_MEANS, pageOf } from "../lib/labMap";
// Re-exported so existing importers (rateIsLegible.test.ts) keep one path; the
// definition moved to lib/ so /protocol-lab can share it without importing a page.
export { formatRate };

/**
 * Quantum-Secure E2E Simulation.
 *
 * Visualises the 4-step data exchange from the reference architecture image:
 *   1  Quantum Plane           — a QKD key is deposited in the pool
 *   2  QKD Key IDs (ETSI 014)  — a QKD key and key_ID are drawn
 *   3  PQC Handshake           — HKDF-SHA3-256 combines QKD ‖ PQC
 *   4  Data Exchange           — ChaCha20-Poly1305 encrypted ping payloads
 *
 * The numbers are this page's own steps, not /paper-flow's phases (see
 * e2eSim.ts). Runs CLIENT-SIDE (src/lib/sim/e2eSim.ts) with real in-browser
 * HKDF-SHA3-256 + ChaCha20-Poly1305 (@noble); no backend.
 */


const STEP_LABELS = [
  "1. Quantum Plane",
  "2. QKD Key IDs (ETSI 014)",
  "3. PQC Handshake (HKDF-SHA3)",
  "4. Data Exchange (ChaCha20-Poly1305)",
];

/*
 * The page's three grids, from 768px up: the templates this page has always
 * used there. Below that (lib/layout.ts) each becomes one column through
 * narrowColumns. Measured on 2026-09-26 in headless Chrome with a run in
 * progress and these templates below 768px: at a 375px viewport the four step
 * boxes had a 343px row between them, and so did the four KPI cards, so a box
 * or card was 71 to 102px wide and the rate card ended at x=377 (past a 320px
 * or a 375px screen); the two derived-material panels were 164px each, which
 * left the 16-character PSK prefix one character per line beside its 126px
 * label.
 */
/** One box per step of the cycle, in a row. */
const STEP_STRIP_COLUMNS = "repeat(4, 1fr)";
/** The four run counters in a row. */
const KPI_COLUMNS = "repeat(4, 1fr)";
/** The latest QKD key and the latest derived PSK side by side. */
const DERIVED_COLUMNS = "1fr 1fr";
/** The least width the figure is drawn at: its 13-unit text is then 8 px, on a phone, where the figure scrolls. */
const ARCH_MIN_PX = 880;
/** The key identifier and the PSK prefix are long: small, and the whole row in one font. */
const MONO_ROW = { fontSize: 12, fontFamily: "monospace" } as const;

/** What a step did, for the history: "packets 64, bytes 4470". The JSON export has the same in full. */
export function detailText(detail: Record<string, unknown>): string {
  return Object.entries(detail).filter(([, v]) => v !== null && v !== undefined)
    .map(([k, v]) => `${k.replaceAll("_", " ")} ${typeof v === "number" && !Number.isInteger(v) ? v.toPrecision(3) : v}`).join(", ");
}

const POLICY_LABEL: Record<KeyPolicy, string> = {
  QkdAndPqcRequired: "close the tunnel: QkdAndPqcRequired",
  AtLeastPqcRequired: "go on with the PQC key: AtLeastPqcRequired",
  AtLeastQkdRequired: "go on with the QKD key: AtLeastQkdRequired",
  EitherQkdOrPqcRequired: "go on with either: EitherQkdOrPqcRequired",
};

export default function QuantumSecureE2E() {
  const [state, setState] = useState<E2EState | null>(null);
  const simRef = useRef<E2ESim | null>(null);
  const narrow = useNarrowLayout();
  const location = useLocation();

  // A lab links back to its own step (/e2e#step-2): bring that part of the guide into view.
  useEffect(() => {
    const id = location.hash.slice(1);
    if (id) document.getElementById(id)?.scrollIntoView({ block: "start" });
  }, [location.hash]);

  // The orchestration runs CLIENT-SIDE (no /ws/e2e, no backend load).
  // Real HKDF-SHA3-256 + ChaCha20-Poly1305 are computed in the browser via @noble.
  useEffect(() => {
    const sim = new E2ESim(setState);
    simRef.current = sim;
    return () => sim.dispose();
  }, []);

  function ctl(action: "start" | "pause" | "resume" | "reset" | "step" | "abort") {
    simRef.current?.[action]();
  }
  function setMode(mode: "A" | "B" | "C") {
    simRef.current?.setMode(mode);
  }
  function inject(layer: E2ELayer) {
    simRef.current?.injectFailure(layer);
  }

  /**
   * Step history as CSV rows.
   *
   * The toolbar renders its CSV button only when a csvProvider is supplied, so
   * without this the button simply did not exist on this page even though the
   * export set is documented as JSON/PNG/CSV.
   */
  function csvRows(): Record<string, unknown>[] {
    // Built by e2eSim so the column set is reachable from a test; see
    // dwellIsNotAMeasurement.test.ts.
    return e2eCsvRows(state?.history ?? []);
  }

  /**
   * This run's log, assembled from client state.
   *
   * The page previously passed logService="webui-backend", which downloaded the
   * server's rotating log -- a file containing nothing about a run that happens
   * entirely in the browser.
   */
  function runLog(): string {
    const s = state;
    if (!s) return "no run state\n";
    const head = [
      `# Quantum-Secure E2E run log`,
      `# generated:  ${new Date().toISOString()}`,
      `# engine:     ${s.engine ?? "client-side"}`,
      `# mode:       ${s.mode}`,
      `# policy:     ${s.policy} (arnika's MODE; it decides about a missing key in mode C)`,
      `# status:     ${s.status}`,
      `# cycles:     ${s.completed_cycles}`,
      `# packets:    ${s.total_packets} (${s.packets_per_cycle} per cycle)`,
      `# bytes:      ${s.total_bytes_encrypted} (on the wire: ciphertext + tag + nonce)`,
      // The rate is paced by the animation; the cycle length is the term that
      // makes it readable (and shows a throttled hidden-tab recording).
      `# rate_bps:   ${s.rate_bps} (animation-paced, not cipher throughput)`,
      `# nominal_cycle_ms: ${s.nominal_cycle_ms}`,
      `# failed_layer: ${s.failed_layer ?? "(none)"}${s.failed_layer ? ` (${s.failure_is_fatal ? "fatal" : "survived"} in mode ${s.mode})` : ""}`,
      `# last_key_id:${s.last_qkd_key_id}`,
      // Empty means step 3 found neither leg alive and declined to derive:
      // HKDF over an empty IKM returns a public constant, not a secret. Say so
      // -- a bare "# psk_prefix:" reads as a truncated export rather than a
      // measured absence.
      `# psk_prefix: ${s.last_psk_prefix_hex || "(none - no key material survived)"}`,
      s.last_error ? `# last_error: ${s.last_error}` : "",
      // The header counters cover the whole run; the step lines do not.
      `# steps:      last ${s.history.length} of ${s.steps_total} shown`,
      "",
    ].filter(Boolean);
    const body = (s.history ?? []).map((h) => {
      const started = new Date(h.started_at * 1000).toISOString();
      const dur = h.completed_at
        ? `${Math.round((h.completed_at - h.started_at) * 1000)}ms` : "open";
      return `${started}  step ${h.step}  ${h.name}  (${dur})  ${JSON.stringify(h.detail)}`;
    });
    // What was done to the run: a degraded or halted cycle reads differently
    // once the reader can see the inject, mode change or abort behind it.
    const actions = (s.operator_actions ?? []).map((a) =>
      `  ${new Date(a.at * 1000).toISOString()}  ${a.action}`);
    return [...head, ...body,
            ...(actions.length
              ? ["", `# operator actions (last ${actions.length} of ${s.actions_total})`, ...actions]
              : []),
            ""].join("\n");
  }

  const status = state?.status ?? "idle";
  const step = state?.current_step ?? 0;
  const mode = state?.mode ?? "C";
  // Mode changes are allowed only between cycles (e2eSim.setMode refuses
  // otherwise), so a paused or stepped run part-way through a cycle keeps its
  // mode too.
  const modeLocked = status === "running" || step !== 0;
  const [qkdSourceChoice, setQkdSourceChoice] = useState<"pool" | "keylab">("pool");
  const [fromLab, setFromLab] = useState<PoolKey | null>(null);
  const [keyLab, setKeyLab] = useState(getKeyLabState());
  useEffect(() => subscribeKeyLab(() => setKeyLab(getKeyLabState())), []);

  function chooseQkdSource(next: "pool" | "keylab") {
    if (next === "pool") { simRef.current?.setQkdSource(null); setQkdSourceChoice("pool"); setFromLab(null); return; }
    const st = getKeyLabState();
    const got = consumeKey(st, st.last?.block ?? 0);
    if (!got.key) return;
    updateKeyLab(() => got.state);
    simRef.current?.setQkdSource({ keyId: got.key.keyId, key: bytesOf(got.key), bits: got.key.bits,
      countedBits: st.last?.countedBits ?? null });
    setQkdSourceChoice("keylab"); setFromLab(got.key);
  }

  return (
    <div>
      <PageHeader
        title="Quantum-Secure E2E Simulation"
        subtitle={<>Run and visualise the <b>4-step Data Exchange</b> between Alice
          and Bob. This runs <b>client-side in your browser</b>: random stand-ins for the
          QKD key, its key_ID and the PQC key are drawn (no KME is read and no key is
          exchanged), the orchestrator fuses QKD ‖ PQC with <b>real HKDF-SHA3-256</b>, and
          the final step encrypts packets with <b>real ChaCha20-Poly1305</b> (via @noble)
          keyed by the derived PSK. The diagram follows the arnika README's figure, in
          which ML-KEM supplies the PQC key, as it does in the deployed lanes, inside arnika
          (PQC-HPKE): see{" "}
          <Link to="/?tab=rotation">one key rotation as the running stack does it</Link>.
          Use Run / Pause / Resume / Step / Reset to drive the state machine.</>}
      />

      {/* Export toolbar — between explanation text and simulation diagram.
          PNG / Animation capture target is restricted to the ArchSvg so the
          exported artefacts contain ONLY the architecture diagram. */}
      <div style={{ marginBottom: 12 }}>
        <ExportToolbar
          name="e2e-architecture"
          hasRunControl
          logProvider={runLog}
          pngTargetSelector="#e2e-arch-svg"
          jsonProvider={() => (state ? { simulation: "a simulation in the browser with drawn keys; rate_bps and animation_paced_mbps follow the animation's pace, not a cipher or a tunnel", ...state }
            : { status: "loading" })}
          csvProvider={csvRows}
        />
      </div>

      {/* The architecture, and what each step does in it (the PNG's, the GIF's and the WebM's target). */}
      <div id="e2e-arch-svg-wrap" style={{ background: colors.panelBg, border: `1px solid ${colors.border}`, borderRadius: 8, padding: 12 }}>
        <ScrollRegion aria-label="Architecture figure">
          <div style={{ minWidth: ARCH_MIN_PX }}>
            <E2eArchSvg mode={mode} step={step} moving={status === "running"} failedLayer={state?.failed_layer ?? null}
                        fatal={step === 4 ? state?.failed_layer === "data" || !state?.last_psk_prefix_hex : state?.failure_is_fatal ?? false} />
          </div>
        </ScrollRegion>
        <div style={{ marginTop: 6, fontSize: 12, color: colors.textSec }}>
          Active step: <b style={{ color: colors.textPri }}>{step ? STEP_LABELS[step - 1] : state?.step_name === "aborted" ? "aborted" : "none yet"}</b>
          {" · "}Mode: <b style={{ color: MODE_COLOR[mode] }}>{mode}</b>
          {" · "}A, B and C are the ways a key can take to the VPN; E is the ETSI GS QKD 014 interface.
          The figure follows the one in arnika&apos;s README, where A and B go round the HKDF. This page runs the HKDF in every mode;
          arnika v2.0.0 runs it when there is a PQC key, and uses a QKD key alone as it is.
        </div>
      </div>

      {/* Mode A/B/C buttons */}
      <div style={{ display: "flex", gap: 8, margin: "16px 0", flexWrap: "wrap",
                     alignItems: "center" }}>
        <span style={{ color: "#9aa9d8", fontSize: 13 }}>Mode:</span>
        {(["A", "B", "C"] as const).map((m) => (
          // Locked unless the run is between cycles. Switching mid-cycle
          // produced a half-A/half-C cycle: step 2 could draw a QKD key under
          // one mode and step 3 derive under another, so the exported "mode"
          // described neither. Gating on `running` alone left the same hole
          // open through Pause and Step.
          <button key={m} aria-pressed={m === mode} onClick={() => setMode(m)}
                  disabled={modeLocked}
                  title={modeLocked
                    ? "Finish or Reset the cycle before changing mode -- switching mid-cycle would mix two modes in one cycle"
                    : undefined}
                  style={{ ...modeBtn(m === mode, MODE_COLOR[m]),
                           opacity: modeLocked ? 0.45 : 1,
                           cursor: modeLocked ? "not-allowed" : "pointer" }}>
            {m === "A" && "A · QKD-only"}
            {m === "B" && "B · PQC-only"}
            {m === "C" && "C · Hybrid (QKD ‖ PQC)"}
          </button>
        ))}
        {modeLocked && (
          <span style={{ fontSize: 11, color: "#6b7796" }}>
            Mode changes between cycles: finish or Reset the cycle first.
          </span>
        )}
        <label style={{ fontSize: 12, color: "#9aa9d8", display: "inline-flex", alignItems: "center", gap: 6 }}>
          QKD source
          <select aria-label="QKD source" value={qkdSourceChoice} disabled={modeLocked}
                  onChange={(e) => chooseQkdSource(e.target.value as "pool" | "keylab")}>
            <option value="pool">the simulation&apos;s own pool</option>
            <option value="keylab" disabled={modeLocked || liveKeys(keyLab, keyLab.last?.block ?? 0).length === 0}>
              Key Lab: one key from /cv-qkd&apos;s run{fromLab ? ` (${fromLab.keyId})` : ""}
            </option>
          </select>
        </label>
        {qkdSourceChoice === "keylab" && fromLab && (
          <span style={{ fontSize: 11, color: "#6b7796" }} data-e2e-keylab={fromLab.keyId}>
            simulated key {fromLab.keyId} ({fromLab.bits} bits) from the Key Lab, the same key in every cycle; nothing sent
          </span>
        )}
        <label style={{ marginLeft: "auto", fontSize: 12, color: "#9aa9d8",
                        display: "inline-flex", alignItems: "center", gap: 6 }}>
          Packets per cycle
          <input type="number" min={PACKETS_PER_CYCLE_MIN} max={PACKETS_PER_CYCLE_MAX} step={1}
                 value={state?.packets_per_cycle ?? DEFAULT_PACKETS_PER_CYCLE}
                 aria-label="Packets per cycle"
                 onChange={(e) => {
                   // Refused, not clamped, by the simulator: an out-of-range
                   // entry leaves the last accepted value on screen.
                   simRef.current?.setPacketsPerCycle(Number(e.target.value));
                 }}
                 style={{ width: 70, fontFamily: "monospace", fontSize: 12, padding: "2px 6px",
                          background: "#070b14", color: "#cbd6f5",
                          border: "1px solid #2a3760", borderRadius: 4 }} />
          <span style={{ fontSize: 11, color: "#6b7796" }}>
            ({PACKETS_PER_CYCLE_MIN}-{PACKETS_PER_CYCLE_MAX}; applies from the next cycle)
          </span>
        </label>
      </div>

      {/* Operation controls — shared <Button> so the disabled state is VISIBLE
          (opacity 0.5 + not-allowed). Step is only meaningful when not running.

          flexWrap, like the two rows around it. Measured on 2026-09-26 in
          headless Chrome with a run in progress: six buttons, the engine chip
          and the status badge need about 810px on one line; without wrap
          they squeezed instead (the engine chip went to five lines) and then
          ran off the edge, the status badge ending at x=578 on a 375px screen
          and at x=814 on a 768px one. At 1280px the row fits and does not
          wrap. */}
      <div style={{ display: "flex", gap: 8, marginBottom: 16, alignItems: "center",
                    flexWrap: "wrap" }}>
        <Button onClick={() => ctl("start")}
                disabled={status === "running"}>▶ Run</Button>
        <Button variant="secondary" onClick={() => ctl("pause")}
                disabled={status !== "running"}>⏸ Pause</Button>
        <Button variant="secondary" onClick={() => ctl("resume")}
                disabled={status !== "paused"}>▶ Resume</Button>
        <Button variant="secondary" onClick={() => ctl("step")}
                disabled={status === "running"}>⏭ Step</Button>
        {/* Abort stops the run and wipes derived key material but KEEPS the
            counters and history, so what happened stays inspectable. Reset
            clears everything. Only meaningful while a run is in progress. */}
        <Button variant="danger" onClick={() => ctl("abort")}
                disabled={status === "idle"}>⛔ Abort</Button>
        <Button variant="ghost" onClick={() => ctl("reset")}>⏹ Reset</Button>
        {state?.engine && (
          <span style={{ fontSize: 11, color: "#3ddc84", border: "1px solid #1d4030",
                          borderRadius: 10, padding: "2px 10px", alignSelf: "center" }}>
            ⚡ {state.engine}
          </span>
        )}
        {/* An aborted run returns to idle with its counters kept; say which
            idle this is, or it reads as a page that never ran. */}
        <Badge text={`status: ${status}${state?.step_name === "aborted" ? " (aborted)" : ""}`}
               color={status === "running" ? "#3ddc84"
                      : status === "paused" ? "#f5a623" : "#445"} />
      </div>

      {/* Failure injection.
          /paper-flow had this and /e2e did not, though both are specified to
          have it. The outcome here is mode-dependent rather than a cascade:
          in mode C the policy beside it, arnika's MODE, decides what a missing
          key does; the only leg of a single-source run stops it. */}
      <div style={{ display: "flex", gap: 8, alignItems: "center",
                    marginBottom: 16, flexWrap: "wrap" }}>
        <span style={{ fontSize: 12, color: "#9aa9d8" }}>Inject failure:</span>
        {(["qkd", "pqc", "data"] as const).map((layer) => (
          <Button key={layer} variant="ghost" size="sm"
                  onClick={() => inject(layer)}
                  disabled={state?.failed_layer === layer}>
            {state?.failed_layer === layer ? "● " : ""}{layer}
          </Button>
        ))}
        <Button variant="ghost" size="sm" onClick={() => simRef.current?.clearFailure()}
                disabled={!state?.failed_layer}>clear</Button>
        {mode === "C" && (
          <label style={{ fontSize: 12, color: "#9aa9d8", display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap", minWidth: 0 }}>
            If a key is missing
            <select aria-label="If a key is missing" value={state?.policy ?? "QkdAndPqcRequired"} disabled={modeLocked}
                    style={{ maxWidth: "100%" }}
                    onChange={(e) => simRef.current?.setPolicy(e.target.value as KeyPolicy)}>
              {(Object.keys(KEY_POLICIES) as KeyPolicy[]).map((p) => <option key={p} value={p}>{POLICY_LABEL[p]}</option>)}
            </select>
          </label>
        )}
        {state?.failed_layer && (
          <span style={{ fontSize: 11, color: "#e0a33a" }} role="status">
            {/* Reads the simulator's verdict instead of recomputing the rule.
                The earlier version assumed "not mode C means fatal", which
                mislabelled mode A with PQC down -- a layer mode A never used. */}
            ⚠ {state.failed_layer} layer down —{" "}
            {!state.failure_is_fatal
              ? (state.mode === "C"
                  ? `mode C continues on the other key, as ${state.policy} allows`
                  : `mode ${state.mode} never used this layer; run continues`)
              : state.failed_layer === "data"
                ? "fatal: AEAD has no fallback"
                : state.mode === "C"
                ? `fatal: ${state.policy} needs this key, and arnika installs a random PSK, which closes the tunnel`
                : `fatal in mode ${state.mode}: no other key source`}
          </span>
        )}
      </div>

      {mode === "C" && (
        <p style={{ fontSize: 12, color: colors.textSec, margin: "-8px 0 12px", lineHeight: 1.6 }}>
          The four choices are arnika&apos;s own settings (its MODE), and the running stack uses the first. They are about a
          key that is missing. A key that is there but known to an attacker is the other case, which mixing both keys is for,
          whatever the setting. Going on with one key keeps the tunnel up, at a price: whoever can stop one source decides
          that the tunnel rests on the other alone. A preprint proves this for a PQC key that stands in for a missing QKD key: against
          an attacker who can block the quantum channel, the hybrid is no stronger than the PQC key by itself (<a href="https://arxiv.org/abs/2611.39984v1"
          target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2611.39984v1</a>, Proposition 6). Without QKD, arnika waits two intervals before it installs a PSK made
          from the PQC key only.
        </p>
      )}

      {state?.last_error && (
        <div role="status"
             style={state.failure_is_fatal
               ? { fontSize: 12, marginBottom: 12, padding: 10, background: "#3a1818", border: "1px solid #e25555", borderRadius: 6, color: "#ffd6d6" }
               : { fontSize: 12, color: "#e0a33a", marginBottom: 12 }}>
          {state.last_error}
        </div>
      )}

      {/* Step progress strip */}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, STEP_STRIP_COLUMNS),
                     gap: 8, marginBottom: 16 }}>
        {STEP_LABELS.map((lbl, i) => {
          const idx = i + 1;
          const active = step === idx;
          const last = state?.history.filter((h) => h.step === idx && h.completed_at).pop();
          const done = Boolean(last), failed = Boolean(last?.detail.failed);
          const mark = failed ? colors.danger : colors.success;
          return (
            <div key={lbl} data-step={idx}
                 style={{
                   padding: "10px 12px", borderRadius: 8,
                   background: active ? "#1a2440"
                              : done && !failed ? "#0d1f1a" : "#0d1320",
                   border: `1px solid ${active ? "#e25555"
                              : done ? mark : "#1d2741"}`,
                   color: active ? "#fff" : done ? mark : "#6b7796",
                   fontSize: 13, fontWeight: active ? 700 : 400,
                   transition: "all 0.2s",
                   boxShadow: active ? "0 0 12px #e2555560" : "none",
                 }}>
              {lbl}
              {active && <span style={{ marginLeft: 8 }}>●</span>}
              {done && !active && <span style={{ marginLeft: 8 }}>{failed ? "✗ failed" : "✓"}</span>}
            </div>
          );
        })}
      </div>

      {/* KPI cards */}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, KPI_COLUMNS),
                     gap: 12, marginBottom: 16 }}>
        {/*
          These three keep `?? 0` while the rate below uses an em dash, and the
          inconsistency is deliberate: they are COUNTERS and it is a RATE.

          "No cycle has completed" and "zero cycles have completed" are the same
          statement, so 0 is true before a run. A rate is a quotient over
          elapsed time, and before a run there is no interval to divide by --
          zero would assert a measurement that was never taken. Read together,
          `0 packets` beside `Throughput —` says exactly what happened.

          Do not "tidy" this into one convention. The rate card carried `?? 0`
          until 2026-08-28 and that is what made a missing reading look like a
          measured zero.
        */}
        <KPI label="Completed cycles" value={state?.completed_cycles ?? 0} />
        <KPI label="Packets encrypted" value={state?.total_packets ?? 0} />
        {/* Every byte counted: ciphertext, the 16-byte tag and the 12-byte
            nonce. The label said "encrypted (x10^3)", but the tag and nonce
            are not encrypted, and rounding to kB hid a whole cycle's worth. */}
        <KPI label="Bytes on the wire (ct + tag + nonce)"
             value={state?.total_bytes_encrypted ?? 0} />
        {/* Not a throughput. It is one cycle's bytes over the cycle's
            wall-clock length, and the cycle is four fixed UI dwells, so the
            figure is set by the animation's pacing -- it said "Throughput"
            with the caveat only in a code comment. */}
        <KPI label={`Animation-paced byte rate (${formatRate(state?.rate_bps).unit})`}
             value={formatRate(state?.rate_bps).value}
             note={state ? `per ${(state.nominal_cycle_ms / 1000).toFixed(1)} s paced cycle; not cipher or tunnel throughput` : undefined} />
      </div>

      {/* Latest derived material */}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, DERIVED_COLUMNS),
                     gap: 16 }}>
        <Panel style={{ marginTop: 8 }} title="Latest QKD key (ETSI 014)">
          <LabelRow style={MONO_ROW} k="key_ID" v={state?.last_qkd_key_id || "—"} />
        </Panel>
        <Panel style={{ marginTop: 8 }} title="Latest derived WireGuard PSK (HKDF-SHA3-256)">
          <LabelRow style={MONO_ROW} k="hex prefix (16 of 64)" v={state?.last_psk_prefix_hex || "—"} />
          <p style={{ color: colors.textSec, fontSize: 12, marginTop: 8 }}>
            This is a <b>WireGuard</b> preshared key, mixed into the
            Noise_IKpsk2 chaining key, so it contributes to the transport keys.
            That makes it the analogue of RFC 8784&apos;s PPK — the &ldquo;a PSK
            cannot carry confidentiality&rdquo; argument in{" "}
            <code>docs/vici-ppk.md</code> is about the <i>IKEv2</i> PSK and does
            not apply to this lane.
          </p>
          <p style={{ color: colors.textMute, fontSize: 11, marginTop: 4 }}>
            Derived with this page&apos;s own parameters: salt <code>pqcqkd-e2e</code>,
            info <code>mode-{mode}</code>. arnika&apos;s <code>kdf.go</code> passes nil for
            both (see <Link to="/?tab=keys">Key flow</Link>), so the same two inputs give a
            different key there. The construction is the same; the parameters differ.
          </p>
        </Panel>
      </div>

      {/* Step history (last 8) */}
      <Panel style={{ marginTop: 8 }} title="Step history (last 8)">
        {/* The detail column is up to 80 characters of JSON, and
            JSON.stringify leaves no spaces in it. In a normal run the only
            places a line may break are the hyphens inside the UUID key_id
            values, so the UUIDs break only at hyphens and the other details
            (step 3's, 63 characters with no hyphen) do not break at all.
            Measured on 2026-09-26 in headless Chrome with a run in progress:
            the table's min-content width was 506px at every viewport width,
            and a key_id detail broke at a UUID hyphen and nowhere else. A
            bare <table> does not scroll itself: it ended at x=535 on a 375px
            screen and about 3px past a 768px one. It scrolls inside this
            box instead, 262px wide at 320px, 317px at 375px and 458px at
            768px; at 600px (542px) and from 816px (506px) up it fits and
            nothing changes. While the table is wider than the box, at any
            width, the box is also a named region the keyboard can reach
            (ScrollRegion). */}
        <ScrollRegion aria-label="Step history table">
          <table style={{ width: "100%", fontSize: 12, color: "#cbd6f5" }}>
            <thead>
              <tr style={{ color: "#6b7796" }}>
                <th align="left">step</th><th align="left">name</th>
                <th align="left">on screen (ms)</th><th align="left">detail</th>
              </tr>
            </thead>
            <tbody>
              {(state?.history ?? []).slice(-8).reverse().map((h, i) => {
                const dur = h.completed_at
                  ? ((h.completed_at - h.started_at) * 1000).toFixed(0) : "…";
                return (
                  <tr key={i} style={{ borderTop: "1px solid #1d2741" }}>
                    <td style={{ padding: "4px 0" }}>{h.step}</td>
                    <td>{h.name}</td>
                    <td>{dur}</td>
                    <td>{detailText(h.detail)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>

      <UsersOutsidePanel />
      <LabGuide />
    </div>
  );
}

// ============== the guide to the pages that go deeper ==============

/**
 * Each step of the cycle above, and authentication beside it, with the pages that
 * explore it in depth. The table and the kinds are src/lib/labMap.ts; a lab page
 * links back here, to its own step's anchor.
 */
function LabGuide() {
  return (
    <Panel style={{ marginTop: 8 }} title="Each step on a page of its own">
      <p style={{ color: colors.textSec, fontSize: 12, marginTop: 0 }}>
        The cycle above runs on random stand-in keys. Each step is explored further on the pages below; the label
        beside each says what kind of page it is, so a simulation is never taken for the running stack.
      </p>
      {E2E_GUIDE.map((g) => (
        <section key={g.id} id={g.id} aria-labelledby={`${g.id}-title`} style={{ marginTop: 10 }}>
          <h4 id={`${g.id}-title`} style={{ margin: "0 0 4px 0", fontSize: 12, color: colors.textPri }}>{g.title}</h4>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12, color: colors.textSec, lineHeight: 1.6 }}>
            {g.links.map((l) => {
              const page = pageOf(l.to)!;
              return (
                <li key={l.to}>
                  <Link to={l.to} style={{ color: colors.accent }}>{page.title}</Link>{" "}
                  <span title={KIND_MEANS[page.kind]}
                        style={{ fontSize: 10, color: KIND_COLOR[page.kind], border: `1px solid ${KIND_COLOR[page.kind]}`,
                                 borderRadius: 8, padding: "0 6px", whiteSpace: "nowrap" }}>
                    {page.kind}
                  </span>{" "}
                  {l.what}
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </Panel>
  );
}

// ============== visual sub-components ==============

function Badge({ text, color }: { text: string; color: string }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center",
                    padding: "4px 10px", borderRadius: 12,
                    background: color, color: "#fff", fontSize: 11,
                    marginLeft: "auto" }}>{text}</span>
  );
}

const modeBtn = (active: boolean, color: string): React.CSSProperties => ({
  background: active ? color : "#0d1320", color: active ? "#fff" : color,
  border: `1px solid ${color}`, borderRadius: 4,
  padding: "4px 12px", fontSize: 12, cursor: "pointer",
  fontWeight: active ? 700 : 500,
});
