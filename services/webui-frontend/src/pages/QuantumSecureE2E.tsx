import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";
import PageHeader from "../components/PageHeader";
import ExportToolbar from "../components/ExportToolbar";
import Button from "../components/Button";
import ScrollRegion from "../components/ScrollRegion";
import { colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  E2ESim, e2eCsvRows, PACKETS_PER_CYCLE_MAX, PACKETS_PER_CYCLE_MIN, type E2ELayer, type E2EState,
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


const MODE_COLOR: Record<string, string> = {
  A: "#f0a020",  // QKD-only — orange
  B: "#e91e63",  // PQC-only — pink
  C: "#e25555",  // Hybrid   — red
};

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

/**
 * The space between a row's label and its value when they share a line: the
 * `gap: 12` that Row's comment explains, named now that the narrow row also
 * uses it.
 */
const ROW_GAP_PX = 12;

/**
 * The space between a label and its value when a narrow row puts the value
 * on the line below: small, so the value still reads as that label's and not
 * as a row of its own (two rows are 6px apart: 3px of padding each).
 */
const NARROW_ROW_LINE_GAP_PX = 2;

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
          which Rosenpass supplies the PQC key; in the deployed lanes arnika agrees that
          key itself with PQC-HPKE, and Rosenpass keys the wg1 data tunnel (see /vpn).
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
          jsonProvider={() => state ?? { status: "loading" }}
          csvProvider={csvRows}
        />
      </div>

      {/* Architecture diagram — Image 1 layout (PNG/GIF capture target) */}
      <div id="e2e-arch-svg-wrap">
        <ArchSvg mode={mode} step={step} aborted={state?.step_name === "aborted"}
                 failedLayer={state?.failed_layer ?? null}
                 fatal={state?.failure_is_fatal ?? false} />
        <ArchLegend />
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
          <button key={m} onClick={() => setMode(m)}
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
                 value={state?.packets_per_cycle ?? ""}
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
        <Button variant="success" onClick={() => ctl("start")}
                disabled={status === "running"}>▶ Run</Button>
        <Button variant="warn" onClick={() => ctl("pause")}
                disabled={status !== "running"}>⏸ Pause</Button>
        <Button variant="secondary" style={{ background: "#7c5cff", color: "#fff" }}
                onClick={() => ctl("resume")} disabled={status !== "paused"}>▶ Resume</Button>
        {/* Abort stops the run and wipes derived key material but KEEPS the
            counters and history, so what happened stays inspectable. Reset
            clears everything. Only meaningful while a run is in progress. */}
        <Button variant="danger" onClick={() => ctl("abort")}
                disabled={status === "idle"}>⛔ Abort</Button>
        <Button variant="secondary" onClick={() => ctl("reset")}>⏹ Reset</Button>
        <Button variant="primary" style={{ background: "#5b8def" }}
                onClick={() => ctl("step")} disabled={status === "running"}>⏭ Step</Button>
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
          knocking out one leg of a hybrid run degrades it, knocking out the
          only leg of a single-source run stops it. That difference is the
          layered-security argument, so it is worth being able to press. */}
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
        {state?.failed_layer && (
          <span style={{ fontSize: 11, color: "#e0a33a" }} role="status">
            {/* Reads the simulator's verdict instead of recomputing the rule.
                The earlier version assumed "not mode C means fatal", which
                mislabelled mode A with PQC down -- a layer mode A never used. */}
            ⚠ {state.failed_layer} layer down —{" "}
            {!state.failure_is_fatal
              ? (state.mode === "C"
                  ? "mode C continues on the surviving leg"
                  : `mode ${state.mode} never used this layer; run continues`)
              : state.failed_layer === "data"
                ? "fatal: AEAD has no fallback"
                : `fatal in mode ${state.mode}: no other key source`}
          </span>
        )}
      </div>

      {state?.last_error && (
        <div style={{ fontSize: 12, color: "#e0a33a", marginBottom: 12 }} role="status">
          {state.last_error}
        </div>
      )}

      {/* Step progress strip */}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, STEP_STRIP_COLUMNS),
                     gap: 8, marginBottom: 16 }}>
        {STEP_LABELS.map((lbl, i) => {
          const idx = i + 1;
          const active = step === idx;
          const done = state && state.history.some(
            (h) => h.step === idx && h.completed_at);
          return (
            <div key={lbl} data-step={idx}
                 style={{
                   padding: "10px 12px", borderRadius: 8,
                   background: active ? "#1a2440"
                              : done ? "#0d1f1a" : "#0d1320",
                   border: `1px solid ${active ? "#e25555"
                              : done ? "#3ddc84" : "#1d2741"}`,
                   color: active ? "#fff" : done ? "#3ddc84" : "#6b7796",
                   fontSize: 13, fontWeight: active ? 700 : 400,
                   transition: "all 0.2s",
                   boxShadow: active ? "0 0 12px #e2555560" : "none",
                 }}>
              {lbl}
              {active && <span style={{ marginLeft: 8 }}>●</span>}
              {done && !active && <span style={{ marginLeft: 8 }}>✓</span>}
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
        <Panel title="Latest QKD key (ETSI 014)">
          <Row k="key_ID" v={state?.last_qkd_key_id || "—"} />
        </Panel>
        <Panel title="Latest derived WireGuard PSK (HKDF-SHA3-256)">
          <Row k="hex prefix (16 of 64)" v={state?.last_psk_prefix_hex || "—"} />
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

      {/* Shown once. The amber status line above already carries every
          last_error; this red box repeated it -- including the non-fatal
          "Degraded: ..." note, in the colour of a failure. It now appears only
          when the failure is fatal for the current mode. */}
      {state?.last_error && state.failure_is_fatal && (
        <div style={{ marginTop: 14, padding: 10, background: "#3a1818",
                       border: "1px solid #e25555", borderRadius: 6,
                       color: "#ffd6d6", fontSize: 12 }}>
          last error: {state.last_error}
        </div>
      )}

      {/* Step history (last 8) */}
      <Panel title="Step history (last 8)">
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
            (ScrollRegion). The JSON is left unbroken on purpose: cut at
            arbitrary characters it no longer reads as JSON. */}
        <ScrollRegion aria-label="Step history table">
          <table style={{ width: "100%", fontSize: 12, color: "#cbd6f5" }}>
            <thead>
              <tr style={{ color: "#6b7796" }}>
                <th align="left">step</th><th align="left">name</th>
                <th align="left">duration (ms)</th><th align="left">detail</th>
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
                    <td style={{ fontFamily: "monospace", fontSize: 11 }}>
                      {JSON.stringify(h.detail).slice(0, 80)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>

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
    <Panel title="Each step on a page of its own">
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

// ── Architecture diagram geometry (single source of truth) ──────────────
// All coordinates derive from GEO so labels/arrows can't drift. Site B is the
// exact mirror of Site A about the centre divider, giving symmetric gaps.
const GEO = {
  W: 1240, H: 600, divider: 620,
  box: { w: 108, h: 80, y: 200 },          // ARNIKA / ROSENPASS / WIREGUARD
  kms: { w: 100, h: 110, y: 195, lx: 40 }, // left KMS (right is mirrored)
  // Site A left-edge x's (Site B mirrored: xB = W - x - box.w)
  a: { arnika: 196, rosenpass: 326, wireguard: 456 },
};
const mirrorX = (x: number, w: number) => GEO.W - x - w;
const GA = GEO.a;
const GB = {
  wireguard: mirrorX(GA.wireguard, GEO.box.w), // 676
  rosenpass: mirrorX(GA.rosenpass, GEO.box.w), // 806
  arnika:    mirrorX(GA.arnika, GEO.box.w),    // 936
};
const kmsRx = mirrorX(GEO.kms.lx, GEO.kms.w);  // 1100
// A label that lies over a dashed frame: the figure's background round its letters, so that the line stops short of them.
const HALO = { stroke: "#0d1320", strokeWidth: 4, paintOrder: "stroke" } as const;
// Box edge helpers (snap arrows/badges to real rectangle edges)
const boxMidY = GEO.box.y + GEO.box.h / 2;          // 240
const rightEdge = (x: number) => x + GEO.box.w;
const kmsRightEdge = GEO.kms.lx + GEO.kms.w;        // 140

// Connection endpoint = midpoint of a box border (never the box centre).
type Side = "top" | "bottom" | "left" | "right";
function edge(x: number, y: number, w: number, h: number, side: Side) {
  switch (side) {
    case "top":    return { x: x + w / 2, y };
    case "bottom": return { x: x + w / 2, y: y + h };
    case "left":   return { x, y: y + h / 2 };
    case "right":  return { x: x + w, y: y + h / 2 };
  }
}
// Bottom-edge midpoint of a standard site box at left-edge x.
const boxBottomMid = (x: number) =>
  edge(x, GEO.box.y, GEO.box.w, GEO.box.h, "bottom");

// The three bottom exchange lanes bow DOWN from box bottom edges. Apex depths
// are staggered so the nested arcs never cross; labels sit just above each apex.
const LANE = {
  pqc:     { apex: 352, src: boxBottomMid(GA.rosenpass), dst: boxBottomMid(GB.rosenpass) },
  qkd:     { apex: 410, src: boxBottomMid(GA.arnika),    dst: boxBottomMid(GB.arnika) },
  quantum: { apex: 470,
             src: edge(GEO.kms.lx, GEO.kms.y, GEO.kms.w, GEO.kms.h, "bottom"),
             dst: edge(kmsRx, GEO.kms.y, GEO.kms.w, GEO.kms.h, "bottom") },
};
// Quadratic-bezier control-point y that yields the desired apex (curve midpoint).
const ctrlY = (y0: number, apex: number) => 2 * apex - y0;

function ArchSvg({ mode, step, aborted, failedLayer, fatal }:
                 { mode: string; step: number; aborted: boolean;
                   failedLayer: E2ELayer | null; fatal: boolean }) {
  // Highlight rules follow what e2eSim actually does in each step, mode and
  // failure, not just the step number:
  //   step 1  quantum channel     -- unless the QKD layer is down
  //   step 2  KMS, QKD KEY/key_ID arrows, ETSI badges, key_ID lane, ARNIKA
  //           -- only when a QKD key is drawn: not in mode B (PQC-only), not
  //           with the QKD layer down
  //   step 3  Rosenpass + PQC lane -- only when a PQC secret is made: not in
  //           mode A, not with the PQC layer down; HKDF badge + ARNIKA --
  //           whenever either leg produced material (every mode derives; the
  //           two empty-IKM cells derive nothing)
  //   step 4  WireGuard + tunnel  -- unless the failure is fatal
  //
  // It used to light the QKD path at step 2 in mode B, where the simulator
  // fetches no QKD key at all, and to light HKDF only in mode C, although
  // steps 3 of modes A and B derive the PSK the page then displays. This SVG
  // is the PNG/GIF export target, so the figure has to say what the run did.
  //
  // Layout v3: geometry-driven 1240×600 viewBox. Site B mirrors
  // Site A about the divider so KMS↔ARNIKA gaps are symmetric; every arrow
  // starts/ends on a computed box edge; the A/B/C/E mode legend moved OUT of
  // the SVG to an HTML strip (ArchLegend) — it used to duplicate the top key
  // legend and collide with the bottom exchange-lane arcs.
  const qkdLeg = mode !== "B" && failedLayer !== "qkd";
  const pqcLeg = mode !== "A" && failedLayer !== "pqc";
  const quantumOn = step === 1 && failedLayer !== "qkd";
  const qkdOn = step === 2 && qkdLeg;
  const pqcOn = step === 3 && pqcLeg;
  const hkdfOn = step === 3 && (qkdLeg || pqcLeg);
  const dataOn = step === 4 && !fatal;
  const hot = (cond: boolean) =>
    cond ? "#e25555" : "#3a4a78";
  const dimUnless = (cond: boolean) => (cond ? 1 : 0.3);
  return (
    <div style={{ background: "#0d1320", border: "1px solid #1d2741",
                   borderRadius: 8, padding: 12, marginBottom: 10 }}>
      <svg id="e2e-arch-svg" viewBox={`0 0 ${GEO.W} ${GEO.H}`} style={{ width: "100%" }}
           role="img" aria-label="Quantum-secure VPN architecture (Image 1 faithful)">
        {/* ───── Dashed boundary boxes (z=0, back) ───── */}
        {/* Quantum Key Distribution Infrastructure (left + right, blue) */}
        <rect x="10" y="110" width="130" height="380" rx="6"
              fill="none" stroke="#5b8def" strokeWidth="1.5" strokeDasharray="5 4" />
        <text x="75" y="130" fill="#5b8def" fontSize="11" textAnchor="middle">Quantum Key</text>
        <text x="75" y="144" fill="#5b8def" fontSize="11" textAnchor="middle">Distribution</text>
        <text x="75" y="158" fill="#5b8def" fontSize="11" textAnchor="middle">Infrastructure</text>

        <rect x="1100" y="110" width="130" height="380" rx="6"
              fill="none" stroke="#5b8def" strokeWidth="1.5" strokeDasharray="5 4" />
        <text x="1165" y="130" fill="#5b8def" fontSize="11" textAnchor="middle">Quantum Key</text>
        <text x="1165" y="144" fill="#5b8def" fontSize="11" textAnchor="middle">Distribution</text>
        <text x="1165" y="158" fill="#5b8def" fontSize="11" textAnchor="middle">Infrastructure</text>

        {/* VPN scope (red dashed, mid-large) */}
        <rect x="150" y="64" width="940" height="450" rx="8"
              fill="none" stroke="#e25555" strokeWidth="1.5" strokeDasharray="6 4" />
        <text x="620" y="82" fill="#e25555" fontSize="13" textAnchor="middle"
              fontStyle="italic">VPN scope</text>

        {/* Secure Application Entity (purple dashed, inside VPN scope per-site).
            Height trimmed so the bottom exchange lanes leave just below it. */}
        <rect x="180" y="170" width="412" height="132" rx="6"
              fill="none" stroke="#7c5cff" strokeWidth="1.4" strokeDasharray="5 3" />
        <text x="386" y="186" fill="#7c5cff" fontSize="11" textAnchor="middle">
          Secure Application Entity
        </text>
        <rect x="648" y="170" width="412" height="132" rx="6"
              fill="none" stroke="#7c5cff" strokeWidth="1.4" strokeDasharray="5 3" />
        <text x="854" y="186" fill="#7c5cff" fontSize="11" textAnchor="middle">
          Secure Application Entity
        </text>

        {/* ───── Center divider + VPN lock (z=1) ───── */}
        <line x1={GEO.divider} y1="54" x2={GEO.divider} y2="500" stroke="#3a4a78"
              strokeWidth="1.5" strokeDasharray="6 5" />
        <text x="260" y="50" fill="#cbd6f5" fontSize="14" textAnchor="middle"
              fontWeight={700}>Site A</text>
        <text x="980" y="50" fill="#cbd6f5" fontSize="14" textAnchor="middle"
              fontWeight={700}>Site B</text>
        {/* VPN lock icon on the tunnel at the centre divider */}
        <g transform={`translate(${GEO.divider},${boxMidY})`}>
          <circle r="14" fill="#e25555" opacity={dimUnless(dataOn)} />
          <rect x="-7" y="-3" width="14" height="11" rx="1" fill="#fff"
                opacity={dimUnless(dataOn)} />
          <path d="M -4,-3 L -4,-7 Q -4,-11 0,-11 Q 4,-11 4,-7 L 4,-3"
                stroke="#fff" strokeWidth="1.5" fill="none"
                opacity={dimUnless(dataOn)} />
          <text y="30" fill="#e25555" fontSize="10" textAnchor="middle"
                fontWeight={700}>VPN</text>
        </g>

        {/* ───── Top key-color legend (A/B/C with key icons), mirrored ───── */}
        <KeyLegend x={280} flip={false} mode={mode} />
        <KeyLegend x={960} flip={true}  mode={mode} />

        {/* ───── KMS keystores (z=2) ───── */}
        <KmsKeystore x={GEO.kms.lx}  active={qkdOn} />
        <KmsKeystore x={kmsRx} active={qkdOn} mirror />

        {/* ───── Site A inner boxes (z=3) ───── */}
        <SiteBox x={GA.arnika} label="ARNIKA" tag="KEY-CONTROL" color="#f0a020"
                 hot={qkdOn || hkdfOn} />
        <SiteBox x={GA.rosenpass} label="ROSENPASS" tag="PQC function" color="#e91e63"
                 hot={pqcOn} />
        <SiteBox x={GA.wireguard} label="WIREGUARD" tag="VPN function" color="#7c5cff"
                 hot={dataOn} />

        {/* Site B (exact mirror) */}
        <SiteBox x={GB.wireguard} label="WIREGUARD" tag="VPN function" color="#7c5cff"
                 hot={dataOn} />
        <SiteBox x={GB.rosenpass} label="ROSENPASS" tag="PQC function" color="#e91e63"
                 hot={pqcOn} />
        <SiteBox x={GB.arnika} label="ARNIKA" tag="KEY-CONTROL" color="#f0a020"
                 hot={qkdOn || hkdfOn} />

        {/* HKDF-SHA3 indicator (z=4) — top-inner corner of each ARNIKA box,
            clear of the centred title/tag rows. */}
        <HkdfBadge x={rightEdge(GA.arnika) - 16} y={GEO.box.y + 15}
                   active={hkdfOn} />
        <HkdfBadge x={GB.arnika + 16} y={GEO.box.y + 15}
                   active={hkdfOn} />

        {/* ───── KMS↔ARNIKA ETSI-014 interface (z=5) ─────
            Two arrows in the symmetric 56 px gap: QKD KEY (KMS→ARNIKA) above,
            key_ID (ARNIKA→KMS) below, the "E" interface badge between them.
            Labels sit in the clear bands above/below the box row. */}
        {/* Left site */}
        <ArrowX x1={kmsRightEdge} x2={GA.arnika} y={boxMidY - 14} color="#f0a020"
                width={2} active={qkdOn} headAt="end" />
        <text x={(kmsRightEdge + GA.arnika) / 2 + 2} y={GEO.box.y - 8} fill="#f0a020"
              fontSize="9" {...HALO} textAnchor="middle">QKD KEY</text>
        <ArrowX x1={GA.arnika} x2={kmsRightEdge} y={boxMidY + 14} color="#3ddc84"
                width={1.5} dashed active={qkdOn} headAt="end" />
        <text x={(kmsRightEdge + GA.arnika) / 2} y={GEO.box.y + GEO.box.h + 16}
              fill="#3ddc84" fontSize="9" {...HALO} textAnchor="middle">key_ID</text>
        <ETSIBadge x={(kmsRightEdge + GA.arnika) / 2} y={boxMidY} active={qkdOn} />
        {/* Right site (mirror) */}
        <ArrowX x1={kmsRx} x2={rightEdge(GB.arnika)} y={boxMidY - 14} color="#f0a020"
                width={2} active={qkdOn} headAt="end" />
        <text x={(kmsRx + rightEdge(GB.arnika)) / 2 - 2} y={GEO.box.y - 8} fill="#f0a020"
              fontSize="9" {...HALO} textAnchor="middle">QKD KEY</text>
        <ArrowX x1={rightEdge(GB.arnika)} x2={kmsRx} y={boxMidY + 14} color="#3ddc84"
                width={1.5} dashed active={qkdOn} headAt="end" />
        <text x={(kmsRx + rightEdge(GB.arnika)) / 2} y={GEO.box.y + GEO.box.h + 16}
              fill="#3ddc84" fontSize="9" {...HALO} textAnchor="middle">key_ID</text>
        <ETSIBadge x={(kmsRx + rightEdge(GB.arnika)) / 2} y={boxMidY} active={qkdOn} />

        {/* WireGuard tunnel across the divider (z=5) — snapped to WG box edges */}
        <line x1={rightEdge(GA.wireguard)} y1={boxMidY} x2={GB.wireguard} y2={boxMidY}
              stroke={hot(dataOn)} strokeWidth="3.5" />
        <text x={GEO.divider} y={GEO.box.y - 8} fill={hot(dataOn)} fontSize="11"
              textAnchor="middle" opacity={dimUnless(dataOn)}>
          VPN tunnel (ChaCha20-Poly1305)
        </text>

        {/* ───── Three bottom exchange lanes ─────
            Each bows DOWN from the BOTTOM EDGE of its source box to the bottom
            edge of the mirrored target box (endpoints on box borders, never the
            box centre). Apex depths are staggered so the nested arcs don't cross;
            each label sits just above its own apex. Endpoint dots mark the
            box-edge junctions explicitly. */}
        <ExchangeLane lane={LANE.pqc} color="#e91e63" width={2}
                      label="PQC KEY exchange  (Rosenpass A ⇄ B)"
                      active={pqcOn} />
        <ExchangeLane lane={LANE.qkd} color="#3ddc84" width={1.5} dash="5 3"
                      label="QKD key_ID exchange  (ETSI 014)"
                      active={qkdOn} />
        <ExchangeLane lane={LANE.quantum} color="#7c5cff" width={1.5} dash="2 4"
                      label="Quantum Channel  (BB84 photonic)"
                      active={quantumOn} />
      </svg>
      <div style={{ marginTop: 6, fontSize: 11, color: "#6b7796" }}>
        Active step: <b style={{ color: "#e25555" }}>{step || (aborted ? "aborted" : "idle")}</b>
        {" · "}Mode: <b style={{ color: MODE_COLOR[mode] }}>{mode}</b>
      </div>
    </div>
  );
}

// Horizontal arrow snapped to two x coordinates with an optional arrowhead.
function ArrowX({ x1, x2, y, color, width, dashed, active, headAt }:
                { x1: number; x2: number; y: number; color: string;
                  width: number; dashed?: boolean; active: boolean;
                  headAt: "start" | "end" }) {
  const dir = x2 > x1 ? 1 : -1;
  const hx = headAt === "end" ? x2 : x1;
  const hd = headAt === "end" ? dir : -dir;
  return (
    <g opacity={active ? 1 : 0.3}>
      <line x1={x1} y1={y} x2={x2} y2={y} stroke={color} strokeWidth={width}
            strokeDasharray={dashed ? "4 3" : undefined} />
      <path d={`M ${hx} ${y} l ${-6 * hd} ${-4} l 0 8 z`} fill={color} />
    </g>
  );
}

// A bottom exchange lane: a downward bow whose two endpoints sit exactly on the
// bottom border of the source/target boxes (small dots mark the junctions).
function ExchangeLane({ lane, color, width, dash, label, active }:
                      { lane: { apex: number; src: { x: number; y: number };
                                dst: { x: number; y: number } };
                        color: string; width: number; dash?: string;
                        label: string; active: boolean }) {
  const { src, dst, apex } = lane;
  const d = `M ${src.x} ${src.y} Q ${GEO.divider} ${ctrlY(src.y, apex)} ${dst.x} ${dst.y}`;
  return (
    <g opacity={active ? 1 : 0.3}>
      <text x={GEO.divider} y={apex - 9} fill={color} fontSize="11"
            textAnchor="middle" fontWeight={500}>{label}</text>
      <path d={d} fill="none" stroke={color} strokeWidth={width}
            strokeDasharray={dash} />
      <circle cx={src.x} cy={src.y} r={2.5} fill={color} />
      <circle cx={dst.x} cy={dst.y} r={2.5} fill={color} />
    </g>
  );
}

// HTML legend strip below the SVG (replaces the in-SVG A/B/C/E legend that
// duplicated the top key legend and collided with the bottom lanes).
function ArchLegend() {
  const items = [
    { letter: "A", color: "#f0a020", text: "QKD Mode" },
    { letter: "B", color: "#e91e63", text: "PQC Mode" },
    { letter: "C", color: "#e25555", text: "Hybrid Mode (QKD ‖ PQC)" },
    { letter: "E", color: "#f0a020", text: "ETSI 014 Interface" },
  ];
  return (
    <div style={{ display: "flex", gap: 18, flexWrap: "wrap", alignItems: "center",
                   marginBottom: 10, padding: "8px 12px", background: "#0d1320",
                   border: "1px solid #1d2741", borderRadius: 8 }}>
      {items.map((it) => (
        <span key={it.letter} style={{ display: "inline-flex", alignItems: "center",
                                        gap: 6, fontSize: 12, color: "#9aa9d8" }}>
          <span style={{ display: "inline-flex", alignItems: "center",
                          justifyContent: "center", width: 20, height: 20,
                          borderRadius: "50%", background: it.color, color: "#fff",
                          fontSize: 11, fontWeight: 700 }}>{it.letter}</span>
          {it.text}
        </span>
      ))}
    </div>
  );
}

function SiteBox({ x, y = GEO.box.y, label, tag, color, hot }:
                 { x: number; y?: number; label: string; tag: string;
                   color: string; hot: boolean }) {
  const w = GEO.box.w, h = GEO.box.h;
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} rx={6}
            fill={`${color}25`} stroke={color}
            strokeWidth={hot ? 2.5 : 1}
            style={{ filter: hot ? `drop-shadow(0 0 8px ${color})` : "none" }} />
      <text x={x + w / 2} y={y + 32} fill={color} fontSize={12}
            textAnchor="middle" fontWeight={700}>
        {label}
      </text>
      <text x={x + w / 2} y={y + 50} fill="#9aa9d8" fontSize={10}
            textAnchor="middle">
        {tag}
      </text>
    </g>
  );
}

function KmsKeystore({ x, active, mirror }:
                     { x: number; active: boolean; mirror?: boolean }) {
  // KMS Keystore [ETSI 014] with QKD sub-box. x is left edge.
  const w = 100, h = 110;
  const cx = x + w / 2;
  return (
    <g style={{ filter: active ? "drop-shadow(0 0 6px #3ddc84)" : "none" }}
       data-mirror={String(!!mirror)}>
      <rect x={x} y={195} width={w} height={h} rx={6}
            fill="#0f3326" stroke="#3ddc84"
            strokeWidth={active ? 2 : 1} />
      <text x={cx} y={222} fill="#c4f5d8" fontSize={12} textAnchor="middle"
            fontWeight={700}>KMS</text>
      <text x={cx} y={240} fill="#c4f5d8" fontSize={11} textAnchor="middle">
        Keystore
      </text>
      <text x={cx} y={256} fill="#c4f5d8" fontSize={10} textAnchor="middle">
        [ETSI 014]
      </text>
      {/* QKD sub-box */}
      <rect x={x + 18} y={272} width={w - 36} height={26} rx={3}
            fill="#1a4332" stroke="#3ddc84" />
      <text x={cx} y={290} fill="#84c89c" fontSize={11} textAnchor="middle">
        QKD
      </text>
    </g>
  );
}

function ETSIBadge({ x, y, active }: { x: number; y: number; active: boolean }) {
  return (
    <g style={{ filter: active ? "drop-shadow(0 0 4px #f0a020)" : "none" }}>
      <circle cx={x} cy={y} r="11" fill="#f0a020"
              opacity={active ? 1 : 0.55} />
      <text x={x} y={y + 4} fill="#fff" fontSize={11} textAnchor="middle"
            fontWeight={700}>E</text>
    </g>
  );
}

function HkdfBadge({ x, y, active }: { x: number; y: number; active: boolean }) {
  return (
    <g style={{ filter: active ? "drop-shadow(0 0 6px #e25555)" : "none" }}>
      <circle cx={x} cy={y} r="15" fill="#e25555"
              opacity={active ? 1 : 0.3} />
      <text x={x} y={y - 3} fill="#fff" fontSize={8} textAnchor="middle"
            fontWeight={700}>HKDF</text>
      <text x={x} y={y + 8} fill="#fff" fontSize={8} textAnchor="middle">SHA3</text>
    </g>
  );
}

function KeyLegend({ x, flip, mode }:
                   { x: number; flip: boolean; mode: string }) {
  // Three key icons (A=QKD orange, B=PQC pink, C=Hybrid red) above each site.
  const items: { letter: string; color: string; label: string; active: boolean }[] = [
    { letter: "C", color: "#e25555", label: "QKD+PQC KEY",
      active: mode === "C" },
    { letter: "B", color: "#e91e63", label: "PQC KEY",
      active: mode === "B" || mode === "C" },
    { letter: "A", color: "#f0a020", label: "QKD KEY",
      active: mode === "A" || mode === "C" },
  ];
  const order = flip ? items.slice().reverse() : items;
  return (
    <g transform={`translate(${x}, 100)`}>
      {order.map((it, i) => {
        const ix = (i - 1) * 80;
        return (
          <g key={it.letter} transform={`translate(${ix}, 0)`}>
            {/* key icon (simple stylised key shape) */}
            <circle cx={0} cy={0} r="8" fill={it.color}
                    opacity={it.active ? 1 : 0.4} />
            <rect x={6} y={-2} width={14} height={4} fill={it.color}
                  opacity={it.active ? 1 : 0.4} />
            {/* letter label */}
            <circle cx={0} cy={26} r="9" fill="#5b8def"
                    opacity={it.active ? 1 : 0.5} />
            <text x={0} y={30} fill="#fff" fontSize={11} textAnchor="middle"
                  fontWeight={700}>{it.letter}</text>
            <text x={0} y={48} fill={it.color} fontSize={9}
                  textAnchor="middle">{it.label}</text>
          </g>
        );
      })}
    </g>
  );
}

function KPI({ label, value, note }: { label: string; value: any; note?: string }) {
  return (
    <div style={{ background: "#0d1320", border: "1px solid #1d2741",
                   borderRadius: 8, padding: 12 }}>
      <div style={{ fontSize: 11, color: "#6b7796", marginBottom: 4 }}>{label}</div>
      <div style={{ fontSize: 22, color: "#d8e1ff", fontWeight: 700,
                     fontFamily: "monospace" }}>{value}</div>
      {note && <div style={{ fontSize: 10, color: "#6b7796", marginTop: 4 }}>{note}</div>}
    </div>
  );
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div style={{ background: "#0d1320", border: "1px solid #1d2741",
                   borderRadius: 8, padding: 12, marginTop: 8 }}>
      <h3 style={{ margin: "0 0 8px 0", fontSize: 13, color: "#9aa9d8" }}>{title}</h3>
      {children}
    </div>
  );
}

function Row({ k, v }: { k: string; v: any }) {
  const narrow = useNarrowLayout();
  return (
    // gap / flexShrink / minWidth are load-bearing. A bare `space-between` with
    // two auto-width spans does not overflow -- the value wraps -- but with no
    // minimum gap the label and value ABUT, and at a 700px content width /vpn
    // rendered `ProposalAES_GCM_16-256/PRF_HMAC_SHA2_384/...` as one unreadable
    // token. Measured in the browser on 2026-08-27; first collision at ~900px.
    // Three near-identical Row components exist (VpnProtocols, PQCValidator,
    // QuantumSecureE2E; an unused fourth in components/ was deleted); all are
    // fixed the same way. Consolidating them is a separate change.
    //
    // Those rules assume the label fits with room to spare, and on a phone it
    // did not. A whole label leaves the value only what is left of the row,
    // and a value with overflowWrap "anywhere" will take one character's
    // width if that is all there is: at a 375px viewport, measured on
    // 2026-09-26 with the two derived-material panels side by side, the PSK
    // prefix wrapped one character per line beside "hex prefix (16 of 64)".
    // The panels now stack below 768px (DERIVED_COLUMNS), and in that narrow
    // layout the row may also wrap: when label, gap and value do not fit on
    // one line the value moves to the line below, where it has the row's full
    // width, and marginLeft auto keeps it on the right. The label may shrink
    // too, which with its default minimum width means wrapping between words,
    // only if it is wider than the whole row on its own. From 768px up the row
    // is exactly as above. Same rule as the Row in VpnProtocols.
    <div style={{ display: "flex", justifyContent: "space-between",
                   gap: narrow ? `${NARROW_ROW_LINE_GAP_PX}px ${ROW_GAP_PX}px` : ROW_GAP_PX,
                   padding: "3px 0", fontSize: 12, fontFamily: "monospace",
                   ...(narrow ? { flexWrap: "wrap" } : {}) }}>
      <span style={{ color: "#9aa9d8", flexShrink: narrow ? 1 : 0 }}>{k}</span>
      <span style={{ color: "#d8e1ff", minWidth: 0, textAlign: "right",
                     overflowWrap: "anywhere",
                     ...(narrow ? { marginLeft: "auto" } : {}) }}>{String(v)}</span>
    </div>
  );
}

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
