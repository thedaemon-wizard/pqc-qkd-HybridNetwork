import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { Link, useSearchParams } from "react-router";
import E2eStepLink from "../components/E2eStepLink";
import PageHeader from "../components/PageHeader";
import CambridgeDaySection from "../components/CambridgeDaySection";
import ControlPkiSection from "../components/ControlPkiSection";
import ExportToolbar from "../components/ExportToolbar";
import KeyStoreSection from "../components/KeyStoreSection";
import KPI from "../components/KPI";
import LevelRoutingSection, { type LevelsReplayHandle } from "../components/LevelRoutingSection";
import Panel from "../components/Panel";
import ManyDemandsSection from "../components/ManyDemandsSection";
import DeployedLinksPanel from "../components/DeployedLinksPanel";
import RateAgainstLoss from "../components/RateAgainstLoss";
import QkdnRelaySection from "../components/QkdnRelaySection";
import RelayTrustSection from "../components/RelayTrustSection";
import Button from "../components/Button";
import LiveTopology from "../components/LiveTopology";
import QBufferGauge from "../components/QBufferGauge";
import SBufferQueue from "../components/SBufferQueue";
import LoadPresetDropdown from "../components/LoadPresetDropdown";
import MessageTimeline from "../components/MessageTimeline";
import ScrollRegion from "../components/ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { DEFAULT_REPLAY_MS, REPLAY_SPEEDS, type ReplayState } from "../lib/replay/replay";
import { formatRate, formatReported } from "../lib/formatRate";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  DEFAULT_PRESET_ID, presetById, quantityValue, scenarioById,
  type FailureTarget, type Quantity, type TopologyPreset as TopologyPresetT,
} from "../lib/sim/protocolLab/publishedNetworks";
import { MODEL_LABEL, modelRateFor, SOURCE_MODEL_LABEL } from "../lib/sim/protocolLab/rates";
import { routeSupply } from "../lib/sim/protocolLab/view";
import {
  DEFAULT_PACE_MS, KEY_REQUESTS_MAX, ProtocolLabSim, TICK_PACES, protocolLabCsvRows, type ProtocolLabState,
} from "../lib/sim/protocolLabSim";

/**
 * Protocol Lab: trusted-node key relay, re-routing and the ETSI GS QKD 014 /
 * 004 interfaces, simulated in the browser over six published QKD networks.
 *
 * Everything on this page is SIMULATED from published numbers; nothing is read
 * from the running stack, and the page makes no request of its own (exports
 * excepted, as on every page). The banner says so before anything runs.
 */

/**
 * The narrowest the "Links as published" table is laid out below the shell's
 * breakpoint, in CSS px; its own box scrolls sideways past that. The table
 * has width: 100%, so in a phone's panel (263px at 320px, 318px at 375px) the
 * auto layout gave every column its min-content width and the Length and model
 * columns became about 45px wide, one word per line: the tallest SECOQC row
 * was 432px and Thuringia's 500px (measured 2026-09-26 at 375px). At 800px the
 * tallest row of any preset is 194px. From 768px up the table is laid out as
 * before, so this applies only when narrow.
 */
const NARROW_LINKS_TABLE_MIN_PX = 800;

/**
 * Below the breakpoint, the Q-buffer gauges' rows (a link id and its rate)
 * may break a word anywhere. overflow-wrap is inherited, so this reaches the
 * rate text inside QBufferGauge. Today's values have spaces and fit, but an
 * unbroken one is not caught by anything else: measured on 2026-09-26,
 * seventy-five "x" characters put in place of each rate ran to x = 476px,
 * 185px past its row at a 320px viewport and 130px at 375px (the rate is not
 * monospace, so other characters end elsewhere). "anywhere", not
 * "break-word", because only "anywhere" lowers the text's min-content width,
 * which is what lets the flex item shrink to the row. From 768px up the
 * gauges are as before.
 */
const NARROW_GAUGE_TEXT: CSSProperties = { overflowWrap: "anywhere" };

/** The route's supply, beside the request rate set on this page (view.ts, routeSupply). */
function RouteSupply({ state, preset }: { state: ProtocolLabState; preset: TopologyPresetT }) {
  const r = routeSupply(preset, state);
  if (!r) return null;
  return (
    <div style={{ fontSize: 12, color: colors.textSec, marginTop: 6 }}>
      <b>Supply:</b> this route's slowest hop, {r.hop}, reports {r.reported}; at that rate it makes {r.supply} (derived,
      at {state.key_bits} bits per key from this project's config).
    </div>
  );
}

export default function ProtocolLab() {
  const narrow = useNarrowLayout();
  const [state, setState] = useState<ProtocolLabState | null>(null);
  const [searchParams, setSearchParams] = useSearchParams();
  const tabParam = searchParams.get("figure");
  const tab: "relay" | "levels" = tabParam === "levels" ? "levels" : "relay";
  function setTab(next: "relay" | "levels") {
    if (next === tab) return;
    const q = new URLSearchParams(searchParams);
    if (next === "levels") q.set("figure", "levels"); else q.delete("figure");
    setSearchParams(q);
    document.getElementById(`protocol-lab-tab-${next}`)?.focus();
  }
  function tabKey(e: { key: string; preventDefault: () => void }, t: "relay" | "levels") {
    const order: ("relay" | "levels")[] = ["relay", "levels"];
    const i = order.indexOf(t);
    const next = e.key === "ArrowRight" ? order[(i + 1) % 2] : e.key === "ArrowLeft" ? order[(i - 1 + 2) % 2]
      : e.key === "Home" ? order[0] : e.key === "End" ? order[1] : null;
    if (next) { e.preventDefault(); setTab(next); }
  }
  const [target, setTarget] = useState<string>("");
  const [rate, setRate] = useState<string>("1");
  const simRef = useRef<ProtocolLabSim | null>(null);
  const replayRef = useRef<LevelsReplayHandle | null>(null);
  const [replayInfo, setReplayInfo] = useState<{ state: ReplayState; line: string; cursor: number; playing: boolean; stepMs: number; drawn: boolean } | null>(null);

  useEffect(() => {
    const sim = new ProtocolLabSim(setState, { presetId: DEFAULT_PRESET_ID, paceMs: DEFAULT_PACE_MS });
    simRef.current = sim;
    return () => sim.dispose();
  }, []);

  const preset = presetById(state?.preset_id ?? DEFAULT_PRESET_ID);
  const scenario = state?.scenario_id ? scenarioById(state.scenario_id) : null;
  const status = state?.status ?? "idle";
  const ownModel = preset.links.some((l) => l.protocol === "three-state-decoy");

  const scaleBits = useMemo(() => {
    if (!scenario || scenario.accounting !== "stores") return null;
    return Math.max(...Object.values(scenario.stores).map((q) => quantityValue(q)));
  }, [scenario]);

  function ctl(action: "start" | "pause" | "resume" | "reset" | "step") {
    simRef.current?.[action]();
  }
  function load(presetId: string, scenarioId: string | null) {
    setTarget("");
    simRef.current?.loadPreset(presetId, scenarioId);
  }
  function applyDemand(from: string, to: string, r: string) {
    setRate(r);
    simRef.current?.setDemand(from, to, Number(r));
  }
  function inject() {
    if (!target) return;
    const [kind, id] = target.split(":");
    const t: FailureTarget = kind === "node" ? { kind: "node", id } : { kind: "link", id, reason: "outage" };
    simRef.current?.injectFailure(t);
  }

  const replayPlaying = replayInfo?.playing ?? false;
  const levelsDrawn = replayInfo?.drawn ?? true;
  /** One bar drives both simulations: Run starts the relay and the levels replay, Step advances both. */
  function unified(action: "run" | "pause" | "resume" | "step" | "reset") {
    if (action === "run") { simRef.current?.start(); replayRef.current?.play(); }
    else if (action === "pause") { simRef.current?.pause(); replayRef.current?.pause(); }
    else if (action === "resume") { simRef.current?.resume(); replayRef.current?.play(); }
    else if (action === "step") { simRef.current?.step(); replayRef.current?.step(); }
    else { simRef.current?.reset(); replayRef.current?.reset(); }
  }

  function runLog(): string {
    const s = state;
    if (!s) return "no run state\n";
    const head = [
      "# Protocol Lab run log (simulation; nothing here is observed from the running stack)",
      `# generated:  ${new Date().toISOString()}`,
      `# engine:     ${s.engine}; ${s.spec}`,
      `# network:    ${preset.meta.citation} (${preset.meta.licence})`,
      `# scenario:   ${scenario ? scenario.title : "free play"}`,
      `# accounting: ${s.accounting}`,
      `# demand:     ${s.demand.from} -> ${s.demand.to}, ${s.demand.label} (${s.demand.source})`,
      `# policy:     ${s.policy}`,
      `# seed:       ${s.seed_pinned ? s.seed : "unpinned"}`,
      "",
    ];
    const body = s.reroutes.map((r) => `t=${r.t_s}s  ${r.to ? r.to.join(">") : "no route"}  (${r.reason})`);
    const msgs = s.messages.map((m) => `t=${m.t_s}s  [${m.lane}] ${m.text}${m.transition ? ` [${m.transition}]` : ""}`);
    return [...head, "# route changes", ...body, "", "# last messages", ...msgs, ""].join("\n");
  }

  const delivered = state && state.sim_time_s > 0 ? state.delivered_bits / state.sim_time_s : null;
  const shown = formatRate(delivered);
  const q = (v: Quantity | null) => (v ? formatReported(v) : "not reported");

  return (
    <div>
      <PageHeader
        title="Protocol Lab (trusted-node relay over published QKD networks)"
        subtitle={<>Key relay, re-routing and the ETSI GS QKD 014 / 004 application
          interfaces, simulated over six published networks. Compare the running
          stack on <Link to="/vpn">/vpn</Link> and <Link to="/?tab=topology">/?tab=topology</Link>, and the multi-hop phases
          on <Link to="/paper-flow">/paper-flow</Link>. <E2eStepLink route="/protocol-lab" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation.</b> Everything here is computed in your browser from published
        measurements; nothing is observed from the running stack. The running stack keys
        each WireGuard hop independently from its own ETSI GS QKD 014 KME pair and
        implements no trusted-node key relay and no re-routing. Its KME can serve ETSI GS
        QKD 004 V2.1.1 over this project's own HTTP binding, but that endpoint is switched
        off on this demo. No qkdnetsim binary is run. The section on routing by levels draws its link readings at
        random instead and says so; the one on relayed keys works out who could read one, the one on many demands
        shares the published rates out among them, the one on the key store counts with key rates two systems had over
        three weeks, and the one on certificates makes its own keys and certificates in this tab.
      </div>

      <div style={{ marginBottom: 12 }}>
        {/* Each tab saves its own figure and numbers. Until 2026-12-30 the levels tab saved the relay's run beside its figure, under one name. */}
        <ExportToolbar
          name={tab === "relay" ? "protocol-lab" : "protocol-lab-levels"}
          hasRunControl
          animated={tab === "relay" || levelsDrawn}
          logProvider={() => (tab === "relay" ? runLog() : replayRef.current?.log() ?? "")}
          pngTargetSelector={tab === "relay" ? "#protocol-lab-topology-svg" : levelsDrawn ? "#protocol-lab-level-routing-svg" : "#protocol-lab-panel-levels"}
          jsonProvider={() => (tab === "levels" ? replayRef.current?.json()
            : state ? { simulation: "a key relay computed in the browser from published measurements; nothing is observed from the running stack", network: preset.meta, scenario, ...state }
              : { status: "loading" })}
          csvProvider={() => (tab === "levels" ? replayRef.current?.csv() ?? [] : state ? protocolLabCsvRows(state) : [])}
        />
      </div>

      <Panel title="Network and scenario" style={{ marginBottom: 12 }}>
        <LoadPresetDropdown presetId={preset.meta.id} scenarioId={state?.scenario_id ?? null} onChange={load} />
        {state && !scenario && state.accounting === "keys" && (
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", marginTop: 8, fontSize: 12, color: colors.textSec }}>
            <label>From{" "}
              <select aria-label="Demand from" value={state.demand.from}
                      onChange={(e) => applyDemand(e.target.value, state.demand.to, rate)}>
                {preset.nodes.map((n) => <option key={n.id} value={n.id}>{n.label}</option>)}
              </select>
            </label>
            <label>To{" "}
              <select aria-label="Demand to" value={state.demand.to}
                      onChange={(e) => applyDemand(state.demand.from, e.target.value, rate)}>
                {preset.nodes.map((n) => <option key={n.id} value={n.id}>{n.label}</option>)}
              </select>
            </label>
            <label>Key requests per second{" "}
              <input aria-label="Key requests per second" type="number" min={0} max={KEY_REQUESTS_MAX} step={0.1} value={rate}
                     style={{ width: 70 }}
                     onChange={(e) => applyDemand(state.demand.from, state.demand.to, e.target.value)} />
            </label>
            <span style={{ color: colors.textMute }}>set on this page; not from the source</span>
          </div>
        )}
        {state && !scenario && state.accounting === "keys" && <RouteSupply state={state} preset={preset} />}
        <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8 }}>
          <b>Counting:</b> {state?.accounting ?? "..."} -- {state?.accounting_why}
        </div>
      </Panel>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 12, marginBottom: 12 }}>
        <KPI label={`Delivered, simulated (${shown.unit})`} value={shown.value} />
        <KPI label="Route hops (relays)" value={state?.route ? `${state.route.hops} (${state.route.relays})` : "none"} />
        <KPI label="Simulated time (s)" value={state?.sim_time_s ?? 0} />
        <KPI label="Route changes" value={state ? Math.max(0, state.reroutes.length - 1) : 0} />
        <KPI label="Requests ok / failed" value={!state ? "--"
          : state.requests_ok === null ? `not counted (${state.accounting} accounting)`
          : `${state.requests_ok} / ${state.requests_failed}`} />
      </div>

      <div data-unified-controls style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <Button onClick={() => unified("run")} disabled={status === "running" && replayPlaying}>▶ Run</Button>
        <Button variant="secondary" onClick={() => unified("pause")} disabled={status !== "running" && !replayPlaying}>⏸ Pause</Button>
        <Button variant="secondary" onClick={() => unified("resume")} disabled={status !== "paused"}>▶ Resume</Button>
        <Button variant="secondary" onClick={() => unified("step")} disabled={status === "running" && replayPlaying}
                title="Show the next step of the decisions whose routes differ">⏭ Step</Button>
        <Button variant="ghost" onClick={() => unified("reset")}
                title="Reset the replay of the decisions whose routes differ to before its first step, and reset the relay">⏹ Reset</Button>
        <label style={{ fontSize: 12, color: colors.textSec }}>Relay speed{" "}
          <select aria-label="Simulation speed" value={state?.nominal_dwell_ms ?? DEFAULT_PACE_MS}
                  onChange={(e) => simRef.current?.setPace(Number(e.target.value))}>
            {TICK_PACES.map((p) => <option key={p.id} value={p.ms}>{p.label}</option>)}
          </select>
        </label>
        <label style={{ fontSize: 12, color: colors.textSec }}>Replay speed{" "}
          <select aria-label="Replay speed" value={replayInfo?.stepMs ?? DEFAULT_REPLAY_MS}
                  onChange={(e) => replayRef.current?.setSpeed(Number(e.target.value))}>
            {REPLAY_SPEEDS.map((s2) => <option key={s2.ms} value={s2.ms}>{s2.label}</option>)}
          </select>
        </label>
        <span style={{ fontSize: 12, color: colors.textSec }}>status: <b>{status}</b>; tick {state?.tick ?? 0} = {state?.tick_s ?? 0} s each</span>
        <span style={{ fontSize: 12, color: colors.textSec }}>replay: {replayInfo?.playing ? "playing" : "stopped"} at step {replayInfo?.cursor ?? -1}</span>
      </div>
      <p aria-live="polite" data-replay-line="the decisions whose routes differ" style={{ fontSize: 12, color: colors.textSec, margin: "0 0 8px" }}>
        {replayInfo?.line ?? "Before the first step: press Run or Step."}
      </p>

      <div role="tablist" aria-label="Which figure to show" style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
        {(["relay", "levels"] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} id={`protocol-lab-tab-${t}`}
                  aria-controls={`protocol-lab-panel-${t}`} tabIndex={tab === t ? 0 : -1}
                  onClick={() => setTab(t)}
                  onKeyDown={(e) => tabKey(e, t)}
                  style={{ fontSize: 12, padding: "4px 10px", borderRadius: 6, cursor: "pointer",
                           border: `1px solid ${tab === t ? colors.accent : colors.border}`, background: tab === t ? colors.panelDark : "transparent",
                           color: tab === t ? colors.textPri : colors.textSec }}>
            {t === "relay" ? "Topology: the key relay (simulation)" : "Routing on levels (this project's model)"}
          </button>
        ))}
      </div>
      <div style={{ fontSize: 11, color: colors.textMute, marginBottom: 8 }} data-tabs-live>
        Both simulations stay live while hidden: switching tabs does not stop the relay run or the levels replay.
      </div>
      <div role="tabpanel" id="protocol-lab-panel-relay" aria-labelledby="protocol-lab-tab-relay" hidden={tab !== "relay"}>
      <Panel title={`Topology: ${preset.meta.title} (this project's drawing, the nodes in the order of the source's ${preset.meta.layoutAfter})`} style={{ marginBottom: 12 }}>
        {state && <LiveTopology preset={preset} state={state} compact={narrow} scaleBits={scaleBits} />}
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginTop: 8 }}>
          <select aria-label="Failure target" value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">choose a link or node</option>
            {preset.links.filter((l) => l.kind === "qkd").map((l) => <option key={l.id} value={`link:${l.id}`}>link {l.id}</option>)}
            {preset.nodes.map((n) => <option key={n.id} value={`node:${n.id}`}>node {n.label}</option>)}
          </select>
          <Button variant="danger" size="sm" onClick={inject} disabled={!target}>Inject failure</Button>
          <Button variant="warn" size="sm" onClick={() => simRef.current?.injectRandomFailure()}>Random link outage</Button>
          <Button variant="ghost" size="sm" onClick={() => simRef.current?.clearFailure()}>Clear failures</Button>
          {scenario?.events.map((ev) => (
            <Button key={ev.id} size="sm" variant={ev.action === "fail" ? "danger" : "success"} title={ev.ref}
                    onClick={() => ev.action === "fail" ? simRef.current?.injectFailure(ev.target) : simRef.current?.clearFailure(ev.target)}>
              {ev.label}
            </Button>
          ))}
        </div>
        {state?.seed_pinned && <div style={{ fontSize: 11, color: colors.textMute, marginTop: 4 }}>Random outages pinned by ?seed={state.seed}</div>}
      </Panel>
      </div>

      {/* The 300px minimum is wider than a 320px phone's content box (288px
          after the 16px gutters), so the one column auto-fit made there was
          12px wider than <main> and every store panel ran into the right
          gutter. Below the breakpoint it is one shrinkable column; from 768px
          up the template is unchanged. */}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(auto-fit, minmax(300px, 1fr))"), gap: 12, marginBottom: 12 }}>
        <Panel title="Link key stores (Q-buffers)">
          <div style={narrow ? NARROW_GAUGE_TEXT : undefined}>
            {state?.links.filter((l) => l.kind === "qkd").map((l) => (
              <QBufferGauge key={l.id} link={l} accounting={state.accounting} keyBits={state.key_bits} scaleBits={scaleBits} />
            ))}
          </div>
        </Panel>
        <Panel title="Service-side store (S-buffer)">
          {state && <SBufferQueue state={state} />}
          {state?.last_relay && (
            <div style={{ fontSize: 11, color: colors.textMute, marginTop: 8, fontFamily: "monospace" }}>
              Last relay: key {state.last_relay.key_prefix}... over {state.last_relay.hops} hop(s), pads{" "}
              {state.last_relay.pad_prefixes.map((p) => `${p}...`).join(" ")}; recovered equals sent:{" "}
              {String(state.last_relay.recovered_equals_sent)} (prefixes only; zeroed on reset)
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Messages" style={{ marginBottom: 12 }}>
        {state && <MessageTimeline messages={state.messages} />}
      </Panel>

      <Panel title="Links as published" style={{ marginBottom: 12 }}>
        <ScrollRegion aria-label="Links as published table">
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_LINKS_TABLE_MIN_PX : undefined }}>
            <thead>
              <tr>{["Link", "System", "Length", "Loss", "Rate (reported)", "QBER (reported)", ownModel ? "Rate (the source's model)" : "Rate (model, this project)", "Notes"].map((h) =>
                <th key={h} style={{ ...cell, textAlign: "left", color: colors.textPri }}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {preset.links.map((l) => {
                const m = modelRateFor(l);
                const mr = m.bps === null ? null : formatRate(m.bps);
                return (
                  <tr key={l.id}>
                    <td style={cell}><code>{l.id}</code></td>
                    <td style={cell}>{l.system ?? "--"} ({l.protocol})</td>
                    <td style={cell}>{q(l.length)}{l.lengthAlt.length ? <><br /><span style={{ color: colors.textMute }}>also {l.lengthAlt.map((a) => `${formatReported(a)} (${a.ref})`).join("; ")}</span></> : null}</td>
                    <td style={cell}>{q(l.loss)}</td>
                    <td style={cell} title={l.rate?.ref}>{!l.rate && l.systems ? `by system: ${l.systems.join("; ")}` : q(l.rate)}</td>
                    <td style={cell} title={l.qber?.ref}>{!l.qber && l.systems?.some((x) => x.includes("QBER")) ? "beside the rate" : q(l.qber)}</td>
                    <td style={cell}>{mr ? `${mr.value} ${mr.unit} at ${m.bps !== null ? m.lossShown : ""}` : <span style={{ color: colors.textMute }}>{m.bps === null ? m.why : ""}</span>}</td>
                    <td style={cell}>{l.notes.join(" ")}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </ScrollRegion>
        <div style={{ fontSize: 11, color: colors.textMute, marginTop: 6 }}>
          Reported values keep the source's digits and qualifiers; hover a value for its reference.
          The model column is {ownModel ? SOURCE_MODEL_LABEL : `${MODEL_LABEL}. It is not a prediction for the vendor's system`}. It never drives the simulation.
          {" "}{preset.notes.join(" ")}
        </div>
        {ownModel && <RateAgainstLoss links={preset.links} />}
      </Panel>

      <DeployedLinksPanel />

      {scenario && (
        <Panel title="What the source reports, and the limits of this replay" style={{ marginBottom: 12 }}>
          <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6 }}>
            <div>{scenario.published.note} ({scenario.published.ref})</div>
            <ul style={{ margin: "6px 0 0 0", paddingLeft: 18 }}>
              {scenario.limits.map((x, i) => <li key={i}>{x}</li>)}
            </ul>
          </div>
        </Panel>
      )}

      {/* Its own model on this network's layout, with drawn readings: the replay above is untouched by it. */}
      <div role="tabpanel" id="protocol-lab-panel-levels" aria-labelledby="protocol-lab-tab-levels" hidden={tab !== "levels"}>
        <LevelRoutingSection preset={preset} narrow={narrow} sharedControls replayRef={replayRef} onReplay={setReplayInfo} />
      </div>

      <QkdnRelaySection />

      {/* On the network chosen above, whichever figure is shown; keyed, so another network starts it over. */}
      <RelayTrustSection key={preset.meta.id} preset={preset} narrow={narrow} />

      <ManyDemandsSection narrow={narrow} />

      <KeyStoreSection narrow={narrow} />

      <CambridgeDaySection narrow={narrow} />

      <ControlPkiSection narrow={narrow} />
    </div>
  );
}
