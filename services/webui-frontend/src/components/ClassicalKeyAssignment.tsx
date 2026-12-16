import { useState, useSyncExternalStore, type ChangeEvent } from "react";
import Button from "./Button";
import KPI from "./KPI";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  NETWORK_DEFAULTS, NETWORK_LANES, NETWORK_LIMITS, assignLanes, bufferCoverage, poolFill,
  type LaneAssignment, type NetworkSettings,
} from "../lib/sim/classicalKeyAssignment";
import { getKeyLabState, subscribeKeyLab, updateKeyLab } from "../lib/sim/keyLabStore";

export const CLASSICAL_KEY_TITLE = "Classical network key assignment: the run's keys to IPsec and WireGuard send and receive lanes (simulation)";
export const CLASSICAL_KEY_NOTE = "a simulated key manager: keys are taken from the Key Lab's pool, no key is sent and no live KME is read";
export const ASSIGN_LABEL = "Assign one key to each lane";
export const NETWORK_RATE_LABEL = "Keys a node supplies per minute";
export const NETWORK_BUFFER_LABEL = "Keys the buffer holds";
export const NETWORK_FETCH_LABEL = "Keys a consumer fetches per second";

const SD_KMS = "https://arxiv.org/abs/2611.15374";
const DEMOQUANDT = "https://arxiv.org/abs/2503.21186";

const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

/**
 * Tab A's classical network lanes: the keys the single-direction run counts into the Key Lab are assigned to the
 * send and receive lanes of IPsec and WireGuard, with the key manager's buffer and fetch rates shown. The reader
 * presses one button per assignment; the pool is the page's own, kept in sessionStorage.
 */
export default function ClassicalKeyAssignment({ block }: { block: number }) {
  const narrow = useNarrowLayout();
  const state = useSyncExternalStore(subscribeKeyLab, getKeyLabState, getKeyLabState);
  const [settings, setSettings] = useState<NetworkSettings>({ ...NETWORK_DEFAULTS });
  const [last, setLast] = useState<{ assignments: LaneAssignment[]; assigned: number; unassigned: number } | null>(null);

  const coverage = bufferCoverage(settings);
  const fill = poolFill(state, block, settings.bufferKeys);

  const take = (key: keyof NetworkSettings) => (e: ChangeEvent<HTMLInputElement>) => {
    const v = Number(e.target.value);
    const lim = NETWORK_LIMITS[key];
    if (e.target.value === "" || !Number.isFinite(v) || v < lim.min || v > lim.max) return;
    setSettings((s) => ({ ...s, [key]: v }));
  };
  const assign = () => {
    const before = getKeyLabState();
    const got = assignLanes(before, block, NETWORK_LANES);
    updateKeyLab(() => got.state);
    setLast({ assignments: got.assignments, assigned: got.assigned, unassigned: got.unassigned });
  };

  return (
    <Panel title={CLASSICAL_KEY_TITLE} style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", marginBottom: 8, fontSize: 12, color: colors.textSec }}
           data-classical-key-note>
        <span>{CLASSICAL_KEY_NOTE}</span>
        <span>pool offers {fill.live} key(s) at block {block}</span>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(3, minmax(0, 1fr))"), gap: 12, marginBottom: 8 }}>
        <KPI value={coverage.supplyPerMin.toFixed(2)} label="Supply, keys per minute" />
        <KPI value={coverage.fetchPerMin.toFixed(1)} label="Fetch, keys per minute" />
        <KPI value={coverage.lastsMin === null ? "steady" : coverage.lastsMin.toFixed(1)}
             label={coverage.lastsMin === null ? "Buffer lasts: supply covers fetch" : "Buffer lasts at this fetch rate (min)"} />
      </div>

      <div style={grid}>
        <label style={fieldStyle}>
          {NETWORK_RATE_LABEL}
          <input aria-label={NETWORK_RATE_LABEL} type="number" min={NETWORK_LIMITS.keyRatePerMin.min}
                 max={NETWORK_LIMITS.keyRatePerMin.max} step={0.01} value={settings.keyRatePerMin}
                 onChange={take("keyRatePerMin")} />
        </label>
        <label style={fieldStyle}>
          {NETWORK_BUFFER_LABEL}
          <input aria-label={NETWORK_BUFFER_LABEL} type="number" min={NETWORK_LIMITS.bufferKeys.min}
                 max={NETWORK_LIMITS.bufferKeys.max} step={1} value={settings.bufferKeys}
                 onChange={take("bufferKeys")} />
        </label>
        <label style={fieldStyle}>
          {NETWORK_FETCH_LABEL}
          <input aria-label={NETWORK_FETCH_LABEL} type="number" min={NETWORK_LIMITS.fetchPerSecond.min}
                 max={NETWORK_LIMITS.fetchPerSecond.max} step={0.01} value={settings.fetchPerSecond}
                 onChange={take("fetchPerSecond")} />
        </label>
      </div>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <Button size="sm" onClick={assign} disabled={fill.live === 0}>{ASSIGN_LABEL}</Button>
        {last && <span style={{ fontSize: 12, color: colors.textSec }} data-classical-assigned={last.assigned}>
          assigned {last.assigned} of {NETWORK_LANES.length} lane(s); {last.unassigned} left without a key
        </span>}
        {fill.live === 0 && <span style={{ fontSize: 12, color: colors.textMute }}>the pool is empty: run a block with key first</span>}
      </div>

      <ScrollRegion aria-label="The classical network's lanes and their keys">
        <table style={{ borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? 420 : undefined }} data-classical-lanes>
          <thead><tr>{["Lane", "Consumer", "Key ID", "Bits", "Status"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {NETWORK_LANES.map((lane) => {
              const a = last?.assignments.find((x) => x.lane.id === lane.id);
              return (
                <tr key={lane.id} data-classical-lane={lane.id}>
                  <td style={{ ...cell, color: colors.textPri }}>{lane.label}</td>
                  <td style={cell}>{lane.consumer}</td>
                  <td style={cell}><code>{a?.keyId ?? "—"}</code></td>
                  <td style={cell}>{a?.bits ?? "—"}</td>
                  <td style={cell}>{a ? (a.keyId ? "assigned" : "no key left") : "not assigned yet"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>

      <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
        <b>What this models.</b> The key manager's buffer holds keys until a consumer fetches one; the fetch rate is one
        key per second and the node supplies 0.5 keys per minute, as the SD-KMS implementation reports (
        <a href={SD_KMS} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2611.15374</a>): a
        buffer of 10,000 keys of 256 bits and IPsec VPN tunnels. DemoQuanDT's trusted nodes (UKMS, AKMS, CKMS) over
        Berlin-Bonn, 923 km, are the other published shape (
        <a href={DEMOQUANDT} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2503.21186</a>).
        The buffer drains when the fetch rate exceeds the supply rate; the page shows how long it lasts at the rates
        set above. Each lane takes one key from the Key Lab's pool, which is a count of simulated keys: no key is sent
        and no live KME is read. This is a simulation, not a measurement or a statement about any product.
      </div>
    </Panel>
  );
}
