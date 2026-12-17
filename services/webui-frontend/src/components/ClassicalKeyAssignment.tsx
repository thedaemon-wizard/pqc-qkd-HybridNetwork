import { useState, useSyncExternalStore, type ChangeEvent } from "react";
import Button from "./Button";
import KPI from "./KPI";
import Panel from "./Panel";
import KeyFlowFigure from "./KeyFlowFigure";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  NETWORK_DEFAULTS, NETWORK_LANES, NETWORK_LIMITS, assignLanes, keyFlow, poolFill,
  type LaneAssignment, type NetworkSettings,
} from "../lib/sim/classicalKeyAssignment";
import { getKeyLabState, subscribeKeyLab, updateKeyLab } from "../lib/sim/keyLabStore";

export const CLASSICAL_KEY_TITLE = "Classical network key assignment: the run's keys to IPsec and WireGuard send and receive lanes (simulation)";
export const CLASSICAL_KEY_NOTE = "a simulated key manager: keys are taken from the Key Lab's pool, no key is sent and no live KME is read";
export const ASSIGN_LABEL = "Assign one key to each lane";
/** The key flow's inputs, in the order the panel draws them. */
export const NETWORK_FIELDS: { key: keyof NetworkSettings; label: string; step: number }[] = [
  { key: "skrBitsPerSecond", label: "The link's secret key rate while it generates (bit/s)", step: 1 },
  { key: "keyBits", label: "Bits per key", step: 1 },
  { key: "activeShare", label: "Share of the time the link generates", step: 0.001 },
  { key: "bufferKeys", label: "Keys the QKD provider's buffer holds", step: 1 },
  { key: "agentFetchPerSecond", label: "Keys the KMS agents fetch per second", step: 0.01 },
  { key: "encryptorPerMinPerNode", label: "Keys an IPsec encryptor requests per minute, per node", step: 0.01 },
  { key: "nodes", label: "Nodes with an encryptor", step: 1 },
];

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
export default function ClassicalKeyAssignment({ block, running = false, reducedMotion = false }: { block: number; running?: boolean; reducedMotion?: boolean }) {
  const narrow = useNarrowLayout();
  const state = useSyncExternalStore(subscribeKeyLab, getKeyLabState, getKeyLabState);
  const [settings, setSettings] = useState<NetworkSettings>({ ...NETWORK_DEFAULTS });
  const [last, setLast] = useState<{ assignments: LaneAssignment[]; assigned: number; unassigned: number } | null>(null);

  const flow = keyFlow(settings);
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

      <ScrollRegion aria-label="SD-KMS's key flow, in three layers">
        <div style={{ minWidth: narrow ? 360 : undefined, marginBottom: 8 }}>
          <KeyFlowFigure settings={settings} block={block} running={running} reducedMotion={reducedMotion} narrow={narrow} />
        </div>
      </ScrollRegion>
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(4, minmax(0, 1fr))"), gap: 12, marginBottom: 8 }}
           data-key-flow={flow.bufferFills ? "fills" : "empties"}>
        <KPI value={flow.generatedPerSecond.toFixed(2)} label="Keys generated per second, over the link's duty" />
        <KPI value={(flow.agentFetchPerSecond * 60).toFixed(1)} label="Keys the agents fetch per minute" />
        <KPI value={(flow.encryptorPerSecond * 60).toFixed(2)} label="Keys the encryptors request per minute, all nodes" />
        <KPI value={flow.bufferMinutes === null ? "steady" : flow.bufferMinutes.toFixed(1)}
             label={flow.bufferMinutes === null ? "The provider's buffer neither fills nor empties"
               : flow.bufferFills ? "The provider's buffer fills from empty in (min)" : "The provider's buffer empties from full in (min)"} />
      </div>

      <div style={grid}>
        {NETWORK_FIELDS.map((fld) => (
          <label key={fld.key} style={fieldStyle}>
            {fld.label}
            <input aria-label={fld.label} type="number" min={NETWORK_LIMITS[fld.key].min} max={NETWORK_LIMITS[fld.key].max}
                   step={fld.step} value={Number(settings[fld.key].toPrecision(6))} onChange={take(fld.key)} />
          </label>
        ))}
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
        <b>What this models.</b> The key flow one published implementation reports, the SD-KMS testbed of Makris et
        al. (<a href={SD_KMS} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2611.15374</a>,
        pp. 2-3): each QKD link generates keys at 4,060 to 7,081 bit/s while it is active (the six links' means); the
        256-bit keys fill each user's QKD provider buffer of 10,000; the KMS agents fetch 1 key per second from it, even
        while the link is idle; and the IPsec encryptors request 0.5 key per minute per node. Consumption stayed below
        generation, so every buffer filled toward its capacity during the one-hour run. Only two of the six links were
        active at a time, so the share of time a link generates is an input: a third is this page's reading of that
        schedule, not the paper's number. All four users' detectors sat in one cryostat on one time tagger, so the users
        were separated logically, at the protocol level. DemoQuanDT's trusted nodes (UKMS, AKMS, CKMS) over Berlin-Bonn, 923 km, are the other
        published shape (<a href={DEMOQUANDT} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2503.21186</a>).
        The figures above follow from the rates set: whether the provider's buffer fills or empties, and how fast.
        Each lane takes one key from the Key Lab's pool, which is a count of simulated keys: no key is sent
        and no live KME is read. This is a simulation, not a measurement or a statement about any product.
      </div>
    </Panel>
  );
}
