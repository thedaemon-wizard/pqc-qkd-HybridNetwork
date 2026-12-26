import { useState } from "react";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { FAULTS, bandwidth, breakSettings, checkSettings, writeSettings, yangDocuments, type Fault } from "../lib/sim/protocolLab/nodeSettings";
import type { TopologyPreset } from "../lib/sim/protocolLab/publishedNetworks";
import type { RouteChoice } from "../lib/sim/protocolLab/routing";

/**
 * What the controller writes to each node of the route chosen in ControlPkiSection, under the names of ETSI GS QKD 015,
 * and who may write it. The settings and the checks are lib/sim/protocolLab/nodeSettings.ts's. Nothing is sent.
 */
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.5 };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const title = { fontSize: 13, color: colors.textPri, margin: "12px 0 6px" };
const button = (on: boolean) => ({
  background: on ? colors.active : "transparent", color: on ? colors.textPri : colors.accent,
  border: `1px solid ${on ? colors.accent : colors.border}`, borderRadius: 4, padding: "3px 8px", fontSize: 12, cursor: "pointer",
});
const COLUMNS = ["Node", "Application entry (qkd_app)", "Key association link (qkd_link)", "Previous hop (virt_prev_hop)",
  "Next hop (virt_next_hop)", "Interfaces (qkdi_id)"];
/** This page's choice, in the terms of RFC 8341: who, what they may do, and by which rule. */
const MAY = [
  ["The controller", "yes", "yes", "a rule that permits its group every operation"],
  ["The operator", "yes", "no", "a rule that permits its group to read"],
  ["Anyone else (an outsider)", "no", "no", "no rule: the defaults, with read-default set to deny"],
];

export default function NodeSettingsPart({ preset, route, label, narrow }: {
  preset: TopologyPreset; route: RouteChoice; label: (id: string) => string; narrow: boolean;
}) {
  const [fault, setFault] = useState<Fault | null>(null);
  const written = writeSettings(preset, route);
  const settings = fault ? breakSettings(written, fault) : written;
  const checks = checkSettings(settings, label);
  const failed = checks.find((c) => c.broken);
  const rate = bandwidth(route), last = settings.length - 1;
  const table = { borderCollapse: "collapse" as const, ...text, width: "100%", minWidth: narrow ? 640 : undefined };
  return (
    <>
      <h4 style={title}>What the controller writes to each node</h4>
      <p style={{ ...text, marginTop: 0 }}>
        In ETSI GS QKD 015 V2.1.1 (04/2022), clause 5.4, the route above is a virtual link: the controller sends each relay
        the previous and the next node, and each end its one hop and the bandwidth. The link is also an internal application
        that uses key from the QKD links below it. The names are the document&apos;s (clauses 4.4 to 4.6); the bandwidth, the
        slowest reported rate on the route, and one interface per end of a QKD link are this page&apos;s choice.
      </p>
      <ScrollRegion aria-label="What the controller writes to each node of the route">
        <table data-node-settings style={table}>
          <thead><tr>{COLUMNS.map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {settings.map((s, i) => (
              <tr key={s.node} data-node={s.node}>
                <td style={{ ...cell, whiteSpace: "nowrap" }}>{label(s.node)}</td>
                <td style={cell}>INTERNAL, key from {s.links.map((l) => l.id).join(" and ")}</td>
                <td style={cell}>VIRT{i === 0 || i === last
                  ? `, to ${label(settings[last - i].node)}, ${rate === null ? "no rate reported" : `${rate} bit/s`}` : ""}</td>
                <td style={cell}>{s.prev ? label(s.prev) : "none"}</td>
                <td style={cell}>{s.next ? label(s.next) : "none"}</td>
                <td style={cell}>{s.links.map((l) => `${l.interface} to ${label(l.to)}`).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <div role="group" aria-label="Break one of the settings" style={{ ...text, display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginTop: 8 }}>
        Break one thing:
        {FAULTS.map((f) => (
          <button key={f.id} type="button" aria-pressed={fault === f.id} style={button(fault === f.id)}
                  onClick={() => setFault(fault === f.id ? null : f.id)}>{f.name}</button>
        ))}
      </div>
      <p aria-live="polite" data-settings-check={failed?.id ?? "passes"} style={{ ...text, overflowWrap: "anywhere", color: failed ? colors.danger : colors.success }}>
        {failed ? `This page's own check refuses the settings: ${failed.broken}.`
          : `This page's own check passes: ${checks.map((c) => c.rule).join("; ")}.`}
      </p>
      <p style={text}>
        ETSI&apos;s YANG module gives each value a type and does not follow a route, so it accepts all three broken settings.
        CI checks the settings of every route here, whole and broken, against that module with yanglint, with the three
        conditions on a link&apos;s type given their prefix.
      </p>
      <details style={{ ...text, margin: "8px 0" }}>
        <summary>The settings above as data for that module, one document per node (the identifiers are made up)</summary>
        <ScrollRegion aria-label="The settings as JSON">
          <pre style={{ margin: 0, fontSize: 11 }}>{JSON.stringify(yangDocuments(preset, route, settings), null, 1)}</pre>
        </ScrollRegion>
      </details>

      <h4 style={title}>Who may write them</h4>
      <p style={{ ...text, marginTop: 0 }}>
        GS QKD 015 does not say who may write a node&apos;s settings, so this table is this page&apos;s choice. RFC 8341 (NACM) is a
        mechanism for it over NETCONF and RESTCONF, the protocols the document names: rules by group of users. By its
        defaults anyone who has logged in reads and nobody writes. Nothing here runs it.
      </p>
      <ScrollRegion aria-label="Who may write a node's settings">
        <table data-may-write style={{ ...table, minWidth: undefined }}>
          <thead><tr>{["Who", "Reads", "Writes", "By"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {MAY.map((r) => <tr key={r[0]}>{r.map((c, i) => <td key={i} style={cell}>{c}</td>)}</tr>)}
          </tbody>
        </table>
      </ScrollRegion>
    </>
  );
}
