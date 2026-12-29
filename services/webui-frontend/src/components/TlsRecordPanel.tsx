import { useMemo, useState } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { hex } from "../lib/pki/der";
import type { HandshakeResult } from "../lib/tls/handshake";
import { wireRecords, type WireRecord } from "../lib/tls/record";

/** How long a line the reader may send: any length would do, but the table shows it. */
const LINE_MAX = 80;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const;

/** What the receiver makes of a record. */
function reads(r: WireRecord): string {
  if (!r.read) return "It does not open: bad_record_mac. The connection ends here.";
  if (r.name === "Application Data") return `\u201c${new TextDecoder().decode(r.read.content)}\u201d`;
  return `${r.name}, ${r.read.content.length} bytes`;
}

/**
 * /tls's "On the wire": the messages of the finished handshake as TLS 1.3 records and one line of application data each way, sealed
 * by one end and opened by the other with AES-128-GCM (lib/tls/record.ts; checklist row 4.4g.58). Nothing is sent.
 */
export default function TlsRecordPanel({ run }: { run: HandshakeResult }) {
  const [lines, setLines] = useState({ client: "hello from the client", server: "hello from the server" });
  const [changed, setChanged] = useState<number | undefined>();
  const [shownRun, setShownRun] = useState(run);
  if (shownRun !== run) { // a new handshake starts with no record changed
    setShownRun(run);
    setChanged(undefined);
  }
  const wire = useMemo(() => wireRecords(run, lines, changed), [run, lines, changed]);
  return (
    <Panel title="On the wire: the record layer (RFC 9846 section 5)" style={{ marginBottom: 12 }}>
      <p style={text}>
        Each message in a record of its own, sealed with AES-128-GCM by the end that sends it and opened by the other with the keys it
        derived itself. A listener reads the two hellos. Of every other record it sees the same type (23), the same version (0x0303)
        and the length, which is 17 bytes more than the message: its real type and the 16-byte tag. Left out: change_cipher_spec
        records, padding and key updates.
      </p>
      {!wire.length ? <p style={{ ...text, color: colors.textMute, margin: 0 }}>Shown for a handshake that finishes. This one stopped at an alert.</p> : <>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 8 }}>
          {(["client", "server"] as const).map((from) => (
            <label key={from} style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", minWidth: 0 }}>
              {`The ${from} sends`}
              <input type="text" value={lines[from]} maxLength={LINE_MAX} style={{ minWidth: 0, maxWidth: "100%", width: 220 }}
                     onChange={(e) => setLines((l) => ({ ...l, [from]: e.target.value }))} />
            </label>
          ))}
          <Button size="sm" variant="ghost" onClick={() => setChanged(undefined)} disabled={changed === undefined}>Leave every record as it was</Button>
        </div>
        <ScrollRegion aria-label="The records">
          <table style={{ borderCollapse: "collapse", fontSize: 12, minWidth: 760 }}>
            <thead><tr>{["From", "Sealed with", "No.", "On the wire (hex)", "The other end reads", "On its way"].map((h) => (
              <th key={h} scope="col" style={{ ...cell, textAlign: "left", color: colors.textPri }}>{h}</th>))}</tr></thead>
            <tbody>
              {wire.map((r, i) => (
                <tr key={i} data-record={r.name} data-opens={r.read !== null}>
                  <td style={cell}>{r.from}</td>
                  <td style={cell}>{r.under}</td>
                  <td style={cell}>{r.under === "nothing" ? "" : r.seq}</td>
                  <td style={{ ...cell, fontFamily: "monospace", whiteSpace: "nowrap" }}>
                    <b>{hex(r.bytes.subarray(0, 5))}</b> {hex(r.bytes.subarray(5, 17))}{"\u2026"} <span style={{ color: colors.textMute }}>{r.bytes.length} bytes</span></td>
                  <td style={{ ...cell, overflowWrap: "anywhere", color: r.read ? undefined : colors.danger }}>{reads(r)}</td>
                  <td style={cell}>{r.under !== "nothing" && (
                    <Button size="sm" variant={changed === i ? "primary" : "secondary"} pressed={changed === i} onClick={() => setChanged(changed === i ? undefined : i)}
                            title={`Turn one bit of this record (${r.name}, from the ${r.from}) on its way`}>Turn one bit</Button>)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </>}
    </Panel>
  );
}
