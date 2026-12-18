import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { RUN_LOG_TITLE, type LogRow } from "../lib/sim/cvqkdRunLog";

const cellStyle = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const headStyle = { ...cellStyle, textAlign: "left" as const, color: colors.textPri };

/**
 * A tab's run log on the page, newest first, as /e2e's "Step history (last 8)" (src/pages/QuantumSecureE2E.tsx):
 * the rows come from lib/sim/cvqkdRunLog.ts. Wider than a phone, it scrolls in its own box (ScrollRegion), so the
 * page does not.
 */
export default function RunLogTable({ tab, columns, rows, empty, narrow, minWidthNarrow = 760, note }: {
  tab: "a" | "b" | "c";
  columns: readonly string[];
  rows: readonly LogRow[];
  /** What the table says before the first row. */
  empty: string;
  narrow: boolean;
  minWidthNarrow?: number;
  /** A line under the title. */
  note?: string;
}) {
  return (
    <section aria-labelledby={`cvqkd-run-log-${tab}-title`} data-run-log={tab} data-run-log-rows={rows.length}
             style={{ margin: "10px 0 12px" }}>
      <h4 id={`cvqkd-run-log-${tab}-title`} style={{ margin: "0 0 4px", fontSize: 13, color: colors.textPri }}>{RUN_LOG_TITLE}</h4>
      {note && <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.5, marginBottom: 4 }}>{note}</div>}
      <ScrollRegion aria-label={RUN_LOG_TITLE}>
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? minWidthNarrow : undefined }}>
          <thead><tr>{columns.map((h) => <th key={h} style={headStyle}>{h}</th>)}</tr></thead>
          <tbody>
            {rows.length === 0 ? (
              <tr><td style={cellStyle} colSpan={columns.length}>{empty}</td></tr>
            ) : rows.map((r) => (
              <tr key={r.key} data-run-log-row={r.key}>
                {r.cells.map((c, i) => (
                  <td key={i} style={{ ...cellStyle, color: c.tone === "ok" ? colors.success : c.tone === "stop" ? colors.danger : undefined }}>
                    {c.text}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
    </section>
  );
}
