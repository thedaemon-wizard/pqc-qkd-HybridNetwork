import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";

export const TONE = { good: colors.success, weak: colors.warn, bad: colors.danger, none: colors.textMute } as const;
const cell = { padding: "4px 8px", border: `1px solid ${colors.border}`, textAlign: "left", verticalAlign: "top" } as const;

/** A word for every row and column, such as the pairs of the same names: the end that starts by row, the one that answers by column. The pair chosen is framed. */
export default function PairsTable<R extends string, C extends string>({ label, caption, corner, rows, columns, chosen, word, minCell = 90 }: {
  label: string; caption: string; corner: string; rows: readonly R[]; columns: readonly C[]; chosen?: readonly [R, C];
  word: (row: R, column: C) => { word: string; tone: keyof typeof TONE }; minCell?: number;
}) {
  return (
    <ScrollRegion aria-label={label}>
      <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textPri, margin: "10px 0" }}>
        <caption style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, textAlign: "left" }}>{caption}</caption>
        <thead><tr><th scope="col" style={cell}>{corner}</th>{columns.map((n) => <th key={n} scope="col" style={{ ...cell, minWidth: minCell, fontWeight: 400 }}>{n}</th>)}</tr></thead>
        <tbody>{rows.map((a) => (
          <tr key={a}><th scope="row" style={{ ...cell, fontWeight: 400 }}>{a}</th>{columns.map((b) => { const w = word(a, b), here = a === chosen?.[0] && b === chosen[1]; return (
            <td key={b} aria-current={here || undefined} style={{ ...cell, whiteSpace: "nowrap", color: TONE[w.tone], background: w.tone === "good" ? `${colors.success}22` : undefined, outline: here ? `2px solid ${colors.textPri}` : undefined, outlineOffset: -2 }}>{w.word}</td>); })}</tr>))}</tbody>
      </table>
    </ScrollRegion>
  );
}
