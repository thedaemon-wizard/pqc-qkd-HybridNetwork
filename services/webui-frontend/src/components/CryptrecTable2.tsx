import { colors } from "../lib/commonStyles";
import { categoryText, inTable2, TABLE2, TABLE2_NOTES } from "../lib/pki/cryptrec";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";

/**
 * The CRYPTREC Ciphers List beside what a page offers: a line under a choice of algorithm, and on /ca the whole of the
 * list's Table 2, laid out as the table beside Chrome's root program policy is (MtcSection.tsx). They say what the list
 * says of an algorithm by name, not whether anything here meets it.
 */

const text = { fontSize: 12, color: colors.textSec };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const link = (
  <a href={TABLE2.url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{TABLE2.document}</a>
);

/** One line for the algorithms chosen, those the list treats alike named together. */
export function CryptrecLine({ names }: { names: readonly string[] }) {
  const said = new Map<string, string[]>();
  for (const n of new Set(names)) {
    const what = inTable2(n);
    said.set(what, [...(said.get(what) ?? []), n.replace(/^id-/, "")]);
  }
  return (
    <p style={{ ...text, color: colors.textMute, margin: "8px 0", overflowWrap: "anywhere" }}>
      The cipher list for government procurement in Japan is {link}.{" "}
      {[...said].map(([what, which]) => `${which.join(", ")}: ${what}.`).join(" ")}
    </p>
  );
}

export function CryptrecTable2() {
  return (
    <Panel title="Beside Japan's CRYPTREC Ciphers List, Table 2" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        {link}, of {TABLE2.date}, is the list of ciphers for government procurement in Japan, published by the Digital
        Agency and two ministries. Its Table 2 lists the algorithms confirmed to resist a quantum computer able to break
        current ciphers, and recommends Category 3 or higher. ML-KEM-512 and SLH-DSA&apos;s 128 sets are not in it, and
        the list says nothing about composites or hybrids. This is the table as printed, but for its row for stream ciphers,
        which is empty; the footnotes are in this project&apos;s words. CI compares it with the PDF: checklist row 4.4h.125.
        Nothing on this page, a model, is measured against it.
      </p>
      <ScrollRegion aria-label="CRYPTREC Ciphers List, Table 2">
        <table style={{ borderCollapse: "collapse", ...text, width: "100%" }}>
          <thead><tr>{["Algorithm", "Security category", "Footnotes"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
          <tbody>
            {TABLE2.rows.map((r) => (
              <tr key={r.name}>
                <td style={cell}>{r.name}</td>
                <td style={cell}>{categoryText(r)}</td>
                <td style={{ ...cell, whiteSpace: "nowrap" }}>{r.notes.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <p style={{ ...text, color: colors.textMute, marginBottom: 0 }}>
        {Object.entries(TABLE2_NOTES).map(([n, what]) => `Note ${n}: ${what}.`).join(" ")}
      </p>
    </Panel>
  );
}
