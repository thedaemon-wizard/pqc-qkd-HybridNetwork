import type { CSSProperties } from "react";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import data from "../lib/sim/cvqkdReportedData.json";

/**
 * Two published data sets on /cv-qkd's "Reported results" panel, as their authors report them. Nothing here is
 * computed, fitted or reproduced by the page: the numbers are those of cvqkdReportedData.json, which
 * tools/cvqkd-oss/reported_data.py writes from the published files, rounded to three digits for display, and each
 * table names its data set, its creators and its licence (CC BY 4.0), as the licence asks.
 *
 * The first is a finite-size key against the number of symbols, which the run above also computes, under other
 * assumptions: the note under it says what differs. The second is a discrete modulation, which this page does not
 * compute at all. Its file's "Channel loss" and excess-noise columns are not shown: the first holds transmittances
 * and the second's header gives a unit its values do not have (tools/cvqkd-oss/reported_data.py).
 */

/** A rate as its file prints it, to three significant digits, in plain decimals. */
export function threeDigits(printed: string): string {
  const value = Number(printed);
  if (!Number.isFinite(value) || !(value > 0)) throw new RangeError(`not a positive number: ${printed}`);
  const shown = value.toPrecision(3);
  if (shown.includes("e")) throw new RangeError(`outside what this table writes in decimals: ${printed}`);
  return shown;
}

/** A whole number the file prints with decimals: 16.000000 is 16. */
export function whole(printed: string): string {
  const value = Number(printed);
  if (!Number.isInteger(value)) throw new RangeError(`not a whole number: ${printed}`);
  return String(value);
}

/** A count of symbols with its digits grouped, as the run's panel writes a block's: 200000000 is 200,000,000. */
export function symbolCount(printed: string): string {
  if (!/^[1-9][0-9]*$/.test(printed)) throw new RangeError(`not a count: ${printed}`);
  return printed.replace(/\B(?=(\d{3})+$)/g, ",");
}

export interface ChipGroup {
  symbolRateGbaud: string;
  states: string;
  fibreKm: string;
  symbols: string;
  measurements: number;
  /** The smallest and the largest of the group, as printed. */
  asymptotic: [string, string];
  finiteGbit: [string, string];
}

type ChipRow = (typeof data.hajomer2025.rows)[number];

/** The data summary's rows grouped by symbol rate, constellation, fibre and number of symbols, in the file's order. */
export function chipGroups(rows: readonly ChipRow[]): ChipGroup[] {
  const groups = new Map<string, ChipRow[]>();
  for (const row of rows) {
    const key = [row.symbol_rate_gbaud, row.states, row.fibre_km, row.symbols].join("|");
    groups.set(key, [...(groups.get(key) ?? []), row]);
  }
  const range = (members: ChipRow[], of: (r: ChipRow) => string): [string, string] => {
    const sorted = [...members].sort((a, b) => Number(of(a)) - Number(of(b)));
    return [of(sorted[0]), of(sorted[sorted.length - 1])];
  };
  return [...groups.values()].map((members) => ({
    symbolRateGbaud: members[0].symbol_rate_gbaud, states: members[0].states, fibreKm: members[0].fibre_km,
    symbols: members[0].symbols, measurements: members.length,
    asymptotic: range(members, (r) => r.asymptotic_bits_per_use), finiteGbit: range(members, (r) => r.finite_gbit_per_s),
  }));
}

const span = ([low, high]: [string, string]): string =>
  (low === high ? threeDigits(low) : `${threeDigits(low)} to ${threeDigits(high)}`);

export const REPORTED_DATA_LABEL = "Reported by the authors, not reproduced here";

export default function CvQkdReportedData({ narrow }: { narrow: boolean }) {
  const jain = data.jain2022;
  const chip = data.hajomer2025;
  const cell: CSSProperties = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" };
  const head: CSSProperties = { ...cell, textAlign: "left", color: colors.textPri };
  const table = (minWidth: number): CSSProperties =>
    ({ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, minWidth: narrow ? minWidth : undefined });
  const note: CSSProperties = { fontSize: 11, color: colors.textMute, marginTop: 6 };
  const link: CSSProperties = { color: colors.accent };
  const fold: CSSProperties = { fontSize: 12, color: colors.textSec, cursor: "pointer" };
  const finite = chip.rows.map((r) => r.finite_gbit_per_s).sort((a, b) => Number(a) - Number(b));
  const title: CSSProperties = { fontSize: 13, color: colors.textPri, fontWeight: 600, margin: "14px 0 6px" };
  const earlier = jain.worst_case_with_the_earlier_proofs_intervals;
  const seconds = (symbols: string) => Number(symbols) / jain.symbol_rate_baud;
  const source = (set: typeof jain | typeof chip) => (
    <>
      Data: {set.creators.join(", ")}, <a href={set.url} target="_blank" rel="noreferrer" style={link}>{set.title}</a>,{" "}
      {set.publisher} ({set.year}), doi:{set.doi}, licensed{" "}
      <a href={set.licence_url} target="_blank" rel="noreferrer" style={link}>{set.licence}</a>.
    </>
  );

  return (
    <div data-reported-data="">
      <h4 style={title}>Two published data sets: {REPORTED_DATA_LABEL.toLowerCase()}</h4>

      <div style={{ fontSize: 12, color: colors.textSec, marginBottom: 4 }}>
        <b style={{ color: colors.textPri }}>A composable key against the number of symbols.</b> {jain.article.authors},{" "}
        <a href={`https://doi.org/${jain.article.doi}`} target="_blank" rel="noreferrer" style={link}>{jain.article.reference}</a>:
        Gaussian-modulated coherent states at 100 MBaud over 20 km of standard fibre, heterodyne detection, and a key
        composably secure against collective attacks. Their Fig. 3a, the secret key fraction as the symbols accumulate:
        in the worst case {threeDigits(jain.fig3a[0].worst_case)} bits per symbol at N = {symbolCount(jain.fig3a[0].symbols)}{" "}
        and {threeDigits(jain.fig3a[jain.fig3a.length - 1].worst_case)} at {symbolCount(jain.fig3a[jain.fig3a.length - 1].symbols)}.
        The run at the top of this page is not this analysis: its rate is not
        composable, it takes the reconciliation efficiency as an input, and its confidence intervals are the normal
        approximations of its two sources.
      </div>
      <details>
        <summary style={fold}>The {jain.fig3a.length} points, one by one, with their conditions and source</summary>
      <ScrollRegion aria-label="Jain et al. (2022), Fig. 3a: the key fraction against the number of symbols, as reported">
        <table style={table(520)}>
          <thead>
            <tr>
              {["Symbols N", "N at 100 MBaud (s)", "Key fraction, average case (bits per symbol)",
                "Key fraction, worst case (bits per symbol)"].map((h) => <th key={h} style={head}>{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {jain.fig3a.map((p) => (
              <tr key={p.symbols} data-reported-row="jain2022">
                <td style={cell}>{symbolCount(p.symbols)}</td>
                <td style={cell}>{seconds(p.symbols)}</td>
                <td style={cell}>{threeDigits(p.average_case)}</td>
                <td style={cell}>{threeDigits(p.worst_case)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <div style={note}>
        {REPORTED_DATA_LABEL}. {jain.fig3a.length} of the {jain.experimental_points} experimental points of the figure,
        to three digits; {symbolCount(jain.fig3a[0].symbols)} is the smallest N of the data with a worst-case key.
        In the same data the simulated asymptotic value is {threeDigits(jain.asymptotic_simulated)} bits per symbol, and at
        N = {symbolCount(earlier.symbols)} the worst case with the confidence intervals of the earlier proof
        is {threeDigits(earlier.value)}. {source(jain)} Shown: {jain.changes}
      </div>
      </details>

      <div style={{ fontSize: 12, color: colors.textSec, margin: "14px 0 4px" }}>
        <b style={{ color: colors.textPri }}>A chip-based system at up to 16 GBaud.</b> {chip.article.authors},{" "}
        <a href={`https://arxiv.org/abs/${chip.article.arxiv}`} target="_blank" rel="noreferrer" style={link}>{chip.article.reference}</a>:
        a silicon photonic transmitter and an integrated photonic-electronic receiver, and probabilistically shaped
        constellations of 16 and 64 states, a discrete modulation, which this page does not compute. The key rates of
        the {chip.rows.length} measurements of the data summary go, with finite size, from{" "}
        {threeDigits(finite[0])} to {threeDigits(finite[finite.length - 1])} Gbit/s, over {[...new Set(chip.rows.map((r) => whole(r.fibre_km)))].join(" or ")} km of fibre.
      </div>
      <details>
        <summary style={fold}>The {chip.rows.length} measurements, grouped, with their conditions and source</summary>
      <ScrollRegion aria-label="Hajomer et al. (2025), chip-based CV-QKD: the key rates of the data summary, as reported">
        <table style={table(640)}>
          <thead>
            <tr>
              {["Symbol rate (GBaud)", "States", "Fibre (km)", "Symbols a measurement", "Measurements",
                "Asymptotic rate (bits per use)", "Finite-size rate (Gbit/s)"].map((h) => <th key={h} style={head}>{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {chipGroups(chip.rows).map((g) => (
              <tr key={[g.symbolRateGbaud, g.states, g.fibreKm, g.symbols].join("|")} data-reported-row="hajomer2025">
                <td style={cell}>{whole(g.symbolRateGbaud)}</td>
                <td style={cell}>{whole(g.states)}</td>
                <td style={cell}>{whole(g.fibreKm)}</td>
                <td style={cell}>{symbolCount(g.symbols)}</td>
                <td style={cell}>{g.measurements}</td>
                <td style={cell}>{span(g.asymptotic)}</td>
                <td style={cell}>{span(g.finiteGbit)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <div style={note}>
        {REPORTED_DATA_LABEL}. Each line is the range of its measurements, smallest to largest, to three digits; the
        rates are the authors' own analysis, with a reconciliation efficiency of 95 % and the finite size counted in
        the parameter estimation. {source(chip)} Shown: {chip.changes}
      </div>
      </details>
    </div>
  );
}
