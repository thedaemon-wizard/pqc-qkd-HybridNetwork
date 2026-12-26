import type { CSSProperties } from "react";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import data from "../lib/sim/cvqkdReconciliation.json";

/**
 * /cv-qkd's reconciliation table: what a reconciliation efficiency β means for one LDPC code at one reconciliation
 * dimension, as HDirac (github.com/aff3ct/HDirac, MIT) simulates it. Each β sets an SNR, the one at which the code's
 * rate R is β times the capacity of a real Gaussian channel, and the table gives the frames that failed there.
 *
 * Two columns, kept apart: the rows of HDirac's reference file, as its authors' run of their simulator printed them,
 * and the points of this repository's run of HDirac's own regression (the CI job cv-reconciliation, which runs it
 * again on every push and fails if a point's frame counts cross the job's threshold). Every number is one of
 * cvqkdReconciliation.json, which tools/cvqkd-reconciliation/hdirac_points.py writes and checks.
 *
 * The page decodes nothing, and nothing on it reads this table: the run above uses the β the reader sets.
 */

type Row = (typeof data.reference.rows)[number];
type RunPoint = (typeof data.run.points)[number];

export const RECONCILIATION_TITLE =
  "Reconciliation efficiency and frame errors: one LDPC code, simulated by HDirac (this page decodes nothing)";
export const REFERENCE_COLUMN = "HDirac's reference file (its authors' run)";
export const RUN_COLUMN = `This repository's run (${data.run.date}, HDirac ${data.hdirac.commit.slice(0, 7)})`;
export const NOT_RUN = "not run";

/** A count with its digits grouped: 1000 is 1,000. */
export const grouped = (n: number): string => n.toLocaleString("en-US");

/**
 * The frames that failed of the frames run, and the frame error rate as HDirac prints it. Where none failed, HDirac
 * prints 1/FRA (AFF3CT's Monitor_BFER), which is not a rate it measured, and the cell says so.
 */
export function framesCell(p: { fe: number; fra: number; fer: string }): string {
  if (!Number.isInteger(p.fe) || !Number.isInteger(p.fra) || p.fra <= 0 || p.fe < 0 || p.fe > p.fra) {
    throw new RangeError(`not a count of frames: ${p.fe} of ${p.fra}`);
  }
  if (!/^[0-9]\.[0-9]{2}e[+-][0-9]{2}$/.test(p.fer)) throw new RangeError(`not a FER as HDirac prints it: ${p.fer}`);
  return p.fe === 0
    ? `none of ${grouped(p.fra)} (HDirac prints 1/FRA, ${p.fer})`
    : `${grouped(p.fe)} of ${grouped(p.fra)}, FER ${p.fer}`;
}

/** The run's point at a row's β, if the run measured one there. */
export function runAt(row: Row, points: readonly RunPoint[] = data.run.points): RunPoint | undefined {
  return points.find((p) => p.beta_percent === row.beta_percent);
}

export default function CvQkdReconciliationTable({ narrow }: { narrow: boolean }) {
  const code = data.code;
  const ref = data.reference;
  const run = data.run;
  const cell: CSSProperties = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" };
  const head: CSSProperties = { ...cell, textAlign: "left", color: colors.textPri };
  const note: CSSProperties = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, marginTop: 8 };
  const link: CSSProperties = { color: colors.accent };
  // A path has no space to break at, and on a phone the reference file's is wider than the column.
  const path: CSSProperties = { wordBreak: "break-all" };
  const read = ref.rows.filter((r) => r.read_by_the_regression).length;
  const rate = `${grouped(code.info_bits_k)}/${grouped(code.frame_size_n)}`;
  const frames = ref.rows.map((r) => r.fra);
  const at = (beta: string) => data.thresholds.points.find((t) => t.beta_percent === beta)!;
  const low = at("91.00");
  const high = at("100.00");

  return (
    <Panel title={RECONCILIATION_TITLE} style={{ marginBottom: 12 }}>
      <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, marginBottom: 8 }}>
        A simulation of a reconciliation's error correction, run by HDirac and not by this page, for one code: an LDPC
        code of n = {grouped(code.frame_size_n)} bits and rate R = {rate} ≈ {code.rate}, decoded by belief propagation
        (flooding, sum-product, at most {code.decoder_iterations} iterations) after a reconciliation of
        dimension d = {code.dimension_d} (HDirac's Householder O(d²) virtual channel). For each β HDirac sets the
        SNR at which R = β · ½ log₂(1 + SNR), that is SNR = 2^(2R/β) − 1. This page does not decode: its runs use the
        reconciliation efficiency set above, at whatever SNR the link gives, and nothing on the page reads this table.
      </div>
      <p style={{ fontSize: 12, color: colors.textPri, lineHeight: 1.6, margin: "0 0 6px" }}>
        {run.points.map((p) => {
          const theirs = ref.rows.find((r) => r.beta_percent === p.beta_percent)!;
          return `At β = ${p.beta_percent} %, ${grouped(theirs.fe)} of ${grouped(theirs.fra)} frames failed in HDirac's reference file and `
            + `${grouped(p.fe)} of ${grouped(p.fra)} in this repository's run. `;
        })}
      </p>
      <details>
        <summary style={{ fontSize: 12, color: colors.textSec, cursor: "pointer" }}>The {ref.rows.length} values of β, one by one, and where the two columns come from</summary>
      <ScrollRegion aria-label="HDirac: frames that failed against the reconciliation efficiency, one code">
        <table data-reconciliation-table="" style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec,
                                                     width: "100%", minWidth: narrow ? 680 : undefined }}>
          <thead>
            <tr>
              {["β (%)", "SNR (dB)", "Read by HDirac's regression", REFERENCE_COLUMN, RUN_COLUMN]
                .map((h) => <th key={h} style={head}>{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {ref.rows.map((r) => {
              const mine = runAt(r);
              return (
                <tr key={r.beta_percent} data-reconciliation-row={r.beta_percent}>
                  <td style={{ ...cell, color: colors.textPri }}>{r.beta_percent}</td>
                  <td style={cell}>{r.snr_db}</td>
                  <td style={cell}>{r.read_by_the_regression ? "yes" : "no: commented out in the file"}</td>
                  <td style={cell} data-column="reference">{framesCell(r)}</td>
                  <td style={cell} data-column="run">{mine ? framesCell(mine) : NOT_RUN}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
      <div style={note}>
        <div><b>Two columns, two runs.</b> One is the reference file of HDirac's own regression,{" "}
          <code style={path}>{ref.file}</code>, as its authors' run of their simulator printed it: by its header a sweep of β from{" "}
          {ref.beta_max} down to {ref.beta_min} in steps of {ref.beta_step}, each point run until{" "}
          {grouped(ref.max_error_frames)} frames had failed or {grouped(ref.max_frames)} had been run, which is{" "}
          {grouped(Math.min(...frames))} to {grouped(Math.max(...frames))} frames a point. Their regression reads {read} of
          its {ref.rows.length} rows; the others are commented out in the file. The other is this repository's run of
          that regression, <code style={path}>{data.regression.script}</code>, on {run.date} ({run.by}): HDirac at{" "}
          {data.hdirac.commit.slice(0, 7)} ({data.hdirac.commit_date}) built from source with its pins, AFF3CT{" "}
          {data.hdirac.aff3ct.tag} and Eigen {data.hdirac.eigen.tag}, each β point by {run.processes_per_point} processes
          of its own on their own seeds, their counts added. The CI job cv-reconciliation runs it again on every push
          and fails if a point crosses its threshold on the frame counts: at β = 91 %, {low.fail_at} or more failed
          frames of {grouped(ref.max_frames)}; at β = 100 %, {high.fail_at} or more frames decoded before the{" "}
          {grouped(ref.max_error_frames)}th failure. At the rates HDirac's frames had in runs made here to set them
          ({grouped(low.measured.events)} of {grouped(low.measured.frames)} failed at 91 %,{" "}
          {grouped(high.measured.events)} of {grouped(high.measured.frames)} decoded at 100 %), a run with nothing
          changed crosses the one at 91 % with a chance of {low.false_failure} and the one at 100 % with{" "}
          {high.false_failure},{" "}
          {data.thresholds.combined} in all (docs/keyrate.md, section 10.15). The regression's own band, within{" "}
          {data.regression_arguments.sensibility} times the standard deviation of the row's binomial estimate (its
          script's default; its authors' CI asks for {data.authors_ci_arguments.sensibility}, under which two failed
          frames in 1,000 at β = 91 % already fail) and within 0.01 where the row's FER is 0.99 or more, gives the
          script's verdict, which is printed and does not decide: it reads each FER from the three digits HDirac
          prints, and so fails one decoded frame in 101 at β = 100 %, which this run had.
        </div>
      </div>
      </details>
      <div style={note}>
        <div><b>What it is not.</b> Both columns are simulations, of HDirac's virtual channel and decoder: not
          measurements of a device or a link, and not a statement about any product. The page's own β is a number
          the reader sets; the table shows what that number means for this one code at this one dimension.</div>
        <div style={{ color: colors.textMute }}>
          Source: <a href={data.hdirac.repository} target="_blank" rel="noreferrer" style={link}>HDirac</a>{" "}
          ({data.hdirac.licence}), and its paper,{" "}
          <a href={data.hdirac.paper.url} target="_blank" rel="noreferrer" style={link}>{data.hdirac.paper.title}</a>,
          arXiv:{data.hdirac.paper.arxiv}. Derivation and checks: docs/keyrate.md, section 10.15.
        </div>
      </div>
    </Panel>
  );
}
