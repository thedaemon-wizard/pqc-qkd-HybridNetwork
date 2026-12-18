/**
 * /cv-qkd's run logs, as each tab's "Run log (last 10)" table shows them (src/components/RunLogTable.tsx), newest
 * first, as /e2e's "Step history (last 8)" does: tab A a row per block, tab B a row per block with both directions,
 * tab C a row per stage. Text only, from the runs' own state, so the tables, the tests and the downloads say the same
 * numbers: tab A's and tab B's cells are the ones the block table under the run showed (src/components/CvQkdRunPanel.tsx
 * until 2026-12-18) and lib/sim/cvqkdRunView.ts's runLogLines writes, and tab C's are its stages' values
 * (lib/sim/cvqkdTwoWayStages.ts).
 */
import type { BlockRow } from "./cvqkdRunner";
import { fmtBits, fmtCount, fmtSnu, fmtT } from "./cvqkdRunView";
import { stageAt, stageLine, type TwoWayStage } from "./cvqkdTwoWayStages";

/** Rows the tables show. */
export const RUN_LOG_ROWS = 10;
export const RUN_LOG_TITLE = `Run log (last ${RUN_LOG_ROWS})`;

export type CellTone = "ok" | "stop";
export interface LogCell { text: string; tone?: CellTone }
export interface LogRow { key: string; cells: LogCell[] }

const cell = (text: string, tone?: CellTone): LogCell => (tone ? { text, tone } : { text });

/** A block's key rate as the block table writes it: the rate, or why there is none. */
export function rateCell(r: Pick<BlockRow, "rate" | "reason">): LogCell {
  if (r.rate > 0) return cell(fmtBits(r.rate), "ok");
  return cell(r.reason === "slope" ? "no key: T not bounded above zero"
    : r.reason === "check" ? "no key: discarded by the check" : "no key: worst case not positive", "stop");
}

const estimateT = (x: number, lo: number, hi: number) => `${fmtT(x)} (${fmtT(lo)} to ${fmtT(hi)})`;
const estimateXi = (x: number, lo: number | null, hi: number | null) => `${fmtSnu(x)} (${fmtSnu(lo)} to ${fmtSnu(hi)})`;

export const TAB_A_COLUMNS = [
  "Block", "T, estimate (bounds)", "ξ in SNU, estimate (bounds)", "β·I(A:B)", "Holevo bound, worst case",
  "Finite-size term", "Key rate (bits per symbol)", "Bits", "All blocks so far: T (bounds)", "All blocks so far: ξ in SNU (bounds)",
] as const;

/** Tab A: the latest blocks of the run, newest first: its estimates with their bounds, the rate's terms, its bits, and
 * the estimates of every block so far taken together. */
export function tabALogRows(history: readonly BlockRow[], rows = RUN_LOG_ROWS): LogRow[] {
  return [...history].reverse().slice(0, rows).map((r) => ({
    key: String(r.n),
    cells: [
      cell(String(r.n)),
      cell(estimateT(r.transmittance, r.transmittanceMin, r.transmittanceMax)),
      cell(estimateXi(r.xi, r.xiMin, r.xiMax)),
      cell(fmtBits(r.betaIAb)),
      cell(r.chiWorst === null ? "not computed" : fmtBits(r.chiWorst)),
      cell(fmtBits(r.delta)),
      rateCell(r),
      cell(fmtCount(r.finalBits)),
      cell(estimateT(r.pooledTransmittance, r.pooledTransmittanceMin, r.pooledTransmittanceMax)),
      cell(estimateXi(r.pooledXi, r.pooledXiMin, r.pooledXiMax)),
    ],
  }));
}

export const TAB_B_COLUMNS = [
  "Block", "Alice to Bob: T (bounds)", "Alice to Bob: ξ in SNU (bounds)", "Alice to Bob: key rate", "Alice to Bob: bits",
  "Bob to Alice: T (bounds)", "Bob to Alice: ξ in SNU (bounds)", "Bob to Alice: key rate", "Bob to Alice: bits",
] as const;

/** A direction whose block of this number is not computed yet (the two runs answer a moment apart), or no longer kept. */
const PENDING = "not computed yet";

/** Tab B: a row per block number, newest first, with what each direction's run gave for its block of that number. */
export function tabBLogRows(ab: readonly BlockRow[], ba: readonly BlockRow[], rows = RUN_LOG_ROWS): LogRow[] {
  const top = Math.max(ab.length ? ab[ab.length - 1].n : 0, ba.length ? ba[ba.length - 1].n : 0);
  const byN = (h: readonly BlockRow[]) => new Map(h.map((r) => [r.n, r]));
  const mAB = byN(ab), mBA = byN(ba);
  const one = (r: BlockRow | undefined): LogCell[] => r
    ? [cell(estimateT(r.transmittance, r.transmittanceMin, r.transmittanceMax)), cell(estimateXi(r.xi, r.xiMin, r.xiMax)),
       rateCell(r), cell(fmtCount(r.finalBits))]
    : [cell(PENDING), cell(""), cell(""), cell("")];
  const out: LogRow[] = [];
  for (let n = top; n >= 1 && out.length < rows; n--) {
    if (!mAB.has(n) && !mBA.has(n)) continue;
    out.push({ key: String(n), cells: [cell(String(n)), ...one(mAB.get(n)), ...one(mBA.get(n))] });
  }
  return out;
}

export const TAB_C_COLUMNS = ["Tick", "Cycle", "Stage", "Its values (the model's, at the parameters set)"] as const;

/** Tab C: the latest stages lit, newest first: the tick, the cycle, the stage, and the stage's values. */
export function tabCLogRows(ticks: number, stages: readonly TwoWayStage[], rows = RUN_LOG_ROWS): LogRow[] {
  const out: LogRow[] = [];
  for (let k = ticks; k >= 1 && out.length < rows; k--) {
    const at = stageAt(k, stages.length);
    const s = stages[at.index];
    out.push({ key: String(k), cells: [cell(String(k)), cell(String(at.cycle)), cell(`${s.n} of ${stages.length}: ${s.title}`),
                                       cell(stageLine(s))] });
  }
  return out;
}

/** Tab C's stage run in the Log download: a line per stage lit that the table can show, oldest first. */
export function tabCLogLines(ticks: number, stages: readonly TwoWayStage[], rows = RUN_LOG_ROWS): string[] {
  return [
    `# stages lit: ${ticks}; the latest ${Math.min(ticks, rows)}, as the run log shows them:`,
    "# tick\tcycle\tstage\tvalues",
    ...tabCLogRows(ticks, stages, rows).reverse().map((r) => r.cells.map((c) => c.text).join("\t")),
  ];
}
