/**
 * Tabs A's and B's run logs on the page (lib/sim/cvqkdRunLog.ts, components/RunLogTable.tsx): the latest ten blocks,
 * newest first, as /e2e's step history lists its steps, with the numbers the Log download writes for each block
 * (cvqkdRunView.ts's runLogLines) and the estimates of all blocks together, which the JSON's history carries.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import RunLogTable from "../../components/RunLogTable";
import { RUN_DEFAULTS, linkAt, runBlock } from "./cvqkdRun";
import { CvRunner, type BlockRow, type Timers } from "./cvqkdRunner";
import { RUN_LOG_ROWS, RUN_LOG_TITLE, TAB_A_COLUMNS, TAB_B_COLUMNS, tabALogRows, tabBLogRows } from "./cvqkdRunLog";
import { fmtBits, fmtCount, fmtSnu, fmtT, runLogLines } from "./cvqkdRunView";
import { PAGE_DEFAULTS, PAGE_LENGTH_KM } from "./cvqkdWdm";

const LINK = linkAt(PAGE_DEFAULTS, PAGE_LENGTH_KM, true);
const NO_TIMERS: Timers = { setInterval: () => 0, clearInterval: () => {} };
const settle = () => new Promise<void>((resolve) => { queueMicrotask(() => queueMicrotask(resolve)); });

async function blocks(n: number, seed = 20261218) {
  const r = new CvRunner((q) => Promise.resolve(runBlock(q.link, q.settings, q.seed, q.index)), () => {}, NO_TIMERS);
  r.configure(LINK, RUN_DEFAULTS, seed);
  for (let i = 0; i < n; i++) { r.step(); await settle(); }
  return r.snapshot;
}

describe("tab A's run log", () => {
  it("lists the latest ten blocks, newest first, with the numbers the Log download writes for each", async () => {
    const state = await blocks(13);
    const rows = tabALogRows(state.history);
    expect(rows).toHaveLength(RUN_LOG_ROWS);
    expect(rows.map((r) => r.key)).toEqual(["13", "12", "11", "10", "9", "8", "7", "6", "5", "4"]);
    const last = state.history[state.history.length - 1];
    const cells = rows[0].cells.map((c) => c.text);
    expect(cells).toHaveLength(TAB_A_COLUMNS.length);
    expect(cells[0]).toBe("13");
    expect(cells[1]).toBe(`${fmtT(last.transmittance)} (${fmtT(last.transmittanceMin)} to ${fmtT(last.transmittanceMax)})`);
    expect(cells[2]).toBe(`${fmtSnu(last.xi)} (${fmtSnu(last.xiMin)} to ${fmtSnu(last.xiMax)})`);
    expect(cells[6]).toBe(fmtBits(last.rate));
    expect(cells[7]).toBe(fmtCount(last.finalBits));
    expect(cells[8]).toBe(`${fmtT(last.pooledTransmittance)} (${fmtT(last.pooledTransmittanceMin)} to ${fmtT(last.pooledTransmittanceMax)})`);
    // Every number of the row is in the Log download's line for that block, or in the JSON's history (the pooled ones).
    const line = runLogLines(state, LINK, RUN_DEFAULTS, PAGE_LENGTH_KM, 20261218, true, "a Web Worker")
      .find((l) => l.startsWith("13\t"))!.split("\t").map(Number);
    expect(line.slice(1, 4)).toEqual([last.transmittance, last.transmittanceMin, last.transmittanceMax]);
    expect(line[10]).toBe(last.finalBits);
  });

  it("says why a block gave no key in its rate's cell, as the block table did", () => {
    const row = { n: 1, rate: 0, reason: "worst" } as unknown as BlockRow;
    const none = tabALogRows([{ ...row, transmittance: 0.4, transmittanceMin: 0.39, transmittanceMax: 0.41, xi: 0.01, xiMin: 0,
                                xiMax: 0.02, betaIAb: 1, chiWorst: 1.1, delta: 0.1, finalBits: 0, pooledTransmittance: 0.4,
                                pooledTransmittanceMin: 0.39, pooledTransmittanceMax: 0.41, pooledXi: 0.01, pooledXiMin: 0,
                                pooledXiMax: 0.02 } as BlockRow]);
    expect(none[0].cells[6]).toEqual({ text: "no key: worst case not positive", tone: "stop" });
  });

  it("is drawn as a table named for its tab, scrolling in its own box, and says what to press before a block", async () => {
    const empty = renderToStaticMarkup(createElement(RunLogTable, { tab: "a", columns: TAB_A_COLUMNS, rows: [], empty: "No block yet: press Run or Step.", narrow: true }));
    expect(empty).toContain(RUN_LOG_TITLE);
    expect(RUN_LOG_TITLE).toBe("Run log (last 10)");
    expect(empty).toContain('data-run-log="a" data-run-log-rows="0"');
    expect(empty).toContain("No block yet: press Run or Step.");
    expect(empty).toContain("min-width:760px");
    const state = await blocks(2);
    const full = renderToStaticMarkup(createElement(RunLogTable, { tab: "a", columns: TAB_A_COLUMNS, rows: tabALogRows(state.history), empty: "", narrow: false }));
    expect(full.match(/data-run-log-row="/g)).toHaveLength(2);
    expect(full.indexOf('data-run-log-row="2"')).toBeLessThan(full.indexOf('data-run-log-row="1"'));
  });
});

describe("tab B's run log", () => {
  it("pairs the two directions' blocks by number, newest first, and says when one has not answered yet", async () => {
    const ab = (await blocks(4, 1)).history, ba = (await blocks(3, 2)).history;
    const rows = tabBLogRows(ab, ba);
    expect(rows.map((r) => r.key)).toEqual(["4", "3", "2", "1"]);
    expect(rows[0].cells).toHaveLength(TAB_B_COLUMNS.length);
    expect(rows[0].cells[5].text).toBe("not computed yet");
    expect(rows[1].cells[1].text).toBe(`${fmtT(ab[2].transmittance)} (${fmtT(ab[2].transmittanceMin)} to ${fmtT(ab[2].transmittanceMax)})`);
    expect(rows[1].cells[5].text).toBe(`${fmtT(ba[2].transmittance)} (${fmtT(ba[2].transmittanceMin)} to ${fmtT(ba[2].transmittanceMax)})`);
    expect(rows[1].cells[8].text).toBe(fmtCount(ba[2].finalBits));
    expect(tabBLogRows([], [])).toEqual([]);
  });
});
