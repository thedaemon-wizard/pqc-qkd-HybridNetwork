/**
 * /cv-qkd's reconciliation table (checklist row 4.4l.48): every number shown is one of cvqkdReconciliation.json,
 * which tools/cvqkd-reconciliation/hdirac_points.py writes from HDirac's reference file and a run of its regression
 * and the CI job cv-reconciliation holds to a fresh run. The two columns are kept apart and labelled, HDirac's
 * authors' run and this repository's; each is called a simulation; the page says it decodes nothing and that its
 * own runs use the β the reader sets; the source names HDirac, its commit and licence, and its paper; and nothing is
 * fetched.
 */
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import CvQkdReconciliationTable, {
  NOT_RUN, RECONCILIATION_TITLE, REFERENCE_COLUMN, RUN_COLUMN, framesCell, grouped, runAt,
} from "./CvQkdReconciliationTable";
import data from "../lib/sim/cvqkdReconciliation.json";

const HERE = new URL(".", import.meta.url).pathname;
const SOURCE = readFileSync(join(HERE, "CvQkdReconciliationTable.tsx"), "utf8");
const PAGE = readFileSync(join(HERE, "../pages/CvQkdLab.tsx"), "utf8");
const render = (narrow: boolean) => renderToStaticMarkup(createElement(CvQkdReconciliationTable, { narrow }));
const html = render(false);
const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&")
  .replace(/\s+/g, " ");
const text = (cell: string) => cell.replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'").replace(/&amp;/g, "&");
const rows = [...html.matchAll(/<tr data-reconciliation-row="([0-9.]+)">(.*?)<\/tr>/g)]
  .map((m) => ({ beta: m[1], cells: [...m[2].matchAll(/<td[^>]*>(.*?)<\/td>/g)].map((c) => text(c[1])) }));
const headers = [...html.matchAll(/<th[^>]*>(.*?)<\/th>/g)].map((m) => text(m[1]));

describe("/cv-qkd's reconciliation table", () => {
  it("is on tab A, once, right after the run whose reconciliation efficiency it explains", () => {
    expect(PAGE.match(/<CvQkdReconciliationTable /g)).toHaveLength(1);
    const tabA = PAGE.slice(PAGE.indexOf('id="cvqkd-panel-a"'), PAGE.indexOf('id="cvqkd-panel-b"'));
    expect(tabA).toContain("<CvQkdReconciliationTable narrow={narrow} />");
    expect(tabA.indexOf("<CvQkdReconciliationTable")).toBeGreaterThan(tabA.indexOf("<CvQkdRunPanel"));
    expect(tabA.indexOf("<CvQkdReconciliationTable")).toBeLessThan(tabA.indexOf("<Panel title="));
  });

  it("labels its two columns apart: HDirac's reference file, and this repository's run with its date and commit", () => {
    expect(REFERENCE_COLUMN).toBe("HDirac's reference file (its authors' run)");
    expect(RUN_COLUMN).toBe(`This repository's run (${data.run.date}, HDirac ${data.hdirac.commit.slice(0, 7)})`);
    expect(data.run.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(headers).toEqual(["β (%)", "SNR (dB)", "Read by HDirac's regression", REFERENCE_COLUMN, RUN_COLUMN]);
    expect(shown).toContain(RECONCILIATION_TITLE);
  });

  it("shows every row of the reference file, in its order, and the run's points only where the run measured", () => {
    expect(rows.map((r) => r.beta)).toEqual(data.reference.rows.map((r) => r.beta_percent));
    expect(rows).toHaveLength(16);
    for (const [i, r] of data.reference.rows.entries()) {
      const mine = runAt(r);
      expect(rows[i].cells).toEqual([
        r.beta_percent, r.snr_db, r.read_by_the_regression ? "yes" : "no: commented out in the file",
        framesCell(r), mine ? framesCell(mine) : NOT_RUN,
      ]);
    }
    // The run measured the two rows the regression reads, and no other.
    const measured = rows.filter((r) => r.cells[4] !== NOT_RUN).map((r) => r.beta);
    expect(measured).toEqual(data.run.points.map((p) => p.beta_percent));
    expect(measured).toEqual(data.reference.rows.filter((r) => r.read_by_the_regression).map((r) => r.beta_percent));
    expect(rows[0].cells.slice(3)).toEqual(["100 of 100, FER 1.00e+00", framesCell(data.run.points[0])]);
  });

  it("writes a frame count and HDirac's FER, and says so where none failed and HDirac prints 1/FRA", () => {
    expect(framesCell({ fe: 21, fra: 1000, fer: "2.10e-02" })).toBe("21 of 1,000, FER 2.10e-02");
    expect(framesCell({ fe: 0, fra: 1000, fer: "1.00e-03" })).toBe("none of 1,000 (HDirac prints 1/FRA, 1.00e-03)");
    expect(grouped(204800)).toBe("204,800");
    for (const bad of [{ fe: 2, fra: 1, fer: "1.00e+00" }, { fe: -1, fra: 10, fer: "1.00e-01" },
      { fe: 1, fra: 0, fer: "1.00e+00" }, { fe: 1, fra: 10, fer: "0.1" }, { fe: 0.5, fra: 10, fer: "5.00e-02" }]) {
      expect(() => framesCell(bad)).toThrow(RangeError);
    }
    // Every row of the file with no failed frame has HDirac's 1/FRA, and the table says so of each.
    const none = data.reference.rows.filter((r) => r.fe === 0);
    expect(none.length).toBeGreaterThan(0);
    for (const r of none) expect(r.fer).toBe((1 / r.fra).toExponential(2).replace(/e([+-])(\d)$/, "e$10$2"));
    expect(shown.match(/HDirac prints 1\/FRA/g)!.length).toBe(
      none.length + data.run.points.filter((p) => p.fe === 0).length);
  });

  it("calls both columns simulations, and says the page decodes nothing and its runs use the β the reader sets", () => {
    expect(shown).toMatch(/A simulation of a reconciliation's error correction, run by HDirac and not by this page/);
    expect(shown).toMatch(/This page does not decode: its runs use the reconciliation efficiency set above, at whatever SNR the link gives, and nothing on the page reads this table\./);
    expect(shown).toMatch(/Both columns are simulations, of HDirac's virtual channel and decoder: not measurements of a device or a link, and not a statement about any product\./);
    expect(shown).toMatch(/SNR = 2\^\(2R\/β\) − 1/);
    expect(shown).toContain(`n = ${grouped(data.code.frame_size_n)} bits and rate R = 20,000/204,800 ≈ ${data.code.rate}`);
    expect(shown).toContain(`dimension d = ${data.code.dimension_d}`);
    expect(shown).toContain(`at most ${data.code.decoder_iterations} iterations`);
  });

  it("says where each column comes from, and how CI holds the second", () => {
    expect(shown).toContain(data.reference.file);
    expect(shown).toMatch(/by its header a sweep of β from 100% down to 85% in steps of 1%, each point run until 100 frames had failed or 1,000 had been run, which is 100 to 1,000 frames a point\. Their regression reads 2 of its 16 rows; the others are commented out in the file\./);
    expect(shown).toContain(`on ${data.run.date} (${data.run.by}): HDirac at ${data.hdirac.commit.slice(0, 7)} (${data.hdirac.commit_date}) built from source with its pins, AFF3CT v4.2.1 and Eigen 5.0.1`);
    expect(data.run.by).toMatch(/^this repository's job cv-reconciliation, its steps run in an ubuntu:24\.04 container/);
    expect(shown).toContain(`each β point by ${data.run.processes_per_point} processes of its own on their own seeds, their counts added`);
    expect(shown).toMatch(/The CI job cv-reconciliation runs it again on every push and fails if a point crosses its threshold on the frame counts: at β = 91 %, 6 or more failed frames of 1,000; at β = 100 %, 5 or more frames decoded before the 100th failure\./);
    expect(shown).toMatch(/\(5 of 8,000 failed at 91 %, 2 of 1,024 decoded at 100 %\), a run with nothing changed crosses the one at 91 % with a chance of 4\.80e-05 and the one at 100 % with 2\.23e-06, 5\.02e-05 in all \(docs\/keyrate\.md, section 10\.15\)\./);
    expect(shown).toMatch(/The regression's own band, within 3 times the standard deviation of the row's binomial estimate \(its script's default; its authors' CI asks for 1, under which two failed frames in 1,000 at β = 91 % already fail\) and within 0\.01 where the row's FER is 0\.99 or more, gives the script's verdict, which is printed and does not decide: it reads each FER from the three digits HDirac prints, and so fails one decoded frame in 101 at β = 100 %, which this run had\./);
    // The thresholds the sentence names, and every point the table shows, by the same rule as the job's check
    // (tools/cvqkd-reconciliation/hdirac_points.py, under): at 91 % the failed frames of the 1,000, at 100 % the frames
    // decoded before the 100th failure. tests/test_cvqkd_reconciliation.py recomputes the thresholds exactly.
    const th = (beta: string) => data.thresholds.points.find((p) => p.beta_percent === beta)!;
    expect([th("91.00").counted, th("91.00").fail_at, th("100.00").counted, th("100.00").fail_at])
      .toEqual(["failed", 6, "decoded", 5]);
    const under = (p: { beta_percent: string; fe: number; fra: number }) =>
      th(p.beta_percent).counted === "failed"
        ? p.fra === data.reference.max_frames && p.fe < th(p.beta_percent).fail_at
        : p.fe === data.reference.max_error_frames && p.fra - p.fe < th(p.beta_percent).fail_at;
    for (const p of data.run.points) expect(under(p)).toBe(true);
    for (const r of data.reference.rows.filter((r) => r.read_by_the_regression)) expect(under(r)).toBe(true);
    expect(under({ beta_percent: "91.00", fe: 6, fra: 1000 })).toBe(false);
    expect(under({ beta_percent: "91.00", fe: 5, fra: 1000 })).toBe(true);
    expect(under({ beta_percent: "100.00", fe: 100, fra: 105 })).toBe(false);
    expect(under({ beta_percent: "100.00", fe: 100, fra: 104 })).toBe(true);
    // What that sentence says of this run: one decoded frame in 101 at beta 1.00, its FER printed 9.90e-01, which the
    // script's fixed 0.01 refuses by a rounding (1 - 0.99 > 0.01 in double precision) and the counts' 100/101 does not.
    const top = data.run.points[0];
    expect([top.beta_percent, top.fe, top.fra, top.fer]).toEqual(["100.00", 100, 101, "9.90e-01"]);
    expect(1 - Number(top.fer)).toBeGreaterThan(0.01);
    expect(1 - top.fe / top.fra).toBeLessThanOrEqual(0.01);
    expect(data.run.script_points[0]).toMatch(/^\[FAIL\] Eb\/N0= +-8\.39 dB {2}Beta=100\.00%/);
    expect(data.run.script_points[1]).toMatch(/^\[PASS\] Eb\/N0= +-7\.95 dB {2}Beta= 91\.00%/);
    expect(data.regression_arguments.sensibility).toBe(3);
    expect(data.authors_ci_arguments).toEqual({ sensibility: 1, weak_rate: 0.9 });
    // What the sentence says, by the script's band (ci/test-regression.py, compare_point) at the row it names: two
    // failed frames in 1,000 leave one standard deviation of the row's FER as HDirac prints it, and not three.
    const row = data.reference.rows.find((r) => r.beta_percent === "91.00")!;
    const sigma = Math.sqrt(Number(row.fer) * (1 - Number(row.fer)) / row.fra);
    const diff = Math.abs(2 / 1000 - Number(row.fer));
    expect(row.fe).toBe(0);
    expect(diff).toBeGreaterThan(data.authors_ci_arguments.sensibility * sigma);
    expect(diff).toBeLessThanOrEqual(data.regression_arguments.sensibility * sigma);
  });

  it("names HDirac, its licence and its paper, and links both", () => {
    expect(data.hdirac.licence).toBe("MIT");
    expect(data.hdirac.repository).toBe("https://github.com/aff3ct/HDirac");
    expect(data.hdirac.commit).toMatch(/^[0-9a-f]{40}$/);
    expect(html).toContain(`<a href="${data.hdirac.repository}" target="_blank" rel="noreferrer"`);
    expect(html).toContain(`<a href="${data.hdirac.paper.url}" target="_blank" rel="noreferrer"`);
    expect(data.hdirac.paper.url).toBe(`https://arxiv.org/abs/${data.hdirac.paper.arxiv}`);
    expect(shown).toContain(data.hdirac.paper.title);
  });

  it("puts its table in a named box that scrolls on a phone, draws nothing else, and fetches nothing", () => {
    expect(SOURCE.match(/<ScrollRegion aria-label="[^"]+"/g)).toHaveLength(1);
    expect(SOURCE.match(/<table/g)).toHaveLength(1);
    expect(render(true)).toMatch(/min-width:680px/);
    expect(html).not.toMatch(/min-width/);
    // The reference file's path has no space to break at: at 320 px it pushed tab A sideways until it could break.
    expect(html.match(/<code style="word-break:break-all">/g)).toHaveLength(2);
    expect(html).toContain(`<code style="word-break:break-all">${data.reference.file}</code>`);
    expect(SOURCE).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|setInterval|setTimeout|requestAnimationFrame|<Plot|<svg|<button|<input|<select/);
    expect(shown).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
    expect(shown).not.toMatch(/\b(the first|record|highest|compliant|certified|immune|unconditional|reconciles)\b/i);
  });
});
