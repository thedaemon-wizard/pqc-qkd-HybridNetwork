/**
 * The two published data sets on /cv-qkd's "Reported results" panel (checklist row 4.4l.16): each number shown is
 * one of cvqkdReportedData.json, which tools/cvqkd-oss/reported_data.py writes from the published files; each table
 * says "Reported by the authors, not reproduced here" and names its data set, its creators, its DOI and its licence,
 * as CC BY 4.0 asks; what was changed is said; nothing is fetched, and nothing of the page's own model is mixed in.
 */
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import CvQkdReportedData, { REPORTED_DATA_LABEL, chipGroups, symbolCount, threeDigits, whole } from "./CvQkdReportedData";
import data from "../lib/sim/cvqkdReportedData.json";

const HERE = new URL(".", import.meta.url).pathname;
const SOURCE = readFileSync(join(HERE, "CvQkdReportedData.tsx"), "utf8");
const PAGE = readFileSync(join(HERE, "../pages/CvQkdLab.tsx"), "utf8");
const render = (narrow: boolean) => renderToStaticMarkup(createElement(CvQkdReportedData, { narrow }));
const html = render(false);
const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&")
  .replace(/\s+/g, " ");
const cells = (row: string) => [...row.matchAll(/<td[^>]*>([^<]*)<\/td>/g)].map((m) => m[1]);
const rows = (set: string) => [...html.matchAll(new RegExp(`<tr data-reported-row="${set}">(.*?)</tr>`, "g"))].map((m) => cells(m[1]));

describe("the two published data sets on /cv-qkd", () => {
  it("are in the reported results' panel and nowhere else on the page, under the other results", () => {
    expect(PAGE.match(/<CvQkdReportedData /g)).toHaveLength(1);
    const panel = PAGE.slice(PAGE.indexOf('<Panel title="Reported results, with their conditions"'));
    expect(panel.indexOf("<CvQkdReportedData narrow={narrow} />")).toBeGreaterThan(panel.indexOf("{REPORTED.map("));
    expect(panel.indexOf("<CvQkdReportedData narrow={narrow} />")).toBeLessThan(panel.indexOf("</Panel>"));
  });

  it("says of each table that it is reported by the authors and not reproduced here", () => {
    expect(REPORTED_DATA_LABEL).toBe("Reported by the authors, not reproduced here");
    expect(shown.match(/Reported by the authors, not reproduced here\./g)).toHaveLength(2);
    expect(shown).toMatch(/Two published data sets: reported by the authors, not reproduced here/);
    expect(shown).toMatch(/The run at the top of this page is not this analysis: its rate is not composable/);
    expect(shown).toMatch(/a discrete modulation, which this page does not compute/);
  });

  it("gives each data set's title, creators, source and licence, and what was changed", () => {
    for (const set of [data.jain2022, data.hajomer2025]) {
      expect(set.licence).toBe("CC BY 4.0");
      expect(set.licence_url).toBe("https://creativecommons.org/licenses/by/4.0/");
      expect(html).toContain(`<a href="${set.url}" target="_blank" rel="noreferrer"`);
      expect(html).toContain(`<a href="${set.licence_url}" target="_blank" rel="noreferrer"`);
      expect(shown).toContain(set.title);
      expect(shown).toContain(set.creators.join(", "));
      expect(shown).toContain(`doi:${set.doi}`);
      expect(shown).toContain(`Shown: ${set.changes}`);
      expect(set.url).toBe(`https://doi.org/${set.doi}`);
      for (const sha of Object.values(set.files_sha256)) expect(sha).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(Object.keys(data.jain2022.files_sha256)).toHaveLength(4);
    expect(Object.keys(data.hajomer2025.files_sha256)).toEqual(["data-summary.csv"]);
  });

  it("shows Fig. 3a's five points as the file prints them, to three digits", () => {
    const table = rows("jain2022");
    expect(table).toHaveLength(5);
    expect(table).toEqual(data.jain2022.fig3a.map((p) =>
      [symbolCount(p.symbols), String(Number(p.symbols) / 1e8), threeDigits(p.average_case), threeDigits(p.worst_case)]));
    expect(table[0]).toEqual(["200,000,000", "2", "0.0302", "0.00101"]);
    expect(table[1]).toEqual(["400,000,000", "4", "0.0450", "0.0233"]);
    expect(table[4]).toEqual(["1,000,000,000", "10", "0.0557", "0.0414"]);
    expect(shown).toMatch(/5 of the 25 experimental points of the figure, to three digits; 200,000,000 is the smallest N of the data with a worst-case key/);
    expect(shown).toMatch(/the simulated asymptotic value is 0\.0679 bits per symbol, and at N = 1,000,000,000 the worst case with the confidence intervals of the earlier proof is 0\.000604/);
  });

  it("groups the data summary's 37 measurements, and shows no column whose unit the file leaves unclear", () => {
    const groups = chipGroups(data.hajomer2025.rows);
    expect(data.hajomer2025.rows).toHaveLength(37);
    expect(groups.reduce((n, g) => n + g.measurements, 0)).toBe(37);
    const table = rows("hajomer2025");
    expect(table).toHaveLength(groups.length);
    expect(table).toHaveLength(7);
    // The one measurement over 20 km: the rates of the paper's abstract, 0.289 Gbit/s asymptotic at 16 GBaud and 0.246 finite.
    const far = groups.filter((g) => g.fibreKm === "20.000000");
    expect(far).toHaveLength(1);
    expect(far[0].measurements).toBe(1);
    expect(table.at(-1)).toEqual(["16", "16", "20", "20,000,000", "1", "0.0181", "0.246"]);
    expect(shown).toMatch(/a silicon photonic transmitter and an integrated photonic-electronic receiver/);
    expect(Number(far[0].asymptotic[0]) * 16).toBeCloseTo(0.289, 3);
    expect(shown).toMatch(/Each line is the range of its measurements, smallest to largest, to three digits/);
    // Every number of the table is the smallest or the largest of its group's rows.
    for (const g of groups) {
      const members = data.hajomer2025.rows.filter((r) => r.symbol_rate_gbaud === g.symbolRateGbaud && r.states === g.states
        && r.fibre_km === g.fibreKm && r.symbols === g.symbols);
      expect(members).toHaveLength(g.measurements);
      expect(Number(g.finiteGbit[0])).toBe(Math.min(...members.map((r) => Number(r.finite_gbit_per_s))));
      expect(Number(g.finiteGbit[1])).toBe(Math.max(...members.map((r) => Number(r.finite_gbit_per_s))));
      expect(Number(g.asymptotic[0])).toBe(Math.min(...members.map((r) => Number(r.asymptotic_bits_per_use))));
      expect(Number(g.asymptotic[1])).toBe(Math.max(...members.map((r) => Number(r.asymptotic_bits_per_use))));
    }
    // The file's finite rate in Gbit/s is its rate per use times its symbol rate, which is what "bits per use" means.
    for (const r of data.hajomer2025.rows) {
      expect(Number(r.finite_bits_per_use) * Number(r.symbol_rate_gbaud)).toBeCloseTo(Number(r.finite_gbit_per_s), 4);
    }
    expect(Object.keys(data.hajomer2025.rows[0])).toEqual(["states", "symbol_rate_gbaud", "fibre_km", "symbols",
      "asymptotic_bits_per_use", "finite_bits_per_use", "finite_gbit_per_s"]);
    expect(shown).not.toMatch(/Excess noise|% SNU|mSNU/);
    expect(shown).toMatch(/Left out: .* the column headed "Channel loss" and the excess noise, whose header gives a unit its values do not have\./);
  });

  it("rounds to three digits, groups a count's digits, and refuses anything else", () => {
    expect(threeDigits("0.0301772803068161")).toBe("0.0302");
    expect(threeDigits("0.000603689288254827")).toBe("0.000604");
    expect(threeDigits("0.400230")).toBe("0.400");
    expect(whole("16.000000")).toBe("16");
    expect(() => whole("0.215000")).toThrow();
    expect(() => threeDigits("0")).toThrow();
    expect(() => threeDigits("123456")).toThrow();
    expect(symbolCount("2000000")).toBe("2,000,000");
    expect(symbolCount("1000000000")).toBe("1,000,000,000");
    expect(symbolCount("999")).toBe("999");
    expect(() => threeDigits("NaN")).toThrow();
    expect(() => symbolCount("2500000.5")).toThrow();
    expect(() => symbolCount("0200")).toThrow();
  });

  it("puts each table in a named box that scrolls on a phone, draws nothing else, and fetches nothing", () => {
    expect(SOURCE.match(/<ScrollRegion aria-label="[^"]+"/g)).toHaveLength(SOURCE.match(/<table/g)!.length);
    expect(SOURCE.match(/<table/g)).toHaveLength(2);
    expect(render(true)).toMatch(/min-width:520px/);
    expect(render(true)).toMatch(/min-width:640px/);
    expect(html).not.toMatch(/min-width/);
    expect(SOURCE).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|setInterval|setTimeout|requestAnimationFrame|<Plot|<svg|<button|<input|<select/);
    expect(shown).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
    expect(shown).not.toMatch(/\b(the first|record|highest|compliant|certified|immune|unconditional)\b/i);
  });
});
