/**
 * /protocol-lab's "Routing on levels instead of numbers" says what it is before anything else, reads as this
 * project's model and no vendor's or operator's scheme, shows what it computed, and draws the decision it replays
 * (checklist rows 4.4c.28 and 4.4c.31). Rendered without a browser; the Web Animations tracing runs only in one.
 */
import { describe, expect, it } from "vitest";

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import LevelRoutingSection from "./LevelRoutingSection";
import ProtocolLab from "../pages/ProtocolLab";
import { presetById } from "../lib/sim/protocolLab/publishedNetworks";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..", "..");
const SECTION = readFileSync(join(HERE, "LevelRoutingSection.tsx"), "utf8");
const FIGURE = readFileSync(join(HERE, "LevelRoutingSvg.tsx"), "utf8");
const MODEL = ["levelRouting.ts", "levelRoutingView.ts"].map((f) => readFileSync(join(HERE, "..", "lib", "sim", "protocolLab", f), "utf8"));

const render = (id: string, narrow = false) =>
  renderToStaticMarkup(createElement(LevelRoutingSection, { preset: presetById(id), narrow }));
const words = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&gt;/g, ">")
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("what the section says it is", () => {
  const html = render("tokyo-2010");
  const text = words(html);

  it("says it is a simulation in the browser before any number", () => {
    expect(text.indexOf("Simulation in your browser.")).toBeGreaterThan(-1);
    expect(text.indexOf("Simulation in your browser.")).toBeLessThan(text.indexOf("Decisions with a choice"));
    // Nothing between the section's return and its note can hide it.
    const before = SECTION.slice(SECTION.lastIndexOf("  return ("), SECTION.indexOf('<div role="note"'));
    expect(before).not.toMatch(/&&|\?/);
  });

  it("calls the table and the rules this project's model, and the readings drawn, not any network's data", () => {
    expect(text).toMatch(/the table and the rules are this project's model, not any vendor's or operator's scheme/);
    expect(text).toMatch(/The readings are drawn at random/);
    expect(text).toMatch(/Drawn readings, not this network's data\./);
    expect(text).toMatch(/None of them defines levels like these; nothing here claims to follow any of them\./);
  });

  it("names no vendor, and claims no conformance", () => {
    // The makers the page's own presets name for their networks' systems: none belongs in this section, whose
    // table and rules are this project's.
    const MAKERS = /Toshiba|NEC\b|NICT|Mitsubishi|ID Quantique|IDQ|NTT/;
    expect(text).not.toMatch(MAKERS);
    expect(text).not.toMatch(/\b(compliant|conformant|certified|validated)\b/i);
    for (const src of [SECTION, FIGURE, ...MODEL]) expect(src).not.toMatch(MAKERS);
  });

  it("fetches nothing", () => {
    for (const src of [SECTION, FIGURE, ...MODEL]) expect(src).not.toMatch(/fetch\(|XMLHttpRequest|WebSocket/);
  });
});

describe("what it shows on a network with a choice", () => {
  const html = render("tokyo-2010");

  it("gives the three rows on the same draws, Tokyo's as levelRouting.test.ts pins them", () => {
    const rows = [...html.matchAll(/<tr data-row="(\w+)">(.*?)<\/tr>/g)].map((m) => [m[1], words(m[2]).trim()]);
    expect(rows.map((r) => r[0])).toEqual(["three", "supply", "check"]);
    expect(rows[0][1]).toContain("13,000 3,680 (28 %)");
    expect(rows[1][1]).toContain("13,000 1,168 (9 %)");
    expect(rows[2][1]).toContain("13,000 5,119 (39 %)");
  });

  it("replays from the last decision, drawing both routes, and lists every link of that draw", () => {
    expect(html).toMatch(/<svg[^>]*id="protocol-lab-level-routing-svg"[^>]*data-cursor="7"/);
    expect(html).toMatch(/<g data-route="numbers">/);
    expect(html).toMatch(/<g data-route="levels">/);
    for (const id of ["K1-O1", "K1-K2", "O1-O2", "K3-K2", "K2-O2", "O2-HONGO"]) {
      expect(html, id).toContain(`data-caption="${id}"`);
      expect(html, id).toContain(`<code>${id}</code>`);
    }
    expect(words(html)).toMatch(/Step 8 of 8: Draw \d+, /);
  });

  it("on a phone drops the captions, fits the figure to the width and keeps its tables in their own scrolling boxes", () => {
    const narrow = render("tokyo-2010", true);
    expect(narrow).not.toContain("data-caption=");
    expect(narrow).toMatch(/<table style="[^"]*min-width:640px/);
    expect(narrow).toMatch(/<select aria-label="Levels each link reports"[^>]*style="width:100%;min-width:0" title="Three levels: key rate, QBER and stored key; the weakest counts"/);
    expect(render("tokyo-2010")).not.toMatch(/<select aria-label="Levels each link reports"[^>]*title=/);
  });
});

describe("a network with no choice", () => {
  it("says so and draws nothing to replay", () => {
    const html = render("thuringia-2026");
    expect(words(html)).toMatch(/No two of this network's nodes have more than one route between them/);
    expect(html).not.toContain("protocol-lab-level-routing-svg");
    expect(html).not.toContain("data-row=");
  });
});

describe("the page", () => {
  it("shows the section in the levels tab of the page, under the replay of the published networks", () => {
    const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ProtocolLab)));
    // The relay tab is the default; the levels section is in its tabpanel, mounted but hidden until chosen.
    expect(html).toContain("Routing on levels (this project&#x27;s model)");
    expect(html).toContain("Routing on levels instead of numbers (a simulation in your browser)");
    expect(html).toMatch(/id="protocol-lab-panel-levels"[^>]*hidden/);
    const page = readFileSync(join(HERE, "..", "pages", "ProtocolLab.tsx"), "utf8");
    expect(page).toMatch(/role="tabpanel" id="protocol-lab-panel-levels" aria-labelledby="protocol-lab-tab-levels" hidden=\{tab !== "levels"\}/);
    expect(page.indexOf("Links as published")).toBeLessThan(page.indexOf("<LevelRoutingSection"));
  });

  it("gives the figure an id no other file uses", () => {
    const hits = execFileSync("git", ["grep", "--untracked", "-l", 'id="protocol-lab-level-routing-svg"', "--", "services/webui-frontend/src", ":!*.test.ts"],
      { cwd: ROOT, encoding: "utf8" }).trim().split("\n").filter(Boolean);
    expect(hits).toEqual(["services/webui-frontend/src/components/LevelRoutingSection.tsx"]);
  });
});
