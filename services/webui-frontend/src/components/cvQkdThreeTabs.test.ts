/**
 * /cv-qkd's three tabs (docs/keyrate.md section 10.13): the labels the owner named, the tab order and keyboard
 * navigation, the Key Lab inside tab A rather than a tab of its own, and the two-way panel's honest limits.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

vi.mock("react-plotly.js", () => ({ default: () => null }));

import CvQkdLab from "../pages/CvQkdLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("../pages/CvQkdLab.tsx");
const TWO_WAY_PANEL = read("./CvQkdTwoWayPanel.tsx");
const TWO_LINK_PANEL = read("./CvQkdTwoLinkPanel.tsx");
const CLASSICAL = read("./ClassicalKeyAssignment.tsx");
const E2E = read("./CvQkdE2eSvg.tsx");
const RUN = read("./CvQkdRunSvg.tsx");
const TWO_LINK = read("./CvQkdTwoLinkSvg.tsx");
const TWO_WAY = read("./CvQkdTwoWaySvg.tsx");
const RAMAN = read("./RamanFibreSvg.tsx");
const ICONS = read("./CvQkdArchitectureIcons.tsx");

const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(CvQkdLab)));
const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&")
  .replace(/\s+/g, " ");

describe("the three tabs", () => {
  it("names the tabs as the owner named them, in order a, b, c", () => {
    expect(PAGE).toContain('t === "a" ? "Single-direction CV-QKD + two-way classical communication"');
    expect(PAGE).toContain('t === "b" ? "Single-direction CV-QKD x 2 links (opposite directions)"');
    expect(PAGE).toContain('"Two-way CV-QKD (two-way quantum layer)"');
    expect(PAGE).toMatch(/const order: TabId\[\] = \["a", "b", "c"\];/);
    expect(shown).toContain("Single-direction CV-QKD + two-way classical communication");
    expect(shown).toContain("Single-direction CV-QKD x 2 links (opposite directions)");
    expect(shown).toContain("Two-way CV-QKD (two-way quantum layer)");
  });

  it("has no Key Lab tab of its own: the Key Lab sits inside tab A", () => {
    expect(PAGE).not.toMatch(/tab === "keylab"/);
    expect(PAGE).not.toMatch(/cvqkd-tab-keylab/);
    expect(PAGE).toMatch(/tab === "a" && \([\s\S]*<KeyLabSection/);
    expect(PAGE).toMatch(/tab === "a" && \([\s\S]*<ClassicalKeyAssignment/);
  });

  it("reads the tab from ?tab=a|b|c with a as the default", () => {
    expect(PAGE).toMatch(/const tab: TabId = tabParam === "b" \? "b" : tabParam === "c" \? "c" : "a";/);
    expect(PAGE).toMatch(/if \(next === "a"\) q\.delete\("tab"\); else q\.set\("tab", next\);/);
  });

  it("the shared run bar drives both runs and steps the two-way figure", () => {
    expect(PAGE).toMatch(/function runAll\(\) \{ run\.run\(\); runB\.run\(\); setTwoWayBlocks\(1\); replay\.dispatch\(\{ type: "play" \}\); \}/);
    expect(PAGE).toMatch(/function pauseAll\(\) \{ run\.pause\(\); runB\.pause\(\); replay\.dispatch\(\{ type: "pause" \}\); \}/);
    expect(PAGE).toMatch(/function stepAll\(\) \{ run\.step\(\); runB\.step\(\); setTwoWayBlocks\(\(b\) => b \+ 1\); replay\.dispatch\(\{ type: "step" \}\); \}/);
    expect(PAGE).toMatch(/function resetAll\(\) \{ run\.reset\(\); runB\.reset\(\); setTwoWayBlocks\(0\); replay\.dispatch\(\{ type: "reset" \}\); \}/);
  });
});

describe("the architecture icons", () => {
  it("draws icons in every CV-QKD figure and keeps them clear of the text", () => {
    for (const src of [E2E, RUN, TWO_LINK, TWO_WAY, RAMAN]) expect(src).toContain("CvQkdIcon");
    expect(E2E).toContain('icon: "laser"'); expect(E2E).toContain('icon: "fibre"'); expect(E2E).toContain('icon: "detector"');
    expect(E2E).toContain('icon: "key"'); expect(E2E).toContain('icon: "tunnel"');
    expect(RUN).toContain('STAGE_ICON'); expect(RUN).toContain('alice: "laser"'); expect(RUN).toContain('store: "rack"');
    expect(TWO_LINK).toContain('icon: "laser"'); expect(TWO_LINK).toContain('icon: "fibre"'); expect(TWO_LINK).toContain('icon: "detector"');
    expect(TWO_WAY).toContain('icon: "beamSplitter"'); expect(TWO_WAY).toContain('icon: "detector"');
    expect(RAMAN).toContain('kind="person"');
    expect(ICONS).toContain('data-icon={kind}');
  });
});

describe("tab C's honest limits", () => {
  it("says the ideal and finite-size Holevo bounds Eqs. (24)-(31) are computed and Eq. (21) makes the finite-size covariance positive semidefinite", () => {
    expect(TWO_WAY_PANEL).toMatch(/Holevo bound Eqs\. \(24\)-\(31\)/);
    expect(TWO_WAY_PANEL).toMatch(/Eq\. \(21\)'s bracket and T_min = \(t_min\)\^2 make the finite-size covariance matrix\s+positive semidefinite/);
    expect(TWO_WAY_PANEL).toMatch(/Eq\. \(7\) multiplies all three terms by\s+n\/N/);
    expect(TWO_WAY_PANEL).toMatch(/The\s+reported points below are shown as the\s+authors report them, not computed/);
    expect(TWO_WAY_PANEL).toMatch(/Nothing is\s+measured, no light is\s+sent, and no key is made/);
    expect(TWO_WAY_PANEL).toContain("arXiv:2601.19348v1");
  });

  it("lists the equations the module computes", () => {
    expect(TWO_WAY_PANEL).toMatch(/Eqs\. \(2\), \(6\), \(8\), \(13\)-\(14\), \(15\)-\(16\),\s+\(17\)-\(18\), \(20\)-\(21\), \(23\) and the Holevo bound Eqs\. \(24\)-\(31\)/);
  });

  it("tab B says the two links are independent and no quantum state goes round a fibre", () => {
    expect(TWO_LINK_PANEL).toMatch(/Each lane is one direction only/);
    expect(TWO_LINK_PANEL).toMatch(/No quantum state goes round a fibre: this is not the round-trip\s+protocol of tab C/);
    expect(TWO_LINK_PANEL).toContain("arXiv:2503.04399");
    expect(TWO_LINK_PANEL).toContain("arXiv:2305.05919");
  });

  it("tab A's classical assignment cites SD-KMS and DemoQuanDT and says it is a simulation", () => {
    expect(CLASSICAL).toContain("arXiv:2611.15374");
    expect(CLASSICAL).toContain("arXiv:2503.21186");
    expect(CLASSICAL).toMatch(/This is a simulation, not a measurement or a statement about any product/);
    expect(CLASSICAL).toMatch(/no key is sent and no live KME is read/);
  });
});
