/**
 * /cv-qkd says what it is before anything is shown, makes no request of its own, keeps
 * the sources' numbers apart from its own, and keeps to what its sources allow it to say.
 *
 * The wording rules come from reading the sources in full (docs/keyrate.md section 10 and
 * the decision record in docs/roadmap.md): the rate is asymptotic, the receiver's noise is
 * trusted and the Raman noise is not, no standard sets a launch power or a Raman budget,
 * and the reported results come from different protocols, receivers and fibres.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

// Plotly reads the window as it loads, and a server render has no use for a chart.
vi.mock("react-plotly.js", () => ({ default: () => null }));

import CvQkdLab from "./CvQkdLab";
import RamanFibreSvg, { RAMAN_SVG_ID } from "../components/RamanFibreSvg";
import { ramanStates, ramanSteps } from "../lib/replay/ramanSteps";
import { PAGE_DEFAULTS } from "../lib/sim/cvqkdWdm";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("CvQkdLab.tsx");
const SVG = read("../components/RamanFibreSvg.tsx");
const STEPS = read("../lib/replay/ramanSteps.ts");
const MODEL = read("../lib/sim/cvqkdWdm.ts");
const APP = read("../App.tsx");

const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(CvQkdLab)));
// The text a reader sees: tags dropped, the server render's character references undone.
const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&")
  .replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above the parameters", () => {
    expect(banner).toMatch(/<b>Model, not measurement\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf('title="Parameters"'));
  });

  it("says it is a simulation in the reader's browser, and what the model assumes and is not", () => {
    expect(banner).toMatch(/Everything here is a simulation in your browser of the formulas cited below\./);
    expect(banner).toMatch(/the receiver's efficiency and electronic noise trusted, and the Raman noise of the classical channels counted as the eavesdropper's/);
    expect(banner).toMatch(/not measured, not a finite-key bound, not a prediction for any product or network, and not a statement of conformance to any standard/);
    expect(banner).toMatch(/The running stack's cvqkd backend uses a simpler form of the same rate, with neither the receiver's noise nor Raman noise, and no key from this page reaches it\./);
  });
});

describe("what the page shows at its defaults", () => {
  it("is Qi et al.'s Fig. 4, with this model's reach beside the figure's", () => {
    expect(shown).toMatch(/Longest fibre with key, no classical channel, this model \(km\) 50\.67/);
    expect(shown).toMatch(/Longest fibre with key, with the classical channels set above, this model \(km\) 31\.84/);
    // The table of the source against the model: the figure's reading, then the model's, per channel count.
    for (const [m, readKm, model] of [["0", "50.65", "50.67"], ["1", "31.84", "31.84"], ["38", "9.91", "9.89"]]) {
      expect(html).toMatch(new RegExp(`<td[^>]*>${m}</td><td[^>]*>${readKm.replace(".", "\\.")}</td><td[^>]*>${model.replace(".", "\\.")}</td>`));
    }
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("plots the figure's readings only as markers of their own, and only for the source's receiver", () => {
    expect(PAGE).toMatch(/\.\.\.\(qiReceiver \? \[\{/);
    expect(PAGE).toMatch(/mode: "markers" as const, name: "Qi et al\. \(2010\), Fig\. 4, read from the figure"/);
  });

  it("keeps the reported results in a table of their own, each with its conditions, and ranks none", () => {
    expect(shown).toContain("Reported results, with their conditions");
    expect(shown).toMatch(/not a ranking: protocols, receivers, fibres and key lengths differ, and none of these is computed by this page/);
    expect(shown).toMatch(/Discrete modulation \(QPSK\) at 800 MBaud with a numerical security proof, which this page does not compute/);
    expect(shown).toMatch(/The release gives no key rate/);
  });
});

describe("what an export carries", () => {
  it("says inside the SVG that it is a simulation in the browser, not a measurement", () => {
    const { dark, states } = ramanStates({ ...PAGE_DEFAULTS }, 20);
    const steps = ramanSteps({ ...PAGE_DEFAULTS }, states);
    for (const narrow of [false, true]) {
      const svg = renderToStaticMarkup(createElement(RamanFibreSvg, {
        steps, cursor: -1, dark, states, lengthKm: 20, alphaDbPerKm: 0.21, forwardChannels: 1, backwardChannels: 0,
        reducedMotion: false, narrow,
      }));
      expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeGreaterThan(-1);
      expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeLessThan(svg.indexOf("</svg>"));
      expect(svg).toMatch(/aria-label="Raman noise from the classical channels over 20 km of fibre\. Before the first step: press Play or Step\."/);
    }
  });

  it("exports the SVG it draws, and that id is unique", () => {
    expect(PAGE).toMatch(/pngTargetSelector=\{`#\$\{RAMAN_SVG_ID\}`\}/);
    expect(RAMAN_SVG_ID).toBe("cvqkd-raman-svg");
    expect(html.match(/id="cvqkd-raman-svg"/g)).toHaveLength(1);
  });
});

describe("the replay", () => {
  const { dark, states } = ramanStates({ ...PAGE_DEFAULTS }, 20);
  const steps = ramanSteps({ ...PAGE_DEFAULTS }, states);
  const draw = (cursor: number, reducedMotion: boolean) => renderToStaticMarkup(createElement(RamanFibreSvg, {
    steps, cursor, dark, states, lengthKm: 20, alphaDbPerKm: 0.21, forwardChannels: 1, backwardChannels: 0,
    reducedMotion, narrow: false,
  }));

  it("moves its parts by CSS transitions with motion allowed, and not at all with reduce motion asked for", () => {
    const moving = draw(4, false);
    const still = draw(4, true);
    expect(moving.match(/data-moves="(noise|gauge)"/g)!.length).toBe(123);
    expect(moving).toMatch(/transition:opacity 320ms ease-out/);
    expect(moving).toMatch(/transition:transform 320ms ease-out/);
    expect(still).not.toMatch(/transition:(opacity|transform)/);
  });

  it("draws each step differently, and lights more dots as the power rises", () => {
    const lit = (svg: string) => (svg.match(/data-lit="true"/g) ?? []).length;
    const drawn = [-1, 0, 1, 2, 3, 4, 5, 6].map((c) => draw(c, false));
    expect(new Set(drawn).size).toBe(drawn.length);
    const counts = drawn.map(lit);
    expect(counts[0]).toBe(0);
    for (let i = 1; i < counts.length; i++) expect(counts[i]).toBeGreaterThanOrEqual(counts[i - 1]);
    expect(counts.at(-1)).toBe(60);
  });

  it("uses the shared replay controls, whose Step and Reset the every-tab gate presses", () => {
    expect(PAGE).toMatch(/<ReplayControls steps=\{steps\} \{\.\.\.replay\} what="the classical power rising" \/>/);
    expect(PAGE).toMatch(/const replay = useReplay\(steps\);/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, SVG, STEPS, MODEL]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("starts no timer or frame of its own: the replay's one timer is useReplay's", () => {
    for (const src of [PAGE, SVG, STEPS]) {
      expect(src).not.toMatch(/requestAnimationFrame|setInterval|setTimeout/);
    }
  });
});

describe("the wording", () => {
  it("does not say first, record, compliant, certified or immune, anywhere a reader can see", () => {
    expect(shown).not.toMatch(/\b(the first|record|compliant|certified|immune|unconditional)\b/i);
  });

  it("says the Raman noise is Eve's and the receiver is trusted, and names the clause that asks for it", () => {
    expect(shown).toMatch(/The noise is Eve's, the receiver is not\./);
    expect(shown).toMatch(/ETSI GR QKD 003 section 5\.2\.5/);
    expect(shown).toMatch(/No ETSI or ITU-T document sets a launch power, a channel plan or a Raman budget for QKD in a shared fibre/);
    expect(shown).toMatch(/Nothing here is a claim of conformance to either\./);
  });

  it("says how its count of the noise differs from a source that counts twice as much", () => {
    expect(shown).toMatch(/A receiver that also takes in its image band, as an RF heterodyne does, sees about twice that \(Laudenbach et al\. 2018, Eq\. 9\.63\)/);
  });
});

describe("registration", () => {
  it("is in the router and in App.tsx's list of routes, the last one added (the navigation draws it under CV-QKD)", () => {
    expect(APP).toMatch(/\{ to: "\/cv-qkd",\s+label: "CV-QKD Lab" \},\n\];/);
    expect(APP).toMatch(/<Route path="\/cv-qkd" element=\{<CvQkdLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets every table scroll in its own named box", () => {
    const boxes = PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    expect(boxes).toBe(PAGE.match(/<table/g)!.length);
  });
});
