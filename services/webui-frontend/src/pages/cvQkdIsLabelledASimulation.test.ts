/**
 * /cv-qkd says what it is before anything is shown, makes no request of its own, keeps
 * the sources' numbers apart from its own, and keeps to what its sources allow it to say.
 *
 * The wording rules come from reading the sources in full (docs/keyrate.md section 10 and
 * the decision records in docs/decisions.md): the curves' rate is asymptotic, the receiver's
 * noise is trusted and the Raman noise is not, no standard sets a launch power or a Raman
 * budget, and the reported results come from different protocols, receivers and fibres.
 * The run (2026-12-13) draws its symbols and runs neither reconciliation
 * nor privacy amplification: it is a simulation, its rate holds under collective attacks
 * alone, and its key store is a count. With the run on it the page's banner begins
 * "Simulation", as /bb84's kind is, and calls the curves, on tab D since 2026-12-26, a model; the
 * navigation and /e2e's guide, which read lib/labMap.ts, say the same of the page.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";

// Plotly reads the window as it loads, and a server render has no use for a chart.
vi.mock("react-plotly.js", () => ({ default: () => null }));

import CvQkdLab from "./CvQkdLab";
import { CVQKD_RUN_SVG_ID } from "../components/CvQkdRunSvg";
import { CVQKD_TWO_LINK_SVG_ID } from "../components/CvQkdTwoLinkSvg";
import { CVQKD_TWO_WAY_SVG_ID } from "../components/CvQkdTwoWaySvg";
import FibreLayerSvg, { FIBRE_DOTS, FIBRE_LAYER_SVG_ID } from "../components/FibreLayerSvg";
import QkdnLayersFigure, { QKDN_LAYERS_SVG_ID } from "../components/QkdnLayersFigure";
import { KIND_BADGE, PAGES } from "../lib/labMap";
import { PAGE_DEFAULTS, REPLAY_POWERS_DBM } from "../lib/sim/cvqkdWdm";
import { atPower, oneWayRow } from "../lib/sim/fibreRows";
import { layersForTabC } from "../lib/sim/layersContent";
import { FIGURE_MIN_PX } from "../lib/layout";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("CvQkdLab.tsx");
const SVG = read("../components/FibreLayerSvg.tsx");
const STEPS = read("../lib/replay/ramanSteps.ts");
const MODEL = read("../lib/sim/cvqkdWdm.ts");
/** The run's files: its panel, figure and hook, and its engine, worker, runner, text and plots. */
const RUN = {
  panel: read("../components/CvQkdRunPanel.tsx"), svg: read("../components/CvQkdRunSvg.tsx"),
  hook: read("../components/useCvRun.ts"), engine: read("../lib/sim/cvqkdRun.ts"),
  worker: read("../lib/sim/cvqkdRun.worker.ts"), runner: read("../lib/sim/cvqkdRunner.ts"),
  view: read("../lib/sim/cvqkdRunView.ts"), figures: read("../lib/sim/cvqkdRunFigures.ts"),
};
const APP = read("../App.tsx");

const TABS = ["a", "b", "c", "d"];
const at = (tab: string) => renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [`/cv-qkd?tab=${tab}`] }, createElement(CvQkdLab)));
// The text a reader sees: tags dropped, the server render's character references undone.
const words = (h: string) => h.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&")
  .replace(/\s+/g, " ");
const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(CvQkdLab)));
const shown = words(html);
/** Tab D: the curves, what they leave out, and the results others report. */
const htmlD = at("d");
const shownD = words(htmlD);

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above the run and the parameters", () => {
    expect(banner).toMatch(/<b>Simulation, not measurement\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("<CvQkdRunPanel"));
    expect(PAGE.indexOf("<CvQkdRunPanel")).toBeLessThan(PAGE.indexOf('title="The fibre and its classical channels"'));
  });

  it("says it is a simulation in the reader's browser, and what the model assumes and is not", () => {
    expect(banner).toMatch(/Everything here is a simulation in your browser of the formulas cited below\./);
    expect(banner).toMatch(/the receiver's efficiency and electronic noise trusted, and the Raman noise of the classical channels counted as the eavesdropper's/);
    expect(banner).toMatch(/None of it is measured, a composable security proof, a prediction for any product or network, or a statement of conformance to any standard\./);
    expect(banner).toMatch(/The running stack's cvqkd backend uses a simpler form of the same rate, with neither the receiver's noise nor Raman noise, and no key from this page reaches it\./);
  });

  it("says what the run draws and what it does not run, and that its key store is a count", () => {
    expect(banner).toMatch(/The run draws each block's symbols from a seeded random number generator, estimates the channel from them and computes a finite-size key rate under collective attacks/);
    expect(banner).toMatch(/no light is sent, neither reconciliation nor privacy amplification is run, the reconciliation efficiency is an input, and the key store is a count of bits/);
    expect(banner).toMatch(/Tab D's curves are a model: the asymptotic GG02 key rate/);
  });

  it("is called a simulation where the navigation and /e2e's guide name its kind, as the banner begins", () => {
    // A page with a run that draws samples is a simulation, as /bb84 is; a page of curves alone is a model, as /physics is.
    expect(PAGES["/cv-qkd"].kind).toBe("simulation");
    expect(PAGES["/bb84"].kind).toBe("simulation");
    expect(PAGES["/physics"].kind).toBe("model");
    expect(KIND_BADGE[PAGES["/cv-qkd"].kind]).toBe("simulation");
    expect(banner).not.toMatch(/<b>Model/);
  });
});

describe("what the page shows at its defaults", () => {
  it("is Qi et al.'s Fig. 4, with this model's reach beside the figure's", () => {
    expect(shownD).toMatch(/Longest fibre with key, no classical channel, this model \(km\) 50\.67/);
    expect(shownD).toMatch(/Longest fibre with key, with the classical channels set above, this model \(km\) 31\.84/);
    // The table of the source against the model: the figure's reading, then the model's, per channel count.
    for (const [m, readKm, model] of [["0", "50.65", "50.67"], ["1", "31.84", "31.84"], ["38", "9.91", "9.89"]]) {
      expect(htmlD).toMatch(new RegExp(`<td[^>]*>${m}</td><td[^>]*>${readKm.replace(".", "\\.")}</td><td[^>]*>${model.replace(".", "\\.")}</td>`));
    }
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    for (const tab of TABS) expect(words(at(tab)), tab).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("plots the figure's readings only as markers of their own, and only for the source's receiver", () => {
    expect(PAGE).toMatch(/\.\.\.\(qiReceiver \? \[\{/);
    expect(PAGE).toMatch(/mode: "markers" as const, name: "Qi et al\. \(2010\), Fig\. 4, read from the figure"/);
  });

  it("keeps the reported results in a table of their own, each with its conditions, and ranks none", () => {
    expect(shownD).toContain("Reported results, with their conditions");
    expect(shownD).toMatch(/not a ranking: protocols, receivers, fibres and key lengths differ, and none of these is computed by this page/);
    expect(shownD).toMatch(/Discrete modulation \(QPSK\) at 800 MBaud with a numerical security proof, which this page does not compute/);
    expect(shownD).toMatch(/The release gives no key rate/);
  });
});

describe("what an export carries", () => {
  it("says inside each SVG it draws that it is a simulation in the browser, not a measurement", () => {
    for (const narrow of [false, true]) {
      const rows = [oneWayRow("a", "The fibre: the quantum signal Alice to Bob, 20 km", PAGE_DEFAULTS, 20, "Alice", "Bob")];
      const fibre = renderToStaticMarkup(createElement(FibreLayerSvg, { svgId: `${FIBRE_LAYER_SVG_ID}-a`, rows, narrow, motion: "run", whatIf: null }));
      const layers = renderToStaticMarkup(createElement(QkdnLayersFigure, { content: layersForTabC({ TA: 0.8, VB: 20, m: 5e7, N: 1e8, beta: 0.95, stage: null }), block: 0,
                                                                            motion: "still", periodMs: 1000, narrow }));
      for (const svg of [fibre, layers]) {
        expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeGreaterThan(-1);
        expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeLessThan(svg.indexOf("</svg>"));
      }
      expect(fibre).toMatch(/aria-label="The physical layer, after ITU-T Y\.3800 Appendix II: The fibre: the quantum signal Alice to Bob, 20 km: 1 classical channel\(s\) Alice to Bob/);
      expect(layers).toMatch(/aria-label="The QKD network&#x27;s layers, after ITU-T Y\.3800 Fig\. 3/);
    }
  });

  it("exports what the open tab draws: on tab A one of its two SVGs, the run's unless the reader picks the fibre's; each id is unique", () => {
    expect(PAGE).toMatch(/pngTargetSelector=\{tab === "a" \? \(saved === "run" \? `#\$\{CVQKD_RUN_SVG_ID\}` : `#\$\{FIBRE_LAYER_SVG_ID\}-a`\)/);
    expect(PAGE).toContain(': tab === "b" ? `#${CVQKD_TWO_LINK_SVG_ID}` : tab === "c" ? `#${CVQKD_TWO_WAY_SVG_ID}` : "#cvqkd-panel-d"}');
    expect(PAGE).toContain('csvProvider={tab === "a" ? runRows : tab === "b" ? twoLinkRows : tab === "c" ? twoWayRows : csvRows}');
    // Tab D's charts change with the parameters and not with time: a recording is offered there only for the published experiment's figure.
    expect(PAGE).toContain('animated={tab !== "d"}');
    expect(TABS.map((tab) => />\s*GIF\s*</.test(at(tab).split("experiment was built, and its signals computed")[0]))).toEqual([true, true, true, false]);
    expect(PAGE).toMatch(/useState<Saved>\("run"\)/);
    expect(FIBRE_LAYER_SVG_ID).toBe("cvqkd-fibre-layer-svg");
    expect(QKDN_LAYERS_SVG_ID).toBe("cvqkd-qkdn-layers-svg");
    expect(CVQKD_RUN_SVG_ID).toBe("cvqkd-run-svg");
    expect(html.match(/id="cvqkd-fibre-layer-svg-a"/g)).toHaveLength(1);
    expect(html.match(/id="cvqkd-qkdn-layers-svg-a"/g)).toHaveLength(1);
    expect(html.match(/id="cvqkd-run-svg"/g)).toHaveLength(1);
    // The choice between tab A's two figures is offered on tab A alone: elsewhere it would choose nothing.
    expect(TABS.map((tab) => at(tab).includes("What PNG, the recordings and CSV save"))).toEqual([true, false, false, false]);
  });

  it("tells the toolbar it has a Run button, so the recordings' hint is the one that applies", () => {
    expect(PAGE).toMatch(/<ExportToolbar\s+name=\{`cv-qkd-tab-\$\{tab\}`\}\s+hasRunControl/);
    expect(PAGE.match(/<ExportToolbar/g)).toHaveLength(1);
    expect(PAGE).toMatch(/>▶ Run<\/Button>/);
  });
});

describe("the physical layer", () => {
  const draw = (whatIf: number | null, reducedMotion: boolean) => renderToStaticMarkup(createElement(FibreLayerSvg, {
    svgId: "x", rows: [oneWayRow("a", "The fibre", atPower(PAGE_DEFAULTS, whatIf), 20, "Alice", "Bob")],
    narrow: false, motion: reducedMotion ? "still" : "run", whatIf,
  }));

  it("moves its parts by CSS transitions with motion allowed, and not at all with reduce motion asked for", () => {
    const moving = draw(0, false);
    const still = draw(0, true);
    expect(moving.match(/data-moves="(noise|gauge)"/g)!.length).toBe(2 * FIBRE_DOTS + 3);
    expect(moving).toMatch(/transition:opacity 320ms ease-out/);
    expect(moving).toMatch(/transition:transform 320ms ease-out/);
    expect(still).not.toMatch(/transition:(opacity|transform)/);
  });

  it("draws each what-if power differently, and lights more dots as the power rises", () => {
    const lit = (svg: string) => (svg.match(/data-lit="true"/g) ?? []).length;
    const drawn = REPLAY_POWERS_DBM.map((p) => draw(p, false));
    expect(new Set(drawn).size).toBe(drawn.length);
    const counts = drawn.map(lit);
    for (let i = 1; i < counts.length; i++) expect(counts[i]).toBeGreaterThanOrEqual(counts[i - 1]);
    expect(counts.at(-1)).toBe(FIBRE_DOTS);
    expect(drawn.at(-1)).toContain("What if each classical channel were at +10 dBm");
  });

  it("has its own controls and is not driven by the Run/Pause/Step/Reset bar", () => {
    expect(PAGE).not.toMatch(/useReplay|ReplayControls|replay\.dispatch/);
    expect(PAGE).toMatch(/function runAll\(\) \{ pressed\("run"\); run\.run\(\); runB\.run\(\); stageRun\.run\(\); \}/);
    expect(PAGE.match(/<FibreLayerPanel tab="[abc]"/g)).toHaveLength(3);
    expect(shown).toContain("What if each classical channel were at");
    expect(shown).toContain("A what-if at this length, not a time sequence");
    expect(shown).not.toContain("Raising the classical power, step by step");
  });
});

describe("the run", () => {
  it("is drawn before any block as waiting, with nothing lit and no number invented", () => {
    expect(shown).toContain("The run: symbols to key, block by block (simulated)");
    expect(shown).toContain("No block yet: press Run or Step.");
    expect(html).toMatch(/id="cvqkd-run-svg"[^>]*data-block="0" data-reached="0"/);
    expect(html.match(/data-stage="[a-z]+" data-lit="false"/g)).toHaveLength(7);
    expect(html).not.toMatch(/data-stage="[a-z]+" data-lit="true"/);
    expect(shown).toMatch(/Blocks run, 0 of them with key 0/);
    expect(shown).toMatch(/Key rate of the latest block, simulated \(bits per symbol\) no block yet/);
  });

  it("has Run, Pause, Step and Reset, a speed, and every input the task names, each with a name", () => {
    for (const label of ["▶ Run", "⏸ Pause", "⏭ Step", "⏹ Reset"]) expect(PAGE).toContain(`${label}</Button>`);
    for (const name of [
      "Run speed", "Detection", "Modulation variance V_A (SNU)", "Receiver efficiency, trusted", "Electronic noise, trusted (SNU)",
      "The system's own excess noise, at the input (SNU)", "Reconciliation efficiency",
      "Fibre length for the run, the power curve and the fibre (km)", "Symbols in a block (N)",
      "Share of a block disclosed for parameter estimation", "Failure probability of parameter estimation (ε_PE)",
      "Smoothing parameter of the correction (ε̄)", "Failure probability of privacy amplification (ε_PA)",
      "Count the Raman noise of the classical channels set below",
    ]) {
      expect(html, name).toContain(`aria-label="${name.replace(/'/g, "&#x27;")}"`);
    }
    // Each input is on the page once: the run's panel has the receiver's, the panel under it the fibre's.
    expect(html.match(/aria-label="Detection"/g)).toHaveLength(1);
    expect(html.match(/aria-label="Fibre loss \(dB\/km\)"/g)).toHaveLength(1);
  });

  it("starts at Leverrier et al.'s block, and says how its symbols are drawn and from which seed", () => {
    expect(html).toMatch(/aria-label="Symbols in a block \(N\)"[^>]*value="100000000"/);
    expect(html).toMatch(/aria-label="Share of a block disclosed for parameter estimation"[^>]*value="0\.5"/);
    expect(shown).toMatch(/A block of 100,000,000 symbols discloses 50,000,000 and keeps 50,000,000/);
    expect(shown).toMatch(/The leading 400 disclosed symbols of a block are drawn one by one, for the phase-space figure, and the sums of the other 49,999,600 are drawn at once from their exact distributions/);
    expect(shown).toMatch(/Seed \d+, drawn for this visit: add \?seed=\d+ to the address to run the same blocks again\./);
  });

  it("labels each of its four plots simulated or the model's, and the Wigner function as no measurement", () => {
    for (const title of [
      "Phase space: sent and measured, the latest block (simulated)", "The estimates, block by block (simulated)",
      "The state that reaches Bob: its Wigner function (the model's, not a measurement)",
      "Key rate against fibre length: finite size and asymptotic (model)",
    ]) expect(shown).toContain(title);
    expect(shown).toMatch(/An illustration computed from the model's Gaussian parameters, not a measurement and not a reconstruction from the symbols/);
  });

  it("says what it leaves out, where it departs from its source, and sends the reader to /e2e for what a key is used for", () => {
    expect(shown).toMatch(/no pilot, no phase recovery, no digitiser/);
    expect(shown).toMatch(/Under collective attacks and a Gaussian channel, as the sources assume; not a composable proof, and not one against general attacks\./);
    expect(shown).toMatch(/Where the page departs from its source\. Leverrier et al\. evaluate the Holevo bound at the lowest t of the confidence region/);
    expect(shown).toMatch(/three bounds, which hold together except with probability 3·ε_PE\/2 at most/);
    expect(shown).toMatch(/no key is made, held or delivered\. What a key manager and a tunnel do with keys is simulated on \/e2e/);
    expect(RUN.panel).toMatch(/<Link to="\/e2e">\/e2e<\/Link>/);
  });

  it("delivers no key: no key identifier, no SAE, no key-delivery interface, in the run's files or on the page", () => {
    for (const [name, src] of Object.entries(RUN)) {
      expect(src, name).not.toMatch(/key_?ID|keyId|\bSAE\b|ETSI|enc_keys|dec_keys|\/api\/v1\/keys/i);
    }
    for (const s of [shown, shownD]) expect(s).not.toMatch(/key ID|\bSAE\b/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, SVG, STEPS, MODEL, ...Object.values(RUN)]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("starts no timer or frame of its own: the run's one interval is its runner's", () => {
    for (const src of [PAGE, SVG, STEPS, RUN.panel, RUN.svg, RUN.hook, RUN.engine, RUN.worker, RUN.view, RUN.figures]) {
      expect(src).not.toMatch(/requestAnimationFrame|setInterval|setTimeout/);
    }
    // The runner sets its interval through the timers it is given, in two places, and clears it in one.
    expect(RUN.runner.match(/this\.timers\.setInterval\(/g)).toHaveLength(2);
    expect(RUN.runner.match(/this\.timers\.clearInterval\(/g)).toHaveLength(1);
    expect(RUN.runner).not.toMatch(/requestAnimationFrame|setTimeout/);
  });

  it("ends the run with the page: the hook disposes of its runner and ends its Worker when the page is left", () => {
    expect(RUN.hook).toMatch(/return \(\) => \{\s+r\.dispose\(\);\s+runner\.current = null;\s+worker\?\.terminate\(\);/);
    expect(RUN.hook).toMatch(/new Worker\(new URL\("\.\.\/lib\/sim\/cvqkdRun\.worker\.ts", import\.meta\.url\), \{ type: "module" \}\)/);
  });
});

describe("the wording", () => {
  it("does not say first, record, compliant, certified or immune, anywhere a reader can see", () => {
    for (const s of [shown, shownD]) expect(s).not.toMatch(/\b(the first|record|compliant|certified|immune|unconditional)\b/i);
  });

  it("says the Raman noise is Eve's and the receiver is trusted, and names the clause that asks for it", () => {
    expect(shown).toMatch(/The noise is Eve's, the receiver is not\./);
    expect(shown).toMatch(/ETSI GR QKD 003 section 5\.2\.5/);
    expect(shownD).toMatch(/No ETSI or ITU-T document sets a launch power, a channel plan or a Raman budget for QKD in a shared fibre/);
    expect(shownD).toMatch(/Nothing here is a claim of conformance to either\./);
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
    const boxes = (src: string) => src.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    // Three more than the tables: each tab's layered figure scrolls in its own named box too; the physical layer's
    // figure scrolls in one of its own panel's.
    expect(boxes(PAGE)).toBe(PAGE.match(/<table/g)!.length + 3);
    expect(read("../components/FibreLayerPanel.tsx")).toMatch(/<ScrollRegion aria-label="The physical layer: the fibre and what shares it">/);
    // The run's panel has two: its optics' and its figure's; its run log is RunLogTable's table, in a box of its own.
    expect(boxes(RUN.panel)).toBe((RUN.panel.match(/<table/g) ?? []).length + 2);
    const log = read("../components/RunLogTable.tsx");
    expect(log.match(/<table/g)).toHaveLength(1);
    expect(log).toMatch(/<ScrollRegion aria-label=\{RUN_LOG_TITLE\}>\s+<table/);
  });

  it("draws the wide figure no narrower than its text can be read at, in a box of its own that scrolls, and the narrow one as it fits", () => {
    expect(RUN.panel).toMatch(/<ScrollRegion aria-label="The run's figure">\s+<div style=\{\{ minWidth: narrow \? undefined : FIGURE_MIN_PX \}\}>\s+<CvQkdRunSvg/);
    // 11 of the wide figure's 880 units is its smallest text: 8.8 px at 704 px.
    expect(FIGURE_MIN_PX).toBe(704);
    expect(RUN.svg).toMatch(/const W = 880;/);
    expect(RUN.svg).toMatch(/W, H: 332, font: 12,/);
    expect(RUN.svg).toMatch(/fontSize=\{v\.font - 1\}/);
  });

  it("stacks the run's cards and plots in one column, and lets no select be wider than its column", () => {
    expect(RUN.panel.match(/gridTemplateColumns: narrowColumns\(narrow, /g)).toHaveLength(2);
    for (const src of [RUN.panel, PAGE]) {
      const selects = src.split("<select").slice(1).map((rest) => rest.slice(0, rest.indexOf("</select>")));
      expect(selects.length).toBeGreaterThanOrEqual(src === PAGE ? 2 : 1);
      for (const select of selects) expect(select).toMatch(/maxWidth: "100%", minWidth: 0/);
    }
  });
});

describe("what a tab folds away (checklist row 4.3.20)", () => {
  const folds = (h: string) => [...h.matchAll(/<details[^>]*>(.*?)<\/details>/gs)].map((m) => m[1]);
  /** What a reader sees with every fold closed, its line included. */
  const open = (tab: string) => words(at(tab).replace(/<details[^>]*>(<summary[^>]*>.*?<\/summary>).*?<\/details>/gs, "$1")).replace(/ ([.,;:])/g, "$1");
  const TAB_D = ["The excess noise, part by part", "The 6 results, one by one, with their conditions and sources",
    "The 5 points, one by one, with their conditions and source", "The 37 measurements, grouped, with their conditions and source"];

  it("is closed, and is what this names on each tab", () => {
    const lines = (tab: string, closed: string) => [...at(tab).matchAll(/<details([^>]*)><summary[^>]*>(.*?)<\/summary>/g)]
      .filter((m) => / open/.test(m[1]) !== (closed === "closed")).map((m) => words(m[2]).trim());
    expect(lines("a", "closed")).toEqual(["How a block and its rate are computed, equation by equation, and the sources",
      "The 16 values of β, one by one, and where the two columns come from", "The live keys as ETSI GS QKD 014's Key Container (0 key(s))"]);
    expect(lines("b", "closed")).toEqual([]);
    expect(lines("c", "closed")).toEqual(["The bounds, covariance elements and entropies behind the two rates"]);
    expect(lines("d", "closed")).toEqual(TAB_D);
    // The Key Lab's settings are controls, and open.
    expect(TABS.map((tab) => lines(tab, "open"))).toEqual([["Template and pool settings"], [], [], []]);
  });

  it("is no statement of what a result assumes or leaves out", () => {
    // What qualifies a result of tab A, B or C stands on that tab too, outside every fold.
    for (const tab of TABS) for (const s of [/Simulation, not measurement\./, /None of it is measured, a composable security proof/,
      /The Raman noise is counted as the eavesdropper's.*the GG02 receiver's efficiency and electronic noise are trusted/,
      /Every classical channel scatters with the same coefficient.*amplifier noise are left out/,
      /A receiver that also takes in its image band, as an RF heterodyne does, sees about twice that/]) expect(open(tab), `${tab}: ${s}`).toMatch(s);
    expect(open("c")).toMatch(/with this page's assumption, not its paper's, which gives no model of Raman noise/);
    for (const s of [/and not a ranking: protocols, receivers, fibres and key lengths differ/, /Tab A's run is not this analysis: its rate is not composable/,
      /a discrete modulation, which this page does not compute/]) expect(open("d"), String(s)).toMatch(s);
    for (const s of [/What the rate rests on\. Under collective attacks and a Gaussian channel, as the sources assume; not a composable proof, and not one against general attacks\./,
      /no pilot, no phase recovery, no digitiser/, /Where the page departs from its source\./, /What is not run\./, /What it is not\. Both columns are simulations/,
      /This page does not decode/]) expect(open("a"), String(s)).toMatch(s);
    // "Read these together" says what the curves leave out: nothing of it is folded.
    const together = PAGE.slice(PAGE.indexOf('title="Read these together"'));
    expect(together.slice(0, together.indexOf("</Panel>"))).not.toContain("<details");
  });

  it("stands under a line that gives its result, from the same values as the table", () => {
    const cellsOf = (tab: string, first: string) => [...folds(at(tab)).find((f) => f.includes(first))!.matchAll(/<tr>(.*?)<\/tr>/gs)]
      .map((r) => [...r[1].matchAll(/<td[^>]*>(.*?)<\/td>/gs)].map((c) => words(c[1]).trim()));
    const noise = cellsOf("d", "The excess noise, part by part").filter((r) => r.length === 2);
    const line = /Key rate at (\d+) km: (.+?) without the classical channels, (.+?) with them\. The excess noise with them is ([\d.e-]+) SNU/.exec(open("d"))!;
    expect(noise.map((r) => r[1])).toContain(line[4]);
    const twoWay = cellsOf("c", "behind the two rates");
    const rate = (name: string) => twoWay.find((r) => r[0]?.startsWith(name))![1];
    expect(open("c")).toContain(`At these parameters the key rate is ${rate("Ideal asymptotic rate")} bits per symbol in the ideal scenario`);
    expect(open("c")).toContain(`and ${rate("Finite-size key rate")} bits per symbol with the coefficients set and the finite size.`);
    // The reported results' line repeats two of the table's: they must stay the table's.
    const reported = words(folds(at("d")).find((f) => f.includes("The 6 results, one by one"))!);
    expect(open("d")).toMatch(/6 results others report, five from experiments and one from a simulation\. Those with a key rate go from 0\.49 kbit\/s over 75 km \(Gaussian modulation, finite size\) to 986 kbit\/s over 20 km \(discrete modulation\)\./);
    expect(reported).toMatch(/0\.49 kbit\/s at 75 km/);
    expect(reported.match(/A simulation, not an experiment/g)).toHaveLength(1);
    const rates = [...reported.matchAll(/([\d.]+) kbit\/s/g)].map((m) => Number(m[1]));
    expect([Math.min(...rates), Math.max(...rates)]).toEqual([0.49, 986]);
  });
});
