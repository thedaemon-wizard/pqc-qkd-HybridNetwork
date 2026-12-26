/**
 * /cv-qkd's four tabs (docs/keyrate.md sections 10.12 and 10.13): the labels the owner named, the tab order and
 * keyboard navigation, the Key Lab inside tab A rather than a tab of its own, the panels' honest limits, the curves and
 * the reported results on tab D alone, and one id per element on every tab.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

vi.mock("react-plotly.js", () => ({ default: () => null }));

import CvQkdLab, { COEX_FIBRE_LABEL, COEX_ONE_WAY_NOTE, COEX_TWO_WAY_NOTE } from "../pages/CvQkdLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("../pages/CvQkdLab.tsx");
const TWO_WAY_PANEL = read("./CvQkdTwoWayPanel.tsx");
const TWO_LINK_PANEL = read("./CvQkdTwoLinkPanel.tsx");
const CLASSICAL = read("./ClassicalKeyAssignment.tsx");
const LAYERS = read("./QkdnLayersFigure.tsx");
const RUN = read("./CvQkdRunSvg.tsx");
const TWO_LINK = read("./CvQkdTwoLinkSvg.tsx");
const TWO_WAY = read("./CvQkdTwoWaySvg.tsx");
const REPRO_HOOK = read("./useTwoWayReproduction.ts");
const FIBRE = read("./FibreLayerSvg.tsx");
const ICONS = read("./CvQkdArchitectureIcons.tsx");

const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(CvQkdLab)));
const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&")
  .replace(/\s+/g, " ");

describe("the four tabs", () => {
  it("names the tabs as the owner named them, in order a, b, c, d", () => {
    expect(PAGE).toContain('t === "a" ? "Single-direction CV-QKD + two-way classical communication"');
    expect(PAGE).toContain('t === "b" ? "Single-direction CV-QKD x 2 links (opposite directions)"');
    expect(PAGE).toContain('t === "c" ? "Two-way CV-QKD (two-way quantum layer)"');
    expect(PAGE).toContain('tabAfterKey<TabId>(["a", "b", "c", "d"], t, e.key)');
    expect([...html.matchAll(/role="tab" [^>]*>([^<]+)</g)].map((m) => m[1])).toEqual([
      "Single-direction CV-QKD + two-way classical communication", "Single-direction CV-QKD x 2 links (opposite directions)",
      "Two-way CV-QKD (two-way quantum layer)", "Key rate and reported results"]);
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

  it("reads the tab from ?tab=a|b|c|d with a as the default", () => {
    for (const [address, tab] of [["", "a"], ["?tab=a", "a"], ["?tab=b", "b"], ["?tab=c", "c"], ["?tab=d", "d"], ["?tab=e", "a"], ["?tab=", "a"]]) {
      const page = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [`/cv-qkd${address}`] }, createElement(CvQkdLab)));
      expect([...page.matchAll(/role="tabpanel" id="([^"]+)"/g)].map((m) => m[1]), address).toEqual([`cvqkd-panel-${tab}`]);
      expect(page, address).toContain(`aria-selected="true" id="cvqkd-tab-${tab}"`);
    }
    expect(PAGE).toMatch(/if \(next === "a"\) q\.delete\("tab"\); else q\.set\("tab", next\);/);
  });

  it("the shared run bar drives the three runs, tab C's a stage a tick, and no sweep over power", () => {
    expect(PAGE).toMatch(/function runAll\(\) \{ pressed\("run"\); run\.run\(\); runB\.run\(\); stageRun\.run\(\); \}/);
    expect(PAGE).toMatch(/function pauseAll\(\) \{ pressed\("pause"\); run\.pause\(\); runB\.pause\(\); stageRun\.pause\(\); \}/);
    expect(PAGE).toMatch(/function stepAll\(\) \{ pressed\("step"\); run\.step\(\); runB\.step\(\); stageRun\.step\(\); \}/);
    expect(PAGE).toMatch(/function resetAll\(\) \{ pressed\("reset"\); run\.reset\(\); runB\.reset\(\); stageRun\.reset\(\); \}/);
    expect(PAGE).not.toContain("twoWayBlocks");
    // the what-if power is the physical layer's own control, a state of its own
    expect(PAGE).toMatch(/const \[whatIf, setWhatIf\] = useState<number \| null>\(null\);/);
  });
});

describe("each tab's status line and run log", () => {
  for (const tab of ["a", "b", "c"]) {
    it(`tab ${tab} says it is stopped before Run, in a status line, and shows an empty run log under its figure`, () => {
      const page = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [`/cv-qkd?tab=${tab}`] }, createElement(CvQkdLab)));
      expect(page).toMatch(new RegExp(`<div role="status" data-run-status="${tab}" data-status="stopped"[^>]*><span>Stopped\\. Press Run or Step\\.</span></div>`));
      expect(page).toContain(`data-run-log="${tab}" data-run-log-rows="0"`);
      expect(page).toContain("Run log (last 10)");
      expect(page.indexOf(`data-run-status="${tab}"`)).toBeLessThan(page.indexOf(`data-run-log="${tab}"`));
    });
  }

  it("draws the block or stage after Running for the eye only, so the line speaks when the run starts, pauses or stops", () => {
    expect(PAGE).toContain('const said = text.startsWith("Running") ? "Running" : text;');
    expect(PAGE).toContain('<span>{said}</span>{said !== text && <span aria-hidden="true">{text.slice(said.length)}</span>}');
  });

  it("says on tab C that its stages are the model's and that a per-block Monte Carlo is not part of it", () => {
    const c = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: ["/cv-qkd?tab=c"] }, createElement(CvQkdLab)));
    expect(c).toContain("data-two-way-no-monte-carlo");
    expect(c).toContain("A per-block Monte Carlo of the two-way scheme is not part of this tab yet: it is planned as separate, pre-registered work.");
    expect(c).toContain('data-stage="0"');
  });
});

describe("the architecture icons", () => {
  it("draws icons in every CV-QKD figure and keeps them clear of the text", () => {
    for (const src of [LAYERS, RUN, TWO_LINK, TWO_WAY, FIBRE]) expect(src).toContain("CvQkdIcon");
    // The layered figure: applications, key managers, a controller, and the QKD modules (laser and detector, or on
    // tab C a beam splitter and a laser)
    for (const kind of ['"tunnel"', '"key"', '"node"', '"laser"', '"detector"', '"beamSplitter"']) expect(LAYERS).toContain(kind);
    expect(RUN).toContain('STAGE_ICON'); expect(RUN).toContain('alice: "laser"'); expect(RUN).toContain('store: "rack"');
    expect(TWO_LINK).toContain('icon: "laser"'); expect(TWO_LINK).toContain('icon: "fibre"'); expect(TWO_LINK).toContain('icon: "detector"');
    expect(TWO_WAY).toContain('icon: "beamSplitter"'); expect(TWO_WAY).toContain('icon: "detector"');
    // Bob's receiver as the paper draws it: a T_B = 1/2 splitter feeding two detectors
    expect(TWO_WAY).toContain('icon: "heterodyne"'); expect(ICONS).toContain('kind === "heterodyne"');
    expect(FIBRE).toContain('kind="person"');
    expect(ICONS).toContain('data-icon={kind}');
  });
});

describe("tab C's honest limits", () => {
  it("says what is computed, that each matrix is checked to be physical, and Eq. (7)'s n/N", () => {
    expect(TWO_WAY_PANEL).toMatch(/Holevo bound Eqs\. \(24\)-\(31\)/);
    expect(TWO_WAY_PANEL).toMatch(/Each covariance matrix is checked to be physical, its symplectic\s+eigenvalues all at least 1/);
    expect(TWO_WAY_PANEL).toMatch(/Eq\. \(7\) multiplies all three terms by\s+n\/N/);
    expect(TWO_WAY_PANEL).toMatch(/The paper gives neither m nor ε_PE; m = N\/2 and ε_PE = 1e-10\s+are this page's choices/);
    expect(TWO_WAY_PANEL).toMatch(/Nothing is\s+measured, no light is\s+sent, and no key is made/);
    expect(TWO_WAY_PANEL).toContain("arXiv:2601.19348v1");
  });

  it("lists the equations the module computes", () => {
    expect(TWO_WAY_PANEL).toMatch(/Eqs\. \(2\), \(6\), \(8\), \(13\)-\(14\), \(15\)-\(16\),\s+\(17\)-\(18\), \(20\)-\(21\), \(23\) and the Holevo bound Eqs\. \(24\)-\(31\)/);
  });

  it("sets this model's longest fibre and tolerable excess noise beside the reported points, and names the ideal scenario", () => {
    for (const k of ["idealMaxKm", "practicalMaxKm", "tolerableEpsAt30Km", "tolerableEpsAt50Km"]) {
      expect(TWO_WAY_PANEL).toContain(`data-reproduced="${k}"`);
    }
    expect(TWO_WAY_PANEL).toContain("ideal scenario (ηm = 1, asymptotic; Fig. 3)");
    expect(TWO_WAY_PANEL).toMatch(/the reported points are the authors' simulation\s+results, read from their text/);
    expect(TWO_WAY_PANEL).toMatch(/not computed here: the one-way coherent-state heterodyne protocol/);
  });

  it("offers a 3D sketch that loads three.js only when asked for", () => {
    expect(TWO_WAY_PANEL).toContain('const TwoWay3dView = lazy(() => import("./TwoWay3dView"));');
    const page = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: ["/cv-qkd?tab=c"] }, createElement(CvQkdLab)));
    expect(page).toContain("Show the layout in 3D (simple shapes)");
    expect(page).not.toContain("data-two-way-3d");
  });

  it("computes the reproduction in a Web Worker, and says so until the reply comes", () => {
    expect(REPRO_HOOK).toMatch(/new Worker\(new URL\("\.\.\/lib\/sim\/cvqkdTwoWay\.worker\.ts", import\.meta\.url\), \{ type: "module" \}\)/);
    expect(TWO_WAY_PANEL).toContain("useTwoWayReproduction(params)");
    expect(TWO_WAY_PANEL).not.toContain("twoWayReproduction(");
    const page = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: ["/cv-qkd?tab=c"] }, createElement(CvQkdLab)));
    expect(page).toContain('data-reproduction-state="computing"');
    expect(page).toContain("computing in a Web Worker");
  });

  it("tab B says the two links are independent and what each reported experiment is", () => {
    expect(TWO_LINK_PANEL).toMatch(/Each lane is one direction only/);
    expect(TWO_LINK_PANEL).toMatch(/No quantum state goes round a fibre: this is not the round-trip\s+protocol of tab C/);
    expect(TWO_LINK_PANEL).toContain("Total secret key rate of the whole network, not per user");
    expect(TWO_LINK_PANEL).toContain("The outgoing light carries no data");
    expect(TWO_LINK_PANEL).toContain("825.82, 674.46 and 635.95 bit/s");
    expect(TWO_LINK_PANEL).toContain("arXiv:2503.04399");
    expect(TWO_LINK_PANEL).toContain("arXiv:2305.05919");
  });

  it("tab A's key flow follows SD-KMS's reported layers and says it is a simulation", () => {
    expect(CLASSICAL).toContain("arXiv:2611.15374");
    expect(CLASSICAL).toContain("arXiv:2503.21186");
    expect(CLASSICAL).toMatch(/Consumption stayed below\s+generation/);
    expect(CLASSICAL).toMatch(/a third is this page's reading of that\s+schedule, not the paper's number/);
    expect(CLASSICAL).toMatch(/This is a simulation, not a measurement or a statement about any product/);
    expect(CLASSICAL).toMatch(/no key is sent\s+and no live KME is read/);
  });
});

describe("the classical-channel model on tab D", () => {
  const at = (tab: string) => renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [`/cv-qkd?tab=${tab}`] }, createElement(CvQkdLab)));
  it("has the curves, the reported results and the reported data on tab D alone, and the inputs on every tab", () => {
    for (const shared of ["Key rate against fibre length (asymptotic model)", "Key rate against the classical channels&#x27; power, at 20 km",
      "Read these together", "Reported results, with their conditions", "data-reported-data"]) {
      expect(["a", "b", "c", "d"].filter((tab) => at(tab).includes(shared)), shared).toEqual(["d"]);
    }
    // They set the runs' fibre as well as the curves', once a tab, outside the tab's own panel.
    for (const tab of ["a", "b", "c", "d"]) expect(at(tab).match(/aria-label="Power per classical channel \(dBm\)"/g), tab).toHaveLength(1);
  });

  it("goes on with the runs, says whose block its status line gives, and draws no run", () => {
    const d = at("d");
    expect(d).toContain('data-run-status="d" data-status="stopped"');
    expect(d.replace(/&#x27;/g, "'")).toMatch(/The line above is tab A's run\. The runs of tabs A, B and C go on while this tab is open/);
    expect(d).not.toContain("data-run-log=");
  });

  it("can take fibre 2's length, by a choice on tab D alone, and says there and on tab C which model is whose", () => {
    const tabs = ["a", "b", "c", "d"], c = at("c"), d = at("d");
    expect(tabs.filter((tab) => at(tab).includes(`aria-label="${COEX_FIBRE_LABEL}"`))).toEqual(["d"]);
    expect(d).toContain("Fibre 2, Bob to Alice");
    expect(d.replace(/&#x27;/g, "'")).toContain(COEX_ONE_WAY_NOTE);
    expect(tabs.filter((tab) => at(tab).includes("data-coexistence-two-way-note"))).toEqual(["c"]);
    expect(c.replace(/&#x27;/g, "'")).toContain(COEX_TWO_WAY_NOTE);
    // tab A's run keeps its own Raman terms; the curves' length is the chosen one, in the card and the log too
    expect(PAGE).toContain('const coexLengthKm = coexFibre === "ba" ? lengthBA : lengthKm;');
    expect(PAGE).toContain("<KPI value={fmtNoise(coexRamanF + coexRamanB)}");
    expect(PAGE).toContain("`# at ${coexLengthKm} km: Raman noise ${fmtNoise(coexRamanF)} (with) + ${fmtNoise(coexRamanB)} (against)");
    expect(PAGE).toContain("const runRaman = withClassical ? ramanF + ramanB : 0;");
    expect(PAGE).toContain("ramanTerms(params, lengthKm)");
  });
});

describe("one id per element on every tab", () => {
  const ids = (h: string) => [...h.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
  for (const tab of ["a", "b", "c", "d"]) {
    it(`tab ${tab} uses no id twice`, () => {
      const page = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [`/cv-qkd?tab=${tab}`] }, createElement(CvQkdLab)));
      const all = ids(page);
      const twice = all.filter((x, i) => all.indexOf(x) !== i);
      expect(twice).toEqual([]);
      if (tab === "b") {
        expect(all).toContain("cvqkd-run-svg-ab");
        expect(all).toContain("cvqkd-run-svg-ba");
        // fibre 2's run is Bob's: its figure says so, and names its sender and receiver
        expect(page).toContain('aria-label="The run from Bob to the key store.');
        expect(page).toContain("Gaussian modulation, V_B = ");
      }
    });
  }
});
