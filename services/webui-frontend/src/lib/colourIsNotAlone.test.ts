/**
 * What a colour says is also said without it (WCAG 2.2, success criterion 1.4.1): two curves differ in their dash or their points, and a state in its
 * height, its dash or a mark. On 2026-12-30 a reading of all figures found 24 places where a red-green blind reader, or a print in grey, lost
 * something. The charts are read in the browser by scripts/webui_layout_sweep.mjs. Checklist row 4.2.13.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { rateCurves } from "../components/RateAgainstLength";
import RunStatusStrip, { tickTone } from "../components/RunStatusStrip";
import TopologyPresetSvg from "../components/TopologyPresetSvg";
import { BUNDLED_PARAMS } from "./sim/keyrate";
import { ProtocolLabSim, type ProtocolLabState } from "./sim/protocolLabSim";
import { presetById } from "./sim/protocolLab/publishedNetworks";
import { RunSeeds } from "./sim/runSeed";
import { DOWN_MARK } from "./sim/protocolLab/view";
import { CV_CURVE_SYMBOLS, DV_CURVE_SYMBOLS } from "./sim/qkdFamilies";

const distinct = (xs: readonly unknown[]) => new Set(xs).size === xs.length;
const atRest = (): ProtocolLabState => {
  let last!: ProtocolLabState;
  new ProtocolLabSim((s) => { last = s; }, { seeds: new RunSeeds(3), newKsid: () => "ksid", presetId: "cambridge-2019" }).dispose();
  return last;
};

describe("a colour is not the only sign", () => {
  it("curves: each has a dash or a point of its own", () => {
    expect(distinct(Object.values(DV_CURVE_SYMBOLS))).toBe(true);
    expect(distinct(Object.values(CV_CURVE_SYMBOLS))).toBe(true);
    expect(distinct(rateCurves({ ...BUNDLED_PARAMS, intensitySignalMu: 0.4 }, BUNDLED_PARAMS).map((c) => c.dash))).toBe(true);
  });
  it("the history of ticks: each outcome has a height of its own", () => {
    const tick = (route: string, delivered: number, unmet: number) => ({ tick: route.length + delivered + unmet, route, delivered_bits: delivered, unmet_bits: unmet });
    const history = [tick("a", 256, 0), tick("ab", 256, 256), tick("", 0, 256), tick("abc", 0, 0)];
    const html = renderToStaticMarkup(createElement(RunStatusStrip, { state: { ...atRest(), history } as never, stepIndex: null, routeJustChanged: false }));
    const tall = history.map((h) => new RegExp(`height="([^"]+)" fill="${tickTone(h as never)}"`).exec(html.split('aria-label="The latest')[1])?.[1]);
    expect(tall.every(Boolean) && distinct(tall)).toBe(true);
  });
  it("a node that is down: dashed, and marked with a cross", () => {
    const preset = presetById("cambridge-2019"), s = atRest(), id = preset.nodes[0].id;
    const draw = (downNodes: string[]) => renderToStaticMarkup(createElement(TopologyPresetSvg, { preset, links: s.links, route: s.route, downNodes, accounting: s.accounting }));
    const box = (html: string) => html.slice(html.lastIndexOf("<rect", html.indexOf(`${preset.nodes[0].label}</text>`)), html.indexOf(`${preset.nodes[0].label}</text>`));
    expect(box(draw([id]))).toMatch(new RegExp(`stroke-dasharray.*${DOWN_MARK}`));
    expect(box(draw([]))).not.toMatch(new RegExp(`stroke-dasharray|${DOWN_MARK}`));
  });
});
