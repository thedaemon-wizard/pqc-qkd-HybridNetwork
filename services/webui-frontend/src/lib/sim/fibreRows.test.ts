/**
 * The physical layer's rows (lib/sim/fibreRows.ts) are the runs' own models: tab A's and tab B's fibres the one-way
 * Raman model, tab B's second fibre read relative to its own signal, tab C's this page's assumption; and the figure
 * (components/FibreLayerSvg.tsx) draws what the rows say, in both layouts, without text running off it.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import FibreLayerSvg, { FIBRE_DOTS, litFor, multiplexLine, rowLines, wrap } from "../../components/FibreLayerSvg";
import { atPower, oneWayRow, roundTripRow } from "./fibreRows";
import { PAGE_DEFAULTS, nullKeyExcessNoise, ramanTerms, rateAt } from "./cvqkdWdm";
import { TWO_WAY_DEFAULTS, idealRateWithLegs, legRaman, rateAt as twoWayRateAt } from "./cvqkdTwoWay";

describe("the physical layer's rows", () => {
  it("tab A's fibre is the one-way model at the set power", () => {
    const r = oneWayRow("a", "The fibre", PAGE_DEFAULTS, 20, "Alice", "Bob", 0.02);
    const [f, b] = ramanTerms(PAGE_DEFAULTS, 20);
    expect(r.legs[0]).toMatchObject({ from: "Alice", to: "Bob", withNoise: f, againstNoise: b, own: PAGE_DEFAULTS.xi0,
                                      nullKey: nullKeyExcessNoise(PAGE_DEFAULTS, 20), estimate: 0.02 });
    expect(f).toBeCloseTo(0.0132, 4);
    expect([r.channelsAB, r.channelsBA]).toEqual([1, 0]);
    expect(r.readout).toContain(`${rateAt(PAGE_DEFAULTS, 20, true).toPrecision(3)} bits per symbol`);
    expect(r.readout).toContain(`${rateAt(PAGE_DEFAULTS, 20, false).toPrecision(3)} bits per symbol without the classical channels`);
  });

  it("tab B's second fibre reads the same inputs relative to its own signal, Bob to Alice", () => {
    const p = { ...PAGE_DEFAULTS, forwardChannels: 2, backwardChannels: 1 };
    const ab = oneWayRow("ab", "Fibre 1", p, 30, "Alice", "Bob");
    const ba = oneWayRow("ba", "Fibre 2", p, 30, "Bob", "Alice");
    expect([ab.channelsAB, ab.channelsBA]).toEqual([2, 1]);
    expect([ba.channelsAB, ba.channelsBA]).toEqual([1, 2]);
    expect(ba.legs[0].withNoise).toBe(ab.legs[0].withNoise);
    expect(ba.legs[0].againstNoise).toBe(ab.legs[0].againstNoise);
  });

  it("the what-if power changes only the power", () => {
    expect(atPower(PAGE_DEFAULTS, null)).toBe(PAGE_DEFAULTS);
    expect(atPower(PAGE_DEFAULTS, 10)).toEqual({ ...PAGE_DEFAULTS, powerDbm: 10 });
  });

  it("tab C's fibre is this page's assumption, and with no classical channel it is the paper's ideal rate exactly", () => {
    const r = roundTripRow("c", "The fibre", TWO_WAY_DEFAULTS, PAGE_DEFAULTS);
    const [xiF, xiR] = legRaman(TWO_WAY_DEFAULTS, PAGE_DEFAULTS);
    expect(r.legs.map((l) => `${l.from}-${l.to}`)).toEqual(["Bob-Alice", "Alice-Bob"]);
    expect(r.legs[0].withNoise + r.legs[0].againstNoise).toBeCloseTo(xiF, 15);
    expect(r.legs[1].withNoise + r.legs[1].againstNoise).toBeCloseTo(xiR, 15);
    expect(r.rates.with).toBe(idealRateWithLegs(TWO_WAY_DEFAULTS, [TWO_WAY_DEFAULTS.eps + xiF, TWO_WAY_DEFAULTS.eps + xiR]));
    expect(r.rates.with!).toBeLessThan(r.rates.without!);
    expect(r.readout).toContain("This page's assumption, not the paper's");
    const dark = roundTripRow("c", "The fibre", TWO_WAY_DEFAULTS, { ...PAGE_DEFAULTS, forwardChannels: 0, backwardChannels: 0 });
    expect(dark.rates.with).toBe(twoWayRateAt(TWO_WAY_DEFAULTS, "ideal"));
    expect(dark.rates.with).toBe(dark.rates.without);
  });
});

describe("the physical layer's figure", () => {
  const rowA = oneWayRow("a", "The fibre: the quantum signal Alice to Bob, 20 km", PAGE_DEFAULTS, 20, "Alice", "Bob", 0.03);
  const rowC = roundTripRow("c", "The fibre, there and back", TWO_WAY_DEFAULTS, { ...PAGE_DEFAULTS, backwardChannels: 1 });

  it("draws each row, its legs and their gauges, and says it is a simulation", () => {
    const html = renderToStaticMarkup(createElement(FibreLayerSvg, { svgId: "x-a", rows: [rowA, rowC], narrow: false, reducedMotion: false, whatIf: null }));
    expect(html).toContain('data-rows="2"');
    expect(html).toContain("A simulation in your browser, not a measurement");
    expect(html.match(/data-gauge=/g)).toHaveLength(3);
    expect(html.match(/data-quantum-leg=/g)).toHaveLength(3);
    expect(html).toContain("this block&#x27;s estimate");
    expect(html).toContain("with the return leg, against the forward leg");
    expect(html).toContain(multiplexLine(0, 1).slice(0, 40));
  });

  it("gathers the noise against a leg at that leg's receiver: Bob's end for Alice to Bob, Alice's for Bob to Alice", () => {
    const html = renderToStaticMarkup(createElement(FibreLayerSvg, { svgId: "x-c", rows: [rowC], narrow: false, reducedMotion: false, whatIf: null }));
    const xs = (leg: string) => [...html.matchAll(new RegExp(`data-leg-noise="${leg}">(.*?)</g>`, "g"))][0][1]
      .match(/<circle[^>]*fill="[^"]*"[^>]*>/g)!.slice(FIBRE_DOTS).map((c) => Number(/cx="([0-9.]+)"/.exec(c)![1]));
    const mean = (a: number[]) => a.reduce((s, x) => s + x, 0) / a.length;
    expect(mean(xs("Alice-Bob"))).toBeGreaterThan(360);
    expect(mean(xs("Bob-Alice"))).toBeLessThan(360);
  });

  it("lights a leg's dots by the room its key leaves, or by the system's own noise on tab C", () => {
    expect(litFor(0, { own: 0.01, nullKey: 0.1 })).toBe(0);
    expect(litFor(0.045, { own: 0.01, nullKey: 0.1 })).toBe(Math.round(FIBRE_DOTS / 2));
    expect(litFor(1, { own: 0.01, nullKey: 0.1 })).toBe(FIBRE_DOTS);
    expect(litFor(0.05, { own: 0.1, nullKey: null })).toBe(Math.round(FIBRE_DOTS / 2));
  });

  it("wraps its text to the layout, and names the what-if power as not a time sequence", () => {
    for (const narrow of [false, true]) {
      const t = rowLines(rowC, narrow);
      for (const line of [...t.etsi, ...t.readout]) expect(line.length).toBeLessThanOrEqual(narrow ? 46 : 108);
    }
    expect(wrap("a b c", 3)).toEqual(["a b", "c"]);
    const html = renderToStaticMarkup(createElement(FibreLayerSvg, { svgId: "x-a", rows: [rowA], narrow: true, reducedMotion: true, whatIf: 10 }));
    expect(html).toContain('data-layout="narrow"');
    expect(html).toContain("What if each classical channel were at +10 dBm");
    expect(html).toContain("not a time sequence");
    expect(html).not.toContain("opacity 320ms");
  });
});
