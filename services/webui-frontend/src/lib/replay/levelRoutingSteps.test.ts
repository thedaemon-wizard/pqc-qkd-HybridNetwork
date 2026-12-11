/**
 * The level-routing replay (levelRoutingSteps.ts): one step per decision whose routes differ, each saying both
 * routes and what each can relay, and the band under the figure wrapped to its width (checklist row 4.4c.31).
 */
import { describe, expect, it } from "vitest";

import { compareRouting, LEVEL_TABLES } from "../sim/protocolLab/levelRouting";
import { LEVEL_ROUTING_BAND, levelRoutingBand } from "../sim/protocolLab/levelRoutingView";
import { PRESETS, presetById } from "../sim/protocolLab/publishedNetworks";
import { EDGE_FONT_PX } from "../sim/protocolLab/view";
import {
  exampleBand, formatBitRate, formatBits, formatShare, levelRoutingSteps, routeText, wrapWords,
} from "./levelRoutingSteps";

const tokyo = presetById("tokyo-2010");

describe("numbers as the replay writes them", () => {
  it("writes bits to three significant figures in the unit they read best in", () => {
    expect(formatBits(2810)).toBe("2.81 kbit");
    expect(formatBits(255_463_296)).toBe("255 Mbit");
    expect(formatBits(999)).toBe("999 bit");
    expect(formatBits(1_000_000)).toBe("1 Mbit");
    expect(formatBits(1_554_321)).toBe("1.55 Mbit");
    expect(formatBits(999.7)).toBe("1 kbit");
    expect(formatBits(999_700)).toBe("1 Mbit");
    expect(formatBitRate(12.7)).toBe("12.7 bit/s");
    expect(formatBitRate(2_580_000)).toBe("2.58 Mbit/s");
  });

  it("writes a small share with two significant figures, so it never reads 0 %", () => {
    expect(formatShare(0.0004)).toBe("0.04 %");
    expect(formatShare(0.074)).toBe("7.4 %");
    expect(formatShare(0.5)).toBe("50 %");
    expect(formatShare(1)).toBe("100 %");
  });

  it("wraps words to a width, and keeps a longer word whole", () => {
    expect(wrapWords("a bb ccc dddd", 6)).toEqual(["a bb", "ccc", "dddd"]);
    expect(wrapWords("averyveryveryverylongword x", 5)).toEqual(["averyveryveryverylongword", "x"]);
    expect(routeText(tokyo, ["K1", "K2", "O2"])).toBe("Koganei-1 > Koganei-2 > Otemachi-2");
  });
});

describe("the steps", () => {
  it.each(LEVEL_TABLES.map((t) => t.id))("on Tokyo with the %s table: one per decision whose routes differ", (table) => {
    const c = compareRouting(tokyo, { table });
    const steps = levelRoutingSteps(tokyo, c);
    expect(steps).toHaveLength(c.examples.length);
    expect(steps.length).toBe(8);
    steps.forEach((s, i) => {
      const d = c.examples[i].decision;
      expect(s.label).toBe(`Draw ${d.trial + 1}: ${routeText(tokyo, [d.from])} to ${routeText(tokyo, [d.to])}`);
      expect(s.text).toContain(`By the numbers: ${routeText(tokyo, d.byNumbers.nodes)}`);
      expect(s.text).toContain(`By the levels: ${routeText(tokyo, d.byLevels.nodes)}`);
      expect(s.text).toContain(`weakest level ${d.byLevels.weakestLevel}, on ${d.byLevels.weakestLevelLink}`);
      expect(s.text).toContain(formatShare(d.share));
      expect([...s.lights].sort()).toEqual([...new Set([...d.byNumbers.linkIds, ...d.byLevels.linkIds])].sort());
    });
  });

  it("has nothing to replay where no pair has a choice", () => {
    const thuringia = presetById("thuringia-2026");
    expect(levelRoutingSteps(thuringia, compareRouting(thuringia, { table: "three" }))).toEqual([]);
  });
});

describe("the band under the figure", () => {
  it("says first that it is a simulation, then both routes, in node ids", () => {
    const ex = compareRouting(tokyo, { table: "three" }).examples[0];
    const band = levelRoutingBand(tokyo, ex, false);
    expect(band[0]).toEqual({ text: LEVEL_ROUTING_BAND, tone: "note" });
    expect(band.find((l) => l.tone === "numbers")!.text).toMatch(new RegExp(`^Numbers: ${ex.decision.byNumbers.nodes.join(" > ")}:`));
    expect(band.find((l) => l.tone === "levels")!.text).toMatch(new RegExp(`^Levels: ${ex.decision.byLevels.nodes.join(" > ")}:`));
    expect(levelRoutingBand(tokyo, undefined, false)).toEqual([{ text: LEVEL_ROUTING_BAND, tone: "note" }]);
    expect(levelRoutingBand(tokyo, ex, true)).toEqual([{ text: "Simulation in your browser", tone: "note" }]);
  });

  it("fits every line of every replayed decision inside the figure, on every layout and table", () => {
    // Capitals are about 0.66 em wide at most in the page's font, the width the band is wrapped to; the note, in lower
    // case, about 0.58 em at most (view.ts sizes the captions' plates at 0.56).
    for (const preset of PRESETS) {
      for (const { id } of LEVEL_TABLES) {
        for (const ex of compareRouting(preset, { table: id }).examples) {
          for (const line of levelRoutingBand(preset, ex, false)) {
            const em = line.tone === "note" ? 0.58 : 0.66;
            expect(line.text.length * em * EDGE_FONT_PX, `${preset.meta.id} ${line.text}`).toBeLessThanOrEqual(preset.viewBox[0]);
          }
          const b = exampleBand(ex, 1000);
          expect(b.numbers).toHaveLength(1);
          expect(b.levels).toHaveLength(1);
        }
      }
    }
  });
});
