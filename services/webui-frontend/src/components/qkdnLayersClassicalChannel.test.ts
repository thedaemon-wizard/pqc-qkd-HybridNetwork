/**
 * The layered figure's classical channel (components/QkdnLayersFigure.tsx, lib/sim/layersContent.ts): Qsync's phase
 * reference goes out with the symbols on tab A, and Qdist carries the protocol's messages, each way its arrow points,
 * only in the part of a step that uses it: in each block of tabs A and B from parameter estimation to the end of
 * reconciliation, at the shares the run figure lights them, and on tab C in stages 7 and 8 and no other. What it
 * carries is written under it in the page's own numbers. The every-tab gate measures the same in a browser
 * (VERIFICATION_CHECKLIST rows 4.4l.54 and 4.4l.55).
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import QkdnLayersFigure, {
  LayerParticles, MESSAGES_PER_SECOND, layersLayout, type LayersContent, type Rail,
} from "./QkdnLayersFigure";
import CvQkdTwoWaySvg from "./CvQkdTwoWaySvg";
import {
  CLASSICAL_STAGE_NUMBERS, layersForTabA, layersForTabB, layersForTabC, qdistAtStage, qdistInBlock,
} from "../lib/sim/layersContent";
import { NETWORK_DEFAULTS } from "../lib/sim/classicalKeyAssignment";
import type { BlockResult, RunLink } from "../lib/sim/cvqkdRun";
import { LIGHTS_AT } from "../lib/sim/cvqkdRunView";
import { CLASSICAL_STAGE_IDS, STAGE_BOX, TWO_WAY_STAGE_IDS, stageAt, twoWayStages } from "../lib/sim/cvqkdTwoWayStages";
import { TWO_WAY_DEFAULTS, twoWaySummary } from "../lib/sim/cvqkdTwoWay";
import { PAGE_DEFAULTS } from "../lib/sim/cvqkdWdm";
import { motionSpanMs } from "../lib/runMotion";

const link = { vA: 10, transmittance: 0.38, eta: 0.426, beta: 0.95 } as unknown as RunLink;
const keyed = { index: 0, finalBits: 1_802_508 } as unknown as BlockResult;
const noKey = { index: 1, finalBits: 0 } as unknown as BlockResult;
const tabA = (block: BlockResult | null = keyed) =>
  layersForTabA({ block, blocks: block ? block.index + 1 : 0, link, keys: 0, settings: { ...NETWORK_DEFAULTS }, disclosed: 5e7 });
const tabB = (ab: BlockResult | null = keyed, ba: BlockResult | null = keyed) =>
  layersForTabB({ blockAB: ab, blockBA: ba, disclosed: 5e7, beta: 0.95 });
const tabC = (ticks = 0) => {
  const at = stageAt(ticks);
  return layersForTabC({ ...TWO_WAY_DEFAULTS, stage: at.index >= 0 ? TWO_WAY_STAGE_IDS[at.index] : null });
};
const FPS = 60;
const SPAN_S = motionSpanMs(1000) / 1000;

/** The rails a link's line carries, by what drives them. */
function railsOn(c: LayersContent, id: string, rate: Rail["rate"]) {
  const v = layersLayout(c, false);
  const l = v.links.find((x) => x.id === id)!;
  return v.rails.filter((r) => r.rate === rate && r.y0 === l.y0 && r.y1 === l.y1 && Math.min(r.x0, r.x1) === l.x0 && Math.max(r.x0, r.x1) === l.x1)
    .map((r) => (r.x1 > r.x0 ? "Alice to Bob" : "Bob to Alice"));
}

describe("the classical channel's rails", () => {
  it("tab A: Qsync runs Alice to Bob with the symbols, Qdist Bob to Alice, the way their arrows point", () => {
    const c = tabA();
    expect(railsOn(c, "Qqc", "generate")).toEqual(["Alice to Bob"]);
    expect(railsOn(c, "Qsync", "with-symbols")).toEqual(["Alice to Bob"]);
    expect(railsOn(c, "Qdist", "messages")).toEqual(["Bob to Alice"]);
    expect(railsOn(c, "Qdist", "with-symbols")).toEqual([]);
  });

  it("tabs B and C: Qdist both ways, and no Qsync", () => {
    for (const c of [tabB(), tabC()]) {
      expect(railsOn(c, "Qdist", "messages").sort()).toEqual(["Alice to Bob", "Bob to Alice"]);
      expect(layersLayout(c, false).rails.filter((r) => r.rate === "with-symbols")).toEqual([]);
    }
  });

  it("narrow: Alice's module above Bob's, Qsync down the gap and tab A's Qdist up it; both ways on tabs B and C", () => {
    const way = (r: Rail) => (r.y1 > r.y0 ? "down" : "up");
    const a = layersLayout(tabA(), true).rails;
    expect(a.filter((r) => r.rate === "with-symbols").map(way)).toEqual(["down"]);
    expect(a.filter((r) => r.rate === "messages").map(way)).toEqual(["up"]);
    for (const c of [tabB(), tabC()]) expect(layersLayout(c, true).rails.filter((r) => r.rate === "messages").map(way).sort()).toEqual(["down", "up"]);
  });

  it("without symbols there is no Qsync, but Qdist keeps its rail", () => {
    const c = { ...tabA(), rates: { generate: 0, fetch: 0, consume: 0 } };
    const rails = layersLayout(c, false).rails;
    expect(rails.filter((r) => r.rate === "with-symbols" || r.rate === "generate")).toEqual([]);
    expect(rails.filter((r) => r.rate === "messages")).toHaveLength(1);
  });
});

describe("when Qdist carries messages", () => {
  it("tabs A and B: from parameter estimation to the end of reconciliation, or to reconciliation in a block without key", () => {
    expect(qdistInBlock(true)).toEqual({ from: LIGHTS_AT.estimation, to: LIGHTS_AT.amplification });
    expect(qdistInBlock(false)).toEqual({ from: LIGHTS_AT.estimation, to: LIGHTS_AT.reconciliation });
    expect(tabA(keyed).qdist).toEqual(qdistInBlock(true));
    expect(tabA(noKey).qdist).toEqual(qdistInBlock(false));
    expect(tabB(noKey, noKey).qdist).toEqual(qdistInBlock(false));
    expect(tabB(noKey, keyed).qdist).toEqual(qdistInBlock(true));
  });

  it("tab A: a block's messages leave in its window and no other part of it; Qsync moves the whole block", () => {
    const c = tabA();
    const f = new LayerParticles(layersLayout(c, false).rails, c.rates);
    const messages = () => f.parts.filter((p) => f.rails[p.rail].rate === "messages");
    f.step(c.qdist);
    const counts: number[] = [];  // messages on Qdist after each frame: none arrive within the block (1.9 s to cross)
    const sentAt: number[] = [];
    let seen = 0;
    for (let k = 0; k < FPS; k++) {
      f.advance(1 / FPS, SPAN_S);
      const n = messages().length;
      if (n > seen) sentAt.push((k + 1) / FPS);
      seen = n;
      counts.push(n);
    }
    const [from, to] = [c.qdist!.from * SPAN_S, c.qdist!.to * SPAN_S];
    expect(sentAt.length).toBeGreaterThanOrEqual(2);
    expect(Math.min(...sentAt)).toBeGreaterThanOrEqual(from);
    expect(Math.max(...sentAt)).toBeLessThan(to + 1 / FPS);
    // About MESSAGES_PER_SECOND over the window, the first as it opens.
    expect(messages().length).toBeGreaterThanOrEqual(Math.floor(MESSAGES_PER_SECOND * (to - from)));
    expect(f.parts.some((p) => f.rails[p.rail].rate === "with-symbols")).toBe(true);
    expect(f.classicalFrames).toBeGreaterThan(f.qdistFrames);
  });

  it("tab A: Qsync's phase reference leaves on the frames the symbols do", () => {
    const c = tabA();
    const f = new LayerParticles(layersLayout(c, false).rails, c.rates);
    f.step(c.qdist);
    const rate = (r: Rail["rate"]) => f.parts.filter((p) => f.rails[p.rail].rate === r).length;
    for (let k = 0; k < 3 * FPS; k++) {
      f.advance(1 / FPS, SPAN_S);
      expect(rate("with-symbols")).toBe(rate("generate"));
    }
    expect(rate("generate")).toBeGreaterThan(0);
  });

  it("a step with a short window still carries a message: the first leaves as Qdist opens", () => {
    const c = tabA();
    const f = new LayerParticles(layersLayout(c, false).rails, c.rates);
    const fast = motionSpanMs(250) / 1000;
    f.step(c.qdist);
    for (let k = 0; k < 0.25 * FPS; k++) f.advance(1 / FPS, fast);
    expect(f.parts.filter((p) => f.rails[p.rail].rate === "messages").length).toBeGreaterThanOrEqual(1);
  });

  it(`tab C: stages ${CLASSICAL_STAGE_NUMBERS.join(" and ")} only, cycle after cycle; leaving them ends their messages`, () => {
    expect(CLASSICAL_STAGE_NUMBERS).toEqual([7, 8]);
    const c0 = tabC(1);
    const f = new LayerParticles(layersLayout(c0, false).rails, c0.rates);
    const moved: number[] = [];
    for (let ticks = 1; ticks <= 2 * TWO_WAY_STAGE_IDS.length + 1; ticks++) {
      const c = tabC(ticks);
      const stage = stageAt(ticks).stage;
      expect(c.qdist !== null, `stage ${stage}`).toBe(CLASSICAL_STAGE_NUMBERS.includes(stage));
      f.step(c.qdist);
      if (!c.qdist) expect(f.parts.filter((p) => f.rails[p.rail].rate === "messages"), `stage ${stage}`).toEqual([]);
      const before = f.qdistFrames;
      for (let k = 0; k < FPS; k++) f.advance(1 / FPS, SPAN_S);
      if (f.qdistFrames > before) moved.push(stage);
      // No Qsync on tab C: the classical frames are Qdist's.
      expect(f.classicalFrames).toBe(f.qdistFrames);
    }
    expect(moved).toEqual([7, 8, 7, 8]);
  });

  it("tab C's classical stages are the two-way figure's classical lane", () => {
    expect(CLASSICAL_STAGE_IDS.map((id) => TWO_WAY_STAGE_IDS.indexOf(id) + 1)).toEqual(CLASSICAL_STAGE_NUMBERS);
    const svg = renderToStaticMarkup(createElement(CvQkdTwoWaySvg, {
      summary: twoWaySummary(TWO_WAY_DEFAULTS), params: TWO_WAY_DEFAULTS, stages: twoWayStages(TWO_WAY_DEFAULTS, PAGE_DEFAULTS),
      ticks: 0, periodMs: 1000, motion: "still", narrow: false,
    }));
    const lane = svg.slice(svg.indexOf('data-lane="classical"'));
    const boxes = [...lane.matchAll(/data-box="([a-z-]+)"/g)].map((m) => m[1]);
    expect(boxes).toEqual(CLASSICAL_STAGE_IDS.map((id) => STAGE_BOX[id]));
    expect(qdistAtStage("estimation")).not.toBeNull();
    expect(qdistAtStage("bob-heterodyne")).toBeNull();
    expect(qdistAtStage(null)).toBeNull();
  });

  it("a still frame (Pause) sends and moves nothing, and Reset clears the particles", () => {
    const c = tabC(7);
    const f = new LayerParticles(layersLayout(c, false).rails, c.rates);
    f.step(c.qdist);
    for (let k = 0; k < 20; k++) f.advance(1 / FPS, SPAN_S);
    const held = { parts: JSON.stringify(f.parts), qdist: f.qdistFrames, classical: f.classicalFrames };
    expect(held.qdist).toBeGreaterThan(0);
    for (let k = 0; k < 100; k++) f.advance(0, SPAN_S);
    expect({ parts: JSON.stringify(f.parts), qdist: f.qdistFrames, classical: f.classicalFrames }).toEqual(held);
    f.clear();
    expect(f.parts).toEqual([]);
  });
});

describe("what Qdist carries, written under it", () => {
  it("in the page's numbers: tab A's disclosed symbols and β, tab B's for each link, tab C's m, N and β_R", () => {
    expect(tabA().qdistNote).toEqual(["5e7 disclosed symbols a block,", "then reconciliation (not run: β = 0.95)"]);
    expect(tabA(noKey).qdistNote[1]).toBe("no reconciliation: this block has no key");
    expect(tabB().qdistNote).toEqual(["each link: 5e7 disclosed symbols a block,", "then reconciliation (not run: β = 0.95)"]);
    expect(tabB(noKey, noKey).qdistNote[1]).toBe("no reconciliation: neither link has key");
    expect(tabC().qdistNote).toEqual(["stage 7: 5e7 of 1e8 signals disclosed", "stage 8: reconciliation at β_R = 0.95"]);
    expect(tabA().label).toContain("Qdist carries the block's 5e7 disclosed symbols for parameter estimation");
    expect(tabC().label).toContain("Qdist carries messages only in stages 7 and 8");
  });

  for (const [tab, c] of [["A", tabA()], ["B", tabB()], ["C", tabC()]] as const) {
    it(`tab ${tab}: under Qdist, between the two modules, clear of every line, in both layouts`, () => {
      for (const narrow of [false, true]) {
        const v = layersLayout(c, narrow);
        const notes = v.notes.filter((n) => n.id === "qdist");
        expect(notes.map((n) => n.text)).toEqual(c.qdistNote);
        for (const n of notes) {
          const w = n.text.length * 6.4;
          const x0 = n.anchor === "middle" ? n.x - w / 2 : n.x, x1 = x0 + w, y0 = n.y - 9, y1 = n.y + 2;
          expect(x0).toBeGreaterThanOrEqual(0);
          expect(x1).toBeLessThanOrEqual(v.W);
          if (!narrow) {
            const [a, b] = [v.boxes.find((x) => x.id === "qkd-a")!, v.boxes.find((x) => x.id === "qkd-b")!];
            expect(x0).toBeGreaterThanOrEqual(a.x + a.w);
            expect(x1).toBeLessThanOrEqual(b.x);
            expect(n.y).toBeGreaterThan(v.links.find((l) => l.id === "Qdist")!.y0);
            expect(y1).toBeLessThan(a.y + a.h);
          }
          for (const m of v.links) {
            const [lx0, lx1] = [Math.min(m.x0, m.x1) - 1, Math.max(m.x0, m.x1) + 1], [ly0, ly1] = [Math.min(m.y0, m.y1) - 1, Math.max(m.y0, m.y1) + 1];
            expect(x0 < lx1 && x1 > lx0 && y0 < ly1 && y1 > ly0, `"${n.text}" over ${m.id}`).toBe(false);
          }
        }
      }
    });
  }

  it("the figure writes the notes and starts its classical counters at 0", () => {
    const html = renderToStaticMarkup(createElement(QkdnLayersFigure, { content: tabA(), block: 1, motion: "still", periodMs: 1000, narrow: false }));
    expect(html).toContain('data-classical-frames="0"');
    expect(html).toContain('data-qdist-frames="0"');
    expect(html.match(/data-note="qdist"/g)).toHaveLength(2);
    expect(html).toContain("5e7 disclosed symbols a block,");
  });
});
