/**
 * /cv-qkd's run figure lights the stages the latest block computed and no others, says
 * inside itself that it is a simulation, and moves only by CSS transitions, not at all
 * with "reduce motion" asked for. The rule is /e2e's (e2eSaysWhatTheRunDid.test.ts): the
 * figure is what a PNG or a recording saves, so it has to say what the run did.
 */
import { describe, expect, it } from "vitest";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import CvQkdRunSvg, { CVQKD_RUN_SVG_ID } from "./CvQkdRunSvg";
import { RUN_DEFAULTS, linkAt, runBlock, type BlockResult, type RunSettings } from "../lib/sim/cvqkdRun";
import { EMPTY_RUN, type RunState } from "../lib/sim/cvqkdRunner";
import { STAGES, STAGES_WITHOUT_KEY, figureLine, stageTexts, stagesReached } from "../lib/sim/cvqkdRunView";
import type { FigureMotion } from "../lib/runMotion";
import { PAGE_DEFAULTS, PAGE_LENGTH_KM } from "../lib/sim/cvqkdWdm";

const LINK = linkAt(PAGE_DEFAULTS, PAGE_LENGTH_KM, true);
const SEED = 20261213;

function stateAfter(blocks: BlockResult[]): RunState {
  const bits = blocks.reduce((a, b) => a + b.finalBits, 0);
  return { ...EMPTY_RUN, blocks: blocks.length, keyed: blocks.filter((b) => b.finalBits > 0).length,
           last: blocks[blocks.length - 1] ?? null, storeBits: bits, keys: Math.floor(bits / 256) };
}
function draw(settings: RunSettings, blocks: number, o: { narrow?: boolean; reducedMotion?: boolean; motion?: FigureMotion } = {}) {
  const made = Array.from({ length: blocks }, (_, i) => runBlock(LINK, settings, SEED, i));
  const state = stateAfter(made);
  const last = state.last;
  return renderToStaticMarkup(createElement(CvQkdRunSvg, {
    stages: stageTexts(LINK, settings, PAGE_LENGTH_KM, 0.0132, 1, state), blocks: state.blocks,
    last: last ? { index: last.index, finalBits: last.finalBits } : null, readout: figureLine(state), periodMs: 1000,
    motion: o.reducedMotion ? "still" : (o.motion ?? "run"), narrow: o.narrow ?? false,
  }));
}
const lit = (svg: string) => [...svg.matchAll(/data-stage="([a-z]+)" data-lit="(true|false)"/g)].filter((m) => m[2] === "true").map((m) => m[1]);
const NO_KEY: RunSettings = { ...RUN_DEFAULTS, blockSymbols: 1e6 };

describe("which stages are lit", () => {
  it("none before any block", () => {
    const svg = draw(RUN_DEFAULTS, 0);
    expect(lit(svg)).toEqual([]);
    expect(svg).toMatch(/data-block="0" data-reached="0"/);
    expect(svg).toContain("No block yet: press Run or Step.");
  });

  it("all seven for a block with key", () => {
    const svg = draw(RUN_DEFAULTS, 1);
    expect(lit(svg)).toEqual([...STAGES]);
    expect(svg).toMatch(/data-block="1" data-reached="7"/);
  });

  it("the four up to parameter estimation for a block without key, and the other three say they were not reached", () => {
    const svg = draw(NO_KEY, 1);
    expect(lit(svg)).toEqual(["alice", "channel", "bob", "estimation"]);
    expect(svg).toMatch(/data-reached="4"/);
    expect(svg.match(/not reached in this block/g)).toHaveLength(2);
    expect(svg).toMatch(/Block 1: no key\. The excess noise is only known to be below/);
    expect(stagesReached({ finalBits: 0 })).toBe(STAGES_WITHOUT_KEY);
    expect(stagesReached({ finalBits: 1 })).toBe(STAGES.length);
    expect(stagesReached(null)).toBe(0);
  });

  it("keys no highlight on the block's number: block 1 with key and block 1 without are lit differently, and block 2 as block 1", () => {
    expect(lit(draw(RUN_DEFAULTS, 1))).not.toEqual(lit(draw(NO_KEY, 1)));
    expect(lit(draw(NO_KEY, 2))).toEqual(lit(draw(NO_KEY, 1)));
    expect(lit(draw(RUN_DEFAULTS, 2))).toEqual(lit(draw(RUN_DEFAULTS, 1)));
  });
});

describe("what a saved figure carries", () => {
  it("says inside the SVG that it is a simulation in the browser, in both layouts, and has a name that says the block", () => {
    for (const narrow of [false, true]) {
      const svg = draw(RUN_DEFAULTS, 2, { narrow });
      expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeGreaterThan(-1);
      expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeLessThan(svg.indexOf("</svg>"));
      expect(svg).toMatch(new RegExp(`id="${CVQKD_RUN_SVG_ID}"`));
      expect(svg).toMatch(/role="img" aria-label="The run from Alice to the key store\. Block 2: [^"]+ bits per symbol, [^"]+ keys of 256 bits\."/);
      expect(svg).toContain(`data-layout="${narrow ? "narrow" : "wide"}"`);
      expect(svg).toContain("a count: no key is held");
      expect(svg).toContain("not run: bits are counted");
    }
  });

  it("draws no NaN, undefined, Infinity or [object ...], with key, without, and before any block", () => {
    for (const svg of [draw(RUN_DEFAULTS, 0), draw(RUN_DEFAULTS, 3), draw(NO_KEY, 2), draw({ ...RUN_DEFAULTS, blockSymbols: 1e12 }, 1)]) {
      expect(svg.replace(/<[^>]+>/g, " ")).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
    }
  });

  it("keeps each line inside its box: no line of a lower box is longer than 29 characters, of an upper one than 41", () => {
    for (const settings of [RUN_DEFAULTS, NO_KEY, { ...RUN_DEFAULTS, blockSymbols: 1e12 }, { ...RUN_DEFAULTS, blockSymbols: 123457 }]) {
      for (const blocks of [0, 1, 2]) {
        const made = Array.from({ length: blocks }, (_, i) => runBlock(LINK, settings, SEED, i));
        for (const s of stageTexts(LINK, settings, PAGE_LENGTH_KM, 0.0132, 38, stateAfter(made))) {
          const most = ["alice", "channel", "bob"].includes(s.id) ? 41 : 29;
          expect(s.lines.length).toBeLessThanOrEqual(3);
          for (const line of s.lines) expect(line.length, `${s.id}: ${line}`).toBeLessThanOrEqual(most);
        }
      }
    }
  });
});

describe("how it moves", () => {
  it("by CSS transitions with motion allowed: 14 stage lights and 4 dots, two copies of each taking turns", () => {
    const one = draw(RUN_DEFAULTS, 1);
    expect(one.match(/data-moves="stage"/g)).toHaveLength(14);
    expect(one.match(/data-moves="dot"/g)).toHaveLength(4);
    expect(one).toMatch(/transition:opacity 180ms ease-out \d+ms/);
    expect(one).toMatch(/transition:transform \d+ms linear \d+ms/);
    // The copy that shows block 1 is not the one that shows block 2, so each block starts from Alice again.
    const two = draw(RUN_DEFAULTS, 2);
    const shown = (svg: string) => [...svg.matchAll(/data-moves="dot" data-dot="symbols"[^>]*style="([^"]*)"/g)].map((m) => /opacity:1/.test(m[1]));
    expect(shown(one)).toEqual([false, true]);
    expect(shown(two)).toEqual([true, false]);
  });

  it("the stages light in the order a block passes them", () => {
    const svg = draw(RUN_DEFAULTS, 1);
    const delays = [...svg.matchAll(/transition:opacity 180ms ease-out (\d+)ms/g)].map((m) => Number(m[1]));
    expect(delays).toHaveLength(7);
    for (let i = 1; i < delays.length; i++) expect(delays[i]).toBeGreaterThan(delays[i - 1]);
  });

  it("not at all with reduce motion asked for: no transition, no dot, and the block still shown", () => {
    const still = draw(RUN_DEFAULTS, 1, { reducedMotion: true });
    expect(still).not.toMatch(/transition:(opacity|transform) \d/);
    expect(still.match(/transition:none/g)!.length).toBe(18);
    expect([...still.matchAll(/data-moves="dot"[^>]*style="([^"]*)"/g)].every((m) => /opacity:0/.test(m[1]))).toBe(true);
    expect(lit(still)).toEqual([...STAGES]);
  });

  it("not while the run is paused or stopped: the page's one status says still, and nothing moves", () => {
    const paused = draw(RUN_DEFAULTS, 3, { motion: "still" });
    expect(paused).toContain('data-motion="still"');
    expect(paused).not.toMatch(/transition:(opacity|transform) \d/);
    expect([...paused.matchAll(/data-moves="dot"[^>]*style="([^"]*)"/g)].every((m) => /opacity:0/.test(m[1]))).toBe(true);
    // A Step plays that block's motion: the same transitions as a running run.
    const stepped = draw(RUN_DEFAULTS, 3, { motion: "step" });
    expect(stepped).toContain('data-motion="step"');
    expect(stepped).toMatch(/transition:transform \d+ms linear \d+ms/);
  });

  it("starts no timer or frame: the figure is drawn from what it is given", () => {
    expect(CvQkdRunSvg.toString()).not.toMatch(/requestAnimationFrame|setInterval|setTimeout|useEffect|useState/);
  });
});
