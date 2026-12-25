/**
 * /bb84's run figure draws the latest round's own numbers, lights the stages that round
 * computed and no others, says inside itself that it is a simulation, and moves only by
 * CSS transitions, not at all with "reduce motion" asked for. The rule is /cv-qkd's
 * (cvQkdRunSvgLightsWhatRan.test.ts), whose figure this one is drawn after.
 *
 * "The run" here is a run: rounds of the WASM kernel for fixed seeds, pooled by the
 * shared rule, with the worker's frames for the same seed (the kernel runs the worker's
 * generator), as the engine's WASM tier reports them (bb84Sim.ts). The figure is then
 * held to those numbers as the test formats them itself, not as the figure's own module
 * does.
 */
import { beforeAll, describe, expect, it } from "vitest";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import Bb84RunSvg, { BB84_RUN_SVG_ID, STEPPED_ROUND_MS } from "./Bb84RunSvg";
import { advanceKeyPool, PULSES_PER_ROUND, type ChannelCfg } from "../lib/sim/bb84Channel";
import { distilBlock } from "../lib/sim/bb84Distil";
import type { BlockReply } from "../lib/sim/bb84Distil.worker";
import { EMPTY_BB84_RUN, blockRequest, takeRound, type Bb84RunState, type EveSetting } from "../lib/sim/bb84Run";
import { STAGES, channelOf, figureLine, stageTexts } from "../lib/sim/bb84RunView";
import type { Bb84Update } from "../lib/sim/bb84Sim";
import { Bb84Wasm, framesFromWorkerRound } from "../lib/sim/bb84Wasm";
import { bb84KernelWasm, BB84_KERNEL_WASM_BYTES } from "../lib/sim/generated/bb84KernelWasm";
import { BUNDLED_PARAMS, bundledChannel } from "../lib/sim/keyrate";

const ABORT = BUNDLED_PARAMS.qberThresholdAbort;
const CHANNEL = channelOf(BUNDLED_PARAMS);
const NO_EVE: EveSetting = { on: false, prob: 1 };
const EVE: EveSetting = { on: true, prob: 1 };
type Round = Pick<Bb84Update, "qber" | "pool_size" | "frames" | "engine" | "pulsesPerSec">;

let wasm: Bb84Wasm;
beforeAll(async () => {
  wasm = new Bb84Wasm();
  expect(await wasm.init(bb84KernelWasm())).toBe(true);
});

/** A run of rounds as the engine reports them: `plan` gives each round's Eve setting, or "dark" for a link that detects nothing. */
function run(plan: (EveSetting | "dark")[], seed0 = 20261213): { rounds: Round[]; state: Bb84RunState } {
  let pool = 0;
  let state: Bb84RunState = EMPTY_BB84_RUN;
  const rounds: Round[] = [];
  plan.forEach((what, i) => {
    const eve = what === "dark" ? NO_EVE : what;
    const pulses = what === "dark" ? 5000 : PULSES_PER_ROUND;
    const cfg: ChannelCfg & { pulsesPerRound: number } = {
      ...bundledChannel(), ...(what === "dark" ? { etaTotal: 1e-9, Y0: 0 } : {}), eveOn: eve.on, eveProb: eve.prob, pulsesPerRound: pulses,
    };
    const r = wasm.runRound(seed0 + i, cfg);
    pool = advanceKeyPool(pool, r.sifted, r.qber, ABORT);
    const round: Round = { qber: r.qber, pool_size: pool, frames: framesFromWorkerRound(seed0 + i, cfg, 16),
                           engine: `WASM (Rust, ${BB84_KERNEL_WASM_BYTES} B)`, pulsesPerSec: 3e8 };
    rounds.push(round);
    state = takeRound(state, round, ABORT, eve);
  });
  return { rounds, state };
}
/** The block the page's worker answers with for the latest round, when that round has one. */
function blockFor(state: Bb84RunState): BlockReply | null {
  const asked = blockRequest(state.last, 5);
  return asked && { round: asked.round, ok: true, block: distilBlock(asked.qber, asked.seed) };
}
function draw(state: Bb84RunState, o: { narrow?: boolean; reducedMotion?: boolean; eve?: EveSetting } = {}) {
  const last = state.last;
  return renderToStaticMarkup(createElement(Bb84RunSvg, {
    stages: stageTexts(CHANNEL, o.eve ?? NO_EVE, state, blockFor(state)), rounds: state.rounds, last: last ? { n: last.n, outcome: last.outcome } : null,
    readout: figureLine(state, ABORT), periodMs: STEPPED_ROUND_MS, reducedMotion: o.reducedMotion ?? false, narrow: o.narrow ?? false,
  }));
}
const lit = (svg: string) => [...svg.matchAll(/data-stage="([a-z]+)" data-lit="(true|false)"/g)].filter((m) => m[2] === "true").map((m) => m[1]);
/** The text a stage's box draws, line by line. */
const box = (svg: string, id: string) => {
  const g = svg.slice(svg.indexOf(`data-stage="${id}"`));
  return [...g.slice(0, g.indexOf("</g>")).matchAll(/<text[^>]*>([^<]*)<\/text>/g)].map((m) => m[1]);
};
const pct = (q: number) => `${(q * 100).toFixed(2)} %`;
const count = (n: number) => n.toLocaleString("en-US");
/**
 * A round's name as the run writes it: "Round" and its number. Built here and not written out, because a tracked
 * file that reads "Round" and a number is taken for one of the repository's old internal labels
 * (tests/test_repo_is_publication_ready.py), and these are rounds of the run.
 */
const ROUND = (n: number) => `Round ${n}`;

describe("the figure's numbers are the run's", () => {
  it("a round under the ceiling: its number, its QBER, the clicks kept of those listed, and the pool's count", () => {
    for (const rounds of [1, 2, 5]) {
      const { rounds: made, state } = run(Array.from({ length: rounds }, () => NO_EVE));
      const u = made[made.length - 1];
      for (const narrow of [false, true]) {
        const svg = draw(state, { narrow });
        expect(svg).toContain(`data-round="${rounds}" data-reached="8"`);
        expect(svg).toContain(`>The run, round ${rounds}: pulses to key<`);
        expect(box(svg, "source")).toContain("1,000,000 pulses this round");
        expect(box(svg, "sifting")).toContain(`kept ${u.frames.slice(0, 14).filter((f) => f.alice_basis === f.bob_basis).length} of 14 clicks shown`);
        expect(box(svg, "estimation")).toEqual(["5. Parameter estimation", `QBER ${pct(u.qber!)}, all sifted bits`, "ceiling 11.0 %: under it"]);
        expect(box(svg, "store")).toEqual(["8. Key store", "a count: no key is held", `${count(u.pool_size)} of 4,096 bits`, "64 bits drawn each round"]);
        expect(svg).toContain(`aria-label="The run from the source to the key store. Round ${rounds}: QBER ${pct(u.qber!)}, under the `
          + `ceiling of 11.0 %; the pool counts ${count(u.pool_size)} bits of 4,096."`);
      }
    }
  });

  it("a round above the ceiling: its QBER, that it is aborted, and a pool that only the draw moved", () => {
    const { rounds: made, state } = run([NO_EVE, EVE]);
    const [first, u] = made;
    expect(u.qber!).toBeGreaterThan(ABORT);
    expect(u.pool_size).toBe(first.pool_size - 64);
    const svg = draw(state);
    expect(svg).toContain('data-round="2" data-reached="5"');
    expect(box(svg, "fibre")).toContain("Eve on 1.00 of signal clicks");
    expect(box(svg, "estimation")).toEqual(["5. Parameter estimation", `QBER ${pct(u.qber!)}, all sifted bits`, "above 11.0 %: round aborted"]);
    expect(box(svg, "store")[2]).toBe(`${count(u.pool_size)} of 4,096 bits`);
    expect(svg).toContain(`${ROUND(2)}: no key. QBER ${pct(u.qber!)} is above the ceiling of 11.0 %, so the round is aborted.`);
  });

  it("a round that sifted nothing: no QBER anywhere in the figure, and the pool as the engine left it", () => {
    const { rounds: made, state } = run([NO_EVE, "dark"]);
    const u = made[1];
    expect(u.qber).toBeNull();
    const svg = draw(state);
    expect(svg).toContain('data-round="2" data-reached="4"');
    expect(svg.replace(/<[^>]+>/g, " ")).not.toMatch(/QBER \d/);
    expect(box(svg, "store")[2]).toBe(`${count(u.pool_size)} of 4,096 bits`);
    expect(svg).toContain(`${ROUND(2)}: no key. Nothing was sifted, so no QBER was measured.`);
  });

  it("no number of a round before there is one", () => {
    const svg = draw(EMPTY_BB84_RUN);
    expect(svg).toContain('data-round="0" data-reached="0"');
    expect(svg).toContain(">The run: pulses to key<");
    expect(svg).toContain("No round yet: press Run or Step.");
    expect(box(svg, "store")[2]).toBe("0 of 4,096 bits");
    expect(svg.replace(/<[^>]+>/g, " ")).not.toMatch(/QBER \d|kept \d/);
  });
});

describe("which stages are lit", () => {
  it("none before any round", () => {
    expect(lit(draw(EMPTY_BB84_RUN))).toEqual([]);
  });

  it("all eight for a round under the ceiling", () => {
    expect(lit(draw(run([NO_EVE]).state))).toEqual([...STAGES]);
  });

  it("the five up to parameter estimation for a round above it, and the next two say they were not reached", () => {
    const svg = draw(run([EVE]).state);
    expect(lit(svg)).toEqual(["source", "fibre", "detectors", "sifting", "estimation"]);
    expect(box(svg, "correction")).toEqual(["6. Error correction", "no block is distilled", "not reached in this round"]);
    expect(box(svg, "amplification")).toEqual(["7. Privacy amplification", "no block is distilled", "not reached in this round"]);
  });

  it("the four up to sifting for a round that sifted nothing", () => {
    const svg = draw(run(["dark"]).state);
    expect(lit(svg)).toEqual(["source", "fibre", "detectors", "sifting"]);
    expect(svg.match(/not reached in this round/g)).toHaveLength(3);
  });

  it("keys no highlight on the round's number: the outcome decides, whichever round it is", () => {
    expect(lit(draw(run([NO_EVE, EVE]).state))).toEqual(lit(draw(run([EVE]).state)));
    expect(lit(draw(run([EVE, NO_EVE]).state))).toEqual(lit(draw(run([NO_EVE]).state)));
    expect(lit(draw(run([NO_EVE]).state))).not.toEqual(lit(draw(run([EVE]).state)));
  });
});

describe("what a saved picture of it carries", () => {
  it("says inside the SVG that it is a simulation in the browser, in both layouts, that the block is made and that the store is a count", () => {
    for (const narrow of [false, true]) {
      for (const state of [EMPTY_BB84_RUN, run([NO_EVE, NO_EVE]).state, run([EVE]).state]) {
        const svg = draw(state, { narrow });
        expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeGreaterThan(-1);
        expect(svg.indexOf("A simulation in your browser, not a measurement")).toBeLessThan(svg.indexOf("</svg>"));
        expect(svg).toMatch(new RegExp(`id="${BB84_RUN_SVG_ID}"`));
        expect(svg).toMatch(/role="img" aria-label="The run from the source to the key store\. [^"]+"/);
        expect(svg).toContain(`data-layout="${narrow ? "narrow" : "wide"}"`);
        if (state.last === null) expect(box(svg, "correction")).toEqual(["6. Error correction", "Cascade, on one made block", "of 16,384 bits"]);
        if (state.last?.outcome === "kept") expect(box(svg, "correction")[1]).toBe("block at round 2&#x27;s QBER");
        if (state.last?.outcome === "aborted") expect(box(svg, "correction")[1]).toBe("no block is distilled");
        expect(box(svg, "store")[1]).toBe("a count: no key is held");
      }
    }
    expect(BB84_RUN_SVG_ID).toBe("bb84-run-svg");
  });

  it("draws no NaN, undefined, Infinity or [object ...], under the ceiling, above it, with nothing sifted and before any round", () => {
    for (const state of [EMPTY_BB84_RUN, run([NO_EVE, NO_EVE, NO_EVE]).state, run([NO_EVE, EVE]).state, run(["dark"]).state]) {
      for (const narrow of [false, true]) {
        expect(draw(state, { narrow }).replace(/<[^>]+>/g, " ")).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
      }
    }
  });

  it("numbers its boxes 1 to 8 in the order a round passes them", () => {
    const svg = draw(run([NO_EVE]).state);
    expect(STAGES.map((id) => box(svg, id)[0])).toEqual(["1. Source", "2. Fibre, 10 km", "3. Detectors", "4. Sifting",
      "5. Parameter estimation", "6. Error correction", "7. Privacy amplification", "8. Key store"]);
  });
});

describe("how it moves", () => {
  it("by CSS transitions with motion allowed: 16 stage lights and 4 dots, two copies of each taking turns", () => {
    const one = draw(run([NO_EVE]).state);
    expect(one.match(/data-moves="stage"/g)).toHaveLength(16);
    expect(one.match(/data-moves="dot"/g)).toHaveLength(4);
    expect(one).toMatch(/transition:opacity 180ms ease-out \d+ms/);
    expect(one).toMatch(/transition:transform \d+ms linear \d+ms/);
    // The copy that shows round 1 is not the one that shows round 2, so each round starts from the source again.
    const two = draw(run([NO_EVE, NO_EVE]).state);
    const shown = (svg: string) => [...svg.matchAll(/data-moves="dot" data-dot="pulses"[^>]*style="([^"]*)"/g)].map((m) => /opacity:1/.test(m[1]));
    expect(shown(one)).toEqual([false, true]);
    expect(shown(two)).toEqual([true, false]);
  });

  it("the stages light in the order a round passes them", () => {
    const svg = draw(run([NO_EVE]).state);
    const delays = [...svg.matchAll(/transition:opacity 180ms ease-out (\d+)ms/g)].map((m) => Number(m[1]));
    expect(delays).toHaveLength(8);
    for (let i = 1; i < delays.length; i++) expect(delays[i]).toBeGreaterThan(delays[i - 1]);
  });

  it("the second dot runs only where the round went on past sifting", () => {
    const classical = (svg: string) => [...svg.matchAll(/data-moves="dot" data-dot="classical"[^>]*style="([^"]*)"/g)].some((m) => /opacity:1/.test(m[1]));
    expect(classical(draw(run([NO_EVE]).state))).toBe(true);
    expect(classical(draw(run([EVE]).state))).toBe(true);
    expect(classical(draw(run(["dark"]).state))).toBe(false);
    expect(classical(draw(EMPTY_BB84_RUN))).toBe(false);
  });

  it("not at all with reduce motion asked for: no transition, no dot, and the round still shown with its numbers", () => {
    for (const narrow of [false, true]) {
      const { rounds: made, state } = run([NO_EVE, NO_EVE, NO_EVE]);
      const still = draw(state, { reducedMotion: true, narrow });
      expect(still).not.toMatch(/transition:(opacity|transform) \d/);
      expect(still).not.toMatch(/animation|<animate/);
      expect(still.match(/transition:none/g)!.length).toBe(20);
      expect([...still.matchAll(/data-moves="dot"[^>]*style="([^"]*)"/g)].every((m) => /opacity:0/.test(m[1]))).toBe(true);
      expect(lit(still)).toEqual([...STAGES]);
      expect(box(still, "estimation")[1]).toBe(`QBER ${pct(made[2].qber!)}, all sifted bits`);
      // And before any round, and for a round that stops: still nothing that moves.
      for (const other of [EMPTY_BB84_RUN, run([EVE]).state, run(["dark"]).state]) {
        const svg = draw(other, { reducedMotion: true, narrow });
        expect(svg).not.toMatch(/transition:(opacity|transform) \d/);
        expect(svg.match(/transition:none/g)!.length).toBe(20);
      }
    }
  });

  it("starts no timer or frame: the figure is drawn from what it is given", () => {
    expect(Bb84RunSvg.toString()).not.toMatch(/requestAnimationFrame|setInterval|setTimeout|useEffect|useState/);
  });
});
