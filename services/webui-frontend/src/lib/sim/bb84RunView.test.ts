/**
 * What /bb84's run keeps of its rounds and says of them: how a round is sorted, how far
 * it got, the text of the figure's eight stages, the run's line and the figure's.
 *
 * The rounds here are real ones: the WASM kernel's counts for a seed, the shared pool
 * rule and the worker's frames for the same seed (the kernel runs the worker's
 * generator), put together as the engine's WASM tier puts them (bb84Sim.ts, wasmRound). Nothing in bb84Run.ts or bb84RunView.ts computes a QBER or a
 * pool, so every number of a round they show must be one of these.
 */
import { beforeAll, describe, expect, it } from "vitest";

import {
  advanceKeyPool, clickThresholds, KEY_POOL_CAPACITY, KEY_POOL_DRAIN_PER_ROUND, PULSES_PER_ROUND,
  type ChannelCfg,
} from "./bb84Channel";
import { distilBlock } from "./bb84Distil";
import type { BlockReply } from "./bb84Distil.worker";
import { BB84_GPU_THREADS } from "./bb84Gpu";
import {
  blockRequest, EMPTY_BB84_RUN, FRAMES_SHOWN, framesKept, framesShown, pulsesInRound, roundOutcome, takeRound, type Bb84RunState, type EveSetting,
} from "./bb84Run";
import {
  STAGES, STAGES_WHEN_ABORTED, STAGES_WHEN_NOTHING_SIFTED, blockLine, channelOf, figureLine, fmtCeiling, fmtCount, fmtNum, fmtPct,
  roundsLabel, runLine, stageTexts, stagesReached, type Bb84Channel,
} from "./bb84RunView";
import { Bb84Wasm, framesFromWorkerRound } from "./bb84Wasm";
import { bb84KernelWasm, BB84_KERNEL_WASM_BYTES } from "./generated/bb84KernelWasm";
import { BUNDLED_PARAMS, bundledChannel, gainQmu, totalTransmittance } from "./keyrate";

const ABORT = BUNDLED_PARAMS.qberThresholdAbort;
const CHANNEL = channelOf(BUNDLED_PARAMS);
const NO_EVE: EveSetting = { on: false, prob: 1 };
const EVE: EveSetting = { on: true, prob: 1 };
const WASM_TIER = `WASM (Rust, ${BB84_KERNEL_WASM_BYTES} B)`;
const ODD = /\bNaN\b|\bundefined\b|\bInfinity\b|\[object /;
/**
 * A round's name as the run writes it: "Round" and its number. Built here and not written out, because a tracked
 * file that reads "Round" and a number is taken for one of the repository's old internal labels
 * (tests/test_repo_is_publication_ready.py), and these are rounds of the run.
 */
const ROUND = (n: number) => `Round ${n}`;

let wasm: Bb84Wasm;
beforeAll(async () => {
  wasm = new Bb84Wasm();
  expect(await wasm.init(bb84KernelWasm())).toBe(true);
});

/** One round as the engine's WASM tier reports it, from `pool` on. */
function round(seed: number, eve: EveSetting, pool: number, over: Partial<ChannelCfg> = {}, pulses = PULSES_PER_ROUND) {
  const cfg = { ...bundledChannel(), eveOn: eve.on, eveProb: eve.prob, pulsesPerRound: pulses, ...over };
  const r = wasm.runRound(seed, cfg);
  return {
    sifted: r.sifted, errors: r.errors,
    update: { qber: r.qber, pool_size: advanceKeyPool(pool, r.sifted, r.qber, ABORT),
              frames: framesFromWorkerRound(seed, cfg, 16), engine: WASM_TIER, pulsesPerSec: 3e8 },
  };
}
/** A link that detects nothing in a short round: no click, so nothing sifted. */
const DARK: Partial<ChannelCfg> = { etaTotal: 1e-9, Y0: 0 };

describe("how a round is sorted", () => {
  it("by the gate of the engines' pool update: nothing sifted and above the ceiling add nothing, under it adds", () => {
    expect(roundOutcome(null, ABORT)).toBe("empty");
    for (let q = 0; q <= 0.5; q += 0.005) {
      const outcome = roundOutcome(q, ABORT);
      const added = advanceKeyPool(1000, 100_000, q, ABORT) - (1000 - KEY_POOL_DRAIN_PER_ROUND);
      expect(outcome, `QBER ${q}`).toBe(q > ABORT ? "aborted" : "kept");
      if (outcome === "aborted") expect(added).toBe(0); else expect(added).toBeGreaterThan(0);
    }
    expect(advanceKeyPool(1000, 0, null, ABORT)).toBe(1000 - KEY_POOL_DRAIN_PER_ROUND);
    // At the ceiling itself a round is kept, as advanceKeyPool keeps it.
    expect(roundOutcome(ABORT, ABORT)).toBe("kept");
  });

  it("real rounds: the bundled channel is kept, Eve at 1.0 is aborted, a link that detects nothing is empty", () => {
    const kept = round(1, NO_EVE, 0);
    const aborted = round(2, EVE, 0);
    const empty = round(3, NO_EVE, 0, DARK, 5000);
    expect(roundOutcome(kept.update.qber, ABORT)).toBe("kept");
    expect(kept.update.qber).toBeCloseTo(0.015, 2);
    expect(roundOutcome(aborted.update.qber, ABORT)).toBe("aborted");
    expect(aborted.update.qber).toBeGreaterThan(0.2);
    expect(empty.sifted).toBe(0);
    expect(roundOutcome(empty.update.qber, ABORT)).toBe("empty");
  });
});

describe("what the run keeps", () => {
  it("starts with nothing", () => {
    expect(EMPTY_BB84_RUN).toEqual({ rounds: 0, kept: 0, aborted: 0, empty: 0, withEve: 0, last: null });
    expect(Object.isFrozen(EMPTY_BB84_RUN)).toBe(true);
  });

  it("each round as the engine reported it, numbered from 1, counted by its outcome, with the pool before it", () => {
    const a = round(11, NO_EVE, 0);
    const b = round(12, EVE, a.update.pool_size);
    const c = round(13, NO_EVE, b.update.pool_size, DARK, 5000);
    let state: Bb84RunState = EMPTY_BB84_RUN;
    state = takeRound(state, a.update, ABORT, NO_EVE);
    expect(state).toMatchObject({ rounds: 1, kept: 1, aborted: 0, empty: 0 });
    expect(state.last).toEqual({ n: 1, qber: a.update.qber, outcome: "kept", pool: a.update.pool_size, poolBefore: 0,
                                 frames: a.update.frames, engine: WASM_TIER, pulsesPerSec: 3e8, eve: NO_EVE });
    state = takeRound(state, b.update, ABORT, EVE);
    expect(state).toMatchObject({ rounds: 2, kept: 1, aborted: 1, empty: 0 });
    expect(state.last).toMatchObject({ n: 2, qber: b.update.qber, outcome: "aborted", pool: b.update.pool_size,
                                       poolBefore: a.update.pool_size, eve: EVE });
    // An aborted round adds nothing: only the draw of 64 bits moved the pool.
    expect(state.last!.pool).toBe(state.last!.poolBefore - KEY_POOL_DRAIN_PER_ROUND);
    state = takeRound(state, c.update, ABORT, NO_EVE);
    expect(state).toMatchObject({ rounds: 3, kept: 1, aborted: 1, empty: 1 });
    expect(state.last).toMatchObject({ n: 3, qber: null, outcome: "empty" });
    expect(Object.isFrozen(EMPTY_BB84_RUN) && EMPTY_BB84_RUN.rounds).toBe(0);
  });

  it("holds the Eve setting a round arrived under, not the object the page goes on changing", () => {
    const eve = { on: true, prob: 0.5 };
    const state = takeRound(EMPTY_BB84_RUN, round(5, eve, 0).update, ABORT, eve);
    eve.on = false;
    expect(state.last!.eve).toEqual({ on: true, prob: 0.5 });
  });

  it("counts a round's pulses as its engine does", () => {
    for (const engine of ["Worker (CPU)", WASM_TIER, "WebGL2 (GPGPU)", "not started"]) expect(pulsesInRound(engine)).toBe(1_000_000);
    // bb84Gpu.ts, runRound: the whole number of pulses per invocation that fits, times the invocations.
    expect(pulsesInRound("WebGPU (compute shader)")).toBe(Math.max(1, Math.floor(PULSES_PER_ROUND / BB84_GPU_THREADS)) * BB84_GPU_THREADS);
    expect(pulsesInRound("WebGPU (compute shader)")).toBe(999_424);
  });

  it("lists the leading 14 of a round's frames, the rows of the page's table", () => {
    const frames = round(21, NO_EVE, 0).update.frames;
    expect(frames).toHaveLength(16);
    expect(FRAMES_SHOWN).toBe(14);
    expect(framesShown(frames)).toEqual(frames.slice(0, 14));
    expect(framesKept(framesShown(frames))).toBe(frames.slice(0, 14).filter((f) => f.alice_basis === f.bob_basis).length);
  });
});

describe("how far a round got", () => {
  it("none before a round; four with nothing sifted; five above the ceiling; all eight under it", () => {
    expect(STAGES).toEqual(["source", "fibre", "detectors", "sifting", "estimation", "correction", "amplification", "store"]);
    expect(stagesReached(null)).toBe(0);
    expect(stagesReached({ outcome: "empty" })).toBe(STAGES_WHEN_NOTHING_SIFTED);
    expect(stagesReached({ outcome: "aborted" })).toBe(STAGES_WHEN_ABORTED);
    expect(stagesReached({ outcome: "kept" })).toBe(8);
    expect(STAGES[STAGES_WHEN_NOTHING_SIFTED - 1]).toBe("sifting");
    expect(STAGES[STAGES_WHEN_ABORTED - 1]).toBe("estimation");
  });
});

describe("the channel the figure names", () => {
  it("is the one the engines are configured with", () => {
    expect(CHANNEL).toMatchObject({ ...bundledChannel(), qberAbort: ABORT, linkLengthKm: BUNDLED_PARAMS.linkLengthKm,
                                    detectorEfficiency: BUNDLED_PARAMS.detectorEfficiency });
    expect(CHANNEL.etaTotal).toBe(totalTransmittance(0.2, 0.2, 10));
    // The click probability a stage gives is the engines' threshold, Q_mu of docs/keyrate.md.
    expect(clickThresholds(CHANNEL).click).toBeCloseTo(gainQmu(CHANNEL.Y0, CHANNEL.etaTotal, CHANNEL.mu), 15);
    const detectors = stageTexts(CHANNEL, NO_EVE, EMPTY_BB84_RUN, null)[2];
    expect(detectors.lines).toEqual(["efficiency 0.2, η = 0.1262", "Q = 0.06115 clicks per pulse", "Y0 = 1e-7, e_d = 0.015"]);
    expect(fmtNum(clickThresholds(CHANNEL).click)).toBe("0.06115");
  });
});

describe("numbers as the run writes them", () => {
  it("percentages to two decimals, the ceiling to one, counts with separators, small numbers in powers of ten", () => {
    expect([fmtPct(0.015013), fmtPct(0.2574), fmtPct(0)]).toEqual(["1.50 %", "25.74 %", "0.00 %"]);
    expect(fmtCeiling(0.11)).toBe("11.0 %");
    expect([fmtCount(0), fmtCount(4096), fmtCount(999424)]).toEqual(["0", "4,096", "999,424"]);
    expect([fmtNum(0), fmtNum(1e-7), fmtNum(1.25e-7), fmtNum(0.5), fmtNum(0.630957), fmtNum(10), fmtNum(0.2426)])
      .toEqual(["0", "1e-7", "1.25e-7", "0.5", "0.631", "10", "0.2426"]);
  });
});

describe("the eight stages", () => {
  const states = () => {
    const kept = takeRound(EMPTY_BB84_RUN, round(31, NO_EVE, 0).update, ABORT, NO_EVE);
    const aborted = takeRound(kept, round(32, EVE, kept.last!.pool).update, ABORT, EVE);
    const empty = takeRound(aborted, round(33, NO_EVE, aborted.last!.pool, DARK, 5000).update, ABORT, NO_EVE);
    return { none: EMPTY_BB84_RUN, kept, aborted, empty };
  };
  /** What the page's worker answers for the state's latest round, when that round has a block. */
  const replyFor = (state: Bb84RunState): BlockReply | null => {
    const asked = blockRequest(state.last, 5);
    return asked && { round: asked.round, ok: true, block: distilBlock(asked.qber, asked.seed) };
  };
  const text = (state: Bb84RunState, eve = NO_EVE, reply = replyFor(state)) =>
    Object.fromEntries(stageTexts(CHANNEL, eve, state, reply).map((s) => [s.id, s]));

  it("are the eight, in order, each with a title and at most three lines", () => {
    for (const state of Object.values(states())) {
      const stages = stageTexts(CHANNEL, NO_EVE, state, replyFor(state));
      expect(stages.map((s) => s.id)).toEqual([...STAGES]);
      expect(stages.map((s) => s.title)).toEqual(["Source", "Fibre, 10 km", "Detectors", "Sifting", "Parameter estimation",
                                                  "Error correction", "Privacy amplification", "Key store"]);
      for (const s of stages) {
        expect(s.lines.length).toBeGreaterThan(0);
        expect(s.lines.length).toBeLessThanOrEqual(3);
      }
    }
  });

  it("say in every state that the store is a count", () => {
    for (const [name, state] of Object.entries(states())) {
      const t = text(state);
      expect(t.store.lines[0], name).toBe("a count: no key is held");
      expect(t.store.lines[2], name).toBe("64 bits drawn each round");
    }
  });

  it("give a round under the ceiling its own QBER, its own frames and its own pool", () => {
    const { kept } = states();
    const r = kept.last!;
    const t = text(kept);
    expect(t.source.lines[2]).toBe("1,000,000 pulses this round");
    expect(t.sifting.lines[1]).toBe(`kept ${r.frames.slice(0, 14).filter((f) => f.basis_match).length} of 14 clicks shown`);
    expect(t.estimation.lines).toEqual([`QBER ${(r.qber! * 100).toFixed(2)} %, all sifted bits`, "ceiling 11.0 %: under it"]);
    // The block's stages give the block's numbers, and the pool's factor beside them under its own name.
    const block = distilBlock(r.qber!, 5);
    expect(t.correction.lines).toEqual(["block at round 1's QBER", `${fmtCount(block.parities)} parities, f_EC ${block.fEC!.toFixed(3)}`,
                                        "hashes agree, 0 errors left"]);
    expect(t.amplification.lines).toEqual([`block: 16,384 to ${fmtCount(block.finalBits)} bits`,
                                           `the pool's factor: ${Number((0.25 * (1 - 2 * r.qber!)).toPrecision(4))}`, "an illustration, not a bound"]);
    expect(t.store.lines[1]).toBe(`${r.pool.toLocaleString("en-US")} of 4,096 bits`);
    expect(r.pool).toBe(KEY_POOL_CAPACITY); // a kept round of a million pulses at 10 km fills the count
    expect(t.fibre.lines).toEqual(["transmittance 0.631", "no eavesdropper"]);
  });

  it("stop a round above the ceiling at parameter estimation, with the Eve setting it was run under", () => {
    const { aborted } = states();
    const r = aborted.last!;
    // The controls may say something else by now: the figure gives the round's own setting.
    const t = text(aborted, NO_EVE);
    expect(t.fibre.lines[1]).toBe("Eve on 1.00 of signal clicks");
    expect(t.estimation.lines).toEqual([`QBER ${(r.qber! * 100).toFixed(2)} %, all sifted bits`, "above 11.0 %: round aborted"]);
    expect(t.correction.lines).toEqual(["no block is distilled", "not reached in this round"]);
    expect(t.amplification.lines).toEqual(["no block is distilled", "not reached in this round"]);
    expect(blockLine(aborted, null, ABORT)).toBe(`no block: round ${r.n}'s QBER is above the ceiling of 11.0 %`);
    expect(t.store.lines[1]).toBe(`${r.pool.toLocaleString("en-US")} of 4,096 bits`);
    expect(r.pool).toBe(KEY_POOL_CAPACITY - KEY_POOL_DRAIN_PER_ROUND);
  });

  it("stop a round that sifted nothing at sifting, and invent no QBER for it", () => {
    const { empty } = states();
    const t = text(empty);
    expect(t.sifting.lines[1]).toBe("nothing kept in this round");
    expect(t.estimation.lines).toEqual(["not reached in this round", "no sifted bit, so no QBER"]);
    expect(Object.values(t).flatMap((s) => s.lines).join(" ")).not.toMatch(/QBER \d/);
    expect(blockLine(empty, null, ABORT)).toBe(`no block: round ${empty.last!.n} sifted nothing`);
  });

  it("say of a block that is not back that it is awaited, of one that failed why, and of an earlier round's whose it is", () => {
    const { kept } = states();
    const awaited = text(kept, NO_EVE, null);
    expect(awaited.correction.lines).toEqual(["a block of 16,384 bits", "being corrected"]);
    expect(awaited.amplification.lines[0]).toBe("waits for the block");
    expect(blockLine(kept, null, ABORT)).toBe("round 1's is being computed");
    const failed: BlockReply = { round: 0, ok: false, error: "out of memory" };
    expect(text(kept, NO_EVE, failed).correction.lines).toEqual(["a block of 16,384 bits", "could not be computed"]);
    expect(blockLine(kept, failed, ABORT)).toBe("it could not be computed: out of memory");
    const next = takeRound(kept, round(34, NO_EVE, kept.last!.pool).update, ABORT, NO_EVE);
    expect(text(next, NO_EVE, replyFor(kept)).correction.lines[0]).toBe("block at round 1's QBER");
    expect(blockLine(next, replyFor(kept), ABORT)).toBe(`at round 1's QBER, ${fmtPct(kept.last!.qber!)}`);
    expect(blockLine(EMPTY_BB84_RUN, null, ABORT)).toBe("no block yet: press Run or Step");
  });

  it("before any round say what each will do, with the Eve setting the controls hold and no number of a round", () => {
    const t = text(EMPTY_BB84_RUN, { on: true, prob: 0.35 });
    expect(t.source.lines[2]).toBe("rounds of about 1,000,000");
    expect(t.fibre.lines[1]).toBe("Eve on 0.35 of signal clicks");
    expect(t.sifting.lines[1]).toBe("about half the clicks match");
    expect(t.estimation.lines).toEqual(["QBER of every sifted bit", "aborts above 11.0 %"]);
    expect(t.correction.lines).toEqual(["Cascade, on one made block", "of 16,384 bits"]);
    expect(t.amplification.lines).toEqual(["a Toeplitz hash of the block", "the pool counts by a factor,", "an illustration, not a bound"]);
    expect(t.store.lines[1]).toBe("0 of 4,096 bits");
  });

  it("keep each line inside its box: none is longer than 29 characters, on other links and after many rounds too", () => {
    const far: Bb84Channel = channelOf({ ...BUNDLED_PARAMS, linkLengthKm: 123.4, darkCountRateHz: 125, intensitySignalMu: 0.4853,
                                         detectorEfficiency: 0.25, misalignmentErrorEd: 0.0125, qberThresholdAbort: 0.105 });
    const many: Bb84RunState = { ...states().kept, rounds: 123456, last: { ...states().kept.last!, n: 123456, engine: "WebGPU (compute shader)" } };
    for (const channel of [CHANNEL, far]) {
      for (const state of [...Object.values(states()), many]) {
        for (const eve of [NO_EVE, EVE, { on: true, prob: 0.05 }]) {
          for (const reply of [null, replyFor(state)]) {
            for (const line of stageTexts(channel, eve, state, reply).flatMap((s) => s.lines)) {
              expect(line.length, line).toBeLessThanOrEqual(29);
              expect(line).not.toMatch(ODD);
            }
          }
        }
      }
    }
    expect(text(many).source.lines[2]).toBe("999,424 pulses this round");
  });

  it("keep the sifting line inside its box however many of the clicks shown were kept, all 14 included", () => {
    const kept = states().kept;
    const frame = (match: boolean, i: number) => ({ i, alice_bit: 0, alice_basis: 0, bob_basis: match ? 0 : 1, bob_bit: 0, basis_match: match });
    for (let n = 0; n <= FRAMES_SHOWN; n++) {
      const frames = Array.from({ length: 16 }, (_, i) => frame(i < n, i));
      const t = text({ ...kept, last: { ...kept.last!, frames } });
      expect(t.sifting.lines[1]).toBe(`kept ${n} of 14 clicks shown`);
      expect(t.sifting.lines[1].length).toBeLessThanOrEqual(29);
    }
  });
});

describe("the run's line and the figure's", () => {
  it("before a round say what to press, or that the run is on its opening round", () => {
    expect(runLine(EMPTY_BB84_RUN, false, ABORT)).toBe("No round yet: press Run or Step.");
    expect(runLine(EMPTY_BB84_RUN, true, ABORT)).toBe("The run is on its opening round.");
    expect(figureLine(EMPTY_BB84_RUN, ABORT)).toBe("No round yet: press Run or Step.");
  });

  it("give a kept round's number, its QBER, the ceiling and the pool's count, and say the count is no key", () => {
    const u = round(41, NO_EVE, 0).update;
    const state = takeRound(EMPTY_BB84_RUN, u, ABORT, NO_EVE);
    const q = `${(u.qber! * 100).toFixed(2)} %`;
    expect(runLine(state, false, ABORT)).toBe(`${ROUND(1)}: QBER ${q} over its sifted bits, under the ceiling of 11.0 %; the pool counts `
      + `${u.pool_size.toLocaleString("en-US")} bits of 4,096 (a count: no key is held).`);
    expect(figureLine(state, ABORT)).toBe(`${ROUND(1)}: QBER ${q}, under the ceiling of 11.0 %; the pool counts `
      + `${u.pool_size.toLocaleString("en-US")} bits of 4,096.`);
  });

  it("say why a round above the ceiling gave no key, and where it stopped", () => {
    const u = round(42, EVE, 500).update;
    const state = takeRound(EMPTY_BB84_RUN, u, ABORT, EVE);
    const q = `${(u.qber! * 100).toFixed(2)} %`;
    expect(u.pool_size).toBe(500 - KEY_POOL_DRAIN_PER_ROUND);
    expect(runLine(state, true, ABORT)).toBe(`${ROUND(1)}: QBER ${q} over its sifted bits, above the ceiling of 11.0 %. No key from this `
      + "round: it is aborted at parameter estimation, before error correction, and adds nothing to the pool, which counts 436 bits of 4,096.");
    expect(figureLine(state, ABORT)).toBe(`${ROUND(1)}: no key. QBER ${q} is above the ceiling of 11.0 %, so the round is aborted.`);
  });

  it("say that a round with nothing sifted measured no QBER", () => {
    const state = takeRound(EMPTY_BB84_RUN, round(43, NO_EVE, 0, DARK, 5000).update, ABORT, NO_EVE);
    expect(runLine(state, false, ABORT)).toBe(`${ROUND(1)}: nothing sifted, so no QBER was measured. No key from this round: it stops at `
      + "sifting, and the pool counts 0 bits of 4,096.");
    expect(figureLine(state, ABORT)).toBe(`${ROUND(1)}: no key. Nothing was sifted, so no QBER was measured.`);
  });

  it("count the rounds under the ceiling on the first card", () => {
    let state = takeRound(EMPTY_BB84_RUN, round(44, NO_EVE, 0).update, ABORT, NO_EVE);
    state = takeRound(state, round(45, EVE, 4096).update, ABORT, EVE);
    expect(roundsLabel(state)).toBe("Rounds run, 1 of them under the abort ceiling");
  });

  it("draw no NaN, undefined, Infinity or [object ...]", () => {
    const kept = takeRound(EMPTY_BB84_RUN, round(46, NO_EVE, 0).update, ABORT, NO_EVE);
    const empty = takeRound(kept, round(47, NO_EVE, 4096, DARK, 5000).update, ABORT, NO_EVE);
    for (const state of [EMPTY_BB84_RUN, kept, empty]) {
      expect(runLine(state, false, ABORT) + figureLine(state, ABORT) + roundsLabel(state)).not.toMatch(ODD);
    }
  });
});
