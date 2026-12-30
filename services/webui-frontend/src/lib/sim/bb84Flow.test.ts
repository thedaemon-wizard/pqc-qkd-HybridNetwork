import { describe, expect, it } from "vitest";
import { BB84_FLOW } from "../figures/flowFigures";
import { BUNDLED_PARAMS } from "./keyrate";
import { distilBlock } from "./bb84Distil";
import { bb84Flow } from "./bb84Flow";
import type { RoundRecord } from "./bb84Run";
import { channelOf, type Bb84Channel } from "./bb84RunView";
import { CV_FLOW_LINES, cvFlowSteps, efficiencyFromRate, JAIN_KEY, puncturedRate, symbolsLeft } from "./cvExperimentFlow";
import data from "./cvqkdReportedData.json";
import { JAIN } from "./cvExperiment";
import { CV_FLOW } from "../figures/flowFigures";

const channel: Bb84Channel = channelOf(BUNDLED_PARAMS);
const round = (qber: number | null, outcome: RoundRecord["outcome"]): RoundRecord =>
  ({ n: 3, qber, outcome, pool: 0, poolBefore: 0, frames: [], engine: "Worker", pulsesPerSec: 0, eve: { on: false, prob: 0 } });
const known = new Set([...BB84_FLOW.links.map((l) => l.name), ...BB84_FLOW.parts.map((p) => `main:${p.name}`)]);
const labels = (f: ReturnType<typeof bb84Flow>) => f.steps.map((s) => s.label);

describe("a round of /bb84 on the published flow chart", () => {
  const block = distilBlock(0.015, 11);
  it("goes to the key pool, lights only what it did, and shows the block's own numbers", () => {
    const f = bb84Flow(round(0.015, "kept"), { round: 3, ok: true, block }, channel);
    expect(labels(f)).toEqual(["Pulses", "Sifting", "Error correction", "Error verification", "Privacy amplification", "Key pool"]);
    const lit = f.steps.flatMap((s) => s.lights);
    expect(lit.filter((l) => !known.has(l))).toEqual([]);
    for (const l of BB84_FLOW.links.filter((k) => k.unused)) expect(lit).not.toContain(l.name);
    expect(lit.filter((l) => l.endsWith(">Abort"))).toEqual([]);
    expect(f.lines["main:Privacy amplification"]).toBe(`16,384 to ${block.finalBits.toLocaleString("en-US")} bits`);
    expect(f.lines["main:Key pool"]).toContain(block.netBits.toLocaleString("en-US"));
    expect(Object.keys(f.lines).filter((l) => !known.has(l))).toEqual([]);
  });
  it("stops at Abort above the ceiling and when the hashes differ, and at sifting when nothing was kept", () => {
    const over = bb84Flow(round(0.2, "aborted"), null, channel), spoiled = bb84Flow(round(0.05, "kept"), { round: 3, ok: true, block: distilBlock(0.05, 11, []) }, channel);
    expect([labels(over).at(-1), over.bad]).toEqual(["Abort", ["Abort"]]);
    expect(over.steps.flatMap((s) => s.lights)).not.toContain("Key sift>Error correction");
    expect([labels(spoiled).at(-1), spoiled.bad, spoiled.steps.at(-1)!.lights.includes("Error verification>Abort")]).toEqual(["Verification fails", ["Abort"], true]);
    expect(spoiled.steps.at(-1)!.text).toContain("still cost 512 bits");
    expect(bb84Flow(round(null, "empty"), null, channel).bad).toEqual(["Key sift"]);
  });
  it("does not say that a block with nothing left was hashed or reached the pool, and says when the tags cost more than it keeps", () => {
    const at = (q: number) => { const made = distilBlock(q, 11); return { made, f: bb84Flow(round(q, "kept"), { round: 3, ok: true, block: made }, channel) }; };
    const none = at(0.11), little = at(0.1);
    expect([none.made.finalBits, labels(none.f).at(-1), none.f.bad]).toEqual([0, "Nothing left", ["Privacy amplification"]]);
    expect(none.f.steps.flatMap((s) => s.lights)).not.toContain("Privacy amplification>Key pool");
    expect(little.made.finalBits).toBeGreaterThan(0); expect(little.made.netBits).toBeLessThan(0);
    expect(little.f.steps.at(-1)!.text).toContain(`more than the ${little.made.finalBits} kept: this block costs ${-little.made.netBits} bits`);
  });
  it("shows no block of another round, and nothing before the first", () => {
    expect(labels(bb84Flow(round(0.015, "kept"), { round: 2, ok: true, block }, channel))).toEqual(["Pulses", "Sifting"]);
    expect(bb84Flow(null, null, channel).steps).toEqual([]);
  });
});

describe("the reported numbers of Jain et al., Fig. 1", () => {
  it("hold together: the efficiency follows from the code, the symbols left from the frames that failed, and the key is the last point of the authors' data", () => {
    expect(puncturedRate()).toBeCloseTo(0.197, 3);
    expect(efficiencyFromRate(puncturedRate())).toBeCloseTo(JAIN_KEY.efficiency, 3);
    expect(efficiencyFromRate(JAIN_KEY.codeRate)).toBeCloseTo(0.912, 3); // Supplementary Note 5, without the puncturing
    expect(symbolsLeft() / JAIN_KEY.symbolsForAmplification).toBeCloseTo(1, 2);
    const last = data.jain2022.fig3a.at(-1)!;
    expect(Number(last.symbols)).toBe(JAIN_KEY.states);
    expect(Number(last.symbols) * Number(last.worst_case)).toBeCloseTo(JAIN_KEY.keyBits, -1);
    expect([JAIN.eta, JAIN.excess]).toEqual([JAIN_KEY.untrustedEfficiency, JAIN_KEY.untrustedExcess]);
  });
  it("stand under parts that the figure has, and the steps say them", () => {
    const parts = new Set(CV_FLOW.parts.map((p) => `${p.node}:${p.name}`));
    expect(Object.keys(CV_FLOW_LINES).filter((l) => !parts.has(l))).toEqual([]);
    expect(cvFlowSteps().map((s) => s.text).join(" ")).toMatch(/41,378,264 bits.*41 bits from every 1,000 states/);
  });
});
