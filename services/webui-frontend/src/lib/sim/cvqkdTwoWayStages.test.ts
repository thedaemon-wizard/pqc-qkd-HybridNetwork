/**
 * Tab C's stage run: its clock (lib/sim/stageRunner.ts), its stages in the order of the protocol with the model's own
 * values (lib/sim/cvqkdTwoWayStages.ts), the figure that lights them (components/CvQkdTwoWaySvg.tsx) and its run log
 * (lib/sim/cvqkdRunLog.ts). The values are held to twoWaySummary, legRaman and idealRateWithLegs, number for number,
 * and to what the panel's table and the fibre's row already show: a stage adds no number of its own.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import CvQkdTwoWaySvg, { TWO_WAY_WAITING } from "../../components/CvQkdTwoWaySvg";
import type { Timers } from "./cvqkdRunner";
import { tabCLogLines, tabCLogRows } from "./cvqkdRunLog";
import { TWO_WAY_DEFAULTS, idealRateWithLegs, legRaman, twoWaySummary } from "./cvqkdTwoWay";
import { STAGE_BOX, TWO_WAY_STAGE_IDS, stageAt, stageLine, twoWayStages } from "./cvqkdTwoWayStages";
import { PAGE_DEFAULTS } from "./cvqkdWdm";
import { roundTripRow } from "./fibreRows";
import { EMPTY_STAGE_RUN, StageRunner, type StageRunState } from "./stageRunner";

class FakeTimers implements Timers {
  ticks = new Map<number, { tick: () => void; ms: number }>();
  private next = 1;
  set = 0;
  setInterval(tick: () => void, ms: number) { this.set++; const id = this.next++; this.ticks.set(id, { tick, ms }); return id; }
  clearInterval(handle: unknown) { this.ticks.delete(handle as number); }
  fire() { for (const t of [...this.ticks.values()]) t.tick(); }
}
function runner() {
  const timers = new FakeTimers();
  const states: StageRunState[] = [];
  const r = new StageRunner((s) => states.push(s), timers);
  return { r, timers, states };
}

const P = { ...TWO_WAY_DEFAULTS };
const S = twoWaySummary(P);
const STAGES = twoWayStages(P, PAGE_DEFAULTS, S);
const valueOf = (id: string, name: string) => STAGES.find((s) => s.id === id)!.values.find((v) => v.name === name)!;

describe("the stage run's clock", () => {
  it("Run lights the next stage at once and one more a tick, on one interval", () => {
    const { r, timers } = runner();
    expect(r.snapshot).toEqual(EMPTY_STAGE_RUN);
    r.run(1000);
    expect(r.snapshot).toEqual({ running: true, ticks: 1 });
    timers.fire(); timers.fire();
    expect(r.snapshot.ticks).toBe(3);
    r.run(1000);
    expect([timers.set, timers.ticks.size]).toEqual([1, 1]);
    expect([...timers.ticks.values()][0].ms).toBe(1000);
  });

  it("Pause holds the stage; Step adds exactly one; Reset goes back to before the first", () => {
    const { r, timers } = runner();
    r.run(1000);
    timers.fire();
    r.pause();
    expect([r.snapshot.running, r.snapshot.ticks, timers.ticks.size]).toEqual([false, 2, 0]);
    timers.fire();
    expect(r.snapshot.ticks).toBe(2);
    r.step();
    expect([r.snapshot.running, r.snapshot.ticks, timers.ticks.size]).toEqual([false, 3, 0]);
    r.reset();
    expect(r.snapshot).toEqual(EMPTY_STAGE_RUN);
  });

  it("new parameters start it over before the first stage, running if it was; a change of speed is only the interval", () => {
    const { r, timers } = runner();
    r.run(1000);
    timers.fire();
    r.configure();
    expect(r.snapshot).toEqual({ running: true, ticks: 0 });
    timers.fire();
    expect(r.snapshot.ticks).toBe(1);
    r.setPeriod(250);
    expect([...timers.ticks.values()].map((t) => t.ms)).toEqual([250]);
  });

  it("dispose clears the interval, and nothing is reported after it", () => {
    const { r, timers, states } = runner();
    r.run(1000);
    r.dispose();
    const n = states.length;
    timers.fire();
    r.step();
    expect([timers.ticks.size, states.length]).toEqual([0, n]);
  });

  it("goes round the stages: tick k is stage ((k - 1) mod 8) + 1 of cycle floor((k - 1) / 8) + 1", () => {
    expect(stageAt(0)).toEqual({ cycle: 0, stage: 0, index: -1 });
    expect(stageAt(1)).toEqual({ cycle: 1, stage: 1, index: 0 });
    expect(stageAt(8)).toEqual({ cycle: 1, stage: 8, index: 7 });
    expect(stageAt(9)).toEqual({ cycle: 2, stage: 1, index: 0 });
    expect(stageAt(20)).toEqual({ cycle: 3, stage: 4, index: 3 });
  });
});

describe("the stages", () => {
  it("are the protocol's, in its order: Bob's state out, Alice's beam splitter and homodyne, the return, Bob's heterodyne, estimation, the rate", () => {
    expect(STAGES.map((s) => s.id)).toEqual([...TWO_WAY_STAGE_IDS]);
    expect(STAGES.map((s) => s.n)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(TWO_WAY_STAGE_IDS).toEqual(["bob-prepares", "forward-leg", "alice-interferes", "alice-homodyne", "return-leg",
                                       "bob-heterodyne", "estimation", "key-rate"]);
    // Each lights one box of the figure, and no box twice.
    expect(new Set(Object.values(STAGE_BOX)).size).toBe(8);
  });

  it("carry the model's numbers, each one the summary's, the fibre's row's or a parameter, and no other", () => {
    expect(valueOf("bob-prepares", "V_B").value).toBe(P.VB);
    expect(valueOf("bob-prepares", "ηm_BA").value).toBe(S.eta.ba);
    expect(valueOf("bob-prepares", "ηm_BB").value).toBe(S.eta.bb);
    expect(valueOf("forward-leg", "T").value).toBe(S.T);
    expect(valueOf("forward-leg", "χ").value).toBe(S.chi);
    expect(valueOf("alice-interferes", "T_A").value).toBe(P.TA);
    expect(valueOf("alice-interferes", "ηm_AA").value).toBe(S.eta.aa);
    expect(valueOf("alice-interferes", "ηm_AB").value).toBe(S.eta.ab);
    expect(valueOf("alice-homodyne", "V_A2, ideal").value).toBe(S.ideal.VA2);
    expect(valueOf("return-leg", "V_B2, ideal").value).toBe(S.ideal.VB2);
    expect(valueOf("bob-heterodyne", "σ_SNU").value).toBe(S.sigmaSnu);
    expect(valueOf("estimation", "t_min").value).toBe(S.bounds.tMin);
    expect(valueOf("estimation", "σ_max²").value).toBe(S.bounds.sigmaMax2);
    expect(valueOf("estimation", "z_{ε_PE/2}").value).toBe(S.bounds.z);
    expect(valueOf("estimation", "V_B2, finite size").value).toBe(S.fan.VB2);
    expect(valueOf("estimation", "C_B2A2, finite size").value).toBe(S.fan.CB2A2);
    expect(valueOf("key-rate", "Ideal asymptotic rate").value).toBe(S.idealRate);
    expect(valueOf("key-rate", "Finite-size key rate").value).toBe(S.finiteRate);
    expect(valueOf("key-rate", "Δ(n)").value).toBe(S.delta);
    expect(valueOf("key-rate", "Holevo bound, ideal").value).toBe(S.holevoIdeal!.holevo);
    expect(valueOf("key-rate", "Holevo bound, finite size").value).toBe(S.holevoFan!.holevo);
    // The two legs and the rate with classical channels: this page's assumption, as the fibre's row computes them.
    const [xiF, xiR] = legRaman(P, PAGE_DEFAULTS);
    expect(valueOf("forward-leg", "Raman noise on this leg").value).toBe(xiF);
    expect(valueOf("return-leg", "Raman noise on this leg").value).toBe(xiR);
    const row = roundTripRow("c", "x", P, PAGE_DEFAULTS);
    expect(row.legs[0].withNoise + row.legs[0].againstNoise).toBeCloseTo(xiF, 15);
    expect(row.legs[1].withNoise + row.legs[1].againstNoise).toBeCloseTo(xiR, 15);
    expect(valueOf("key-rate", "Ideal rate with the classical channels").value).toBe(idealRateWithLegs(P, [P.eps + xiF, P.eps + xiR]));
    expect(valueOf("key-rate", "Ideal rate with the classical channels").value).toBe(row.rates.with);
  });

  it("write those numbers as the page already does: docs/keyrate.md 10.13's ideal and practical rates, and 10.14's legs", () => {
    expect(valueOf("forward-leg", "T").shown).toBe("0.3981");
    expect(valueOf("key-rate", "Ideal asymptotic rate").shown).toBe("0.1099");
    expect(valueOf("key-rate", "Finite-size key rate").shown).toBe("0.0268");
    expect(valueOf("key-rate", "Δ(n)").shown).toBe("0.0058");
    expect(valueOf("forward-leg", "Raman noise on this leg").shown).toBe("0.0144 SNU");
    expect(valueOf("return-leg", "Raman noise on this leg").shown).toBe("0.0126 SNU");
    expect(valueOf("key-rate", "Ideal rate with the classical channels").shown).toBe("0.0936 bits per symbol");
    expect(stageLine(STAGES[1])).toContain("χ = ");
    expect(stageLine(STAGES[1])).toContain("(Eq. (19))");
  });
});

describe("the figure lights the stage the run is at", () => {
  const draw = (ticks: number, motion: "run" | "step" | "still", narrow = false) => renderToStaticMarkup(createElement(CvQkdTwoWaySvg, {
    summary: S, params: P, stages: STAGES, ticks, periodMs: 1000, motion, narrow,
  }));
  const litBox = (svg: string) => [...svg.matchAll(/data-box="([a-z-]+)" data-lit="true"/g)].map((m) => m[1]);

  it("before the first stage nothing is lit and the readout says what to press", () => {
    const svg = draw(0, "still");
    expect(svg).toContain('data-stage="0"');
    expect(litBox(svg)).toEqual([]);
    expect(svg).toContain(TWO_WAY_WAITING.slice(0, 40));
  });

  it("each tick lights the next stage's box, and says its stage and values", () => {
    for (let k = 1; k <= 9; k++) {
      const svg = draw(k, "run");
      const at = stageAt(k);
      const stage = STAGES[at.index];
      expect(svg).toContain(`data-stage="${at.stage}" data-stage-id="${stage.id}"`);
      expect(svg).toContain(`data-cycle="${at.cycle}"`);
      expect(litBox(svg)).toEqual([STAGE_BOX[stage.id]]);
      expect(svg).toContain(`Stage ${stage.n} of 8: `);
    }
    expect(draw(2, "run")).toContain("χ = 1.61 SNU (Eq. (19))");
  });

  it("moves a dot over the fibre in the legs' stages while it runs and after a Step, and nothing while still", () => {
    const leg = draw(2, "run");
    expect(leg).toMatch(/data-lane-dot="forward"[^>]*style="[^"]*opacity:1;transition:transform 800ms linear"/);
    expect(draw(2, "step")).toMatch(/data-lane-dot="forward"[^>]*transition:transform 800ms linear/);
    const still = draw(2, "still");
    expect(still).toContain('data-motion="still"');
    expect(still).not.toMatch(/transition:(opacity|transform) \d/);
    expect(draw(5, "run")).toMatch(/data-lane-dot="return"[^>]*opacity:1/);
    expect(draw(8, "run")).toMatch(/data-lane-dot="classical"[^>]*opacity:1/);
  });

  it("keeps its size as the stages go by, in both layouts", () => {
    for (const narrow of [false, true]) {
      const sizes = new Set(Array.from({ length: 9 }, (_, k) => /viewBox="([^"]+)"/.exec(draw(k, "still", narrow))![1]));
      expect(sizes.size).toBe(1);
    }
  });
});

describe("tab C's run log", () => {
  it("lists the latest ten stages, newest first, with each stage's values", () => {
    expect(tabCLogRows(0, STAGES)).toEqual([]);
    const rows = tabCLogRows(12, STAGES);
    expect(rows.map((r) => r.key)).toEqual(["12", "11", "10", "9", "8", "7", "6", "5", "4", "3"]);
    expect(rows[0].cells.map((c) => c.text).slice(0, 3)).toEqual(["12", "2", "4 of 8: Alice measures one output: homodyne"]);
    expect(rows[0].cells[3].text).toBe(stageLine(STAGES[3]));
    const lines = tabCLogLines(3, STAGES);
    expect(lines[0]).toBe("# stages lit: 3; the latest 3, as the run log shows them:");
    expect(lines.slice(2).map((l) => l.split("\t")[0])).toEqual(["1", "2", "3"]);
  });
});
