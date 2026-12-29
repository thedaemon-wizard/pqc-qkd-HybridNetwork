/**
 * Knocking out a layer on `/e2e` must depend on the mode.
 *
 * `/paper-flow` models failure as a cascade down a multi-hop chain, which is
 * what its paper describes. `/e2e` is a single tunnel: there is nothing to
 * cascade through, and copying the cascade UI would have produced a control
 * that looked meaningful and measured nothing.
 *
 * In modes A and B there is only one source, so losing it is fatal. In mode C
 * arnika's MODE decides: the running stack's needs both keys and closes the
 * tunnel when one is missing; the other three go on without one or either.
 * Until 2026-12-29 this simulation always went on, and these tests held it to
 * that, so the page showed the opposite of what the stack does.
 */
import { describe, expect, it } from "vitest";

import { E2ESim, KEY_POLICIES, type E2EState, type KeyPolicy } from "./e2eSim";

/** Drive a sim without timers: step through whole cycles and return the state. */
function runCycles(mode: "A" | "B" | "C", inject: "qkd" | "pqc" | "data" | null, steps: number, policy?: KeyPolicy) {
  let last: E2EState | null = null;
  const sim = new E2ESim((s) => { last = s; });
  sim.setMode(mode);
  if (policy) sim.setPolicy(policy);
  if (inject) sim.injectFailure(inject);
  // No stop() call: step() drives the machine directly and starts no timer, so
  // there is nothing running to tear down. An earlier `sim.stop?.()` here type-
  // checked as an error while passing at runtime, because optional chaining
  // silently tolerates the missing method.
  for (let i = 0; i < steps; i++) sim.step();
  return { sim, state: last as unknown as E2EState };
}

const PHASES_PER_CYCLE = 4;

describe("mode C goes on without one key where the policy allows it", () => {
  it("keeps encrypting when the QKD layer is knocked out", () => {
    const { state } = runCycles("C", "qkd", PHASES_PER_CYCLE, "EitherQkdOrPqcRequired");
    expect(state.failed_layer).toBe("qkd");
    expect(state.status).not.toBe("paused");
    expect(state.total_packets).toBeGreaterThan(0);
  });

  it("keeps encrypting when the PQC layer is knocked out", () => {
    const { state } = runCycles("C", "pqc", PHASES_PER_CYCLE, "EitherQkdOrPqcRequired");
    expect(state.failed_layer).toBe("pqc");
    expect(state.total_packets).toBeGreaterThan(0);
  });

  it("says it is degraded rather than reporting a clean run", () => {
    // Surviving silently would be worse than failing: the operator would read
    // a normal-looking cycle and not know a layer was gone.
    const { state } = runCycles("C", "qkd", PHASES_PER_CYCLE, "EitherQkdOrPqcRequired");
    expect(state.last_error).toMatch(/degraded/i);
    expect(state.last_error).toMatch(/qkd/i);
  });
});

describe("mode C under each of arnika's policies", () => {
  const cases = (Object.keys(KEY_POLICIES) as KeyPolicy[]).flatMap((policy) =>
    (["qkd", "pqc"] as const).map((layer) => [policy, layer, (KEY_POLICIES[policy] as readonly string[]).includes(layer)] as const));

  it.each(cases)("%s with %s missing -> closes the tunnel: %s", (policy, layer, closes) => {
    const { state } = runCycles("C", layer, PHASES_PER_CYCLE, policy);
    expect(state.failure_is_fatal).toBe(closes);
    expect(state.status === "paused").toBe(closes);
    expect(state.total_packets > 0).toBe(!closes);
    // A closed tunnel shows no PSK: arnika's random one is nobody's key.
    expect(state.last_psk_prefix_hex === "").toBe(closes);
    if (closes) expect(state.last_error).toBe(`${layer.toUpperCase()} layer failed and ${policy} needs its key: arnika installs a random PSK, which closes the tunnel`);
  });

  /** Steps, with a layer put down before one step and up again before another. */
  const between = (down: number, up: number, steps: number, layer: "qkd" | "pqc" = "qkd", policy: KeyPolicy = "QkdAndPqcRequired") => {
    let last: E2EState | null = null;
    const sim = new E2ESim((s) => { last = s; });
    sim.setPolicy(policy);
    for (let i = 1; i <= steps; i++) { if (i === down) sim.injectFailure(layer); if (i === up) sim.clearFailure(); sim.step(); }
    return last as unknown as E2EState;
  };

  it("looks at the keys the cycle has, not at the layer that is down now", () => {
    // Down for steps 1 and 2 only: no QKD key was drawn, so nothing is derived although the layer is up again.
    const late = between(1, 3, 4);
    expect([late.status, late.total_packets, late.last_psk_prefix_hex]).toEqual(["paused", 0, ""]);
    expect(late.history.filter((h) => h.detail.failed).map((h) => [h.step, h.detail.failed])).toEqual([[1, "qkd"], [2, "qkd"], [3, "qkd"], [4, "qkd"]]);
    // Down from step 3 on: this cycle has its key and finishes, the next one does not.
    const first = between(3, 99, 4);
    expect([first.status, first.last_error]).toEqual(["stepped", ""]);
    expect(first.total_packets).toBeGreaterThan(0);
    expect(between(3, 99, 8).status).toBe("paused");
    // The same where the policy goes on: degraded only in the cycle that had one key.
    expect(between(3, 99, 4, "qkd", "AtLeastPqcRequired").last_error).toBe("");
    expect(between(3, 99, 8, "qkd", "AtLeastPqcRequired").last_error).toMatch(/^Degraded: QKD layer failed/);
  });

  it("drops the reason of a halt when the policy or the mode changes", () => {
    for (const change of [(x: E2ESim) => x.setPolicy("EitherQkdOrPqcRequired"), (x: E2ESim) => x.setMode("B")]) {
      let last: E2EState | null = null;
      const sim = new E2ESim((s) => { last = s; });
      sim.injectFailure("qkd");
      for (let i = 0; i < 4; i++) sim.step();
      const state = () => last as unknown as E2EState;
      expect(state().last_error).toMatch(/needs its key/);
      change(sim);
      expect(state().last_error).toBe("");
    }
  });

  it("starts with the running stack's, keeps it over a reset, and refuses a change inside a cycle", () => {
    let last: E2EState | null = null;
    const sim = new E2ESim((s) => { last = s; });
    const state = () => last as unknown as E2EState;
    sim.setMode("C");
    expect(state().policy).toBe("QkdAndPqcRequired");
    expect(sim.setPolicy("AtLeastPqcRequired")).toBe(true);
    sim.reset();
    expect(state().policy).toBe("AtLeastPqcRequired");
    sim.step();
    expect(sim.setPolicy("QkdAndPqcRequired")).toBe(false);
    expect(state().policy).toBe("AtLeastPqcRequired");
  });
});

describe("single-source modes cannot survive their only leg failing", () => {
  it("mode A stops when QKD fails", () => {
    const { state } = runCycles("A", "qkd", PHASES_PER_CYCLE);
    expect(state.status).toBe("paused");
    expect(state.total_packets).toBe(0);
    expect(state.last_error).toMatch(/no other key source/i);
  });

  it("mode B stops when PQC fails", () => {
    const { state } = runCycles("B", "pqc", PHASES_PER_CYCLE);
    expect(state.status).toBe("paused");
    expect(state.total_packets).toBe(0);
  });

  it("mode A is unaffected by a PQC failure it never used", () => {
    // The converse matters too: failing a layer a mode does not use must not
    // stop it, or the control is just a global kill switch.
    const { state } = runCycles("A", "pqc", PHASES_PER_CYCLE);
    expect(state.status).not.toBe("paused");
    expect(state.total_packets).toBeGreaterThan(0);
  });

  it("mode B is unaffected by a QKD failure it never used", () => {
    const { state } = runCycles("B", "qkd", PHASES_PER_CYCLE);
    expect(state.status).not.toBe("paused");
    expect(state.total_packets).toBeGreaterThan(0);
  });
});

describe("the data layer has no fallback in any mode", () => {
  it.each(["A", "B", "C"] as const)("mode %s stops when the data layer fails", (mode) => {
    const { state } = runCycles(mode, "data", PHASES_PER_CYCLE);
    expect(state.status).toBe("paused");
    expect(state.total_packets).toBe(0);
    expect(state.last_error).toMatch(/AEAD/);
  });
});

describe("clearing a failure", () => {
  it("restores normal operation", () => {
    let last: E2EState | null = null;
    const sim = new E2ESim((s) => { last = s; });
    sim.setMode("A");
    sim.injectFailure("qkd");
    for (let i = 0; i < PHASES_PER_CYCLE; i++) sim.step();
    expect((last as unknown as E2EState).status).toBe("paused");

    sim.clearFailure();
    sim.reset();
    for (let i = 0; i < PHASES_PER_CYCLE; i++) sim.step();
    const after = last as unknown as E2EState;
    expect(after.failed_layer).toBeNull();
    expect(after.total_packets).toBeGreaterThan(0);
  });

  it("leaves no failure set on a fresh simulator", () => {
    const { state } = runCycles("C", null, 1);
    expect(state.failed_layer).toBeNull();
  });
});

describe("a run with no injection is unaffected", () => {
  it("completes a cycle and reports no error", () => {
    const { state } = runCycles("C", null, PHASES_PER_CYCLE);
    expect(state.failed_layer).toBeNull();
    expect(state.last_error).toBe("");
    expect(state.total_packets).toBeGreaterThan(0);
    expect(state.completed_cycles).toBe(1);
  });
});

describe("the fatality verdict the page renders", () => {
  /**
   * The simulator's behaviour was right and the BANNER was wrong.
   *
   * The page recomputed the rule in JSX as "mode C degrades, anything else is
   * fatal", which mislabelled the two cells where a mode never used the failed
   * layer: mode A with PQC down read "fatal in mode A" on screen while the run
   * carried on encrypting. Every test above drove the simulator, so none of
   * them could see it -- it took clicking the button on the deployed demo.
   *
   * `failure_is_fatal` is now published by the simulator and the page reads it,
   * so there is one rule with one owner. These assertions pin the flag against
   * the behaviour, which is what makes the duplication impossible to reinstate
   * silently.
   */
  const cases: Array<["A" | "B" | "C", "qkd" | "pqc" | "data", boolean]> = [
    ["A", "qkd", true],   ["A", "pqc", false],  ["A", "data", true],
    ["B", "qkd", false],  ["B", "pqc", true],   ["B", "data", true],
    ["C", "qkd", true],   ["C", "pqc", true],   ["C", "data", true],
  ];

  it.each(cases)("mode %s + %s -> fatal=%s", (mode, layer, fatal) => {
    const { state } = runCycles(mode, layer, PHASES_PER_CYCLE);
    expect(state.failure_is_fatal).toBe(fatal);
    // And the flag must agree with what actually happened.
    expect(state.status === "paused").toBe(fatal);
    expect(state.total_packets > 0).toBe(!fatal);
  });

  it("re-evaluates when the mode changes under a standing injection", () => {
    // Switching A -> C with QKD already down, under a policy that goes on without it, must flip the verdict, or the
    // banner keeps saying "fatal" over a run that is quietly succeeding.
    let last: E2EState | null = null;
    const sim = new E2ESim((s) => { last = s; });
    sim.setMode("A");
    sim.injectFailure("qkd");
    expect((last as unknown as E2EState).failure_is_fatal).toBe(true);
    sim.setMode("C");
    expect((last as unknown as E2EState).failure_is_fatal).toBe(true);
    sim.setPolicy("AtLeastPqcRequired");
    expect((last as unknown as E2EState).failure_is_fatal).toBe(false);
  });
});
