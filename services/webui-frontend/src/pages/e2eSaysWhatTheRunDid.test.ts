/**
 * /e2e must say what its run did: which mode a cycle ran in, what its rate
 * figure is paced by, which layers the figure lights, and how many packets it
 * sealed.
 *
 *  1. The mode buttons were disabled only while running, so a Pause or a Step
 *     part-way through a cycle let the mode change between step 2 and step 3:
 *     a QKD key drawn under C, then HKDF derived with info "mode-B" in a
 *     PQC-only mode.
 *  2. "Throughput" was one cycle's bytes over the cycle's wall-clock length,
 *     and the cycle is four fixed UI dwells -- a figure set by the animation.
 *  3. The architecture SVG lit the QKD path at step 2 in mode B, where no QKD
 *     key is drawn, and lit HKDF only in mode C, although every mode derives.
 *  4. Packets per cycle was a constant, although run parameters are meant to
 *     be settable on the page with config values as defaults.
 *  5. The page's own numbering is "step"; "phase" is the paper's word for a
 *     different scheme, and it survived in the exported JSON keys.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { MemoryRouter } from "react-router";
import E2eArchSvg, { litParts, PART_PAGES } from "../components/E2eArchSvg";
import { ranE2e } from "../lib/sim/ranE2e";
import { E2E_GUIDE } from "../lib/labMap";
import { detailText } from "./QuantumSecureE2E";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  DEFAULT_PACKETS_PER_CYCLE, E2ESim, PACKETS_PER_CYCLE_MAX, PACKETS_PER_CYCLE_MIN,
  STEPS_PER_CYCLE, type E2EState, type KeyPolicy,
} from "../lib/sim/e2eSim";

const HERE = new URL(".", import.meta.url).pathname;
const PAGE = readFileSync(join(HERE, "QuantumSecureE2E.tsx"), "utf8");
const SIM = readFileSync(join(HERE, "../lib/sim/e2eSim.ts"), "utf8");

function driven() {
  let last: E2EState | null = null;
  const sim = new E2ESim((s) => { last = s; });
  sim.reset();
  return { sim, state: () => last as unknown as E2EState };
}

describe("a cycle runs in one mode", () => {
  it("setMode is refused part-way through a cycle", () => {
    const { sim, state } = driven();
    sim.setMode("C");
    sim.step(); sim.step();                   // steps 1 and 2 under C
    expect(state().current_step).toBeGreaterThan(0);
    expect(sim.setMode("B")).toBe(false);
    expect(state().mode).toBe("C");
    sim.step();                               // step 3 derives under C
    const s3 = state().history.find((h) => h.step === 3)!;
    expect(s3.detail.qkd_bytes).toBe(32);
    expect(s3.detail.pqc_bytes).toBe(32);
  });

  it("and accepted between cycles", () => {
    const { sim, state } = driven();
    for (let i = 0; i < STEPS_PER_CYCLE; i++) sim.step();
    expect(state().current_step).toBe(0);
    expect(sim.setMode("A")).toBe(true);
    expect(state().mode).toBe("A");
  });

  it("the page locks the buttons whenever a cycle is open, not only while running", () => {
    expect(PAGE).toContain('const modeLocked = status === "running" || step !== 0;');
    expect(PAGE).toContain("disabled={modeLocked}");
    expect(PAGE).toContain("Finish or Reset the cycle before changing mode");
  });
});

describe("the rate card says what paces it", () => {
  it("is not labelled a throughput", () => {
    expect(PAGE).not.toMatch(/label=\{`Throughput/);
    expect(PAGE).toContain("Animation-paced byte rate");
    expect(PAGE).toContain("not cipher or tunnel throughput");
  });

  it("shows the paced cycle length beside it", () => {
    expect(PAGE).toMatch(/state\.nominal_cycle_ms \/ 1000/);
  });

  it("the byte card counts what is on the wire and does not round it", () => {
    expect(PAGE).toContain("Bytes on the wire (ct + tag + nonce)");
    expect(PAGE).not.toContain("Bytes encrypted (×10³)");
  });
});

describe("the figure lights what the run did", () => {
  const lit = (mode: "A" | "B" | "C", failed: "qkd" | "pqc" | "data" | null = null, fatal = false) =>
    [1, 2, 3, 4].map((step) => Object.entries(litParts(mode, step, failed, fatal)).filter(([, on]) => on).map(([part]) => part).join("+"));

  it("in each mode, step by step", () => {
    expect(lit("C")).toEqual(["quantum", "qkd", "pqc+hkdf", "data"]);
    // Mode B draws no QKD key and mode A makes no PQC secret; every mode derives a key.
    expect(lit("B")).toEqual(["quantum", "", "pqc+hkdf", "data"]);
    expect(lit("A")).toEqual(["quantum", "qkd", "hkdf", "data"]);
  });

  it("with a layer down", () => {
    expect(lit("C", "qkd")).toEqual(["", "", "pqc+hkdf", "data"]);
    expect(lit("C", "pqc")).toEqual(["quantum", "qkd", "hkdf", "data"]);
    expect(lit("A", "qkd", true)).toEqual(["", "", "", ""]);
    // The policy needs the missing key: the PQC exchange still runs, and nothing is derived.
    expect(lit("C", "qkd", true)).toEqual(["", "", "pqc", ""]);
    expect(lit("C", "pqc", true)).toEqual(["quantum", "qkd", "", ""]);
    expect(lit("C", "data", true)).toEqual(["quantum", "qkd", "pqc+hkdf", ""]);
  });

  it("names the PQC function as the arnika README's figure does, and the mode's own key", () => {
    const svg = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(E2eArchSvg, { mode: "C", step: 3, moving: true, failedLayer: null, fatal: false })));
    expect(svg).toContain(">ML-KEM<");
    expect(svg).not.toMatch(/rosenpass/i);
    expect(svg).toContain("C: QKD + PQC".split(":")[1].trim());
  });

  it("leads from each of its parts, on both sites, to a page that the guide below lists as well", () => {
    const svg = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(E2eArchSvg, { mode: "C", step: 0, moving: false, failedLayer: null, fatal: false })));
    for (const { to, says } of Object.values(PART_PAGES)) {
      expect(svg.split(`data-to="${to}"`), to).toHaveLength(3);
      expect(svg).toContain(says);
      expect(E2E_GUIDE.some((g) => g.links.some((l) => l.to === to)), to).toBe(true);
    }
  });
});

describe("what a reader does between the steps", () => {
  it("a failure cleared after a step 3 that made no key stops the run with a reason, not an error at every tick", () => {
    const { sim, state } = driven();
    sim.setMode("A"); sim.injectFailure("qkd");
    for (let i = 0; i < 3; i++) sim.step();
    sim.clearFailure();
    expect(() => sim.step()).not.toThrow();
    expect([state().status, state().last_error]).toEqual(["paused", "Step 3 of this cycle derived no key, so there is nothing to encrypt with"]);
  });

  it("Reset and Abort keep the Key Lab key that was taken", () => {
    for (const end of ["reset", "abort"] as const) {
      const { sim, state } = driven();
      sim.setMode("A");
      sim.setQkdSource({ keyId: "lab", key: new Uint8Array(32).fill(11), bits: 256, countedBits: 1 });
      for (let i = 0; i < 4; i++) sim.step();
      const before = state().last_psk_prefix_hex;
      sim[end]();
      for (let i = 0; i < 4; i++) sim.step();
      expect(state().last_psk_prefix_hex, end).toBe(before);
    }
  });

  it("a layer the mode never used is not called degraded, and an abort is not said of the next run", () => {
    const { sim, state } = driven();
    sim.setMode("A"); sim.injectFailure("pqc");
    for (let i = 0; i < 4; i++) sim.step();
    expect(state().last_error).toBe("");
    expect(ranE2e(1000, (x) => { x.abort(); x.start(); }).last_error).toBe("");
  });
});

describe("a step that failed", () => {
  /** The steps that say so, after one cycle with the layer down. */
  const failed = (mode: "A" | "B" | "C", layer: "qkd" | "pqc" | "data", policy: KeyPolicy = "QkdAndPqcRequired") => {
    const { sim, state } = driven();
    sim.setMode(mode); sim.setPolicy(policy); sim.injectFailure(layer);
    for (let i = 0; i < 4; i++) sim.step();
    return state().history.filter((h) => h.detail.failed).map((h) => h.step);
  };

  it("says so in its record, and the strip marks it with a cross and not with the tick it had until 2026-12-29", () => {
    expect(failed("C", "qkd")).toEqual([1, 2, 3, 4]);
    expect(failed("C", "pqc")).toEqual([3, 4]);
    expect(failed("C", "data")).toEqual([4]);
    expect(failed("C", "qkd", "AtLeastPqcRequired")).toEqual([1, 2]);
    expect(failed("C", "pqc", "AtLeastQkdRequired")).toEqual([3]);
    expect(failed("A", "qkd")).toEqual([1, 2, 3, 4]);
    expect(failed("A", "pqc")).toEqual([]);
    expect(PAGE).toContain('{failed ? "✗ failed" : "✓"}');
    expect(PAGE).toContain("failed = Boolean(last?.detail.failed)");
  });

  it("has its settings filled in before the first action", () => {
    expect(PAGE).toContain("state?.packets_per_cycle ?? DEFAULT_PACKETS_PER_CYCLE");
    expect(PAGE).toContain('state?.policy ?? "QkdAndPqcRequired"');
  });

  it("has its reason on the page once", () => {
    expect(PAGE.split("{state.last_error}")).toHaveLength(2);
  });
});

describe("the step history", () => {
  it("says in words what a step did", () => {
    expect(detailText({ packets: 64, bytes: 4470, animation_paced_mbps: 0.0178812 })).toBe("packets 64, bytes 4470, animation paced mbps 0.0179");
    expect(detailText({ packets: 64, animation_paced_mbps: null })).toBe("packets 64");
  });
});

describe("packets per cycle is a page parameter", () => {
  it("defaults to the previous constant and is bounded", () => {
    const { state } = driven();
    expect(state().packets_per_cycle).toBe(DEFAULT_PACKETS_PER_CYCLE);
    expect(DEFAULT_PACKETS_PER_CYCLE).toBe(64);
    expect(PACKETS_PER_CYCLE_MIN).toBe(1);
    expect(PACKETS_PER_CYCLE_MAX).toBeGreaterThan(DEFAULT_PACKETS_PER_CYCLE);
  });

  it("refuses out-of-range values instead of clamping them", () => {
    const { sim, state } = driven();
    expect(sim.setPacketsPerCycle(0)).toBe(false);
    expect(sim.setPacketsPerCycle(PACKETS_PER_CYCLE_MAX + 1)).toBe(false);
    expect(sim.setPacketsPerCycle(2.5)).toBe(false);
    expect(state().packets_per_cycle).toBe(DEFAULT_PACKETS_PER_CYCLE);
  });

  it("is what step 4 seals, and survives a reset", () => {
    const { sim, state } = driven();
    expect(sim.setPacketsPerCycle(8)).toBe(true);
    for (let i = 0; i < STEPS_PER_CYCLE; i++) sim.step();
    expect(state().total_packets).toBe(8);
    sim.reset();
    expect(state().packets_per_cycle).toBe(8);
  });

  it("has a labelled input on the page", () => {
    expect(PAGE).toContain('aria-label="Packets per cycle"');
    expect(PAGE).toContain("setPacketsPerCycle(");
  });
});

describe("the run log says what was done and how much it shows", () => {
  it("records operator actions", () => {
    const { sim, state } = driven();
    sim.injectFailure("pqc");
    sim.step();
    const acts = state().operator_actions.map((a) => a.action);
    expect(acts).toEqual(["reset", "inject pqc", "step"]);
    expect(state().actions_total).toBe(3);
  });

  it("the log prints the failure, the paced cycle and 'last N of M'", () => {
    for (const s of ["# failed_layer:", "# nominal_cycle_ms:", "last ${s.history.length} of ${s.steps_total} shown",
                     "# operator actions (last"]) {
      expect(PAGE).toContain(s);
    }
  });
});

describe("'step', not 'phase', for this page's own numbering", () => {
  it("the run state uses step keys", () => {
    const { state } = driven();
    expect(Object.keys(state())).toContain("current_step");
    expect(Object.keys(state())).toContain("step_name");
    expect(Object.keys(state())).not.toContain("current_phase");
    expect(Object.keys(state())).not.toContain("phase_name");
  });

  it("neither the page nor the simulator reads a phase field", () => {
    for (const src of [PAGE, SIM]) {
      expect(src).not.toMatch(/\.current_phase\b|\.phase_name\b|\bh\.phase\b/);
    }
  });

  it("the step labels keep their numbering", () => {
    expect(PAGE).toContain('"1. Quantum Plane"');
    expect(PAGE).toContain('"4. Data Exchange (ChaCha20-Poly1305)"');
  });
});
