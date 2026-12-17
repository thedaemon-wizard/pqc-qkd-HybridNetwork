/**
 * /e2e's QKD source choice: the simulation's own pool (the default, unchanged) or one simulated key taken from
 * /cv-qkd's Key Lab. With the Key Lab source, the QKD layer's key is that key and its key_id is the Key Lab's ID;
 * the detail carries the run's counted bits as its provenance. Nothing is sent.
 */
import { describe, expect, it } from "vitest";

import { E2ESim, type E2EState, type Mode } from "./e2eSim";

const PHASES = 4;
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function cycle(mode: Mode, source: { keyId: string; key: Uint8Array; bits: number; countedBits: number | null } | null) {
  let last: E2EState | null = null;
  const sim = new E2ESim((s) => { last = s; });
  sim.setMode(mode);
  sim.setQkdSource(source);
  for (let i = 0; i < PHASES; i++) sim.step();
  const state = last as unknown as E2EState;
  const p2 = state.history.find((h) => h.step === 2);
  return { state, detail: (p2?.detail ?? {}) as Record<string, unknown>, sim };
}

describe("the QKD source", () => {
  it("with the simulation's own pool (null), the key is drawn as before: a UUID key_id and 32 bytes", () => {
    const { detail } = cycle("A", null);
    expect(detail.qkd_key_len).toBe(32);
    expect(String(detail.key_id)).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(detail.cv_counted_bits).toBeNull();
  });

  it("with a Key Lab key, the QKD layer's key is that key, its key_id is the Key Lab's ID, and the detail carries the counted bits", () => {
    const key = new Uint8Array(32).fill(7);
    const src = { keyId: "keylab-test-id", key, bits: 256, countedBits: 2048 };
    for (const mode of ["A", "C"] as const) {
      const { state, detail } = cycle(mode, src);
      expect(detail.key_id).toBe(src.keyId);
      expect(detail.qkd_key_len).toBe(32);
      expect(detail.cv_counted_bits).toBe(2048);
      expect(state.last_qkd_key_id).toBe(src.keyId);
    }
    // In mode B no QKD key is drawn at all: the source is not used.
    const b = cycle("B", src);
    expect(b.detail.qkd_key_len).toBe(0);
    expect(b.detail.key_id).toBe("(PQC-only mode)");
  });

  it("the key bytes reach the derivation: the derived secret differs from the own-pool run's", () => {
    const key = new Uint8Array(32).fill(7);
    const src = { keyId: "keylab-test-id", key, bits: 256, countedBits: 2048 };
    const a = cycle("A", src);
    const b = cycle("A", null);
    expect(a.state.last_psk_prefix_hex).not.toBe(b.state.last_psk_prefix_hex);
  });

  it("is refused mid-cycle, as setMode is, so one cycle never mixes two sources", () => {
    const sim = new E2ESim(() => undefined);
    sim.setMode("A");
    sim.step();
    expect(sim.setQkdSource({ keyId: "x", key: new Uint8Array(32), bits: 256, countedBits: 1 })).toBe(false);
  });
});
