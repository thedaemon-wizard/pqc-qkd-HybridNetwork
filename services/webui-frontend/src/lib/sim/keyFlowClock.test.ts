/**
 * Tab A's three-layer key-flow figure: the provider's buffer and the agents' store over time at the SD-KMS rates
 * (arXiv:2611.15374v1, pp. 2-3), and the particles each stream carries.
 */
import { describe, expect, it } from "vitest";

import { NETWORK_DEFAULTS, keyFlow } from "./classicalKeyAssignment";
import { SECONDS_PER_BLOCK, keyFlowAt, particleRates } from "./keyFlowClock";

describe("the key flow over time", () => {
  const d = { ...NETWORK_DEFAULTS };
  const f = keyFlow(d);
  it("starts empty and fills the provider's buffer at generation minus the agents' fetch", () => {
    expect(keyFlowAt(d, 0)).toEqual({ seconds: 0, buffer: 0, store: 0, consumed: 0, full: false });
    const at = keyFlowAt(d, 600);
    expect(at.buffer).toBeCloseTo((f.generatedPerSecond - 1) * 600, 9);
    expect(at.store).toBeCloseTo(600 - f.encryptorPerSecond * 600, 9);
    expect(at.consumed).toBeCloseTo(f.encryptorPerSecond * 600, 9);
  });

  it("is full at about 39 minutes, as the panel's KPI says, and stays at its capacity after", () => {
    const fullAt = f.bufferMinutes! * 60;
    expect(keyFlowAt(d, fullAt - 1).full).toBe(false);
    expect(keyFlowAt(d, fullAt + 1).full).toBe(true);
    expect(keyFlowAt(d, 3600).buffer).toBe(10000);
  });

  it("an hour is ten blocks", () => {
    expect(SECONDS_PER_BLOCK * 10).toBe(3600);
  });

  it("when the agents out-fetch the link, the buffer stays empty and they get only what arrives", () => {
    const slow = { ...d, agentFetchPerSecond: 10 };
    const at = keyFlowAt(slow, 600);
    expect(at.buffer).toBe(0);
    expect(at.store + at.consumed).toBeCloseTo(keyFlow(slow).generatedPerSecond * 600, 9);
  });

  it("the particles keep the order of the three rates", () => {
    const p = particleRates(d);
    expect(p.generate).toBeGreaterThan(p.fetch);
    expect(p.fetch).toBeGreaterThan(p.consume);
    expect(p.consume).toBeGreaterThan(0);
    expect(particleRates({ ...d, encryptorPerMinPerNode: 0 }).consume).toBe(0);
  });
});
