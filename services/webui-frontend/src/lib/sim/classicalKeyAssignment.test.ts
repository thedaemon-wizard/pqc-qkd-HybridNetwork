/**
 * The classical network's key assignment (docs/keyrate.md section 10.13): the SD-KMS key flow (arXiv:2611.15374v1,
 * pp. 2-3), the lanes that take keys from the Key Lab's pool, and whether the provider's buffer fills or empties.
 */
import { describe, expect, it } from "vitest";

import { EMPTY_KEYLAB, addBlockKeys } from "./keyLab";
import {
  NETWORK_DEFAULTS, NETWORK_LANES, assignLanes, keyFlow, laneKeyOf, poolFill,
} from "./classicalKeyAssignment";

describe("the key flow, as SD-KMS reports it", () => {
  it("at the defaults the link out-generates the agents, so the provider's buffer fills, as the paper says it did", () => {
    const f = keyFlow({ ...NETWORK_DEFAULTS });
    expect(NETWORK_DEFAULTS).toMatchObject({ skrBitsPerSecond: 4060, keyBits: 256, bufferKeys: 10000, agentFetchPerSecond: 1,
                                             encryptorPerMinPerNode: 0.5, nodes: 4 });
    expect(f.generatedPerSecondActive).toBeCloseTo(4060 / 256, 12);
    expect(f.generatedPerSecond).toBeCloseTo(4060 / 256 / 3, 12);
    expect(f.bufferNetPerSecond).toBeCloseTo(4060 / 256 / 3 - 1, 12);
    expect(f.bufferFills).toBe(true);
    expect(f.bufferMinutes).toBeCloseTo(10000 / (4060 / 256 / 3 - 1) / 60, 9);
    expect(f.encryptorPerSecond * 60).toBeCloseTo(2, 12);
    expect(f.storeFills).toBe(true);
    // the encryptors' consumption is far below generation: 0.5 key/min per node against 15.9 keys/s while active
    expect(f.generationOverConsumption).toBeGreaterThan(100);
  });

  it("the provider's buffer fills faster at the highest link's rate and empties when the agents out-fetch the link", () => {
    const slow = keyFlow({ ...NETWORK_DEFAULTS });
    const fast = keyFlow({ ...NETWORK_DEFAULTS, skrBitsPerSecond: 7081 });
    expect(fast.bufferMinutes!).toBeLessThan(slow.bufferMinutes!);
    const drained = keyFlow({ ...NETWORK_DEFAULTS, agentFetchPerSecond: 10 });
    expect(drained.bufferFills).toBe(false);
    expect(drained.bufferMinutes).toBeCloseTo(10000 / (10 - 4060 / 256 / 3) / 60, 9);
  });

  it("is steady when generation equals what the agents fetch", () => {
    const f = keyFlow({ ...NETWORK_DEFAULTS, skrBitsPerSecond: 256, activeShare: 1, agentFetchPerSecond: 1 });
    expect(f.bufferMinutes).toBeNull();
  });
});

describe("assigning keys to the lanes", () => {
  it("takes one key per lane from the pool, in lane order", () => {
    const state = addBlockKeys(EMPTY_KEYLAB, 7, 1, 1024);
    const got = assignLanes(state, 1, NETWORK_LANES);
    expect(got.assigned).toBe(NETWORK_LANES.length);
    expect(got.unassigned).toBe(0);
    expect(got.assignments.map((a) => a.lane.id)).toEqual(["ipsec-send", "ipsec-receive", "wg-send", "wg-receive"]);
    expect(new Set(got.assignments.map((a) => a.keyId)).size).toBe(NETWORK_LANES.length);
    expect(got.state.keys.length).toBe(state.keys.length - NETWORK_LANES.length);
    expect(got.assignments.every((a) => a.bits === 256)).toBe(true);
  });

  it("leaves a lane unassigned when the pool runs out", () => {
    const state = addBlockKeys(EMPTY_KEYLAB, 7, 1, 256);
    const got = assignLanes(state, 1, NETWORK_LANES);
    expect(got.assigned).toBe(1);
    expect(got.unassigned).toBe(NETWORK_LANES.length - 1);
    expect(got.assignments[0].keyId).not.toBeNull();
    expect(got.assignments.slice(1).every((a) => a.keyId === null)).toBe(true);
  });

  it("an empty pool assigns nothing", () => {
    const got = assignLanes(EMPTY_KEYLAB, 1, NETWORK_LANES);
    expect(got.assigned).toBe(0);
    expect(got.unassigned).toBe(NETWORK_LANES.length);
  });

  it("pool fill is the live count against the buffer capacity", () => {
    const state = addBlockKeys(EMPTY_KEYLAB, 7, 1, 1024);
    const fill = poolFill(state, 1, NETWORK_DEFAULTS.bufferKeys);
    expect(fill.live).toBe(4);
    expect(fill.capacity).toBe(10000);
    expect(fill.fillPct).toBeCloseTo(0.04, 9);
  });

  it("laneKeyOf returns the pool entry only while it is still in the pool", () => {
    const state = addBlockKeys(EMPTY_KEYLAB, 7, 1, 1024);
    const got = assignLanes(state, 1, NETWORK_LANES);
    const id = got.assignments[0].keyId!;
    expect(laneKeyOf(got.state, id)).toBeNull();
    expect(laneKeyOf(state, id)).not.toBeNull();
    expect(laneKeyOf(state, null)).toBeNull();
  });
});
