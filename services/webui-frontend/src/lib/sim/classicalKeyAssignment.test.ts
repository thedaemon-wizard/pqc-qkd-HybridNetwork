/**
 * The classical network's key assignment (docs/keyrate.md section 10.13): the SD-KMS buffer and fetch rates, the
 * lanes that take keys from the Key Lab's pool, and the drain time when fetch exceeds supply.
 */
import { describe, expect, it } from "vitest";

import { EMPTY_KEYLAB, addBlockKeys } from "./keyLab";
import {
  NETWORK_DEFAULTS, NETWORK_LANES, assignLanes, bufferCoverage, laneKeyOf, poolFill,
} from "./classicalKeyAssignment";

describe("the key manager's buffer and fetch rates", () => {
  it("at the SD-KMS defaults supply is 0.5 keys/min and fetch is 60 keys/min, so the buffer drains", () => {
    const c = bufferCoverage({ ...NETWORK_DEFAULTS });
    expect(c.supplyPerMin).toBe(0.5);
    expect(c.fetchPerMin).toBe(60);
    expect(c.deficitPerMin).toBe(59.5);
    expect(c.steady).toBe(false);
    expect(c.lastsMin).toBeCloseTo(10000 / 59.5, 9);
  });

  it("is steady when supply covers fetch", () => {
    const c = bufferCoverage({ keyRatePerMin: 60, bufferKeys: 10000, fetchPerSecond: 1 });
    expect(c.steady).toBe(true);
    expect(c.lastsMin).toBeNull();
  });

  it("a higher fetch rate drains the buffer sooner", () => {
    const a = bufferCoverage({ ...NETWORK_DEFAULTS });
    const b = bufferCoverage({ ...NETWORK_DEFAULTS, fetchPerSecond: 2 });
    expect(b.lastsMin!).toBeLessThan(a.lastsMin!);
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
