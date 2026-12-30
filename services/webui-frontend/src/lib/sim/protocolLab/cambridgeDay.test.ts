/** The measured day of the Cambridge network against this page's replay of it (checklist row 4.4c.50). */
import { describe, expect, it } from "vitest";

import data, { BEGAN, BYTES_PER_KEY, KEYS_PER_S, OUTAGE, REFILLS, replayDay } from "./cambridgeDay";
import { quantityValue, scenarioById } from "./publishedNetworks";
import { counted } from "../../../components/CambridgeDaySection";

const sc = scenarioById("cambridge-otp-reroute-2019")!;
if (sc.accounting !== "service-buffer") throw new Error("not the scenario of the shared store");

describe("the measured day", () => {
  it("settles what the article leaves open: refilled at 800 keys, to 1000, and 0.43 keys taken a second", () => {
    const { refillAt, refillTo, capacity } = sc.serviceBuffer;
    const lows = data.store.slice(4).filter(([, v], i, s) => i + 1 < s.length && s[i + 1][1] > v).map(([, v]) => v);
    expect(lows).toHaveLength(REFILLS.length);
    for (const v of lows) expect(Math.abs(v - quantityValue(refillAt))).toBeLessThanOrEqual(1);
    expect([quantityValue(refillTo), Math.max(...data.store.map(([, v]) => v))]).toEqual([1000, quantityValue(capacity)]);
    expect(KEYS_PER_S).toBeCloseTo(quantityValue(sc.demand.rate), 2);
  });

  it("holds the refills in the order of time, over three stretches: the link, the ring, the link", () => {
    expect(REFILLS.every((r, i) => i === 0 || r.t > REFILLS[i - 1].t)).toBe(true);
    expect(counted(REFILLS)).toMatchObject({ all: 186, before: 9, ring: 142, after: 35 });
    expect(BYTES_PER_KEY).toBeCloseTo(162.1, 1);
    expect([BEGAN, OUTAGE.from, OUTAGE.to]).toEqual([174, 4559, 70101]);
  });
});

describe("the replay of that day", () => {
  const replay = replayDay();
  const was = counted(REFILLS), is = counted(replay.refills);

  it("sends every refill the way the network sent it, but for those within one interval of a change", () => {
    expect([is.before, is.after]).toEqual([was.before, was.after]);
    const wayAt = (t: number) => REFILLS.reduce((a, r) => (Math.abs(r.t - t) < Math.abs(a.t - t) ? r : a)).way;
    const near = (t: number) => Math.min(Math.abs(t - OUTAGE.from), Math.abs(t - OUTAGE.to)) <= was.everyS;
    const other = replay.refills.filter((r) => r.way !== wayAt(r.t));
    expect(other.filter((r) => !near(r.t))).toEqual([]);
  });

  it("moves those counts by one at most when the outage ends anywhere between the same two refills", () => {
    const last = (i: number) => REFILLS[i].t;
    for (const [from, to] of [[last(8) + 1, last(150) + 1], [last(9) - 1, last(151) - 1]]) {
      const other = counted(replayDay({ from, to }).refills);
      for (const k of ["before", "ring", "after"] as const) expect(Math.abs(other[k] - is[k]), k).toBeLessThanOrEqual(1);
    }
  });

  it("refills as often to within the step it moves in, never empties the store and fails no request", () => {
    expect(is.everyS - was.everyS).toBeGreaterThan(0);
    expect(is.everyS - was.everyS).toBeLessThanOrEqual(sc.tick.seconds);
    expect(was.all - is.all).toBe(3);
    const left = replay.store.filter(([t, v], i, all) => all[i + 1]?.[0] === t && all[i + 1][1] > v).map(([, v]) => v);
    expect([left.length, Math.min(...left), Math.max(...left), replay.failed]).toEqual([183, 797, 798, 0]); // it takes four or five keys a step
  });
});
