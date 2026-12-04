/**
 * The relying-party freshness model of /ca's Merkle Tree Certificates section (checklist row 4.4h.54): each property
 * below is one the model must have whatever numbers the reader picks.
 */
import { describe, expect, it } from "vitest";
import {
  DAY, DEFAULT_CHOICE, FETCH_PERIODS, HORIZON, HOUR, MAX_AGES, OUTAGES, simulateFreshness, standaloneCost, STEP, WEEK, type FreshnessChoice,
} from "./trustFreshness";

const choose = (over: Partial<FreshnessChoice>): FreshnessChoice => ({ ...DEFAULT_CHOICE, offlineShare: "none", outage: "none", ...over });
const at = (r: ReturnType<typeof simulateFreshness>, t: number) => r.series[Math.round(t / STEP)];

describe("how long the relying parties take to reflect a change", () => {
  it("with every relying party online and the channel up, is uniform over one fetch period", () => {
    for (const period of ["hour", "sixHours", "day"] as const) {
      const p = FETCH_PERIODS[period].seconds;
      const r = simulateFreshness(choose({ period }));
      expect(r.median! / p).toBeGreaterThan(0.48);
      expect(r.median! / p).toBeLessThan(0.52);
      expect(r.p99! / p).toBeGreaterThan(0.97);
      expect(r.p99! / p).toBeLessThanOrEqual(1);
      expect(r.staleAfterWeek).toBe(0);
      expect(r.series[0].stale).toBe(1);
      expect(at(r, p).stale).toBe(0);
    }
  });

  it("with the channel down, starts only once it is up again, and is over one period after that", () => {
    const outage = OUTAGES.day.seconds;
    const r = simulateFreshness(choose({ period: "hour", outage: "day" }));
    expect(r.median!).toBeGreaterThanOrEqual(outage);
    expect(r.median!).toBeLessThanOrEqual(outage + HOUR);
    expect(at(r, outage - STEP).stale).toBe(1);
    expect(at(r, outage + HOUR).stale).toBe(0);
  });

  it("with a share offline for longer than the horizon, leaves the expected tail stale at its end", () => {
    // Offline for up to four weeks, coming back uniformly within them: half of the 5 % is still away after two weeks.
    const r = simulateFreshness(choose({ period: "hour", offlineShare: "five", offlineLength: "month" }));
    expect(r.staleAtHorizon).toBeGreaterThan(0.02);
    expect(r.staleAtHorizon).toBeLessThan(0.03);
    expect(r.p95).not.toBeNull();
    expect(r.p99).toBeNull();
    expect(r.staleAfterDay).toBeGreaterThan(r.staleAfterWeek);
  });

  it("is the same for the same choices, and does not depend on the behaviour", () => {
    const a = simulateFreshness(DEFAULT_CHOICE);
    expect(simulateFreshness(DEFAULT_CHOICE)).toEqual(a);
    const closed = simulateFreshness({ ...DEFAULT_CHOICE, behaviour: "closed" });
    expect(closed.series.map((p) => p.stale)).toEqual(a.series.map((p) => p.stale));
    expect([closed.median, closed.p95, closed.p99]).toEqual([a.median, a.p95, a.p99]);
  });
});

describe("a CA distrusted", () => {
  it("fail-open: every relying party that has not reflected it still verifies the CA's certificate, and none refuses", () => {
    const r = simulateFreshness(choose({ event: "distrust", behaviour: "open", outage: "threeDays", offlineShare: "one" }));
    for (const p of r.series) {
      expect(p.unable).toBe(0);
      expect(p.wrong).toBeCloseTo(p.stale, 12);
    }
    expect(at(r, 2 * DAY).wrong).toBe(1);
  });

  it("fail-closed: no wrong verdict once the state is past its maximum age, and the outage becomes refusals", () => {
    const maxAge = MAX_AGES.day.seconds;
    const period = FETCH_PERIODS.sixHours.seconds;
    const r = simulateFreshness(choose({ event: "distrust", behaviour: "closed", maxAge: "day", period: "sixHours", outage: "threeDays", offlineShare: "one" }));
    // Every online relying party fetched within one period before the change, so its state is too old by maxAge + period.
    for (const p of r.series.filter((q) => q.t > maxAge + period)) expect(p.wrong).toBe(0);
    expect(at(r, 2 * DAY).unable).toBeGreaterThan(0.98);
    for (const p of r.series) expect(p.wrong + p.unable).toBeCloseTo(p.stale, 12);
    // Before any state is too old, the stale ones still accept.
    expect(r.series[1].wrong).toBeGreaterThan(0.95);
  });

  it("fail-closed with a maximum age longer than the outage: the stale ones keep accepting until they fetch", () => {
    const r = simulateFreshness(choose({ event: "distrust", behaviour: "closed", maxAge: "week", outage: "day" }));
    for (const p of r.series) expect(p.unable).toBe(0);
  });
});

describe("a new landmark", () => {
  it("never gives a wrong verdict or a refusal: a stale relying party gets the standalone certificate instead", () => {
    for (const behaviour of ["open", "closed"] as const) {
      const r = simulateFreshness(choose({ event: "landmark", behaviour, maxAge: "hour", outage: "threeDays", offlineShare: "five" }));
      for (const p of r.series) {
        expect(p.wrong).toBe(0);
        expect(p.unable).toBe(0);
        expect(p.standalone).toBe(p.stale);
      }
      expect(r.series[0].standalone).toBe(1);
    }
  });

  it("costs the standalone certificate's cosignatures, sized by the cosigners' set, not ML-DSA-44's alone (row 4.4h.55)", () => {
    // FIPS 204 Table 2's signature sizes, three cosignatures as the section's CA and two witnesses make.
    expect([standaloneCost("ML-DSA-44", 3), standaloneCost("ML-DSA-65", 3), standaloneCost("ML-DSA-87", 3)].map((c) => [c.each, c.all]))
      .toEqual([[2420, 7260], [3309, 9927], [4627, 13881]]);
    expect(standaloneCost("ML-DSA-87", 3).words).toBe("3 ML-DSA-87 cosignatures of 4,627 bytes each, 13,881 bytes in all");
  });
});

describe("the series", () => {
  it("covers two weeks in fifteen-minute steps, with shares between 0 and 1", () => {
    const r = simulateFreshness(DEFAULT_CHOICE);
    expect(r.series.length).toBe(HORIZON / STEP + 1);
    expect(r.series.at(-1)!.t).toBe(HORIZON);
    for (const p of r.series) for (const v of [p.stale, p.wrong, p.unable, p.standalone]) {
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThanOrEqual(1);
    }
    expect(WEEK).toBe(7 * DAY);
  });
});
