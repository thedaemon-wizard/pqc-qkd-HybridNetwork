/** The store a steady demand needs (keyStore.ts): a series worked out by hand, then the answers computed from every published reading. */
import { describe, expect, it } from "vitest";

import data, { dateOf, hourly, storeByRule, storeNeeded, type Gaps, type LinkId } from "./keyStore";

const LINKS = Object.keys(data.links) as LinkId[];

describe("the store a steady demand needs", () => {
  // A link that makes 1 a second for two minutes, nothing for one, then 2 a second for one: 240 in 240 s, a mean of 1.
  const t = [0, 60, 120, 180, 240], made = [0, 60, 120, 120, 240];

  it("is the largest fall of key made less key taken, in minutes of the demand", () => {
    // At half the mean, the silent minute takes 30, which is one minute of that demand.
    expect(storeNeeded(t, made, 0.5)).toEqual({ minutes: 1, from: 120, to: 180 });
    // At the mean itself, the same minute takes 60, again one minute of the demand.
    expect(storeNeeded(t, made, 1).minutes).toBe(1);
  });

  it("adds up two falls with too little key between them, and not two with enough", () => {
    // Silent minutes at 1 to 2 and 3 to 4, the minute between them making `between` a second.
    const twice = (between: number, last: number) => storeNeeded([0, 60, 120, 180, 240, 300],
      [0, 60, 60, 60 + 60 * between, 60 + 60 * between, 60 + 60 * between + 60 * last], 0.5);
    expect(twice(0.25, 3.75)).toEqual({ minutes: 2.5, from: 60, to: 240 }); // 30 + 15 + 30 short, at 30 a minute
    expect(twice(2, 2)).toEqual({ minutes: 1, from: 60, to: 120 });
  });

  it("is nothing where the rate never falls below the demand", () => {
    expect(storeNeeded([0, 60, 120], [0, 60, 120], 0.99).minutes).toBe(0);
  });
});

describe("the link that became slower", () => {
  const { t_s, made_s, store_min } = data.month;
  it("needs days, not minutes, and the sums by the day show most of it", () => {
    expect(store_min).toHaveLength(data.demands_percent.length);
    const at = (d: number) => store_min[d - data.demands_percent[0]];
    expect([50, 70, 95].map((d) => (at(d) / 1440).toFixed(2))).toEqual(["0.00", "0.39", "5.27"]);
    for (const d of [80, 90, 95]) {
      const byTheDay = storeNeeded(t_s, made_s, d / 100).minutes;
      expect(byTheDay).toBeLessThanOrEqual(at(d) + 0.01);
      expect(byTheDay).toBeGreaterThan(0.93 * at(d));
    }
  });
});

describe("the published key rates", () => {
  it.each(LINKS)("give, from the file's series, the stores computed from every reading of %s", (id) => {
    const { t_s, made_s, store_min } = data.links[id];
    expect(data.demands_percent).toEqual(Array.from({ length: 50 }, (_, i) => 50 + i));
    for (const gaps of ["kept", "none"] as Gaps[]) {
      expect(made_s[gaps]).toHaveLength(t_s.length);
      data.demands_percent.forEach((d, i) =>
        expect(Math.abs(storeNeeded(t_s, made_s[gaps], d / 100).minutes - store_min[gaps][i]), `${gaps} ${d} %`).toBeLessThan(0.02));
    }
  });

  it("are beside the article's own rule, which gives its two examples: 15.2 % of spread without a store, and 12.8 % once the rate has fallen by 5 %", () => {
    for (const [spread, share] of [[0.152, 0.75], [0.128, 0.75 / 0.95]]) {
      expect(storeByRule(spread - 0.001, share)).toBe(0);
      expect(storeByRule(spread + 0.001, share)).toBeGreaterThan(0);
    }
    expect(LINKS.map((id) => storeByRule(data.article.relative_sd_percent[id][0] / 100, 0.95).toFixed(0))).toEqual(["56", "177"]);
  });

  it("need these stores for 95 % of the mean rate", () => {
    const at95 = LINKS.map((id) => (["kept", "none"] as Gaps[]).map((g) =>
      storeNeeded(data.links[id].t_s, data.links[id].made_s[g], 0.95).minutes.toFixed(1)));
    expect(at95).toEqual([["3.0", "16.6"], ["20.3", "41.0"]]);
  });

  it.each(LINKS)("are drawn by the full hour for %s, which can only hide a part of the fall", (id) => {
    const h = hourly(id), { t_s, made_s } = data.links[id];
    expect(h.t).toHaveLength(505); // 503 full hours in the three weeks, and the first and the last reading
    expect(h.t.slice(1, -1).every((t) => dateOf(id, t).toISOString().endsWith(":00:00.000Z"))).toBe(true);
    for (const d of data.demands_percent) {
      expect(storeNeeded(h.t, h.made, d / 100).minutes).toBeLessThanOrEqual(storeNeeded(t_s, made_s.kept, d / 100).minutes);
    }
  });
});
