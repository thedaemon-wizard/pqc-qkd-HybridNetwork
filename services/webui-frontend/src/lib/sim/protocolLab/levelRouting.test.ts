/**
 * Routing on levels instead of numbers (levelRouting.ts): the ranges and where they come from, the table of levels
 * at its edges, the two controllers' rule on routes whose answers are known, the fast rule held to the plain one,
 * and the comparison on the published layouts -- including a check that can fail: the table turned upside down must
 * change a choice and do worse (checklist rows 4.4c.28 to 4.4c.30).
 */
import { describe, expect, it } from "vitest";

import { BUNDLED_PARAMS } from "../keyrate";
import { seededDraw } from "../qkdRounds";
import {
  HORIZON_S, LEVEL_ROUTING_SEED, LEVEL_ROUTING_TRIALS, PAGE_TABLES, QBER_LIMIT, QBER_RANGE, RATE_RANGE, STORE_RANGE,
  SUPPLY_RANGE, chooseRoute, compareRouting, compareTables, levelEdges, levelIn, linkLevel, pairsWithAChoice,
  pickRoute, reportedLevels, supplyBits, type Candidate, type ReportedLevels,
} from "./levelRouting";
import { MIB_BITS, PRESETS, presetById } from "./publishedNetworks";

const tokyo = presetById("tokyo-2010");
const madqci = presetById("madqci-2024");

describe("the ranges the readings are drawn from", () => {
  it("run between the slowest and fastest rates the page's networks report", () => {
    // Dosan et al. Table I (Thuringia SND-ERF, 12.7 bps) and Dynes et al. Results (Cambridge CAPE-TREL, 2.58 Mbps).
    expect(RATE_RANGE.lo).toBe(12.7);
    expect(RATE_RANGE.hi).toBe(2_580_000);
    expect(RATE_RANGE.source).toMatch(/SND-ERF on Thuringia.*average 12\.7 ± 10\.3 bps/);
    expect(RATE_RANGE.source).toMatch(/CAPE-TREL on Cambridge.*average 2\.58 Mbps/);
  });

  it("store from this project's full key pool to SECOQC's largest store", () => {
    expect(STORE_RANGE.lo).toBe(BUNDLED_PARAMS.poolLowWatermark * BUNDLED_PARAMS.outBitsPerKey);
    expect(STORE_RANGE.lo).toBe(2048);
    expect(STORE_RANGE.hi).toBe(12 * MIB_BITS);
    expect(STORE_RANGE.source).toMatch(/8 keys of 256 bits/);
    expect(STORE_RANGE.source).toMatch(/approximately 12 MiB \(Peev et al\. 2009, section 5\.1\.2\)/);
  });

  it("QBER from 0 to Shor and Preskill's 11 %, and a minute of key from both", () => {
    expect(QBER_LIMIT).toBe(0.11);
    expect([QBER_RANGE.lo, QBER_RANGE.hi]).toEqual([0, 0.11]);
    expect(QBER_RANGE.better).toBe("lower");
    expect(HORIZON_S).toBe(60);
    expect(SUPPLY_RANGE.lo).toBeCloseTo(2048 + 12.7 * 60, 6);
    expect(SUPPLY_RANGE.hi).toBe(12 * MIB_BITS + 2_580_000 * 60);
    expect(supplyBits({ rateBps: 1000, qber: 0.05, storedBits: 5000 })).toBe(65_000);
  });
});

describe("the table of levels", () => {
  it("cuts each range into fifths on its own scale", () => {
    expect(levelEdges(QBER_RANGE).map((e) => Number(e.toFixed(6)))).toEqual([0.022, 0.044, 0.066, 0.088]);
    const r = levelEdges(RATE_RANGE);
    // One fifth of log10(2.58e6 / 12.7) = 1.0616 decades per level.
    for (let k = 1; k < 4; k++) expect(Math.log10(r[k] / r[k - 1])).toBeCloseTo(Math.log10(2_580_000 / 12.7) / 5, 12);
    expect(r[0]).toBeCloseTo(146.3, 1);
  });

  it("puts a value on an edge in the level above it, and the ends in levels 1 and 5", () => {
    for (const range of [RATE_RANGE, STORE_RANGE, SUPPLY_RANGE]) {
      const e = levelEdges(range);
      expect(levelIn(range.lo, range)).toBe(1);
      e.forEach((edge, k) => {
        expect(levelIn(edge, range)).toBe(k + 2);
        expect(levelIn(edge * (1 - 1e-12), range)).toBe(k + 1);
      });
      expect(levelIn(range.hi, range)).toBe(5);
      expect(levelIn(range.hi * 10, range)).toBe(5);
      expect(levelIn(range.lo / 10, range)).toBe(1);
    }
  });

  it("gives a low QBER a high level", () => {
    expect(levelIn(0, QBER_RANGE)).toBe(5);
    expect(levelIn(0.0219, QBER_RANGE)).toBe(5);
    expect(levelIn(0.022, QBER_RANGE)).toBe(4);
    expect(levelIn(0.05, QBER_RANGE)).toBe(3);
    expect(levelIn(0.1099, QBER_RANGE)).toBe(1);
  });

  it("reads three levels as the weakest, one as itself, and upside down as 6 - l", () => {
    const rep: ReportedLevels = { rate: 4, qber: 2, store: 5, supply: 3 };
    expect(linkLevel(rep, "three")).toBe(2);
    expect(linkLevel(rep, "supply")).toBe(3);
    expect(linkLevel(rep, "three", true)).toBe(1); // 6-4, 6-2, 6-5: the weakest is 1
    expect(linkLevel(rep, "supply", true)).toBe(3);
    expect(reportedLevels({ rateBps: 2_000_000, qber: 0.001, storedBits: 2048 })).toEqual({ rate: 5, qber: 5, store: 1, supply: 5 });
  });
});

describe("the rule both controllers follow", () => {
  // A triangle: the direct link D, or the detour over A then B.
  const routes: Candidate[] = [
    { nodes: ["X", "Z"], linkIds: ["D"] },
    { nodes: ["X", "Y", "Z"], linkIds: ["A", "B"] },
  ];

  it("takes the route whose weakest link is strongest, even when it is longer", () => {
    const bits: Record<string, number> = { D: 1e6, A: 2e6, B: 2.4e6 };
    expect(chooseRoute(routes, (id) => bits[id])).toBe(1);
  });

  it("takes fewer hops on a tie: three links of the same level keep the direct route", () => {
    expect(chooseRoute(routes, () => 3)).toBe(0);
  });

  it("then the next-weakest link, then the route's node names", () => {
    const two: Candidate[] = [
      { nodes: ["X", "P", "Z"], linkIds: ["XP", "PZ"] },
      { nodes: ["X", "Q", "Z"], linkIds: ["XQ", "QZ"] },
    ];
    const lv: Record<string, number> = { XP: 3, PZ: 4, XQ: 3, QZ: 5 };
    expect(chooseRoute(two, (id) => lv[id])).toBe(1);
    expect(chooseRoute(two, () => 2)).toBe(0); // "X-P-Z" before "X-Q-Z"
    expect(chooseRoute([...two].reverse(), () => 2)).toBe(1);
  });

  it("is the same rule, fast, on links given as indices", () => {
    // Every pair of every published layout, with numbers and with levels (which tie often), on random readings.
    const rnd = seededDraw(7);
    let checked = 0;
    for (const preset of PRESETS) {
      for (const p of pairsWithAChoice(preset)) {
        const ids = [...new Set(p.routes.flatMap((r) => r.linkIds))];
        const idx = p.routes.map((r) => r.linkIds.map((id) => ids.indexOf(id)));
        const names = p.routes.map((r) => r.nodes.join("-"));
        for (let t = 0; t < 200; t++) {
          const v = ids.map(() => (t % 2 ? 1 + Math.floor(rnd() * 5) : rnd() * 1e6));
          expect(pickRoute(idx, names, v)).toBe(chooseRoute(p.routes, (id) => v[ids.indexOf(id)]));
          checked += 1;
        }
      }
    }
    expect(checked).toBe(44 * 200);
  });
});

describe("a check that can fail", () => {
  const routes: Candidate[] = [
    { nodes: ["X", "Z"], linkIds: ["D"] },
    { nodes: ["X", "Y", "Z"], linkIds: ["A", "B"] },
  ];
  const reported: Record<string, ReportedLevels> = {
    D: { rate: 5, qber: 5, store: 5, supply: 5 },
    A: { rate: 2, qber: 4, store: 3, supply: 2 },
    B: { rate: 4, qber: 3, store: 4, supply: 4 },
  };

  it("turned upside down, the table changes the levels controller's choice", () => {
    const right = chooseRoute(routes, (id) => linkLevel(reported[id], "three"));
    const wrong = chooseRoute(routes, (id) => linkLevel(reported[id], "three", true));
    expect(right).toBe(0); // level 5 against the detour's 2
    expect(wrong).toBe(1); // read upside down, 1 against 2
  });

  it("and over the draws it does worse on every layout with a choice", () => {
    for (const preset of PRESETS) {
      const [three, , check] = compareTables(preset, PAGE_TABLES, { trials: 300 });
      if (three.decisions === 0) continue;
      expect(check.differ, preset.meta.id).toBeGreaterThan(three.differ);
      expect(check.meanShare!, preset.meta.id).toBeLessThan(three.meanShare!);
    }
  });
});

describe("the comparison on the published layouts", () => {
  const PAIRS: Record<string, number> = {
    "cambridge-2019": 3, "secoqc-vienna-2008": 13, "tokyo-2010": 13, "madqci-2024": 15, "thuringia-2026": 0,
  };

  it.each(Object.entries(PAIRS))("%s has %i pairs of nodes with more than one route", (id, n) => {
    const pairs = pairsWithAChoice(presetById(id));
    expect(pairs).toHaveLength(n);
    for (const p of pairs) expect(p.routes.length).toBeGreaterThan(1);
  });

  it("finds MadQCI's choices only around the Norte, Concepción and Distrito triangle", () => {
    for (const p of pairsWithAChoice(madqci)) {
      expect([p.from, p.to].some((n) => n === "CONCEPCION" || n === "DISTRITO"), `${p.from}-${p.to}`).toBe(true);
      expect(p.routes).toHaveLength(2);
    }
  });

  it("never routes Thuringia's keystore hop, so the chain offers no choice", () => {
    const c = compareRouting(presetById("thuringia-2026"), { table: "three" });
    expect(c.decisions).toBe(0);
    expect(c.meanShare).toBeNull();
    expect(c.examples).toHaveLength(0);
  });

  it("decides every pair once per draw, and the numbers route always relays the most", () => {
    const c = compareRouting(tokyo, { table: "three", trials: 200, examples: 50 });
    expect(c.decisions).toBe(13 * 200);
    expect(c.examples.length).toBe(50);
    for (const ex of c.examples) {
      const pair = c.pairs.find((p) => p.from === ex.decision.from && p.to === ex.decision.to)!;
      const best = Math.max(...pair.routes.map((r) => Math.min(...r.linkIds.map((id) => ex.links[id].supplyBits))));
      expect(ex.decision.byNumbers.weakestBits).toBe(best);
      expect(ex.decision.byLevels.weakestBits).toBeLessThanOrEqual(best);
      expect(ex.decision.share).toBeCloseTo(ex.decision.byLevels.weakestBits / best, 12);
      expect(ex.decision.differ).toBe(true);
      expect(ex.decision.byLevels.nodes.join("-")).not.toBe(ex.decision.byNumbers.nodes.join("-"));
    }
  });

  it("with one level of the next minute's key, never relays less than one level's span allows", () => {
    // The two routes then share their weakest level, so their weakest links' key lies in one fifth of a log range.
    const floor = 10 ** (-(Math.log10(SUPPLY_RANGE.hi) - Math.log10(SUPPLY_RANGE.lo)) / 5);
    for (const preset of PRESETS) {
      const c = compareRouting(preset, { table: "supply" });
      if (c.decisions === 0) continue;
      expect(c.lowestShare!, preset.meta.id).toBeGreaterThanOrEqual(floor);
    }
    expect(floor).toBeCloseTo(0.102, 3);
  });

  it("gives the same numbers on every run, which the page and the checklist cite", () => {
    const pinned = (id: string) => compareTables(presetById(id), PAGE_TABLES)
      .map((c) => [c.decisions, c.differ, Number(c.meanShare!.toFixed(3)), Number(c.medianShareWhereDiffer!.toFixed(3))]);
    expect(LEVEL_ROUTING_TRIALS).toBe(1000);
    expect(LEVEL_ROUTING_SEED).toBe(20261211);
    expect(pinned("tokyo-2010")).toEqual([
      [13000, 3680, 0.805, 0.184], [13000, 1168, 0.962, 0.57], [13000, 5119, 0.712, 0.126],
    ]);
    expect(pinned("madqci-2024")).toEqual([
      [15000, 3261, 0.851, 0.203], [15000, 1105, 0.968, 0.557], [15000, 3945, 0.811, 0.152],
    ]);
    // The range CHANGELOG.md gives, from MadQCI to SECOQC; Cambridge and Tokyo lie between.
    expect(pinned("secoqc-vienna-2008").map((r) => r.slice(0, 2))).toEqual([[13000, 5834], [13000, 1919], [13000, 7437]]);
    expect(pinned("cambridge-2019").map((r) => r.slice(0, 2))).toEqual([[3000, 1011], [3000, 289], [3000, 1337]]);
    expect(pinned("tokyo-2010")).toEqual(pinned("tokyo-2010"));
  });
});
