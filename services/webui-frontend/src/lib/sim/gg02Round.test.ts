/**
 * One round of GG02, as the continuous-variable view of /qkd-protocols plays it.
 *
 * The round is idealised, and its noise is not a number of its own: what Bob reads is
 * held here to the rate model of cvqkdWdm.ts at T = 1, with no excess noise and a
 * perfect receiver, so the round and the curves under it cannot come to mean
 * different things. Every case of a round is walked from scripted draws.
 */
import { describe, expect, it } from "vitest";

import { gg02Terms, type Detection } from "./cvqkdWdm";
import {
  GG02_BLOCK_PARTS_FROM, GG02_PARTS, gaussian, gg02PartAt, measurementNoise, playGg02Round, pulsePosition,
  quadratureText,
} from "./gg02Round";
import { seededDraw } from "./qkdRounds";

const DETECTIONS: Detection[] = ["homodyne", "heterodyne"];

/** A draw that returns these values in turn. */
const scripted = (...v: number[]) => { let i = 0; return () => v[i++ % v.length]; };
/** Two draws that Box and Muller's transform turns into the standard normal value z. */
const forZ = (z: number): [number, number] => [1 - Math.exp(-(z * z) / 2), z >= 0 ? 0 : 0.5];

describe("the Gaussian draw", () => {
  it("gives the value its two draws stand for, and never an infinite one", () => {
    for (const z of [0, 0.5, 1, 2.5, -1, -3]) expect(gaussian(...forZ(z))).toBeCloseTo(z, 12);
    expect(Number.isFinite(gaussian(0, 0))).toBe(true);
    expect(Number.isFinite(gaussian(1 - 2 ** -53, 0.25))).toBe(true);
  });

  it("has mean 0 and variance 1 over many seeded draws", () => {
    const draw = seededDraw(20261213);
    let sum = 0;
    let squares = 0;
    const n = 200_000;
    for (let i = 0; i < n; i++) { const z = gaussian(draw(), draw()); sum += z; squares += z * z; }
    expect(Math.abs(sum / n)).toBeLessThan(0.01);
    expect(Math.abs(squares / n - 1)).toBeLessThan(0.02);
  });
});

describe("a round", () => {
  it("with homodyne detection keeps the one quadrature Bob chose, and sets the other aside", () => {
    // Alice x = 2 sigma, p = -1 sigma; Bob chooses x (a draw below one half) and reads it with +0.5 of noise.
    const x = playGg02Round("homodyne", 4, scripted(...forZ(2), ...forZ(-1), 0.2, ...forZ(0.5)));
    expect(x.alice.x).toBeCloseTo(4, 12);
    expect(x.alice.p).toBeCloseTo(-2, 12);
    expect(x.chosen).toBe("x");
    expect(x.bob.x).toBeCloseTo(4.5, 12);
    expect(x.bob.p).toBeNull();
    expect(x.kept).toEqual(["x"]);
    expect(x.why).toBe("Bob measured x, so Alice keeps her x and sets her p aside");
    const p = playGg02Round("homodyne", 4, scripted(...forZ(2), ...forZ(-1), 0.7, ...forZ(0.5)));
    expect(p.chosen).toBe("p");
    expect(p.bob.x).toBeNull();
    expect(p.bob.p).toBeCloseTo(-1.5, 12);
    expect(p.kept).toEqual(["p"]);
    expect(p.why).toBe("Bob measured p, so Alice keeps her p and sets her x aside");
  });

  it("with heterodyne detection reads both, each with twice the noise, and sets nothing aside", () => {
    const r = playGg02Round("heterodyne", 4, scripted(...forZ(2), ...forZ(-1), ...forZ(1), ...forZ(-1)));
    expect(r.chosen).toBeNull();
    expect(r.bob.x).toBeCloseTo(4 + Math.SQRT2, 12);
    expect(r.bob.p).toBeCloseTo(-2 - Math.SQRT2, 12);
    expect(r.kept).toEqual(["x", "p"]);
    expect(r.why).toBe("Bob measured both quadratures, so nothing is set aside");
  });

  it("refuses a modulation variance that is not a positive number", () => {
    for (const vA of [0, -1, NaN, Infinity]) expect(() => playGg02Round("homodyne", vA, Math.random)).toThrow(RangeError);
  });

  it("chooses x and p about equally often, with a seed replaying the same rounds", () => {
    const a = seededDraw(7);
    const b = seededDraw(7);
    let x = 0;
    for (let i = 0; i < 4000; i++) {
      const r = playGg02Round("homodyne", 10, a);
      expect(playGg02Round("homodyne", 10, b)).toEqual(r);
      if (r.chosen === "x") x += 1;
    }
    expect(x / 4000).toBeGreaterThan(0.45);
    expect(x / 4000).toBeLessThan(0.55);
  });
});

describe("the round against the rate model", () => {
  it("has the noise whose mutual information is cvqkdWdm's at T = 1, no excess noise and a perfect receiver", () => {
    for (const vA of [0.5, 4, 10, 40]) {
      // One quadrature carries (1/2) log2(1 + V_A / noise); heterodyne detection reads two.
      const perQuadrature = (d: Detection) => 0.5 * Math.log2(1 + vA / measurementNoise(d));
      expect(perQuadrature("homodyne")).toBeCloseTo(gg02Terms(vA, 1, 0, 1, 0, 1, "homodyne").iAb, 12);
      expect(2 * perQuadrature("heterodyne")).toBeCloseTo(gg02Terms(vA, 1, 0, 1, 0, 1, "heterodyne").iAb, 12);
    }
  });

  it("with twice the noise on homodyne detection, or half of it on heterodyne, would not", () => {
    expect(0.5 * Math.log2(1 + 10 / 2)).not.toBeCloseTo(gg02Terms(10, 1, 0, 1, 0, 1, "homodyne").iAb, 3);
    expect(Math.log2(1 + 10 / 1)).not.toBeCloseTo(gg02Terms(10, 1, 0, 1, 0, 1, "heterodyne").iAb, 3);
  });

  it.each(DETECTIONS)("draws Alice with variance V_A and Bob's noise with the variance it names: %s", (detection) => {
    const vA = 10;
    const draw = seededDraw(42);
    const n = 60_000;
    let alice = 0;
    let noise = 0;
    let count = 0;
    for (let i = 0; i < n; i++) {
      const r = playGg02Round(detection, vA, draw);
      alice += r.alice.x * r.alice.x + r.alice.p * r.alice.p;
      for (const q of r.kept) { const d = r.bob[q]! - r.alice[q]; noise += d * d; count += 1; }
    }
    expect(Math.abs(alice / (2 * n) - vA) / vA).toBeLessThan(0.03);
    expect(Math.abs(noise / count - measurementNoise(detection)) / measurementNoise(detection)).toBeLessThan(0.03);
    expect(count).toBe(detection === "homodyne" ? n : 2 * n);
  });
});

describe("the playback of a round", () => {
  it.each(DETECTIONS)("has seven parts, the last three acting on many rounds: %s", (detection) => {
    const parts = GG02_PARTS[detection];
    expect(parts).toHaveLength(7);
    expect(parts.slice(GG02_BLOCK_PARTS_FROM)).toEqual(["Parameter estimation", "Reverse reconciliation", "Privacy amplification"]);
    expect(parts[0]).toBe("Alice modulates a coherent state");
    expect(parts[1]).toBe("The pulse crosses the fibre");
  });

  it("names the measurement and the sifting of each receiver", () => {
    expect(GG02_PARTS.homodyne.slice(2, 4)).toEqual(["Bob measures one quadrature", "Sifting: Bob says which one"]);
    expect(GG02_PARTS.heterodyne.slice(2, 4)).toEqual(["Bob measures both quadratures", "No sifting: both are kept"]);
  });

  it("walks the parts in order", () => {
    expect(gg02PartAt("homodyne", 0)).toBe(0);
    expect(gg02PartAt("homodyne", 2.5 / 7)).toBe(2);
    expect(gg02PartAt("homodyne", 0.999)).toBe(6);
    expect(gg02PartAt("heterodyne", 1)).toBe(6);
    expect(gg02PartAt("heterodyne", -1)).toBe(0);
  });

  it("moves the pulse only while it crosses the fibre, from Alice to Bob", () => {
    expect(pulsePosition("homodyne", 0)).toBeNull();
    expect(pulsePosition("homodyne", 0.99 / 7)).toBeNull();
    expect(pulsePosition("homodyne", 1 / 7)).toBeCloseTo(0, 12);
    expect(pulsePosition("homodyne", 1.5 / 7)).toBeCloseTo(0.5, 12);
    expect(pulsePosition("heterodyne", 1.999 / 7)).toBeCloseTo(0.999, 9);
    expect(pulsePosition("heterodyne", 2 / 7)).toBeNull();
    expect(pulsePosition("heterodyne", 0.9)).toBeNull();
  });
});

describe("a value as the page prints it", () => {
  it("has a sign, two decimals and a real minus sign", () => {
    expect(quadratureText(1.318)).toBe("+1.32");
    expect(quadratureText(-0.474)).toBe("−0.47");
    expect(quadratureText(0)).toBe("+0.00");
    expect(quadratureText(-12.5)).toBe("−12.50");
  });
});
