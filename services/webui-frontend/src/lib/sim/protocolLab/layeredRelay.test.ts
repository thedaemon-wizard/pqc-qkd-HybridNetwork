/** The relay of /protocol-lab's layered figure: the bytes, and that every step lights something the figure has. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { QkdnRelayFigure } from "../../../components/QkdnRelaySection";
import { randomBytes, toHex } from "../crypto";
import { layeredRelay, RELAY_STEPS, type LayeredRelay } from "./layeredRelay";

describe("one key through the layers", () => {
  it("gives C the key that A drew, over a node that holds it in the clear, and never sends it bare", () => {
    for (let i = 0; i < 200; i++) {
      const r = layeredRelay(randomBytes);
      expect(toHex(r.atC)).toBe(toHex(r.k1));
      expect(toHex(r.atB)).toBe(toHex(r.k1));
      for (const wire of [r.onAB, r.onBC]) expect(toHex(wire)).not.toBe(toHex(r.k1));
      expect(toHex(r.onAB.map((x, j) => x ^ r.onBC[j]))).toBe(toHex(r.kAB.map((x, j) => x ^ r.kBC[j])));
    }
    const count = (n: number) => new Uint8Array(n).fill(++count.calls); count.calls = 0;
    expect(Object.values(layeredRelay(count)).map((v) => v[0])).toEqual([1, 2, 3, 2, 3, 1, 3]);
  });

  it("each step lights what the figure has, and the steps show every value once", () => {
    for (const s of RELAY_STEPS) {
      const svg = renderToStaticMarkup(createElement(QkdnRelayFigure, { lights: s.lights, playing: false }));
      expect(svg.match(/data-lit="true"/g)?.length ?? 0, s.label).toBeGreaterThan(0);
      for (const name of s.lights) expect(svg.includes(`data-link="${name.replace(">", "&gt;")}" data-lit="true"`) || /^KM [ABC]$/.test(name), name).toBe(true);
    }
    const shown = RELAY_STEPS.flatMap((s) => s.shows);
    expect([...shown].sort()).toEqual((["atB", "atC", "k1", "kAB", "kBC", "onAB", "onBC"] satisfies (keyof LayeredRelay)[]));
  });
});
