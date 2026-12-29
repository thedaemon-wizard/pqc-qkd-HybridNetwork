/**
 * The optics of /qkd-protocols' GG02 round: the light goes through the parts of the figure to the photodiodes with Alice's field, a
 * coupler loses no power, and the difference of a balanced detector's two diodes is the quadrature the round says Bob measured.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import Gg02RoundSvg from "../../components/Gg02RoundSvg";
import { CV_OPTICS, DIODE, OSCILLATOR_FIELD, oscillatorPhases, pulsesAt, waveform, type CvPulse } from "./gg02Optics";
import { GG02_PARTS, playGg02Round, type Gg02Round } from "./gg02Round";
import { seededDraw } from "./qkdRounds";

const DETECTIONS = ["homodyne", "heterodyne"] as const;
const rounds = (d: (typeof DETECTIONS)[number]) => { const draw = seededDraw(5); return Array.from({ length: 200 }, () => playGg02Round(d, 4, draw)); };
const at = (r: Gg02Round, part: number, u: number) => pulsesAt(r, (part + u) / GG02_PARTS[r.detection].length);
const power = (q: CvPulse) => q.field.x ** 2 + q.field.p ** 2;
const total = (qs: readonly CvPulse[]) => qs.reduce((a, q) => a + power(q), 0);

describe.each(DETECTIONS)("%s detection", (detection) => {
  const sigma = 2; // of V_A = 4
  const detectors = CV_OPTICS[detection].parts.filter((p) => p.kind === "balanced");

  it("carries Alice's field over the fibre", () => {
    for (const r of rounds(detection)) {
      const [q, ...rest] = at(r, 1, 0.5);
      expect(rest).toEqual([]);
      expect([q.field.x * sigma, q.field.p * sigma].map((v) => v.toFixed(9))).toEqual([r.alice.x, r.alice.p].map((v) => v.toFixed(9)));
    }
  });

  it("reads at each balanced detector the quadrature the round says, from the difference of the two diodes", () => {
    for (const r of rounds(detection)) {
      const out = at(r, 2, 0.75), read = r.chosen === null ? (["x", "p"] as const) : [r.chosen];
      expect(out).toHaveLength(2 * read.length);
      read.forEach((quadrature, i) => {
        const difference = power(out[2 * i]) - power(out[2 * i + 1]), share = detection === "homodyne" ? 1 : 0.5;
        expect(difference * sigma / (2 * OSCILLATOR_FIELD * share)).toBeCloseTo(r.alice[quadrature], 9);
      });
      expect(oscillatorPhases(r)).toEqual(read.map((q) => (q === "x" ? 0 : Math.PI / 2)));
    }
  });

  it("loses no power at a splitter or a coupler", () => {
    for (const r of rounds(detection)) {
      for (const u of [0.01, 0.12, 0.24, 0.26, 0.4, 0.49, 0.51, 0.75, 0.99]) expect(total(at(r, 2, u)), `${u}`).toBeCloseTo(total(at(r, 1, 0.5)) + OSCILLATOR_FIELD ** 2, 9);
    }
  });

  it("splits the light at the splitters and shifts the oscillator's phase at its box, not before", () => {
    const phase = (q: CvPulse) => Math.atan2(q.field.p, q.field.x), box = CV_OPTICS[detection].parts.find((p) => p.name === (detection === "homodyne" ? "\u03b8" : "\u03c0/2"))!;
    const fork = CV_OPTICS[detection].parts.find((p) => p.name === "signal splitter");
    for (const r of rounds(detection).slice(0, 40)) for (let u = 0.01; u < 0.5; u += 0.02) {
      const now = at(r, 2, u), osc = now.filter((q) => q.of === "oscillator"), signal = now.filter((q) => q.of === "signal");
      expect(signal.length).toBe(fork && Math.max(...signal.map((q) => q.x)) >= fork.x ? 2 : 1);
      const last = oscillatorPhases(r).at(-1)!, shifted = osc.filter((q) => Math.abs(phase(q)) > 1e-9);
      for (const q of shifted) { expect(phase(q)).toBeCloseTo(last, 9); expect(q.x).toBeGreaterThan(box.x); }
      for (const q of osc.filter((o) => o.x > box.x + box.w / 2 && (detection === "homodyne" || o.y > 150))) expect(phase(q)).toBeCloseTo(last, 9);
    }
  });

  it("brings the light to the diodes, and nothing is under way before or after", () => {
    for (const r of rounds(detection).slice(0, 20)) {
      const last = at(r, 2, 0.9999);
      const diodes = detectors.flatMap((d) => [-1, 1].map((k) => [d.x + DIODE.dx, d.y + k * DIODE.dy]));
      last.forEach((q, i) => expect(Math.hypot(q.x - diodes[i][0], q.y - diodes[i][1])).toBeLessThan(16));
      expect([pulsesAt(r, -0.01), at(r, 3, 0.1), pulsesAt(r, 1)]).toEqual([[], [], []]);
    }
  });

  it("shows no result before the light has reached the diodes", () => {
    const [r] = rounds(detection);
    const drawn = (partIndex: number | null) => renderToStaticMarkup(createElement(Gg02RoundSvg, { detection, round: r, partIndex, pulsesRef: null, compact: false }));
    for (const part of [0, 1, 2]) expect(drawn(part)).not.toContain("Bob measures");
    for (const part of [3, 6, null]) expect(drawn(part)).toContain("Bob measures");
  });
});

it("draws a field along x as a wave with its crest in the middle, and one along p a quarter of a wave later", () => {
  const y = (field: CvPulse["field"]) => waveform(field).split(/[ML]/).slice(1).map((s) => Number(s.split(" ")[1]));
  expect(y({ x: 1, p: 0 })[20]).toBe(-4.3);
  expect(y({ x: 0, p: 1 })[20]).toBeCloseTo(0, 9);
  const p = y({ x: 0, p: 1 });
  p.forEach((v, i) => expect(v).toBeCloseTo(-p[40 - i], 9));
  expect(y({ x: 2, p: 0 })[20]).toBe(-8.6);
  expect(y({ x: 9, p: 0 })[20]).toBe(-16);
});
