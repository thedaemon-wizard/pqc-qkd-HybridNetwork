/**
 * The sphere of /bb84 against the review it is drawn after, and against a second way to compute the same: Jones's calculus, with two complex
 * amplitudes and the matrices of polarisers, a rotator and waveplates, which knows nothing of a sphere.
 */
import { describe, expect, it } from "vitest";
import { GISIN_FIG2 } from "../figures/sourceFigures";
import { arrives, AXES, chance, eveKnows, qber, resent, seen, STATE_IDS, STATES, sphereSteps, turned, turnForError, VIEW, wrong, type AxisId, type V3, type Way } from "./polarisation";

type C = [number, number];
const add = (a: C, b: C): C => [a[0] + b[0], a[1] + b[1]], mul = (a: C, b: C): C => [a[0] * b[0] - a[1] * b[1], a[0] * b[1] + a[1] * b[0]], sq = (a: C) => a[0] ** 2 + a[1] ** 2;
const jones = (deg: number): [C, C] => [[Math.cos((deg * Math.PI) / 180), 0], [Math.sin((deg * Math.PI) / 180), 0]];
/** A turn by `d` degrees on the sphere as a matrix on the amplitudes: a rotator by half of it, and waveplates that delay one of two linear states by it. */
const matrix = (axis: AxisId, d: number): [[C, C], [C, C]] => {
  const t = (d * Math.PI) / 360, c = Math.cos(t), s = Math.sin(t);
  return axis === "circular" ? [[[c, 0], [-s, 0]], [[s, 0], [c, 0]]] : axis === "HV" ? [[[c, -s], [0, 0]], [[0, 0], [c, s]]] : [[[c, 0], [0, -s]], [[0, -s], [c, 0]]];
};
const through = (m: [[C, C], [C, C]], v: [C, C]): [C, C] => [add(mul(m[0][0], v[0]), mul(m[0][1], v[1])), add(mul(m[1][0], v[0]), mul(m[1][1], v[1]))];
const polariser = (deg: number, v: [C, C]) => { const p = jones(deg); return sq(add(mul(p[0], v[0]), mul(p[1], v[1]))); };

describe("a turn on the sphere is what the optics does", () => {
  it.each(["circular", "HV", "DA"] as const)("about the axis %s, for every state, angle and polariser", (axis) => {
    for (const id of STATE_IDS) for (let d = -180; d <= 180; d += 15) for (const by of STATE_IDS) {
      const sphere = chance(turned(STATES[id].at, AXES[axis], d), STATES[by].at);
      expect(sphere, `${id} turned by ${d}, through ${by}`).toBeCloseTo(polariser(STATES[by].lab, through(matrix(axis, d), jones(STATES[id].lab))), 12);
    }
  });
  it("gives the error sin² of half the turn, less where the axis is near the state", () => {
    for (const d of [3, 14.0, 45, 90, 180]) {
      const e = Math.sin((d * Math.PI) / 360) ** 2;
      for (const id of STATE_IDS) expect(wrong(id, { kind: "turn", axis: "circular", degrees: d })).toBeCloseTo(e, 12);
      for (const id of ["H", "V"] as const) expect(wrong(id, { kind: "turn", axis: "HV", degrees: d })).toBeCloseTo(0, 12);
      expect(qber({ kind: "turn", axis: "HV", degrees: d })).toBeCloseTo(e / 2, 12);
    }
    expect(turnForError(0.015)).toBeCloseTo(14.07, 2);
    expect(qber({ kind: "turn", axis: "circular", degrees: turnForError(0.015) })).toBeCloseTo(0.015, 12);
  });
});

describe("the review's numbers (its section on simple individual attacks)", () => {
  it("measured in the two bases at random and sent on: a quarter wrong, half a bit for Eve, who names three bits in four", () => {
    expect(qber({ kind: "resend" })).toBeCloseTo(0.25, 12);
    expect(eveKnows("resend").bits).toBeCloseTo(0.5, 12);
    expect(eveKnows("resend").names).toBeCloseTo(0.75, 12);
  });
  it("measured half way between them: a quarter wrong too, 0.854 named, 0.399 bits", () => {
    expect(qber({ kind: "between" })).toBeCloseTo(0.25, 12);
    expect(eveKnows("between").names).toBeCloseTo(0.5 + Math.SQRT2 / 4, 12);
    expect(eveKnows("between").bits).toBeCloseTo(0.399, 3);
  });
  it("gives Eve what Jones's calculus gives her, polariser by polariser", () => {
    for (const [kind, hers] of [["resend", [[0, 90], [45, 135]]], ["between", [[22.5, 112.5]]]] as const) {
      let named = 0;
      for (const id of STATE_IDS) {
        const lab = STATES[id].lab;
        let bad = 0;
        for (const ends of hers) for (const eve of ends) bad += (polariser(eve, jones(lab)) * polariser(lab + 90, jones(eve))) / hers.length;
        expect(wrong(id, { kind }), `${kind}, ${id}`).toBeCloseTo(bad, 12);
        for (const ends of hers) named += Math.max(...ends.map((eve) => polariser(eve, jones(lab)))) / hers.length / 4;
      }
      expect(eveKnows(kind).names, kind).toBeCloseTo(named, 12);
    }
  });
  it("leaves the light as it is where nothing is on the way", () => {
    for (const id of STATE_IDS) expect(arrives(STATES[id].at, { kind: "nothing" })).toEqual(STATES[id].at);
  });
  it("Eve's photons go to her states with chances that add up, and their mean is where the figure puts it", () => {
    for (const kind of ["resend", "between"] as const) for (const id of STATE_IDS) {
      const all = resent(STATES[id].at, kind);
      expect(all.reduce((a, r) => a + r.chance, 0)).toBeCloseTo(1, 12);
      for (const r of all) expect(Math.hypot(...r.at)).toBeCloseTo(1, 12);
      expect(Math.hypot(...arrives(STATES[id].at, { kind }))).toBeCloseTo(kind === "resend" ? 0.5 : Math.SQRT1_2, 12);
    }
  });
  it("a point that shrinks by 1 - 2D gives the error D, for every state (Fig. 29)", () => {
    for (const D of [0, 0.11, 0.146, 0.25, 0.5]) for (const id of STATE_IDS) expect(wrong(id, { kind: "shrink", qber: D })).toBeCloseTo(D, 12);
  });
});

describe("the drawing", () => {
  it("has the six states within 6 % of the sphere's width of where Fig. 2 has them", () => {
    const at = Object.fromEntries(GISIN_FIG2.parts.map(([name, , x, y]) => [name, [x, y]])), [cx, cy] = at.middle, R = (at.R[1] - at.L[1]) / -2;
    const six: Record<string, V3> = { ...Object.fromEntries(STATE_IDS.map((id) => [id, STATES[id].at])), R: [0, 0, 1], L: [0, 0, -1] };
    for (const [name, v] of Object.entries(six)) {
      const p = seen(v, VIEW.turn);
      expect(Math.hypot(cx + R * p.x - at[name][0], cy - R * p.y - at[name][1]) / (2 * R), name).toBeLessThan(0.06);
    }
  });
  it("tells each step in words, with the numbers of the model", () => {
    const ways: Way[] = [{ kind: "nothing" }, { kind: "turn", axis: "HV", degrees: 90 }, { kind: "resend" }, { kind: "between" }, { kind: "shrink", qber: 0.11 }];
    for (const way of ways) expect(sphereSteps("D", way)).toHaveLength(4);
    expect(sphereSteps("H", ways[1])[1].text).toContain("stays where it is");
    expect(sphereSteps("D", ways[1])[2].text).toContain("wrong with 50.0 %");
    expect(sphereSteps("H", ways[2])[3].text).toContain("25.0 %");
  });
});
