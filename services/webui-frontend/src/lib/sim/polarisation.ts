import type { ReplayStep } from "../replay/replay";

/**
 * BB84's four polarisations on the Poincaré sphere, after Gisin, Ribordy, Tittel and Zbinden, Rev. Mod. Phys. 74, 145 (2002), Figs. 1, 2, 27
 * and 29 (arXiv:quant-ph/0101098v2). A point is (S1, S2, S3): horizontal against vertical, diagonal against antidiagonal, right against left
 * circular (clockwise as seen by the receiver). Devices rotated against each other by an angle turn the points by twice that angle.
 */
export type V3 = readonly [number, number, number];
export type StateId = "H" | "V" | "D" | "A";
export const STATES: Record<StateId, { at: V3; name: string; lab: number }> = {
  H: { at: [1, 0, 0], name: "horizontal", lab: 0 }, V: { at: [-1, 0, 0], name: "vertical", lab: 90 },
  D: { at: [0, 1, 0], name: "diagonal", lab: 45 }, A: { at: [0, -1, 0], name: "antidiagonal", lab: 135 },
};
export const STATE_IDS = Object.keys(STATES) as StateId[];
/** What the light can be turned about: the sphere's own axis, as devices rotated against each other do, or a line through two of the states, as a waveplate does. */
export const AXES = { circular: [0, 0, 1], HV: [1, 0, 0], DA: [0, 1, 0] } as const satisfies Record<string, V3>;
export type AxisId = keyof typeof AXES;
export type Way = { kind: "nothing" } | { kind: "turn"; axis: AxisId; degrees: number } | { kind: "resend" } | { kind: "between" } | { kind: "shrink"; qber: number };

const dot = (a: V3, b: V3) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const times = (k: number, a: V3): V3 => [k * a[0], k * a[1], k * a[2]];
const plus = (a: V3, b: V3): V3 => [a[0] + b[0], a[1] + b[1], a[2] + b[2]];
const cross = (a: V3, b: V3): V3 => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
/** The chance that a measurement along `axis` finds the state at its end: Malus's law on the sphere. */
export const chance = (s: V3, axis: V3) => (1 + dot(s, axis)) / 2;

export function turned(s: V3, axis: V3, degrees: number): V3 {
  const a = (degrees * Math.PI) / 180;
  return plus(plus(times(Math.cos(a), s), times(Math.sin(a), cross(axis, s))), times((1 - Math.cos(a)) * dot(axis, s), axis));
}

/** Eve measures along one of these and sends on what she found: BB84's two bases, chosen at random, or the one half way between them. */
const HALF = Math.SQRT1_2;
export const EVE_AXES: Record<"resend" | "between", readonly V3[]> = { resend: [[1, 0, 0], [0, 1, 0]], between: [[HALF, HALF, 0]] };

/** Where Eve's photons can go: each of her states, and with what chance. */
export function resent(s: V3, kind: "resend" | "between"): { at: V3; chance: number }[] {
  const axes = EVE_AXES[kind];
  return axes.flatMap((m) => [m, times(-1, m)].map((at) => ({ at, chance: chance(s, at) / axes.length })));
}

/** The point at which the light arrives, the mean of many photons where Eve sends them on: inside the sphere, it is partly unpolarised. */
export function arrives(s: V3, way: Way): V3 {
  switch (way.kind) {
    case "nothing": return s;
    case "turn": return turned(s, AXES[way.axis], way.degrees);
    case "shrink": return times(1 - 2 * way.qber, s);
    default: return resent(s, way.kind).reduce<V3>((sum, r) => plus(sum, times(r.chance, r.at)), [0, 0, 0]);
  }
}

/** The chance that Bob reads the bit wrong in the basis Alice used, for one state and over the four. */
export const wrong = (id: StateId, way: Way) => 1 - chance(arrives(STATES[id].at, way), STATES[id].at);
export const qber = (way: Way) => STATE_IDS.reduce((sum, id) => sum + wrong(id, way), 0) / STATE_IDS.length;

/** The turn on the sphere that gives an error of `e` where the axis stands at right angles to the state: e = sin²(half of it). */
export const turnForError = (e: number) => (2 * Math.asin(Math.sqrt(e)) * 180) / Math.PI;

const h = (p: number) => (p <= 0 || p >= 1 ? 0 : -p * Math.log2(p) - (1 - p) * Math.log2(1 - p));
/** What Eve knows of a sifted bit once the bases are announced: her chance to name it, and Shannon's information (the review's section on simple individual attacks). */
export function eveKnows(kind: "resend" | "between"): { names: number; bits: number } {
  const of = STATE_IDS.flatMap((id) => EVE_AXES[kind].map((m) => Math.max(chance(STATES[id].at, m), chance(STATES[id].at, times(-1, m)))));
  return { names: of.reduce((a, b) => a + b, 0) / of.length, bits: of.reduce((a, p) => a + 1 - h(p), 0) / of.length };
}

const percent = (v: number) => `${(100 * v).toFixed(v > 0 && v < 0.1 ? 2 : 1)} %`;
const WAY_SAYS: Record<Way["kind"], (id: StateId, way: Way) => string> = {
  nothing: () => "Nothing changes it on the way: the point stays where it is.",
  turn: (id, way) => { const w = way as Extract<Way, { kind: "turn" }>, still = Math.abs(dot(AXES[w.axis], STATES[id].at)) > 0.999; return still ? `The fibre turns the light by ${w.degrees}° about the line through this very state: the point stays where it is.` : `The fibre turns the light by ${w.degrees}° on the sphere: the point moves along a circle.`; },
  resend: () => "Eve measures in one of the two bases, at random, and sends on what she found: each photon jumps to an end of the line she chose. The mean of many lies half way to the middle.",
  between: () => "Eve measures in the basis half way between the two, and sends on what she found: each photon jumps to one of its two ends. The mean of many lies on that line.",
  shrink: () => "Eve lets a probe of hers touch the light, in the same way for every state: the point moves straight towards the middle.",
};

/** One pulse, step by step: what each step lights is a part of the figure. */
export function sphereSteps(id: StateId, way: Way): ReplayStep[] {
  const e = wrong(id, way);
  return [
    { label: "Alice", text: `Alice sends ${STATES[id].name} light: a point on the sphere's equator.`, lights: ["sent"] },
    { label: "The way", text: WAY_SAYS[way.kind](id, way), lights: ["sent", "way"] },
    { label: "Bob", text: `Bob measures in the basis that Alice used. The further along that line the point stands towards her end, the better: he reads her bit right with ${percent(1 - e)}, and wrong with ${percent(e)}.`, lights: ["sent", "way", "basis"] },
    { label: "All four", text: `Over the four states ${percent(qber(way))} of the bits are wrong.`, lights: ["sent", "way", "basis", "others"] },
  ];
}

/** The view: turned by `turn` degrees about the sphere's axis and seen from a little above, as Fig. 2 draws it. */
export const VIEW = { above: 19.5, turn: 15 } as const;
/** Where a point stands in the drawing, in radii to the right and up, and how far behind the middle it is; `above`: how high the reader stands, in degrees. */
export function seen([a, b, c]: V3, turn: number, above: number = VIEW.above): { x: number; y: number; behind: number } {
  const t = (turn * Math.PI) / 180, u = (above * Math.PI) / 180, back = -Math.sin(t) * a + Math.cos(t) * b;
  return { x: Math.cos(t) * a + Math.sin(t) * b, y: c * Math.cos(u) + back * Math.sin(u), behind: back * Math.cos(u) - c * Math.sin(u) };
}
