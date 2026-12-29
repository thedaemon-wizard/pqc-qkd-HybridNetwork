import type { P } from "../../components/archParts";
import type { Detection } from "./cvqkdWdm";
import { GG02_PARTS, type Gg02Round } from "./gg02Round";
import { along } from "./roundOptics";

/**
 * The optics of a GG02 round and the light on its way through them, arranged as in Laudenbach et al., Continuous-variable quantum key
 * distribution with Gaussian modulation, arXiv:1703.09278, Fig. 5.1: (a) homodyne and (b) heterodyne detection. The figure calls the
 * quadratures q and p; this page calls them x and p.
 */
export const GG02_OPTICS_SOURCE = "Laudenbach et al., arXiv:1703.09278, Fig. 5.1";
export interface CvPart { name: string; node: "Transmitter" | "Receiver"; kind: "box" | "coupler" | "splitter" | "balanced"; x: number; y: number; w: number; h: number; lines?: readonly string[] }
/** `during` are the parts of the round in which the link carries light, or a signal where it is electrical. */
export interface CvLink { name: string; ps: readonly P[]; electrical?: boolean; during: readonly number[] }
export interface CvLayout { fig: "a" | "b"; parts: readonly CvPart[]; links: readonly CvLink[] }

export const CV_FRAMES = [{ label: "Transmitter", x: 12, w: 250 }, { label: "Receiver", x: 340, w: 548 }] as const;
export const CV_FRAME = { y: 44, h: 200 } as const;
const Y = 132, LO_Y = 186; // the signal's line and the local oscillator's
const box = (name: string, node: CvPart["node"], x: number, y: number, w: number, ...lines: string[]): CvPart => ({ name, node, kind: "box", x, y, w, h: lines.length > 1 ? 42 : 30, lines });
const link = (name: string, during: number, ...ps: P[]): CvLink => ({ name, ps, during: [during] });
/** The fibre and what follows it inside the receiver, which the signal passes while the oscillator is under way. */
const channel = (...ps: P[]): CvLink => ({ name: "channel", ps, during: [1, 2] });
const wire = (name: string, during: number, ...ps: P[]): CvLink => ({ name, ps, during: [during], electrical: true });
const balanced = (y: number): CvPart => ({ name: "Balanced detector", node: "Receiver", kind: "balanced", x: 674, y, w: 96, h: 86 });
const at = (name: string, kind: "coupler" | "splitter", x: number, y: number): CvPart => ({ name, node: "Receiver", kind, x, y, w: 12, h: 12 });
/** The photodiodes of a balanced detector stand this far above and below its middle. */
export const DIODE = { dx: -38, dy: 18 } as const;

const transmitter = [box("Signal laser", "Transmitter", 62, Y, 76, "Signal", "laser"), box("I/Q modulation", "Transmitter", 196, Y, 94, "I/Q", "modulation"),
  box("Gaussian random variables", "Transmitter", 180, 206, 128, "Gaussian", "random variables")];
const transmitterLinks = [link("Signal laser>I/Q modulation", 0, [100, Y], [149, Y]), wire("Gaussian random variables>I/Q modulation", 0, [190, 185], [190, Y + 21])];
const end = [box("ADC", "Receiver", 756, 146, 46, "ADC"), box("Post-processing", "Receiver", 834, 92, 92, "Post-", "processing")];
const lo = box("Local oscillator", "Receiver", 392, LO_Y, 84, "Local", "oscillator");
const toPost = wire("ADC>Post-processing", 3, [779, 146], [834, 146], [834, 113]);
const diodes = (y: number, from: number): CvLink[] => [-1, 1].map((s) => link("coupler>Balanced detector", 2, [590, from], [614, y + s * DIODE.dy], [622, y + s * DIODE.dy]));

export const CV_OPTICS: Record<Detection, CvLayout> = {
  homodyne: {
    fig: "a",
    parts: [...transmitter, lo, box("\u03b8", "Receiver", 468, LO_Y, 30, "\u03b8"), box("RNG", "Receiver", 560, 212, 104, "RNG", "\u03b8 \u2208 {0, \u03c0/2}"), at("coupler", "coupler", 590, 146), balanced(146), ...end],
    links: [...transmitterLinks, channel([243, Y], [566, Y], [590, 146]), link("Local oscillator>\u03b8", 2, [434, LO_Y], [453, LO_Y]),
      link("\u03b8>coupler", 2, [483, LO_Y], [512, 160], [566, 160], [590, 146]), wire("RNG>\u03b8", 2, [508, 212], [468, 212], [468, LO_Y + 15]),
      ...diodes(146, 146), wire("Balanced detector>ADC", 3, [722, 146], [733, 146]), toPost],
  },
  heterodyne: {
    fig: "b",
    parts: [...transmitter, lo, box("\u03c6", "Receiver", 468, LO_Y, 30, "\u03c6"), at("signal splitter", "splitter", 512, Y), at("oscillator splitter", "splitter", 512, 160), box("\u03c0/2", "Receiver", 548, 212, 40, "\u03c0/2"),
      { ...at("coupler", "coupler", 590, 96) }, { ...at("coupler", "coupler", 590, 192) }, { ...balanced(96), h: 84 }, { ...balanced(192), h: 84 }, ...end],
    links: [...transmitterLinks, channel([243, Y], [512, Y]), link("Local oscillator>\u03c6", 2, [434, LO_Y], [453, LO_Y]), link("\u03c6>oscillator splitter", 2, [483, LO_Y], [512, 160]),
      link("signal splitter>coupler", 2, [512, Y], [536, 82], [566, 82], [590, 96]), link("signal splitter>coupler", 2, [512, Y], [536, 178], [566, 178], [590, 192]),
      link("oscillator splitter>coupler", 2, [512, 160], [536, 110], [566, 110], [590, 96]), link("oscillator splitter>\u03c0/2", 2, [512, 160], [528, 212]), link("\u03c0/2>coupler", 2, [568, 212], [590, 192]),
      ...diodes(96, 96), ...diodes(192, 192), wire("Balanced detector>ADC", 3, [722, 96], [728, 96], [728, 146], [733, 146]), wire("Balanced detector>ADC", 3, [722, 192], [728, 192], [728, 146], [733, 146]), toPost],
  },
};

/** Light at a point, with its field's two quadratures: a pulse of the signal, of the local oscillator, or what a coupler makes of both. */
export interface CvPulse { x: number; y: number; of: "signal" | "oscillator" | "both"; field: { x: number; p: number } }
/** The local oscillator's field here, in standard deviations of the modulation. A real one is stronger by orders of magnitude. */
export const OSCILLATOR_FIELD = 2;
/** The oscillator's phase at each balanced detector, in radians: chosen at random for homodyne detection, 0 and pi/2 for heterodyne. */
export const oscillatorPhases = (r: Pick<Gg02Round, "chosen">): readonly number[] => (r.chosen === null ? [0, Math.PI / 2] : [r.chosen === "x" ? 0 : Math.PI / 2]);

type Leg = readonly [way: readonly P[], field: CvPulse["field"]];
/** Where light is at the share `u` of a way made of legs, with the field it has on that leg. */
function onLegs(legs: readonly Leg[], u: number): Pick<CvPulse, "x" | "y" | "field"> {
  const long = legs.map(([ps]) => ps.slice(1).reduce((n, p, i) => n + Math.hypot(p[0] - ps[i][0], p[1] - ps[i][1]), 0));
  let left = u * long.reduce((a, b) => a + b, 0), i = 0;
  while (i < legs.length - 1 && left > long[i]) left -= long[i++];
  return { ...along(legs[i][0], long[i] ? Math.min(1, left / long[i]) : 0), field: legs[i][1] };
}
const times = (f: CvPulse["field"], k: number) => ({ x: f.x * k, p: f.p * k });

/**
 * The pulses at progress `p` (0 to 1) of a round's playback: made in its first part, under way in the second, measured in the third. A
 * balanced coupler turns signal s and oscillator l into (s + l)/sqrt2 and (s - l)/sqrt2, and the difference of their powers is
 * 2 (s.x l.x + s.p l.p): the quadrature the oscillator's phase selects. A splitter gives each arm half the power, and a phase shifter
 * acts from its box on. Fields are means, in standard deviations of the modulation; the shot noise is on Bob's result and not on the
 * drawing of the light.
 */
export function pulsesAt(r: Gg02Round, p: number): CvPulse[] {
  const layout = CV_OPTICS[r.detection], at0 = p * GG02_PARTS[r.detection].length, part = Math.floor(at0), u = at0 - part;
  if (p < 0 || p >= 1 || part > 2) return [];
  const ways = (name: string) => layout.links.filter((l) => l.name === name).map((l) => l.ps);
  const sigma = Math.sqrt(r.vA), s = { x: r.alice.x / sigma, p: r.alice.p / sigma };
  if (part === 0) return [{ ...along([[62, Y], [196, Y]], u), of: "signal", field: { x: 1, p: 0 } }];
  const [from, ...inside] = ways("channel")[0], entrance: P = [CV_FRAMES[1].x, Y];
  if (part === 1) return [{ ...along([from, entrance], u), of: "signal", field: s }];
  const phases = oscillatorPhases(r), hetero = phases.length === 2, half = hetero ? Math.SQRT1_2 : 1;
  const oscillator = (theta: number) => ({ x: OSCILLATOR_FIELD * Math.cos(theta), p: OSCILLATOR_FIELD * Math.sin(theta) });
  const signal = (legs: readonly Leg[], v: number): CvPulse => ({ ...onLegs(legs, v), of: "signal" }), osc = (legs: readonly Leg[], v: number): CvPulse => ({ ...onLegs(legs, v), of: "oscillator" });
  if (u >= 0.5) { // from the couplers to the diodes
    return phases.flatMap((theta, i) => ways("coupler>Balanced detector").slice(2 * i, 2 * i + 2).map((way, k): CvPulse => {
      const l = oscillator(theta), sign = k ? -1 : 1;
      return { ...along(way, u * 2 - 1), of: "both", field: times({ x: s.x + sign * l.x, p: s.p + sign * l.p }, half * Math.SQRT1_2) };
    }));
  }
  if (!hetero) return [signal([[[entrance, ...inside], s]], u * 2), osc([[ways("Local oscillator>\u03b8")[0], oscillator(0)], [ways("\u03b8>coupler")[0], oscillator(phases[0])]], u * 2)];
  if (u < 0.25) return [signal([[[entrance, ...inside], s]], u * 4), osc([[[...ways("Local oscillator>\u03c6")[0], ...ways("\u03c6>oscillator splitter")[0]], oscillator(0)]], u * 4)];
  const v = u * 4 - 1, arm = times(oscillator(0), half);
  return [...ways("signal splitter>coupler").map((way) => signal([[way, times(s, half)]], v)), osc([[ways("oscillator splitter>coupler")[0], arm]], v),
    osc([[ways("oscillator splitter>\u03c0/2")[0], arm], [ways("\u03c0/2>coupler")[0], times(oscillator(Math.PI / 2), half)]], v)];
}

/** A pulse's outline: its field under a Gaussian envelope, with the field's strength and phase. The strongest, one in a thousand on the fibre, are cut. */
export const waveform = ({ x, p }: CvPulse["field"]): string => Array.from({ length: 41 }, (_, i) => {
  const t = i - 20, wave = x * Math.cos(t * 0.95) + p * Math.sin(t * 0.95);
  return `${i ? "L" : "M"}${t} ${(-Math.max(-16, Math.min(16, 4.3 * wave)) * Math.exp(-((t / 9) ** 2))).toFixed(2)}`;
}).join("");
