import type { P } from "../../components/archParts";
import { ROUND_PARTS, stateLabel, type Basis, type Bit, type Round, type RoundProtocol } from "./qkdRounds";

/**
 * A splitter's `turn` is clockwise from a surface that runs from its upper left to its lower right.
 * Where the optics of /qkd-protocols' idealised round stand, and where its photons are, in the arrangement of a published figure for each
 * protocol: BB84 with polarization after Xu et al., arXiv:1903.09051, Fig. 5a (encoding and decoding, there one above the other, on
 * one line); BBM92 after Ma, Fung and Lo, arXiv:quant-ph/0703122, Fig. 1; MDI-QKD after Lo, Curty and Qi, arXiv:1109.1473, Fig. 1.
 */
export type PolState = "H" | "V" | "D" | "A";
export interface OpticPart { name: string; node: "Alice" | "Bob" | "middle"; kind: "box" | "splitter" | "detector"; x: number; y: number; turn?: number }
export interface OpticLink { name: string; ps: readonly P[]; heads: "end" | "none" }
export interface OpticLayout {
  source: string; W: number; H: number;
  frames: readonly { label: string; x: number; y: number; w: number; h: number; trusted: boolean }[];
  parts: readonly OpticPart[]; links: readonly OpticLink[]; coils: readonly P[];
}
const L = 120; // the line of BB84 and BBM92
const box = (name: string, node: OpticPart["node"], x: number, y: number): OpticPart => ({ name, node, kind: "box", x, y });
const split = (name: string, node: OpticPart["node"], x: number, y: number, turn = 0): OpticPart => ({ name, node, kind: "splitter", x, y, turn });
const det = (name: string, node: OpticPart["node"], x: number, y: number, turn: number): OpticPart => ({ name, node, kind: "detector", x, y, turn });
const link = (name: string, heads: OpticLink["heads"], ...ps: P[]): OpticLink => ({ name, ps, heads });

export const OPTICS: Record<RoundProtocol, OpticLayout> = {
  bb84: {
    source: "Xu et al., arXiv:1903.09051, Fig. 5a", W: 900, H: 300, coils: [[430, L]],
    frames: [{ label: "Alice", x: 20, y: 62, w: 270, h: 116, trusted: true }, { label: "Bob", x: 570, y: 62, w: 310, h: 172, trusted: true }],
    parts: [box("Source", "Alice", 80, L), box("PolM", "Alice", 215, L), box("PolM", "Bob", 640, L), split("PBS", "Bob", 745, L), det("SPD0", "Bob", 838, L, 0), det("SPD1", "Bob", 745, 205, 90)],
    links: [link("Source>PolM", "none", [120, L], [175, L]), link("channel", "end", [255, L], [600, L]), link("PolM>PBS", "none", [680, L], [726, L]),
      link("PBS>SPD0", "none", [764, L], [824, L]), link("PBS>SPD1", "none", [745, L + 19], [745, 191])],
  },
  bbm92: {
    source: "Ma, Fung and Lo, arXiv:quant-ph/0703122, Fig. 1", W: 900, H: 300, coils: [[335, L], [565, L]],
    frames: [{ label: "Alice", x: 20, y: 62, w: 250, h: 172, trusted: true }, { label: "Bob", x: 630, y: 62, w: 250, h: 172, trusted: true }],
    parts: [det("DA1", "Alice", 50, L, 180), split("PBS", "Alice", 125, L, 90), det("DA0", "Alice", 125, 205, 90), box("PC", "Alice", 215, L), box("PDC", "middle", 450, L),
      box("PC", "Bob", 685, L), split("PBS", "Bob", 775, L), det("DB0", "Bob", 775, 205, 90), det("DB1", "Bob", 850, L, 0)],
    links: [link("PDC>PC", "none", [410, L], [255, L]), link("PC>PBS", "none", [175, L], [144, L]), link("PBS>DA1", "none", [106, L], [64, L]), link("PBS>DA0", "none", [125, L + 19], [125, 191]),
      link("PDC>PC", "none", [490, L], [645, L]), link("PC>PBS", "none", [725, L], [756, L]), link("PBS>DB1", "none", [794, L], [836, L]), link("PBS>DB0", "none", [775, L + 19], [775, 191])],
  },
  mdi: {
    source: "Lo, Curty and Qi, arXiv:1109.1473, Fig. 1", W: 900, H: 470, coils: [],
    frames: [{ label: "Alice", x: 235, y: 258, w: 130, h: 170, trusted: true }, { label: "Bob", x: 535, y: 258, w: 130, h: 170, trusted: true },
      { label: "Measurement device (untrusted)", x: 235, y: 42, w: 430, h: 208, trusted: false }],
    parts: [box("WCP", "Alice", 300, 392), box("Pol-M", "Alice", 300, 340), box("Decoy-IM", "Alice", 300, 288), box("WCP", "Bob", 600, 392), box("Pol-M", "Bob", 600, 340), box("Decoy-IM", "Bob", 600, 288),
      split("BS", "middle", 450, 196, 45), split("PBS1", "middle", 375, 134, -45), split("PBS2", "middle", 525, 134, -45),
      det("D1H", "middle", 300, 84, 220), det("D1V", "middle", 300, 184, 140), det("D2H", "middle", 600, 84, -40), det("D2V", "middle", 600, 184, 40)],
    links: [link("WCP>Pol-M", "end", [300, 374], [300, 358]), link("Pol-M>Decoy-IM", "end", [300, 322], [300, 306]), link("Decoy-IM>BS", "end", [328, 270], [433, 206]),
      link("WCP>Pol-M", "end", [600, 374], [600, 358]), link("Pol-M>Decoy-IM", "end", [600, 322], [600, 306]), link("Decoy-IM>BS", "end", [572, 270], [467, 206]),
      link("BS>PBS1", "end", [434, 183], [391, 147]), link("BS>PBS2", "end", [466, 183], [509, 147]),
      link("PBS1>D1H", "end", [359, 123], [311, 91]), link("PBS1>D1V", "end", [359, 145], [311, 177]), link("PBS2>D2H", "end", [541, 123], [589, 91]), link("PBS2>D2V", "end", [541, 145], [589, 177])],
  },
};

/** Where a part's name stands: beside the ways, clear of the polarization that is drawn over a photon on them. */
export function labelAt(protocol: RoundProtocol, p: OpticPart): P {
  if (p.kind === "box") return [p.x, p.y + 5];
  if (protocol !== "mdi") return p.kind === "splitter" ? [p.x - 42, p.y + 36] : p.turn === 90 ? [p.x + 46, p.y + 6] : [p.x, p.y + 34];
  if (p.kind === "splitter") return p.x === 450 ? [450, 243] : [450 + Math.sign(p.x - 450) * 25, 108];
  return [p.x + (p.x < 450 ? -40 : 40), p.y + 5];
}

export interface Photon { x: number; y: number; /** null where it has no polarization of its own to draw. */ state: PolState | null }
const ANGLES: Record<PolState, number> = { H: 0, D: 45, V: 90, A: 135 };
/** The polarization's direction in degrees from the horizontal, counter-clockwise. */
export const angleOf = (s: PolState) => ANGLES[s];
/** What a polarization modulator set to the X basis makes of a state for a splitter that tells H from V: it turns it by -45 degrees. */
export const turned = (s: PolState, basis: Basis): PolState =>
  (basis === "Z" ? s : (Object.keys(ANGLES) as PolState[]).find((k) => ANGLES[k] === (ANGLES[s] + 135) % 180)!);
const HV = (bit: Bit): PolState => (bit ? "V" : "H");

/** A point at the share `u` of a way's length. */
export function along(ps: readonly P[], u: number): { x: number; y: number } {
  const lengths = ps.slice(1).map((p, i) => Math.hypot(p[0] - ps[i][0], p[1] - ps[i][1]));
  let left = u * lengths.reduce((a, b) => a + b, 0);
  for (const [i, l] of lengths.entries()) {
    if (left <= l || i === lengths.length - 1) { const t = l ? Math.min(1, left / l) : 0; return { x: ps[i][0] + (ps[i + 1][0] - ps[i][0]) * t, y: ps[i][1] + (ps[i + 1][1] - ps[i][1]) * t }; }
    left -= l;
  }
  return { x: ps[0][0], y: ps[0][1] };
}

/**
 * The photons at progress `p` (0 to 1) of a round's playback. They move in its first three parts: made, under way, measured. Where two
 * photons go on from MDI's beam splitter, each is drawn on its way to where one is found, and not followed as Alice's or Bob's.
 */
export function photonsAt(r: Round, p: number): Photon[] {
  const layout = OPTICS[r.protocol], at = p * ROUND_PARTS[r.protocol].length, part = Math.floor(at), u = at - part;
  if (p < 0 || p >= 1 || part > 2) return [];
  const pos = (name: string, node?: string): P => { const q = layout.parts.find((x) => x.name === name && (!node || x.node === node))!; return [q.x, q.y]; };
  const sent = (who: "alice" | "bob") => stateLabel(r[who].basis, r[who].bit) as PolState;
  if (r.protocol === "bb84") {
    const [modA, modB, pbs, spd] = [pos("PolM", "Alice"), pos("PolM", "Bob"), pos("PBS"), pos(r.clicks[0])];
    if (part === 0) { const at0 = along([pos("Source"), modA], u); return [{ ...at0, state: null }]; }
    if (part === 1) return [{ ...along([modA, modB], u), state: sent("alice") }];
    const at2 = along([modB, pbs, spd], u), past = at2.x > pbs[0] || at2.y > pbs[1];
    return [{ ...at2, state: past ? HV(r.bob.bit) : turned(sent("alice"), r.bob.basis) }];
  }
  if (r.protocol === "bbm92") {
    const pdc = pos("PDC");
    return (["Alice", "Bob"] as const).map((who, i): Photon => {
      const out: P = [pdc[0] + (i ? 40 : -40), pdc[1]];
      return { ...(part === 0 ? along([pdc, out], u) : part === 1 ? along([out, pos("PC", who)], u) : along([pos("PC", who), pos("PBS", who), pos(r.clicks[i])], u)), state: null };
    });
  }
  return (["Alice", "Bob"] as const).map((who, i): Photon => {
    const me = i ? "bob" : "alice", bs = pos("BS");
    if (part === 0) { const y = along([pos("WCP", who), pos("Decoy-IM", who)], u); return { ...y, state: y.y <= pos("Pol-M", who)[1] ? sent(me) : null }; }
    if (part === 1) return { ...along([pos("Decoy-IM", who), bs], u), state: sent(me) };
    const click = r.clicks[Math.min(i, r.clicks.length - 1)], pbs = pos(`PBS${click[1]}`), at2 = along([bs, pbs, pos(click)], u);
    return { ...at2, state: at2.y <= pbs[1] && Math.abs(at2.x - bs[0]) < Math.abs(pbs[0] - bs[0]) || u < 0.5 ? null : click[2] as PolState };
  });
}
