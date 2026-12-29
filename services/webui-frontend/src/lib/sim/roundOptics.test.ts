/**
 * The optics of /qkd-protocols' round: the relay's detectors follow the linear optics of two single photons at a 50:50 beam splitter,
 * the photons go through the parts of the figure to the detectors that click, and carry the polarization the round says.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import QkdRoundSvg from "../../components/QkdRoundSvg";
import { playRound, ROUND_PARTS, stateLabel, type Basis, type Bit, type Round, type RoundProtocol } from "./qkdRounds";
import { labelAt, OPTICS, photonsAt, turned, type PolState } from "./roundOptics";

/** A round with these bases and bits; `u` is the relay's draw, or for BB84 and BBM92 Bob's bit where the bases differ. */
const round = (protocol: RoundProtocol, a: Basis, aBit: Bit, b: Basis, bBit: Bit, u = 0) => {
  const draws = protocol === "mdi" ? [a === "Z" ? 0 : 0.9, b === "Z" ? 0 : 0.9, aBit * 0.9, bBit * 0.9, u] : [a === "Z" ? 0 : 0.9, b === "Z" ? 0 : 0.9, aBit * 0.9, bBit * 0.9];
  let i = 0;
  return playRound(protocol, () => draws[i++]);
};
const BASES: Basis[] = ["Z", "X"], BITS: Bit[] = [0, 1];
const CASES = BASES.flatMap((a) => BITS.flatMap((x) => BASES.flatMap((b) => BITS.map((y) => [a, x, b, y] as const))));

/**
 * The probability of each click pattern from the amplitudes: Alice's photon enters one port, a -> (c + d)/sqrt2, Bob's the other,
 * b -> (c - d)/sqrt2, each with the H and V amplitudes of its state; detectors D1 are at c, D2 at d.
 */
function linearOptics(a: Basis, x: Bit, b: Basis, y: Bit): Record<string, number> {
  const amp = (basis: Basis, bit: Bit) => (basis === "Z" ? (bit ? [0, 1] : [1, 0]) : [Math.SQRT1_2, bit ? -Math.SQRT1_2 : Math.SQRT1_2]);
  const [s, t] = [amp(a, x), amp(b, y)], modes = ["D1H", "D1V", "D2H", "D2V"];
  const alice = [s[0], s[1], s[0], s[1]].map((v) => v * Math.SQRT1_2), bob = [t[0], t[1], -t[0], -t[1]].map((v) => v * Math.SQRT1_2);
  const out: Record<string, number> = {};
  modes.forEach((m, i) => modes.slice(i).forEach((k, d) => {
    const j = i + d; // two photons in one mode carry the factor sqrt2 of a number state
    const p = i === j ? 2 * (alice[i] * bob[i]) ** 2 : (alice[i] * bob[j] + alice[j] * bob[i]) ** 2;
    if (p > 1e-12) out[i === j ? m : `${m} ${k}`] = p;
  }));
  return out;
}

describe("the relay's detectors", () => {
  it.each(CASES)("%s%i and %s%i: each pattern as often as linear optics has it", (a, x, b, y) => {
    const N = 4000, seen: Record<string, number> = {};
    for (let i = 0; i < N; i++) { const k = round("mdi", a, x, b, y, (i + 0.5) / N).clicks.join(" "); seen[k] = (seen[k] ?? 0) + 1 / N; }
    const want = linearOptics(a, x, b, y);
    expect(Object.keys(seen).sort()).toEqual(Object.keys(want).sort());
    for (const [k, p] of Object.entries(want)) expect(seen[k], k).toBeCloseTo(p, 3);
  });
});

describe("the splitters", () => {
  // A mirror at the surface's direction t sends a beam d to 2(d.t)t - d; what is let through goes straight on.
  const mirror = (turn: number, [x, y]: readonly number[]) => { const a = (45 + turn) * Math.PI / 180, t = [Math.cos(a), Math.sin(a)], k = 2 * (x * t[0] + y * t[1]); return [k * t[0] - x, k * t[1] - y]; };
  const towards = ([a, b]: readonly (readonly [number, number])[]) => { const l = Math.hypot(b[0] - a[0], b[1] - a[1]); return [(b[0] - a[0]) / l, (b[1] - a[1]) / l]; };
  const angle = (p: readonly number[], q: readonly number[]) => Math.acos(Math.min(1, p[0] * q[0] + p[1] * q[1])) * 180 / Math.PI;

  it.each(["bb84", "bbm92", "mdi"] as const)("%s: from every beam that comes in, one way out is straight on and the other the mirror's", (protocol) => {
    const { parts, links } = OPTICS[protocol];
    for (const s of parts.filter((p) => p.kind === "splitter")) {
      const at = (p: readonly [number, number]) => Math.hypot(p[0] - s.x, p[1] - s.y) < 30;
      const into = links.filter((l) => at(l.ps[l.ps.length - 1])), out = links.filter((l) => at(l.ps[0])).map((l) => towards(l.ps));
      expect(into.length).toBe(s.name === "BS" ? 2 : 1);
      expect(out).toHaveLength(2);
      for (const l of into) {
        const d = towards(l.ps), ways = [d, mirror(s.turn ?? 0, d)];
        for (const w of ways) expect(Math.min(...out.map((o) => angle(o, w))), `${s.name} of ${s.node}`).toBeLessThan(15);
      }
    }
  });
});

describe("the photons", () => {
  const at = (r: Round, part: number, u: number) => photonsAt(r, (part + u) / ROUND_PARTS[r.protocol].length);
  const near = (r: Round, name: string, q: { x: number; y: number }, node?: string) => {
    const p = OPTICS[r.protocol].parts.find((k) => k.name === name && (!node || k.node === node))!;
    return Math.hypot(p.x - q.x, p.y - q.y) < 3;
  };

  it("end at the detectors that click, for every round, and are gone after that", () => {
    for (const protocol of ["bb84", "bbm92", "mdi"] as const) for (const c of CASES) for (const u of [0.05, 0.3, 0.55, 0.8, 0.95]) {
      const r = round(protocol, ...c, u), last = at(r, 2, 0.9999);
      expect(last.length).toBe(protocol === "bb84" ? 1 : 2);
      last.forEach((q, i) => expect(near(r, r.clicks[Math.min(i, r.clicks.length - 1)], q), `${protocol} ${r.clicks}`).toBe(true));
      expect(at(r, 3, 0.1)).toEqual([]);
    }
  });

  it("make no detector click, and no result shown, before they have arrived", () => {
    for (const protocol of ["bb84", "bbm92", "mdi"] as const) for (const c of CASES) {
      const r = round(protocol, ...c, 0.05);
      const drawn = (partIndex: number | null) => renderToStaticMarkup(createElement(QkdRoundSvg, { protocol, round: r, partIndex, photonRefs: [null, null], compact: false }));
      for (const part of [0, 1, 2]) {
        expect(drawn(part)).not.toMatch(/data-click|clicks?:/);
expect(drawn(part).match(/ basis, /g) ?? []).toHaveLength({ bb84: 1, bbm92: 0, mdi: 2 }[protocol]); // what was sent, not what was measured
      }
      if (protocol === "mdi") {
        const beam = (link: string) => new RegExp(`data-link="${link}"[^]*?stroke-width="([\\d.]+)"`).exec(drawn(2))![1], unlit = beam("WCP&gt;Pol-M");
        for (const side of ["1", "2"]) expect(beam(`BS&gt;PBS${side}`) !== unlit, "lit where a photon goes").toBe(r.clicks.some((k) => k[1] === side));
      }
      for (const part of [3, null]) expect(drawn(part).match(/data-click="true"/g)).toHaveLength(new Set(r.clicks).size);
    }
  });

  it("BB84: carries Alice's state over the fibre, and a state in Bob's basis reaches the splitter as H or V", () => {
    for (const [a, x, b] of CASES) {
      const r = round("bb84", a, x, b, 1);
      expect(at(r, 0, 0.5)[0].state).toBeNull();
      expect(at(r, 1, 0.5)[0].state).toBe(stateLabel(a, x));
      const before = at(r, 2, 0.1)[0].state!, after = at(r, 2, 0.99)[0].state;
      expect(["H", "V"].includes(before)).toBe(a === b);
      expect(after).toBe(r.bob.bit ? "V" : "H");
      if (a === b) expect(before).toBe(after);
    }
    expect((["H", "D", "V", "A"] as PolState[]).map((s) => turned(s, "X"))).toEqual(["A", "H", "D", "V"]);
  });

  it("BBM92: neither photon is drawn with a polarization; MDI: both are, until the beam splitter", () => {
    const pair = round("bbm92", "X", 1, "X", 0), two = round("mdi", "Z", 0, "X", 1, 0.1);
    for (const [part, u] of [[0, 0.5], [1, 0.5], [2, 0.5]] as const) expect(at(pair, part, u).map((q) => q.state)).toEqual([null, null]);
    expect(at(two, 1, 0.5).map((q) => q.state)).toEqual(["H", "A"]);
    expect(at(two, 2, 0.1).map((q) => q.state)).toEqual([null, null]);
    expect(at(two, 2, 0.99).map((q) => q.state)).toEqual(two.clicks.map((k) => k[2]));
  });
});

it.each(["bb84", "bbm92", "mdi"] as const)("%s: nothing drawn over a photon on its way covers a part's name, at either size of the text", (protocol) => {
  type Rect = readonly [x0: number, y0: number, x1: number, y1: number];
  const meet = (a: Rect, b: Rect) => a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3];
  const covered = new Set<string>();
  for (const small of [12, 15]) {
    const names = OPTICS[protocol].parts.filter((q) => q.kind !== "box").map((q): [string, Rect] => {
      const [x, y] = labelAt(protocol, q), name = q.name.replace(/^PBS[12]$/, "PBS"), half = name.length * small * 0.33;
      return [`${q.name} ${q.node}`, [x - half, y - small * 0.8, x + half, y + small * 0.2]];
    });
    // The names are clear of each other and of the ways.
    names.forEach(([a, r], i) => names.slice(i + 1).forEach(([b, s]) => expect(meet(r, s), `${a} and ${b}`).toBe(false)));
    for (const [a, x, b, y] of CASES) for (const u of [0.1, 0.6]) for (let t = 0; t < 1; t += 0.004) {
      for (const f of photonsAt(round(protocol, a, x, b, y, u), t)) {
        // The packet, the polarization's arrow above it and the state's letter beside that.
        const over: Rect[] = [[f.x - 22, f.y - 12, f.x + 22, f.y + 12], ...(f.state ? [[f.x - 12, f.y - 36, f.x + 12, f.y - 12], [f.x + 19, f.y - 19 - small * 0.8, f.x + 21 + small * 0.75, f.y - 17]] as Rect[] : [])];
        for (const [name, r] of names) if (over.some((o) => meet(o, r))) covered.add(`${name} at ${Math.round(f.x)},${Math.round(f.y)}, text ${small}`);
      }
    }
  }
  expect([...new Set([...covered].map((c) => c.replace(/ at .*, text/, ", text")))]).toEqual([]);
});
