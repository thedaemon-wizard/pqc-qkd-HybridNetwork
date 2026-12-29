/**
 * /bb84's clicks on the optical figure: each row of the photon table becomes a round whose light goes from what Alice sent to the
 * detector that clicked, with the outcome sifting gives it, and an error is said to be one.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import QkdRoundSvg from "../../components/QkdRoundSvg";
import { clickAsRound, clickSteps, roundAt } from "./bb84Clicks";
import { FRAMES_SHOWN } from "./bb84Run";
import type { Bb84Frame } from "./bb84Sim";
import { ROUND_PARTS } from "./qkdRounds";
import { OPTICS, photonsAt } from "./roundOptics";

const FRAMES: Bb84Frame[] = [0, 1].flatMap((ab) => [0, 1].flatMap((a) => [0, 1].flatMap((bb) => [0, 1].map((b) => (
  { i: 8 * ab + 4 * a + 2 * bb + b, alice_basis: ab, alice_bit: a, bob_basis: bb, bob_bit: b, basis_match: ab === bb })))));

describe("a click as a round", () => {
  it.each(FRAMES.map((f) => [f.i, f] as const))("row %i goes from Alice's state to the detector that clicked", (_, f) => {
    const r = clickAsRound(f), parts = ROUND_PARTS.bb84.length;
    expect(photonsAt(r, 1.5 / parts)[0].state).toBe([["H", "V"], ["D", "A"]][f.alice_basis][f.alice_bit]);
    const end = photonsAt(r, 2.9999 / parts)[0], spd = OPTICS.bb84.parts.find((p) => p.name === `SPD${f.bob_bit}`)!;
    expect(Math.hypot(end.x - spd.x, end.y - spd.y)).toBeLessThan(3);
    expect(end.state).toBe(f.bob_bit ? "V" : "H");
    expect(r.why.startsWith("Discarded")).toBe(!f.basis_match);
    expect(r.why.includes("an error")).toBe(f.basis_match && f.alice_bit !== f.bob_bit);
  });

  it("the steps are the rows of the page's table, in their order, and mark the errors", () => {
    const steps = clickSteps(FRAMES);
    expect(steps.map((s) => s.label)).toEqual(FRAMES.slice(0, FRAMES_SHOWN).map((f) => `pulse ${f.i}`));
    steps.forEach((s, i) => expect(s.check!.ok).toBe(!FRAMES[i].basis_match || FRAMES[i].alice_bit === FRAMES[i].bob_bit));
    expect(steps[1].text).toBe("Pulse 1: Alice sent H (Z basis, 0), and Bob, in the Z basis, had a click in SPD1, which is 1. Kept, and an error: the same basis, and the bits differ.");
  });

  it("a cursor past a shorter round's clicks shows no click", () => {
    expect(roundAt(FRAMES, 2)).toEqual(clickAsRound(FRAMES[2]));
    for (const [frames, cursor] of [[FRAMES.slice(0, 3), 4], [[], 0], [FRAMES, -1], [FRAMES, FRAMES_SHOWN]] as const) expect(roundAt(frames, cursor)).toBeNull();
  });

  it("the figure says of itself that it is a simulation, and not that the round had no noise", () => {
    const svg = renderToStaticMarkup(createElement(QkdRoundSvg, { protocol: "bb84", round: clickAsRound(FRAMES[1]), partIndex: null, photonRefs: [null], compact: false,
      svgId: "bb84-optics-svg", caption: "A simulation in your browser, not a measurement", verdict: "Kept, and an error." }));
    expect(svg).toContain("A simulation in your browser, not a measurement");
    expect(svg).toContain(">Kept, and an error.<");
    expect(svg).not.toMatch(/Idealised|idealised|shared bit/);
  });
});
