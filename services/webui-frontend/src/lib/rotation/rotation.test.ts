import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import KeyRotation from "../../pages/KeyRotation";
import RotationSvg from "../../components/RotationSvg";
import { colors } from "../commonStyles";
import { atTime, IKE_PUBLISHED, LANES, newKeyAt, replaySteps, rotation, rotationCsv, withDelay } from "./rotation";
import DELAYED from "./rotationWithDelay.json";

const page = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(KeyRotation)));

describe("the key rotation of /?tab=rotation", () => {
  it.each(LANES.map((l) => l.id))("%s: every step has a time, in order, and says who acts", (lane) => {
    const { steps, rotations } = rotation(lane);
    expect(rotations).toBeGreaterThanOrEqual(100);
    for (const [i, s] of steps.entries()) {
      expect(s.p05 <= s.ms && s.ms <= s.p95, s.id).toBe(true);
      expect(Boolean(s.at) !== Boolean(s.from && s.to), s.id).toBe(true);
      if (i > 0) expect(s.ms, s.id).toBeGreaterThanOrEqual(steps[i - 1].ms);
    }
    expect(steps.find((s) => s.id === "send")!.ms).toBe(0);
    // Bob sets the new key first, and Alice only once he has confirmed.
    expect(newKeyAt(steps, "b")).toBeLessThan(steps.findIndex((s) => s.id === "mix-a"));
    expect(newKeyAt(steps, "a")).toBeGreaterThan(steps.findIndex((s) => s.id === "mix-a"));
    expect(replaySteps(steps).map((r) => r.text)).toEqual(steps.map((s) => `${atTime(s.ms)}: ${s.title}.`));
    expect(rotationCsv(lane, steps)).toHaveLength(steps.length);
  });

  it("the old IPsec tunnel goes only after the new one is up, and ML-KEM's messages are the long ones", () => {
    const ids = rotation("ipsec").steps.map((s) => s.id);
    expect(ids.indexOf("gone")).toBeGreaterThan(ids.indexOf("up"));
    const bytes = Object.fromEntries(rotation("ipsec").steps.map((s) => [s.id, s.bytes ?? 0]));
    // FIPS 203: an encapsulation key of ML-KEM-768 has 1184 bytes, a ciphertext 1088.
    expect(bytes["kem-1"]).toBeGreaterThan(1184);
    expect(bytes["kem-2"]).toBeGreaterThan(1088);
    for (const id of ["init-1", "init-2", "auth-1", "auth-2"]) expect(bytes[id]).toBeLessThan(400);
  });

  it("writes times with their sign and unit", () => {
    expect([0, 0.8, 10.51, 211.2, -999.86].map(atTime)).toEqual(["0 ms", "+0.8 ms", "+10.5 ms", "+211.2 ms", "\u22121.0 s"]);
  });

  it("draws the steps up to the cursor in full, later ones faint, and the new key's bar once it is set", () => {
    const { steps } = rotation("ipsec");
    const at = (cursor: number) => renderToStaticMarkup(createElement(RotationSvg, { id: "x", title: "t", steps, cursor }));
    const full = (html: string) => (html.match(/<g opacity="1" data-step=/g) ?? []).length;
    expect([-1, 0, 5, steps.length - 1].map((c) => full(at(c)))).toEqual([0, 1, 6, steps.length]);
    const bars = (html: string) => [...html.matchAll(new RegExp(`<rect[^>]*fill="${colors.success}" opacity="([\\d.]+)"`, "g"))].map((m) => m[1]);
    expect(bars(at(newKeyAt(steps, "b")))).toEqual(["0.2", "1"]);
    expect(bars(at(newKeyAt(steps, "a")))).toEqual(["1", "1"]);
  });

  it.each(LANES.map((l) => l.id))("%s: a delay adds what it added on a stack whose link was slowed down", (lane) => {
    const { steps } = rotation(lane);
    const at0 = DELAYED.runs.find((r) => r.oneWayMs === 0)![lane].ms as Record<string, number>;
    for (const { oneWayMs, [lane]: { ms } } of DELAYED.runs.filter((r) => r.oneWayMs > 0)) {
      const here = steps.filter((s) => s.id in at0).map((s) => ({ ...s, ms: at0[s.id] }));
      for (const s of withDelay(here, oneWayMs)) expect(Math.abs((ms as Record<string, number>)[s.id] - s.ms), `${s.id} at ${oneWayMs} ms`).toBeLessThan(0.3 + 0.02 * s.ms);
    }
    expect(withDelay(steps, 0)).toEqual(steps);
  });

  it("an IKEv2 handshake with ML-KEM-768 has three round trips, as in the published times", () => {
    const n = Object.fromEntries(rotation("ipsec").steps.map((s) => [s.id, s.oneWays]));
    const roundTrips = (n.up - n["init-1"]) / 2;
    expect(roundTrips).toBe(3);
    // Their delay is in one direction only.
    IKE_PUBLISHED.delayMs.forEach((d, i) => expect(Math.abs(IKE_PUBLISHED.ms[0] + roundTrips * d - IKE_PUBLISHED.ms[i]), `${d} ms`).toBeLessThan(0.25));
  });

  it("a figure whose times are not the medians says what they are", () => {
    const { steps } = rotation("ipsec");
    const svg = (note?: string) => renderToStaticMarkup(createElement(RotationSvg, { id: "x", title: "t", steps, cursor: 0, note: note ? { text: note, colour: "red" } : undefined }));
    expect(svg()).toContain(">median<");
    expect(svg("calculated")).toContain(">calculated<");
    expect(svg("calculated")).not.toContain(">median<");
  });

  it("says that it is a recording, where the time comes from and what is left out", () => {
    for (const s of ["It is a recording, not a live view", "tools/rotation_timeline.py", "run on one host", "The quantum layer is a simulation"]) expect(page).toContain(s);
  });
});
