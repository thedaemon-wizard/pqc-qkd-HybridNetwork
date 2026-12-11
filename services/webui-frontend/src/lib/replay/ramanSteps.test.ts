/**
 * /cv-qkd's replay raises the classical channels' power at one length, and each step says
 * what the Raman noise does to the key, in numbers the model computed (lib/sim/cvqkdWdm.ts,
 * held to the reference by cvqkdWdm.test.ts). The figure's dots and gauge read these states.
 */
import { describe, expect, it } from "vitest";

import { replayLine } from "./replay";
import { dotPositions, fmtNoise, fmtRate, litDots, ramanStates, ramanSteps } from "./ramanSteps";
import { PAGE_DEFAULTS, PAGE_LENGTH_KM, REPLAY_POWERS_DBM } from "../sim/cvqkdWdm";

const ODD = /\bNaN\b|\bundefined\b|\bInfinity\b|\[object /;

describe("the states", () => {
  const { dark, states } = ramanStates({ ...PAGE_DEFAULTS }, PAGE_LENGTH_KM);

  it("start in the dark and take one step per power", () => {
    expect(dark.powerDbm).toBeNull();
    expect(dark.forward + dark.backward).toBe(0);
    expect(dark.total).toBe(PAGE_DEFAULTS.xi0);
    expect(states.map((s) => s.powerDbm)).toEqual(REPLAY_POWERS_DBM);
  });

  it("raise the Raman noise by the power's ratio, 5 dB at a time, and lower the key with it", () => {
    for (let i = 1; i < states.length; i++) {
      expect(states[i].forward / states[i - 1].forward).toBeCloseTo(10 ** 0.5, 12);
      expect(states[i].rate).toBeLessThan(states[i - 1].rate === 0 ? Infinity : states[i - 1].rate + 1e-15);
    }
    expect(states.at(-1)!.rate).toBe(0);
    expect(states[0].rate).toBeGreaterThan(0);
    expect(states.at(-1)!.total).toBeGreaterThan(states.at(-1)!.nullKey!);
  });

  it("say each step in words, with its numbers, and say when nothing is set to scatter", () => {
    const steps = ramanSteps({ ...PAGE_DEFAULTS }, states);
    expect(new Set(steps.map((s) => s.text)).size).toBe(steps.length);
    expect(steps[0].text).toMatch(/^-20 dBm per classical channel: the Raman noise is .+ SNU at the channel input/);
    expect(steps[0].text).toMatch(/within the 0\.0945 at which the key ends; 0\.0586 bits per symbol\.$/);
    expect(steps.at(-1)!.text).toMatch(/^\+10 dBm per classical channel: .+over the 0\.0945 at which the key ends; no key\.$/);
    for (const s of steps) expect(s.text).not.toMatch(ODD);
    const none = ramanSteps({ ...PAGE_DEFAULTS, forwardChannels: 0 }, ramanStates({ ...PAGE_DEFAULTS, forwardChannels: 0 }, 20).states);
    expect(none[0].text).toMatch(/no classical channel is set above, so no Raman noise reaches the receiver/);
    expect(replayLine(none, { count: none.length, cursor: -1, playing: false })).toBe("Before the first step: press Play or Step.");
  });

  it("name both directions when both scatter", () => {
    const both = { ...PAGE_DEFAULTS, backwardChannels: 2 };
    const steps = ramanSteps(both, ramanStates(both, 20).states);
    expect(steps[3].text).toMatch(/from the channels running with the signal, .+ from those against it/);
  });
});

describe("the figure's dots", () => {
  const { states } = ramanStates({ ...PAGE_DEFAULTS }, PAGE_LENGTH_KM);

  it("light none for no noise, all once it alone would end the key, and in proportion between", () => {
    const s = states[2];
    const margin = s.nullKey! - s.xi0;
    expect(litDots(0, s, 60)).toBe(0);
    expect(litDots(margin, s, 60)).toBe(60);
    expect(litDots(10 * margin, s, 60)).toBe(60);
    expect(litDots(margin / 4, s, 60)).toBe(15);
    expect(litDots(1e-6, { ...s, nullKey: null }, 60)).toBe(60);
  });

  it("spread evenly for the forward noise and gather at Bob's end for the backward", () => {
    const f = dotPositions("forward", 60, 20, 0.21);
    const b = dotPositions("backward", 60, 20, 0.21);
    for (const u of [...f, ...b]) {
      expect(u).toBeGreaterThanOrEqual(0);
      expect(u).toBeLessThanOrEqual(1);
    }
    const mean = (xs: number[]) => xs.reduce((a, x) => a + x, 0) / xs.length;
    expect(mean(f)).toBeCloseTo(0.5, 1);
    expect(mean(b)).toBeGreaterThan(0.6);
    expect(dotPositions("forward", 60, 20, 0.21)).toEqual(f);
  });
});

describe("the numbers as written", () => {
  it("never read NaN, undefined or Infinity", () => {
    for (const x of [0, 1e-9, 1e-3, 0.0945, 12, Infinity, NaN, -0]) {
      expect(fmtNoise(x)).not.toMatch(ODD);
      expect(fmtRate(x)).not.toMatch(ODD);
    }
    expect(fmtRate(0)).toBe("no key");
    expect(fmtRate(0.05866)).toBe("0.0587 bits per symbol");
    expect(fmtNoise(1.3158e-4)).toBe("1.3e-4");
  });
});
