import { describe, expect, it } from "vitest";
import { rotation } from "./rotation";
import { withLatest, type LatestRotation } from "./useLatestRotation";

const { steps } = rotation("ipsec");
const answer = (over: Partial<LatestRotation> = {}): LatestRotation => ({
  lane: "ipsec", at_ms: 1_798_513_231_000, error: null,
  steps: Object.fromEntries(steps.map((s, i) => [s.id, { ms: i, ...(s.bytes ? { bytes: 100 + i } : {}) }])), ...over,
});

describe("the running stack's latest rotation", () => {
  it("has the listed steps with its own times and sizes", () => {
    const shown = withLatest(steps, answer());
    if (typeof shown === "string") throw new Error(shown);
    expect(shown.map((s) => [s.id, s.title, s.ms])).toEqual(steps.map((s, i) => [s.id, s.title, i]));
    expect(shown.map((s) => s.bytes !== undefined)).toEqual(steps.map((s) => s.bytes !== undefined));
  });

  it("is not shown when it is not whole, and the reason is said", () => {
    expect(withLatest(steps, answer({ steps: null, at_ms: null, error: "no complete key rotation in the last 65 s" }))).toBe("no complete key rotation in the last 65 s");
    const { up: _up, ...rest } = answer().steps!;
    expect(withLatest(steps, answer({ steps: rest }))).toBe("the answer does not have every step");
    expect(withLatest(steps, answer({ steps: null, error: null }))).toBe("the answer has no steps in it");
  });
});
