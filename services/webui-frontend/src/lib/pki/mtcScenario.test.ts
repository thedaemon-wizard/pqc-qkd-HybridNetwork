/**
 * The model behind /ca's Merkle Tree Certificates section (checklist row 4.4h.26): a site's certificate through a week
 * and more, as the reader moves the clock and updates the relying party, and each way of breaking the standalone
 * certificate stopping at its step of section 7.2.
 */
import { describe, expect, it } from "vitest";
import { advance, MTC_TAMPERS, newWorld, POLICIES, updateRelyingParty, view, withPolicy, type PolicyId } from "./mtcScenario";

/** Deterministic bytes, so that a failure here is the same on every run. */
function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}

describe("a site's certificate through the clock", () => {
  it("at the start: only a standalone certificate, the relying party sends the CA ID, and it verifies by cosignatures", () => {
    const v = view(newWorld("caAndOne", seeded()), "day");
    expect(v.candidates.map((c) => c.kind)).toEqual(["standalone"]);
    expect(v.requested.ids).toEqual(["32473.1"]);
    expect(v.choice.chosen?.kind).toBe("standalone");
    expect([v.verification?.ok, v.verification?.by, v.validNow]).toEqual([true, "cosignatures", true]);
  });

  it("an hour on: a landmark covers the site, but until the relying party updates, the standalone certificate is sent", () => {
    const w = advance(newWorld("caAndOne", seeded()), 1);
    const v = view(w, "day");
    expect(v.landmarks.map((l) => [l.number, l.treeSize, l.active])).toEqual([[1, 7n, true]]);
    expect(v.candidates.map((c) => c.kind)).toEqual(["standalone", "landmark-relative"]);
    expect(v.choice.chosen?.kind).toBe("standalone");
  });

  it("once it updates: it sends the landmark group, the server sends the landmark-relative certificate, step 11 accepts it, and it is smaller", () => {
    const { world, note } = updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1));
    expect(note).toMatch(/now trusts 2 landmark subtrees, up to landmark 1/);
    const v = view(world, "day");
    expect(v.requested.ids).toEqual(["32473.1.2.1.1"]);
    expect(v.choice.chosen?.kind).toBe("landmark-relative");
    expect([v.verification?.ok, v.verification?.by]).toEqual([true, "trusted subtree"]);
    const [standalone, relative] = v.candidates.map((c) => v.certificates.get(c)!.length);
    // It leaves out the three ML-DSA-44 cosignatures, 2420 bytes each, at the cost of a longer inclusion proof: its
    // subtree is the landmark's [0, 4), where the standalone certificate's is the first batch's [0, 2).
    expect(relative).toBeLessThan(standalone / 4);
  });

  it("left two days without an update, against a one-day limit, it falls back to the CA ID and gets the standalone certificate", () => {
    const { world } = updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1));
    const later = advance(world, 48);
    expect(view(later, "day").requested.ids).toEqual(["32473.1"]);
    expect(view(later, "day").choice.chosen?.kind).toBe("standalone");
    // Against a one-week limit it still sends its landmark group.
    expect(view(later, "week").choice.chosen?.kind).toBe("landmark-relative");
  });

  it("past the week, the site's certificate has expired and the landmark that covered it is no longer active", () => {
    const v = view(advance(advance(newWorld("caAndOne", seeded()), 1), 24 * 8), "week");
    expect(v.validNow).toBe(false);
    expect(v.landmarks.map((l) => [l.number, l.active])).toEqual([[1, false], [2, true]]);
  });
});

describe("the policy and the ways of breaking it", () => {
  it.each(Object.keys(POLICIES) as PolicyId[])("the standalone certificate verifies under the policy %s", (p) => {
    expect(view(withPolicy(newWorld("caAndOne", seeded()), p), "day").verification?.ok).toBe(true);
  });

  it.each(MTC_TAMPERS.map((t) => [t.label, t] as const))("%s: stops at its step", (_, t) => {
    const v = view(newWorld("caAndOne", seeded()), "day", t.id);
    expect(v.verification?.ok).toBe(false);
    expect(v.verification?.steps.at(-1)?.step.startsWith(t.step)).toBe(true);
  });
});
