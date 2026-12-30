/** `/?tab=costs`: another group's set-ups lie where the packets and the waits put them (checklist row 4.3.32). */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import PublishedSessionsPanel from "../../components/PublishedSessionsPanel";
import ROTATION from "../rotation/rotationTimes.json";
import { expected, KINDS, MTUS, packetsOf, roundTripsSeen, seen, SESSIONS, setupsS, waits } from "./published";

describe("published set-ups of strongSwan", () => {
  it("are 120 for each exchange and MTU, and every one lies just above a sum of the waits", () => {
    for (const { id } of KINDS) {
      for (const mtu of MTUS) expect(setupsS(id, mtu)).toHaveLength(120);
      for (const s of setupsS(id)) {
        const w = waits(s), rest = s - [0, 4, 11.2][w.requests] - (w.ping ? 1 : 0);
        expect(rest, `${s} s`).toBeGreaterThan(0.06);
        expect(rest, `${s} s`).toBeLessThan(0.16);
      }
    }
  });

  it("take the round trips of the handshake and of one ping", () => {
    for (const { id, exchanges } of KINDS) expect(Math.abs(roundTripsSeen(id) - (exchanges + 1)), id).toBeLessThan(0.1);
  });

  it("waited as often as the packets of the requests give, within twice the root of the number", () => {
    for (const { id } of KINDS) for (const what of ["once", "ping"] as const) {
      const e = expected(id)[what];
      expect(Math.abs(seen(id)[what] - e), `${id} ${what}`).toBeLessThan(2 * Math.sqrt(e));
    }
    // Without ML-KEM's own packets the same count would be 7, and 18 were seen.
    expect(seen("hybrid").once).toBeGreaterThan(expected("classical").once + 3 * Math.sqrt(expected("classical").once));
  });

  it("cuts a payload into the packets of RFC 791, eight bytes at a time", () => {
    expect([[1472, 1500], [1473, 1500], [1236, 800], [1236, 400], [288, 400]].map(([p, m]) => packetsOf(p, m))).toEqual([1, 2, 2, 4, 1]);
  });

  it("uses the sizes of the lane's own requests", () => {
    const steps = ROTATION.ipsec.steps as Record<string, { bytes?: number }>;
    expect([steps["init-1"].bytes, steps["kem-1"].bytes, steps["auth-1"].bytes]).toEqual([288, 1236 + 78, 320]);
  });

  it("says on the page what it is, and what the data do not have", () => {
    const text = renderToStaticMarkup(createElement(PublishedSessionsPanel)).replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
    for (const words of ["720 set-ups", "3.02", "4.05", "the way back was untouched", "The sizes of the messages are not in the data", "submitted, not yet published", SESSIONS.licence])
      expect(text).toContain(words);
    expect(text).not.toMatch(/validated|reproduce|complian/i);
  });
});
