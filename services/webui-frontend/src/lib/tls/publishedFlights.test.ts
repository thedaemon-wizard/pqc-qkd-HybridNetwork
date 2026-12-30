/** /tls: whether an answer fits the first window decides the round trips that another group measured (checklist row 4.4g.59). */
import { randomBytes } from "node:crypto";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import PublishedFlights from "../../components/PublishedFlights";
import { INITIAL_WINDOW, messageBytes, quicLimit, recordBytes, serverAnswers } from "./firstFlight";
import { FLIGHTS, flightsOver, quicTrips, tcpTrips } from "./publishedFlights";

const random = (n: number) => new Uint8Array(randomBytes(n));

describe.each(["x25519", "X25519MLKEM768"] as const)("published handshakes over %s", (group) => {
  const made = (["ML-DSA-44", "ML-DSA-65"] as const).map((set) => {
    const { alone, withIntermediate, clientHello } = serverAnswers(set, group, random), ways = [alone, withIntermediate];
    return { set, clientHello, records: ways.map(recordBytes), messages: ways.map(messageBytes) };
  });
  const cells = flightsOver(group);

  it("have the size this page's answer has, but for the certificates' extensions and names, a Finished of SHA-384 and change_cipher_spec", () => {
    expect(cells).toHaveLength(6);
    for (const m of made) for (const n of [1, 2]) {
      const more = cells.find((c) => c.signed === m.set && c.certificates === n)!.bytes - m.records[n - 1];
      expect(more, `${m.set}, ${n}`).toBeGreaterThan(16 + 6);
      expect(more, `${m.set}, ${n}`).toBeLessThan(16 + 6 + 40);
    }
  });

  it("take a round trip more exactly where the answer is over the limit", () => {
    for (const m of made) for (const n of [1, 2]) {
      const { trips } = cells.find((c) => c.signed === m.set && c.certificates === n)!;
      expect(Math.abs(trips.tcp - tcpTrips(m.records[n - 1])), `${m.set}, ${n}, TCP`).toBeLessThan(0.1);
      for (const q of [trips.ngtcp2, trips.openssl]) expect(Math.abs(q - quicTrips(m.messages[n - 1], m.clientHello)), `${m.set}, ${n}, QUIC`).toBeLessThan(0.1);
    }
    for (const { bytes, trips } of cells.filter((c) => c.signed === "ECDSA P-256")) {
      expect(bytes).toBeLessThan(quicLimit(1));
      expect([Math.round(trips.tcp), Math.round(trips.ngtcp2), Math.round(trips.openssl)]).toEqual([2, 1, 1]);
    }
  });

  it("stand on the page with their source and their limits", () => {
    const text = renderToStaticMarkup(createElement(PublishedFlights, { group, made })).replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
    for (const words of [FLIGHTS.doi, FLIGHTS.licence, "on one laptop", "no ML-DSA-87", "submitted, not yet published", "3.02"]) expect(text).toContain(words);
    expect(text).not.toMatch(/validated|reproduce|complian/i);
  });
});

it("tests the TCP limit closely: the longest answer over x25519 is over it by less than 2 %", () => {
  const { bytes, trips } = flightsOver("x25519").find((c) => c.signed === "ML-DSA-65" && c.certificates === 2)!;
  expect(bytes).toBeGreaterThan(INITIAL_WINDOW);
  expect(bytes).toBeLessThan(1.02 * INITIAL_WINDOW);
  expect(Math.round(trips.tcp)).toBe(3);
});

it("says where the data are when the group has none", () => {
  expect(renderToStaticMarkup(createElement(PublishedFlights, { group: "SecP384r1MLKEM1024", made: [] }))).toContain("choose one of them above");
});
