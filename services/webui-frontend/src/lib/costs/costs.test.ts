/** `/?tab=costs`: the recorded numbers are what the page says of them (checklist row 4.3.28). */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";

import HybridCosts from "../../pages/HybridCosts";
import ROTATION from "../rotation/rotationTimes.json";
import { chainBps, costsCsv, demandBps, DROPS_AFTER_S, EXCHANGES, FIELD, linkBps, LOSSES, LOSSY, lossyCell, lossyMean, MEASURED, OPENIKED, OPENIKED_SHAPE, RELAY_EVERY_KM, RETRIES, ROTATION_S, roundTrips, setup, SHAPES, unfinished } from "./costs";

const at = MEASURED.handshake;
const text = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(HybridCosts))).replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'");

describe("what the hybrid costs", () => {
  it("was measured with enough handshakes on each line, and a handshake's bytes do not depend on the line", () => {
    for (const { id } of EXCHANGES) {
      expect(at["0"][id].runs).toBeGreaterThanOrEqual(200);
      expect(at["10"][id].bytes).toBe(at["0"][id].bytes);
    }
    for (const { id } of LOSSY) for (const l of LOSSES) {
      expect(lossyCell(id, l).runs + lossyCell(id, l).unfinished, `${id} ${l}`).toBe(200);
      expect(lossyCell(id, l).unfinished, `${id} ${l}`).toBeLessThanOrEqual(2);
    }
  });

  it("has the bytes of the lane's own rotation, which Key rotation shows", () => {
    const steps = Object.values(ROTATION.ipsec.steps) as { bytes?: number }[];
    expect(at["0"]["hybrid-ppk"].bytes).toBe(steps.reduce((sum, { bytes }) => sum + (bytes ?? 0), 0));
  });

  it("is one more round trip and ML-KEM-768's 2,272 bytes, and the QKD key adds only its name", () => {
    expect(EXCHANGES.map(({ id }) => Math.round(roundTrips(id)))).toEqual([2, 3, 3, 3]);
    for (const { id } of EXCHANGES) expect(Math.abs(roundTrips(id) - Math.round(roundTrips(id)))).toBeLessThan(0.15);
    const more = at["0"].hybrid.bytes - at["0"].classical.bytes;
    expect(more).toBeGreaterThan(1184 + 1088);
    expect(more).toBeLessThan(1184 + 1088 + 400);
    expect(at["0"]["hybrid-ppk"].bytes - at["0"].hybrid.bytes).toBeLessThan(100);
  });

  it("agrees with the published times where nothing is lost: three round trips of 100 ms", () => {
    for (const published of [OPENIKED.at10Mbit[0], OPENIKED.at100Mbit[0]]) expect(Math.abs(lossyMean("hybrid-1024", "0") - published)).toBeLessThan(0.03);
    expect(lossyMean("classical", "0")).toBeCloseTo(0.2, 1);
  });

  it("grows with the packets lost, and more for the exchange with more packets", () => {
    for (const { id } of LOSSY) expect(lossyMean(id, "10")).toBeGreaterThan(lossyMean(id, "2"));
    expect(lossyMean("hybrid-1024", "10")).toBeGreaterThan(lossyMean("classical", "10"));
  });

  it("is what the packets and the waits give, for the measured means, the published ones and those that did not come up", () => {
    // Four standard errors of a mean of so many, by the calculation's own spread, and 0.03 s for the arithmetic and the jitter.
    const near = (measured: number, { meanS, sdS }: { meanS: number; sdS: number }, runs: number, what: string) =>
      expect(Math.abs(measured - meanS), what).toBeLessThan(0.03 + (4 * sdS) / Math.sqrt(runs));
    let expected = 0;
    for (const { id, exchange, firstS, factor } of LOSSY) {
      expect(SHAPES[exchange].flat().reduce((a, b) => a + b), id).toBe(at["0"][exchange].packets);
      for (const l of LOSSES) {
        const calculated = setup(SHAPES[exchange], Number(l) / 100, firstS, factor, DROPS_AFTER_S.strongswan);
        near(lossyMean(id, l), calculated, lossyCell(id, l).runs, `${id} ${l} %`);
        expected += 200 * calculated.unfinished;
      }
    }
    // A handful of 4,000, within three times the root of the number that is expected.
    expect(Math.abs(unfinished - expected), `${unfinished} did not come up, ${expected.toFixed(1)} expected`).toBeLessThan(3 * Math.sqrt(expected));
    // Of 80 to 200 handshakes each, so 80 is taken.
    LOSSES.forEach((l, i) => [OPENIKED.at10Mbit, OPENIKED.at100Mbit].forEach((v) => near(v[i], setup(OPENIKED_SHAPE, Number(l) / 100, 2, 2, DROPS_AFTER_S.openiked), 80, `openiked ${l} %`)));
  });

  it("calculates them as a plain draw of lost packets does", () => {
    let seed = 7;
    const draw = () => { seed = (seed * 48271) % 2147483647; return seed / 2147483647; };
    for (const [shape, firstS, factor, dropsAfter] of [[OPENIKED_SHAPE, 2, 2, 300], [SHAPES.hybrid, 4, 1.8, 30], [SHAPES["hybrid-1024"], 4, 1.8, 12]] as const) {
      const p = 0.1, runs = 60_000;
      let sum = 0, up = 0;
      for (let n = 0; n < runs; n++) {
        let clock = 0, first = NaN, failed = false;
        for (const [k, [request, answer]] of shape.entries()) {
          const q = new Array<boolean>(request).fill(false), a = new Array<boolean>(answer).fill(false);
          let known = false, wait = firstS;
          for (let tries = 0; ; tries++, clock += wait, wait *= factor) {
            if (tries > RETRIES) { failed = true; break; }
            let head = false;
            for (let i = 0; i < request; i++) if (draw() >= p) { q[i] = true; if (i === 0) head = true; }
            const has = q.every(Boolean);
            if (k === 0 && head && clock + 0.05 - first > dropsAfter) { first = NaN; known = false; }
            const dropped = clock + 0.05 - first > dropsAfter;
            if (has && !dropped && (!known || head)) for (let i = 0; i < answer; i++) if (draw() >= p) a[i] = true;
            if (has && !known) { known = !dropped; if (Number.isNaN(first)) first = clock + 0.05; if (k === shape.length - 1 && !dropped) first = Infinity; }
            if (a.every(Boolean)) break;
          }
          if (failed) break;
          clock += 0.1;
        }
        if (!failed) { up++; sum += clock; }
      }
      const calculated = setup(shape, p, firstS, factor, dropsAfter);
      expect(Math.abs(sum / up / calculated.meanS - 1), `${firstS} s, dropped after ${dropsAfter} s`).toBeLessThan(0.02);
      expect(Math.abs((runs - up) / runs - calculated.unfinished), `${firstS} s, dropped after ${dropsAfter} s`).toBeLessThan(0.002);
    }
  });

  it("hardly slows the traffic, and the page says by how much", () => {
    const { esp, "esp-rotating": rotating } = MEASURED.traffic.gbps;
    expect(rotating.median).toBeGreaterThan(0.9 * esp.median);
    const slower = Math.round((1 - rotating.median / esp.median) * 100);
    expect(text).toContain(`the median is ${slower === 0 ? "the same as" : `${Math.abs(slower)} % ${slower > 0 ? "lower" : "higher"} than`} under one key`);
    expect(MEASURED.traffic.rotations_under_traffic).toBeGreaterThanOrEqual(MEASURED.traffic.repeats);
  });

  it("asks little of a link, and a chain of trusted nodes is never slower than one link", () => {
    expect(demandBps(ROTATION_S)).toBeCloseTo(8.53, 2);
    expect(FIELD.keyBps).toBeGreaterThan(100 * demandBps(ROTATION_S));
    for (let km = 0; km <= 200; km += 5) expect(chainBps(km), `${km} km`).toBeGreaterThanOrEqual(linkBps(km));
    expect(chainBps(RELAY_EVERY_KM)).toBe(linkBps(RELAY_EVERY_KM));
    expect(linkBps(200)).toBe(0);
    expect(chainBps(200)).toBe(linkBps(RELAY_EVERY_KM));
  });

  it("is on the page and in the CSV with its unit and its source", () => {
    expect(text).toContain(`${at["0"]["hybrid-ppk"].bytes.toLocaleString("en")} bytes`);
    expect(text).toContain("It is a recording, not a live view.");
    const rows = costsCsv();
    expect(rows.every((r) => typeof r.value === "number" && r.unit && r.source)).toBe(true);
    expect(rows.filter((r) => r.source === `arXiv:${OPENIKED.arxiv}`)).toHaveLength(2 * LOSSES.length);
    expect(costsCsv(0.5).filter((r) => String(r.part).endsWith("first wait 0.5 s"))).toHaveLength(LOSSES.length);
    expect(rows.find((r) => r.part === "key rate at 50 km" && r.what === "one link")!.value).toBe(linkBps(50));
  });
});
