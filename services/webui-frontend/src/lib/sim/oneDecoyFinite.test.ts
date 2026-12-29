import { describe, expect, it } from "vitest";
import { bestOneDecoy, oneDecoyRate, type OneDecoySystem } from "./oneDecoyFinite";
import { NICOSIA_PUBLISHED_RATIO, nicosiaRate } from "./protocolLab/nicosiaModel";
import { presetById, quantityHalfStep, quantityValue } from "./protocolLab/publishedNetworks";

/** The system of Rusca et al.'s Fig. 1 and Table I; the efficiency is in their "global attenuation". They do not print f_EC. */
const RUSCA = (blockDetections: number, ecEfficiency: number): OneDecoySystem => ({
  pulseHz: 1e9, etaReceiver: 1, darkPerPulse: 1e-8, deadTimeS: 100e-9, misalignment: 0.01, ecEfficiency,
  epsSec: 1e-9, epsCor: 1e-15, blockDetections,
});
const TABLE_I: [number, number, number][] = [
  [1e7, 26, 243e3], [1e7, 46, 2627], [1e7, 56, 227], [1e7, 64, 11.3], [1e9, 26, 357e3], [1e9, 46, 3970], [1e9, 56, 356], [1e9, 64, 25.5],
];

describe("the finite key of BB84 with one decoy", () => {
  it("has the eight rates of Rusca et al.'s Table I between perfect error correction and f = 1.16", () => {
    for (const [n, db, published] of TABLE_I) {
      const at = (f: number) => bestOneDecoy(RUSCA(n, f), db, { mu1: 0.5, mu2: 0.15, p1: 0.7, pZ: 0.88 }, ["mu1", "mu2", "p1", "pZ"]).bps;
      expect(at(1), `n_Z ${n}, ${db} dB`).toBeGreaterThan(published * 0.999);
      expect(at(1.16), `n_Z ${n}, ${db} dB`).toBeLessThan(published * 1.001);
    }
  });

  it("chooses the settings of their Fig. 3 at 40 dB", () => {
    const { settings: s } = bestOneDecoy(RUSCA(1e7, 1.16), 40, { mu1: 0.3, mu2: 0.1, p1: 0.5, pZ: 0.7 }, ["mu1", "mu2", "p1", "pZ"]);
    expect([s.mu1, s.mu2, s.p1, s.pZ].map((v) => Math.round(v * 20) / 20)).toEqual([0.5, 0.15, 0.7, 0.9]);
  });

  it("gives no key past the loss where dark counts win, or for settings that mean nothing", () => {
    expect(oneDecoyRate(RUSCA(1e7, 1.16), 80, { mu1: 0.5, mu2: 0.15, p1: 0.7, pZ: 0.88 }).bps).toBe(0);
    expect(oneDecoyRate(RUSCA(1e7, 1.16), 20, { mu1: 0.1, mu2: 0.2, p1: 0.7, pZ: 0.88 }).bps).toBe(0);
  });
});

describe("the Nicosia network's rate model", () => {
  const links = presetById("nicosia-2026-n4").links;

  it("gives the source's own model rates, as far as its printed ratios say them", () => {
    for (const [id, ratio] of Object.entries(NICOSIA_PUBLISHED_RATIO)) {
      const l = links.find((x) => x.id === id)!;
      const theirs = quantityValue(l.rate!) / ratio, half = quantityHalfStep(l.rate!) / ratio + theirs * (0.005 / ratio);
      expect(Math.abs(nicosiaRate(quantityValue(l.loss!)).bps - theirs), id).toBeLessThan(half + 0.03 * theirs);
    }
  });

  it("is 0.71 to 1.13 times the measured rate on all eight links, from 5 to 19 dB", () => {
    const share = [...links, ...presetById("nicosia-2026-n1").links.filter((l) => l.id === "N2-N1")]
      .map((l) => nicosiaRate(quantityValue(l.loss!)).bps / quantityValue(l.rate!));
    expect(share).toHaveLength(8);
    expect([Math.min(...share), Math.max(...share)].map((v) => v.toFixed(2))).toEqual(["0.71", "1.13"]);
  });
});
