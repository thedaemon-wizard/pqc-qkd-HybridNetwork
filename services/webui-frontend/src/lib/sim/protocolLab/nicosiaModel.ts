import { bestOneDecoy, type OneDecoySystem } from "../oneDecoyFinite";

/** The rate model of arXiv:2609.24561v1 with the values of its Table S4, computed here. */
export const NICOSIA_SYSTEM: OneDecoySystem = {
  pulseHz: 600e6, etaReceiver: 0.04, darkPerPulse: 8.5e-7, deadTimeS: 40e-6, misalignment: 0.01, ecEfficiency: 1.14,
  epsSec: 1e-9, epsCor: 1e-15, blockDetections: 1e6, implementation: 0.30, phaseCorrelation: 0.02,
};

/** Bases and intensities are chosen evenly, the decoy is half the signal, and the signal is the best one at each loss (Note 2). */
export const nicosiaRate = (lossDb: number) =>
  bestOneDecoy(NICOSIA_SYSTEM, lossDb, { mu1: 0.2, mu2: 0.1, p1: 0.5, pZ: 0.5 }, ["mu1"], (v) => ({ ...v, mu2: v.mu1 / 2 }));

/** Measured rate over the source's own model rate, for the four links whose ratio its text prints. */
export const NICOSIA_PUBLISHED_RATIO: Record<string, number> = { "N1-N7": 1.22, "N7-N6": 1.41, "N6-N5": 1.07, "N5-N1": 1.16 };
