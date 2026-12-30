/**
 * Two published experiments over fibre in the field, and what the formulas of this project give for them. Every constant is
 * printed in the paper named beside it; nothing is fitted unless a comment says so. Read in the original on 2026-12-30.
 */
import { H2 } from "./keyrate";
import { oneDecoyRate, type OneDecoySettings, type OneDecoySystem } from "./oneDecoyFinite";

/**
 * BBM92 over 29.5 km with ordinary optical traffic in the same fibre: arXiv:2612.12793v1, section II, Figs. 2 and 3.
 * Rates in counts per second, launch powers in mW into the fibre.
 */
export const SHARED = Object.freeze({
  km: 29.5, lossDb: 11.5, days: 9,
  aliceClicks: 2.5e6, bobClicks: 1.3e4, bobDark: 8.1e3, windowS: 0.75e-9,
  coincidences: 470, accidentals: 46, qber: 0.067, qberSd: 0.010, keyBps: 60,
  /** Counts per second that 1 mW of 1550 nm light, sent the way the photons go, adds at 1310 nm behind the filters: measured on 30 km of such fibre on a spool. */
  ramanPerMw: 3.29e3, launchMw: 0.19, bobLaunchMw: 1.13, measuredToMw: 5,
  /** Chance pairs that the paper expects from the click rates. The 46 are more, it says, because the peak at times drifts into the window they are counted in. */
  accidentalsExpected: 25,
});
/** Pairs of clicks per second that fall into one window by chance. */
export const byChance = (bobClicks: number): number => SHARED.aliceClicks * bobClicks * SHARED.windowS;
const REAL = SHARED.coincidences - SHARED.accidentals;
/** Fitted: the share of errors among the other pairs that gives the reported mean error rate, with the 46 taken as chance pairs. */
export const PAIR_ERRORS = (SHARED.qber * SHARED.coincidences - SHARED.accidentals / 2) / REAL;

export interface SharedFibre { raman: number; accidentals: number; qber: number; keyAtMost: number }
/**
 * The same link with another launch power on Alice's side. What the paper measured stays as it was, but for the scattered light in
 * Bob's clicks. The key is the asymptotic BBM92 rate with ideal error correction, from the half of the pairs measured in one basis.
 */
export function sharedFibre(launchMw: number): SharedFibre {
  const raman = SHARED.ramanPerMw * launchMw;
  const accidentals = SHARED.accidentals + byChance(SHARED.ramanPerMw * (launchMw - SHARED.launchMw));
  const pairs = REAL + accidentals, qber = (PAIR_ERRORS * REAL + accidentals / 2) / pairs;
  return { raman, accidentals, qber, keyAtMost: Math.max(0, (pairs / 2) * (1 - 2 * H2(qber))) };
}

/** BB84 with three states and one decoy on a university campus: arXiv:2611.41427v1, Tables 1 and 2. Loss in dB, rate in kbit/s. */
export const CAMPUS_REPORTED = Object.freeze([
  { lossDb: 1.33, kbps: 269, sd: 2 }, { lossDb: 4.76, kbps: 117, sd: 1 }, { lossDb: 10.21, kbps: 29.1, sd: 0.4 },
  { lossDb: 16.68, kbps: 6.91, sd: 0.07 }, { lossDb: 24.82, kbps: 1.09, sd: 0.08 },
] as const);
/**
 * Table 1, for 16.68 dB. The dark counts are 60 a second in a window of 6 ns on each of the two detectors of the key's basis. Two
 * values are chosen within the paper's ranges: 0.4 % of errors without dark counts, where section 4 gives 0.34 to 0.51 % in all
 * over most of the losses, and detectors of 90 %, where Fig. 4 has 85 to 90 %. The error correction's 1.12 is section 4's.
 */
export const CAMPUS_SYSTEM: OneDecoySystem = {
  pulseHz: 15e6, etaReceiver: 0.9, darkPerPulse: 2 * 60 * 6e-9, deadTimeS: 0, misalignment: 0.004, ecEfficiency: 1.12,
  epsSec: 1e-9, epsCor: 1e-15, blockDetections: 1e6,
};
/** The paper chose Alice's settings anew for each loss and prints one set; it is used here for all. 0.495 squared is 0.49 times 0.5. */
export const CAMPUS_SETTINGS: OneDecoySettings = { mu1: 0.264, mu2: 0.096, p1: 0.28, pZ: 0.495 };
export const campusKbps = (lossDb: number, detectors = CAMPUS_SYSTEM.etaReceiver): number => oneDecoyRate({ ...CAMPUS_SYSTEM, etaReceiver: detectors }, lossDb, CAMPUS_SETTINGS).bps / 1e3;
