/**
 * How stale relying parties get after their trust state changes at the source: a population model for /ca's Merkle
 * Tree Certificates section (checklist row 4.4h.54). It computes, with the numbers the reader picks and nothing
 * measured, two things for a change that happens at time 0:
 *
 * - how long each relying party takes to reflect it, as a distribution: the median, the 95th and 99th percentiles,
 *   and the share still stale after a day, after a week and at the end of the two weeks shown. A mean would hide the
 *   tail, and the tail (devices offline for days, a publishing channel that is down) is where the exposure is;
 * - what a verification that depends on the change gives at each moment, under the relying party's behaviour when it
 *   cannot fetch anything fresher: fail-open keeps using the last state it has; fail-closed stops once that state is
 *   older than its maximum age.
 *
 * Two kinds of change. A CA distrusted: until a relying party has fetched the change, a certificate from that CA still
 * verifies under fail-open (a wrong verdict), and under fail-closed it does too until the relying party's state passes
 * its maximum age, after which nothing that depends on that state can be verified (the outage becomes unavailability).
 * A new landmark: a relying party that has not fetched it sends the trust anchor IDs of an older landmark, or once its
 * state is older than its maximum age the CA ID alone (draft-ietf-plants-merkle-tree-certs section 8.2.1, as
 * mtcSelect.ts's idsToRequest does), and the server sends the standalone certificate it keeps as the fallback: the
 * handshake still completes, with the larger certificate. So for landmarks neither behaviour gives a wrong verdict or a
 * refusal; the cost of staleness is the share of handshakes that need the standalone certificate, which carries the
 * cosignatures a landmark-relative one does not: their size follows the cosigners' ML-DSA set the section above uses
 * (standaloneCost).
 *
 * The population: each relying party fetches the trust state every `period` seconds, at its own phase, drawn
 * uniformly; a share of them is offline for a while around the change and comes back at a time drawn uniformly within
 * that length; and the publishing channel may be down for a while from the moment of the change. A fetch succeeds when
 * the relying party is online and the channel is up. The draws come from a seeded generator, so the same choices give
 * the same numbers. No clock is read and nothing is fetched.
 */

import { setByName, type SetName } from "./build";

export const HOUR = 3600;
export const DAY = 24 * HOUR;
export const WEEK = 7 * DAY;
/** The span the series covers: two weeks from the change. */
export const HORIZON = 2 * WEEK;
/** The series' step: fifteen minutes. */
export const STEP = 15 * 60;
export const RELYING_PARTIES = 10_000;
/** A moment just after the change, so that a fetch exactly at the change counts as before it. */
const AFTER = 1e-6;

export const FRESH_EVENTS = {
  distrust: { label: "A CA is distrusted" },
  landmark: { label: "A new landmark is published" },
} as const;
export type FreshEventId = keyof typeof FRESH_EVENTS;

export const FETCH_PERIODS = {
  hour: { label: "every hour", seconds: HOUR },
  sixHours: { label: "every six hours", seconds: 6 * HOUR },
  day: { label: "every day", seconds: DAY },
} as const;
export type FetchPeriodId = keyof typeof FETCH_PERIODS;

export const OFFLINE_SHARES = {
  none: { label: "none", share: 0 },
  one: { label: "1 %", share: 0.01 },
  five: { label: "5 %", share: 0.05 },
} as const;
export type OfflineShareId = keyof typeof OFFLINE_SHARES;

export const OFFLINE_LENGTHS = {
  day: { label: "up to a day", seconds: DAY },
  week: { label: "up to a week", seconds: WEEK },
  month: { label: "up to four weeks", seconds: 4 * WEEK },
} as const;
export type OfflineLengthId = keyof typeof OFFLINE_LENGTHS;

export const OUTAGES = {
  none: { label: "none", seconds: 0 },
  sixHours: { label: "six hours", seconds: 6 * HOUR },
  day: { label: "a day", seconds: DAY },
  threeDays: { label: "three days", seconds: 3 * DAY },
} as const;
export type OutageId = keyof typeof OUTAGES;

export const BEHAVIOURS = {
  open: { label: "fail-open: keep using the last state" },
  closed: { label: "fail-closed: stop once the state is older than its maximum age" },
} as const;
export type BehaviourId = keyof typeof BEHAVIOURS;

export const MAX_AGES = {
  hour: { label: "an hour", seconds: HOUR },
  day: { label: "a day", seconds: DAY },
  week: { label: "a week", seconds: WEEK },
} as const;
export type MaxAgeId = keyof typeof MAX_AGES;

export interface FreshnessChoice {
  event: FreshEventId;
  period: FetchPeriodId;
  offlineShare: OfflineShareId;
  offlineLength: OfflineLengthId;
  outage: OutageId;
  behaviour: BehaviourId;
  maxAge: MaxAgeId;
}

export const DEFAULT_CHOICE: FreshnessChoice = {
  event: "distrust", period: "sixHours", offlineShare: "one", offlineLength: "week", outage: "day", behaviour: "open", maxAge: "day",
};

/** One point of the series: shares of the relying parties, from 0 to 1, at `t` seconds after the change. */
export interface FreshnessPoint {
  t: number;
  /** Not yet reflecting the change. */
  stale: number;
  /** A CA distrusted: a certificate from it still verifies. */
  wrong: number;
  /** A CA distrusted, fail-closed: the state is too old, so nothing that depends on it can be verified. */
  unable: number;
  /** A new landmark: the handshake needs the standalone certificate. */
  standalone: number;
}

export interface FreshnessResult {
  choice: FreshnessChoice;
  relyingParties: number;
  /** Seconds until the change is reflected, over the relying parties that reflect it within the horizon; null when fewer than that share do. */
  median: number | null;
  p95: number | null;
  p99: number | null;
  staleAfterDay: number;
  staleAfterWeek: number;
  staleAtHorizon: number;
  series: FreshnessPoint[];
}

/**
 * What a standalone certificate carries that a landmark-relative one does not: `count` cosignatures of the cosigners'
 * ML-DSA set, each of FIPS 204's signature size for that set. In words, for the panel.
 */
export function standaloneCost(cosigners: SetName, count: number): { each: number; all: number; words: string } {
  const each = setByName(cosigners).sigBytes;
  const all = each * count;
  return { each, all, words: `${count} ${cosigners} cosignatures of ${each.toLocaleString("en")} bytes each, ${all.toLocaleString("en")} bytes in all` };
}

/** A small seeded generator (mulberry32), so that the same choices always draw the same population. */
function generator(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** The first fetch at or after `from` of a relying party that fetches at phase + k * period. */
function firstFetchFrom(phase: number, period: number, from: number): number {
  return phase + Math.ceil((from - phase) / period) * period;
}

/** The last fetch at or before `until`. */
function lastFetchBy(phase: number, period: number, until: number): number {
  return phase + Math.floor((until - phase) / period) * period;
}

/** The value below which a share `q` of the sorted times falls; null when it lies past the horizon. */
function quantile(sorted: Float64Array, q: number): number | null {
  const v = sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)];
  return v > HORIZON ? null : v;
}

export function simulateFreshness(choice: FreshnessChoice, seed = 1, relyingParties = RELYING_PARTIES): FreshnessResult {
  const period = FETCH_PERIODS[choice.period].seconds;
  const share = OFFLINE_SHARES[choice.offlineShare].share;
  const offlineLength = OFFLINE_LENGTHS[choice.offlineLength].seconds;
  const outage = OUTAGES[choice.outage].seconds;
  const maxAge = MAX_AGES[choice.maxAge].seconds;
  const random = generator(seed);
  const steps = Math.floor(HORIZON / STEP) + 1;
  // Difference arrays over the series' steps: each relying party adds one to a count from the first step it applies to
  // and removes it after the last, so the series costs one pass over the relying parties and one over the steps.
  const staleDiff = new Float64Array(steps + 1);
  const unableDiff = new Float64Array(steps + 1);
  const toStep = (t: number) => Math.min(steps, Math.max(0, Math.ceil(t / STEP)));
  const reflected = new Float64Array(relyingParties);
  for (let i = 0; i < relyingParties; i++) {
    // Its phase in (0, period]: it fetches at phase + k * period.
    const phase = (1 - random()) * period;
    const offline = random() < share;
    // An offline one is offline from (back - offlineLength) until back, so for up to offlineLength before the change.
    const back = offline ? random() * offlineLength : 0;
    // The last fetch that succeeded before the change: at or before it, or before going offline.
    const last = lastFetchBy(phase, period, offline ? back - offlineLength : 0);
    // The first fetch that succeeds after the change (a fetch at the moment of the change saw the old state): online
    // again, and the channel up.
    const reflect = firstFetchFrom(phase, period, Math.max(outage, back, AFTER));
    reflected[i] = reflect;
    staleDiff[0] += 1;
    staleDiff[toStep(reflect)] -= 1;
    // Fail-closed: from the moment its state is older than the maximum age until it reflects the change.
    const tooOld = last + maxAge;
    if (choice.behaviour === "closed" && tooOld < reflect) {
      // The first step strictly after the moment the state passes its maximum age.
      const from = tooOld < 0 ? 0 : Math.min(steps, Math.floor(tooOld / STEP) + 1);
      unableDiff[from] += 1;
      unableDiff[toStep(reflect)] -= 1;
    }
  }
  const series: FreshnessPoint[] = [];
  let stale = 0;
  let unable = 0;
  for (let k = 0; k < steps; k++) {
    stale += staleDiff[k];
    unable += unableDiff[k];
    const s = stale / relyingParties;
    const u = choice.event === "distrust" ? unable / relyingParties : 0;
    series.push({
      t: k * STEP,
      stale: s,
      wrong: choice.event === "distrust" ? s - u : 0,
      unable: u,
      standalone: choice.event === "landmark" ? s : 0,
    });
  }
  const sorted = reflected.slice().sort();
  const later = (t: number) => sorted.reduce((n, v) => n + (v > t ? 1 : 0), 0) / relyingParties;
  return {
    choice, relyingParties,
    median: quantile(sorted, 0.5), p95: quantile(sorted, 0.95), p99: quantile(sorted, 0.99),
    staleAfterDay: later(DAY), staleAfterWeek: later(WEEK), staleAtHorizon: later(HORIZON),
    series,
  };
}
