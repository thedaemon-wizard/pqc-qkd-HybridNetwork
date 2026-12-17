/**
 * The SD-KMS key flow over time, for tab A's three-layer figure: how full the QKD provider's buffer is and how many
 * keys the KMS agents hold, t seconds into a run that starts empty, at the rates classicalKeyAssignment.ts's
 * keyFlow gives (N. Makris et al., arXiv:2611.15374v1, pp. 2-3). It is the page's reading of those rates, not a
 * measurement: generation is taken at its average over the link's duty, the provider's buffer stops at its capacity
 * (a key generated into a full buffer is not counted), the agents can fetch no faster than keys arrive once the buffer
 * is empty, and the agents' store has no stated capacity, so it is not capped.
 */
import { keyFlow, type NetworkSettings } from "./classicalKeyAssignment";

/** Seconds of the SD-KMS run that one block of the page's run stands for on the figure: an hour is ten blocks. */
export const SECONDS_PER_BLOCK = 360;

export interface KeyFlowState {
  seconds: number;
  /** Keys in the QKD provider's buffer (0 to bufferKeys). */
  buffer: number;
  /** Keys the KMS agents hold. */
  store: number;
  /** Keys the encryptors have taken so far. */
  consumed: number;
  /** Whether the buffer is full at this time. */
  full: boolean;
}

/** The two stores at time t (s), both starting empty. */
export function keyFlowAt(s: NetworkSettings, seconds: number): KeyFlowState {
  const f = keyFlow(s);
  const t = Math.max(0, seconds);
  const g = f.generatedPerSecond, a = s.agentFetchPerSecond, c = f.encryptorPerSecond;
  let buffer: number, fetched: number;
  if (g >= a) {
    // The buffer grows at g - a until it is full; the agents fetch a throughout.
    buffer = Math.min(s.bufferKeys, (g - a) * t);
    fetched = a * t;
  } else {
    // The buffer starts empty and stays empty: the agents get what arrives.
    buffer = 0;
    fetched = g * t;
  }
  // The encryptors take c per second while the agents hold a key; with fetch above c the store only grows.
  const consumed = fetched >= c * t ? c * t : fetched;
  const store = Math.max(0, fetched - consumed);
  return { seconds: t, buffer, store, consumed, full: buffer >= s.bufferKeys };
}

/**
 * How many particles a second each stream of the figure carries: QKD layer to the buffer, buffer to the agents,
 * agents to the encryptors. The rates span three orders of magnitude (about 5 keys/s, 1 key/s, 2 keys/min at the
 * defaults), so the particles follow their logarithm: more particles mean more keys per second, and the order of
 * the three streams is kept, but the ratio is not to scale.
 */
export function particleRates(s: NetworkSettings): { generate: number; fetch: number; consume: number } {
  const f = keyFlow(s);
  const fetchRate = f.generatedPerSecond >= s.agentFetchPerSecond ? s.agentFetchPerSecond : f.generatedPerSecond;
  const per = (keysPerSecond: number) => (keysPerSecond <= 0 ? 0 : Math.min(40, Math.max(0.5, 4 * Math.log10(1 + 10 * keysPerSecond))));
  return { generate: per(f.generatedPerSecond), fetch: per(fetchRate), consume: per(f.encryptorPerSecond) };
}
