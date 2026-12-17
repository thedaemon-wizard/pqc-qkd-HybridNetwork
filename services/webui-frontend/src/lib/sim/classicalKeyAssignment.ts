/**
 * The classical network's key assignment: the keys a single-direction CV-QKD run makes are handed to the classical
 * network's send and receive lanes (IPsec and WireGuard), as a simulated key manager assigns them.
 *
 * This is a model of the key flow one published implementation reports, not a live key manager. In the SD-KMS
 * testbed of Makris et al., arXiv:2611.15374v1 (pp. 2-3): each QKD link generates keys at 4,060 to 7,081 bit/s (the
 * six links' means, Table 1) while it is active; the keys, 256 bits each (ETSI GS QKD 014), fill each user's QKD
 * provider buffer of 10,000 keys; the KMS agents fetch keys from that buffer at 1 key/s, even while the link is not
 * generating; and the IPsec encryptors request 0.5 key per minute per node. Since consumption stayed below generation,
 * "all key buffers accumulated a surplus" and approached capacity by the end of the one-hour run. Only two of the six
 * links were active at a time (two entangled pairs, the switch moving between them), so the share of time a link
 * generates is an input; a third is this page's reading of that schedule, not a number the paper gives. The page
 * computes how the provider's buffer and the agents' store fill or empty at the rates set, and assigns one key per
 * lane from the Key Lab's pool. Nothing is sent and no live KME is read. DemoQuanDT (Horoschenkoff et al.,
 * arXiv:2503.21186v1) is the other published shape cited, with UKMS, AKMS and CKMS trusted nodes over 923 km.
 */
import { consumeKey, liveKeys, type KeyLabState, type PoolKey } from "./keyLab";

/** The key flow's settings; the defaults are SD-KMS's (arXiv:2611.15374v1, pp. 2-3), with the duty a third (this page's reading). */
export interface NetworkSettings {
  /** The link's secret key rate while it generates (bit/s): 4,060 is the lowest of the six links' means, 7,081 the highest. */
  skrBitsPerSecond: number;
  /** Bits a key holds (256: ETSI GS QKD 014 keys). */
  keyBits: number;
  /** Share of the time the link generates (two of six links at a time: a third, this page's reading). */
  activeShare: number;
  /** Keys the user's QKD provider buffer holds (10,000). */
  bufferKeys: number;
  /** Keys the KMS agents fetch from the buffer per second (1, even while the link is idle). */
  agentFetchPerSecond: number;
  /** Keys an IPsec encryptor requests per minute, per node (0.5). */
  encryptorPerMinPerNode: number;
  /** Nodes whose encryptors request keys (4 in the testbed's full mesh). */
  nodes: number;
}

export const NETWORK_DEFAULTS: Readonly<NetworkSettings> = Object.freeze({
  skrBitsPerSecond: 4060, keyBits: 256, activeShare: 1 / 3, bufferKeys: 10000, agentFetchPerSecond: 1,
  encryptorPerMinPerNode: 0.5, nodes: 4,
});

export const NETWORK_LIMITS = {
  skrBitsPerSecond: { min: 1, max: 1e9 }, keyBits: { min: 128, max: 1024 }, activeShare: { min: 0.001, max: 1 },
  bufferKeys: { min: 1, max: 1e7 }, agentFetchPerSecond: { min: 0, max: 1e6 }, encryptorPerMinPerNode: { min: 0, max: 1e6 },
  nodes: { min: 1, max: 1000 },
} as const;

/** A lane of the classical network that takes a key: the tunnel's send key and its receive key. */
export interface NetworkLane {
  id: string;
  label: string;
  consumer: string;
  direction: "send" | "receive";
}

export const NETWORK_LANES: readonly NetworkLane[] = Object.freeze([
  { id: "ipsec-send", label: "IPsec send key", consumer: "IPsec SA, sending", direction: "send" },
  { id: "ipsec-receive", label: "IPsec receive key", consumer: "IPsec SA, receiving", direction: "receive" },
  { id: "wg-send", label: "WireGuard send key", consumer: "WireGuard tunnel, sending", direction: "send" },
  { id: "wg-receive", label: "WireGuard receive key", consumer: "WireGuard tunnel, receiving", direction: "receive" },
]);

/**
 * How the two layers' stores move at the rates set: the provider's buffer gains the link's keys (averaged over its
 * duty) and loses what the agents fetch; the agents' store gains what they fetch and loses what the encryptors
 * request. Each layer either fills (from empty, in the time given) or empties (from full, in the time given).
 */
export function keyFlow(s: NetworkSettings): {
  generatedPerSecondActive: number; generatedPerSecond: number; agentFetchPerSecond: number; encryptorPerSecond: number;
  bufferNetPerSecond: number; bufferFills: boolean; bufferMinutes: number | null;
  storeNetPerSecond: number; storeFills: boolean;
  generationOverConsumption: number;
} {
  const generatedPerSecondActive = s.skrBitsPerSecond / s.keyBits;
  const generatedPerSecond = generatedPerSecondActive * s.activeShare;
  const encryptorPerSecond = (s.encryptorPerMinPerNode * s.nodes) / 60;
  const bufferNetPerSecond = generatedPerSecond - s.agentFetchPerSecond;
  const storeNetPerSecond = s.agentFetchPerSecond - encryptorPerSecond;
  const bufferFills = bufferNetPerSecond > 0;
  const bufferMinutes = bufferNetPerSecond === 0 ? null : s.bufferKeys / Math.abs(bufferNetPerSecond) / 60;
  return {
    generatedPerSecondActive, generatedPerSecond, agentFetchPerSecond: s.agentFetchPerSecond, encryptorPerSecond,
    bufferNetPerSecond, bufferFills, bufferMinutes, storeNetPerSecond, storeFills: storeNetPerSecond > 0,
    generationOverConsumption: encryptorPerSecond > 0 ? generatedPerSecond / encryptorPerSecond : Infinity,
  };
}

/** What one assignment of the lanes gives: each lane's key, or null when the pool has none left. */
export interface LaneAssignment {
  lane: NetworkLane;
  keyId: string | null;
  bits: number | null;
}

/** Assign one key per lane from the pool, in lane order; a lane with no key left is left unassigned. */
export function assignLanes(state: KeyLabState, currentBlock: number, lanes: readonly NetworkLane[] = NETWORK_LANES): {
  state: KeyLabState; assignments: LaneAssignment[]; assigned: number; unassigned: number;
} {
  let next = state;
  const assignments: LaneAssignment[] = [];
  for (const lane of lanes) {
    const got = consumeKey(next, currentBlock);
    if (got.key) {
      next = got.state;
      assignments.push({ lane, keyId: got.key.keyId, bits: got.key.bits });
    } else {
      next = got.state;
      assignments.push({ lane, keyId: null, bits: null });
    }
  }
  const assigned = assignments.filter((a) => a.keyId !== null).length;
  return { state: next, assignments, assigned, unassigned: assignments.length - assigned };
}

/** The keys the pool still offers, and its fill against the buffer's capacity. */
export function poolFill(state: KeyLabState, currentBlock: number, bufferKeys: number): {
  live: number; capacity: number; fillPct: number;
} {
  const live = liveKeys(state, currentBlock).length;
  return { live, capacity: bufferKeys, fillPct: Math.min(100, (live / Math.max(1, bufferKeys)) * 100) };
}

/** The lane's key as the consumer takes it: its ID and its 256-bit bytes, in the Key Lab's template. */
export function laneKeyOf(state: KeyLabState, keyId: string | null): PoolKey | null {
  if (!keyId) return null;
  return state.keys.find((k) => k.keyId === keyId) ?? null;
}
