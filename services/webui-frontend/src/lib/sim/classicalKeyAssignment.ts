/**
 * The classical network's key assignment: the keys a single-direction CV-QKD run makes are handed to the classical
 * network's send and receive lanes (IPsec and WireGuard), as a simulated key manager assigns them.
 *
 * This is a model of the shape published implementations use, not a live key manager: the key manager's buffer
 * holds keys until a consumer fetches one, the fetch rate is one key per second, and each node's supply is 0.5 keys
 * per minute (the SD-KMS implementation of arXiv:2611.15374v1: 0.5 key/min per node, a buffer of 10,000 keys of 256
 * bits, a KMS fetch of 1 key/s, IPsec VPN tunnels; DemoQuanDT, arXiv:2503.21186v1, has UKMS/AKMS/CKMS trusted nodes
 * over Berlin-Bonn, 923 km). The buffer drains when the fetch rate exceeds the supply rate; the page shows how long
 * it lasts and assigns one key per lane from the Key Lab's pool. Nothing is sent and no live KME is read.
 */
import { consumeKey, liveKeys, type KeyLabState, type PoolKey } from "./keyLab";

/** The key manager's settings, as the SD-KMS implementation reports them. */
export interface NetworkSettings {
  /** Keys a node supplies per minute (0.5 in arXiv:2611.15374v1). */
  keyRatePerMin: number;
  /** Keys the buffer holds (10,000 in arXiv:2611.15374v1). */
  bufferKeys: number;
  /** Keys a consumer fetches per second (1 in arXiv:2611.15374v1). */
  fetchPerSecond: number;
}

export const NETWORK_DEFAULTS: Readonly<NetworkSettings> = Object.freeze({
  keyRatePerMin: 0.5, bufferKeys: 10000, fetchPerSecond: 1,
});

export const NETWORK_LIMITS = {
  keyRatePerMin: { min: 0.01, max: 1000 }, bufferKeys: { min: 1, max: 100000 }, fetchPerSecond: { min: 0.01, max: 1000 },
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

/** The supply and fetch rates in keys per minute, and how long the buffer lasts if the fetch rate exceeds supply. */
export function bufferCoverage(s: NetworkSettings): {
  supplyPerMin: number; fetchPerMin: number; deficitPerMin: number; lastsMin: number | null; steady: boolean;
} {
  const supplyPerMin = s.keyRatePerMin;
  const fetchPerMin = s.fetchPerSecond * 60;
  const deficitPerMin = fetchPerMin - supplyPerMin;
  const steady = deficitPerMin <= 0;
  return { supplyPerMin, fetchPerMin, deficitPerMin, steady,
    lastsMin: steady ? null : s.bufferKeys / deficitPerMin };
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
