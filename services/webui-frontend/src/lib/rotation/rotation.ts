import STEPS from "./rotationSteps.json";
import TIMES from "./rotationTimes.json";
import type { ReplayStep } from "../replay/replay";

/**
 * One key rotation of each VPN lane, step by step, with the times the running stack took.
 *
 * rotationSteps.json is the list; tools/rotation_timeline.py finds the same steps in the nodes' logs, writes
 * rotationTimes.json, and in CI fails if the stack takes them in another order.
 */
export type RotationLane = "wireguard" | "ipsec";
export type Actor = "ka" | "a" | "b" | "kb";
export interface RotationStep {
  id: string;
  title: string;
  /** What is sent or made, in a word or two. */
  wire: string;
  /** A message goes from one actor to another; otherwise something happens at one. */
  from?: Actor;
  to?: Actor;
  at?: Actor;
  /** Milliseconds from the moment Alice sends the key_ID: median, 5th and 95th percentile. */
  ms: number;
  p05: number;
  p95: number;
  /** How many messages between Alice and Bob this step has waited for since the key_ID was sent. */
  oneWays: number;
  /** Bytes of the packets that carry the message, where the log says them. */
  bytes?: number;
}

export const LANES: readonly { id: RotationLane; title: string }[] = [
  { id: "wireguard", title: "WireGuard (wg0)" },
  { id: "ipsec", title: "IPsec (strongSwan)" },
];
export const ACTORS: readonly { id: Actor; name: string }[] = [
  { id: "ka", name: "Alice's KME" }, { id: "a", name: "Alice" }, { id: "b", name: "Bob" }, { id: "kb", name: "Bob's KME" },
];
export const MEASURED = { on: TIMES.measured, arnika: TIMES.arnika, strongswan: TIMES.strongswan };

type Listed = Omit<RotationStep, "ms" | "p05" | "p95" | "bytes" | "oneWays"> & { node: "a" | "b"; log: string; waits?: number };
type Timed = Record<string, { ms: number; p05: number; p95: number; bytes?: number }>;

export function rotation(lane: RotationLane): { rotations: number; steps: RotationStep[] } {
  const timed = TIMES[lane].steps as Timed;
  // The steps' times are read at `node`. After the key_ID, each change of node is one message that had to arrive; the
  // deletion waits for a request and its answer.
  let at = "a", oneWays = 0;
  return {
    rotations: TIMES[lane].rotations,
    steps: (STEPS[lane] as Listed[]).map(({ node, log: _log, waits = 0, ...s }) => {
      oneWays += node === at ? waits : 1;
      at = node;
      return { ...s, ...timed[s.id], oneWays };
    }),
  };
}

/** The same steps with `oneWayMs` between the two sites: calculated, every message that had to arrive adds it once. */
export const withDelay = (steps: readonly RotationStep[], oneWayMs: number): RotationStep[] =>
  steps.map((s) => ({ ...s, ms: s.ms + s.oneWays * oneWayMs, p05: s.p05 + s.oneWays * oneWayMs, p95: s.p95 + s.oneWays * oneWayMs }));

/**
 * IKEv2 handshakes over UDP with ECP-256, then ML-KEM-768, and ML-DSA-44 certificates, strongSwan 6.0 (Rahul et al.,
 * arXiv:2610.25799v1, Table 1, rows without loss). Their delay is on the initiator's way out only.
 */
export const IKE_PUBLISHED = { arxiv: "2610.25799v1", where: "Table 1", delayMs: [0, 1, 5, 10], ms: [11.9, 15.0, 27.0, 42.1] } as const;

/** "+2.8 ms", "-1.0 s" */
export function atTime(ms: number): string {
  if (ms === 0) return "0 ms";
  const [n, unit] = Math.abs(ms) >= 500 ? [ms / 1000, "s"] : [ms, "ms"];
  return `${n < 0 ? "\u2212" : "+"}${Math.abs(n).toFixed(1)} ${unit}`;
}

/** The step at which `actor`'s end of the tunnel holds the new key: its PSK or PPK is set. */
export const newKeyAt = (steps: readonly RotationStep[], actor: "a" | "b") => steps.findIndex((s) => s.id === `set-${actor}`);

export function replaySteps(steps: readonly RotationStep[]): ReplayStep[] {
  return steps.map((s) => ({
    label: s.wire, text: `${atTime(s.ms)}: ${s.title}.`, lights: [],
    ...(s.at ? { actor: s.at } : { message: { from: s.from!, to: s.to!, name: s.wire } }),
  }));
}

export function rotationCsv(lane: RotationLane, steps: readonly RotationStep[], oneWayMs = 0): Record<string, unknown>[] {
  return steps.map((s, i) => ({
    lane, step: i + 1, id: s.id, title: s.title, from: s.from ?? s.at, to: s.to ?? "", ms_median: s.ms, ms_p05: s.p05, ms_p95: s.p95, one_way_ms_added: oneWayMs, bytes: s.bytes ?? "",
  }));
}

/** The same for one rotation of the running stack: a time is one time, which until 2026-12-30 was saved as a median and two percentiles. */
export function oneRotationCsv(lane: RotationLane, steps: readonly RotationStep[], at: string): Record<string, unknown>[] {
  return steps.map((s, i) => ({
    lane, rotation_at: at, step: i + 1, id: s.id, title: s.title, from: s.from ?? s.at, to: s.to ?? "", ms: s.ms, bytes: s.bytes ?? "",
  }));
}
