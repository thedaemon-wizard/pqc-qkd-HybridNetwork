import { useEffect, useState } from "react";
import { startPoll } from "../usePoll";
import type { RotationLane, RotationStep } from "./rotation";

/** What GET /api/vpn/last-rotation answers. */
export interface LatestRotation {
  lane: RotationLane;
  at_ms: number | null;
  steps: Record<string, { ms: number; bytes?: number }> | null;
  error: string | null;
}
/** A lane rotates every 30 s; the page asks more often, so that a rotation is shown soon after it happened. */
export const LATEST_POLL_MS = 10_000;

/** The recorded steps with the times of one rotation in place of the medians, or why it cannot be shown. */
export function withLatest(steps: readonly RotationStep[], r: LatestRotation): RotationStep[] | string {
  const live = r.steps;
  if (!live) return r.error ?? "the answer has no steps in it";
  if (steps.some((s) => !Number.isFinite(live[s.id]?.ms))) return "the answer does not have every step";
  return steps.map((s) => ({ ...s, ms: live[s.id].ms, p05: live[s.id].ms, p95: live[s.id].ms, bytes: live[s.id].bytes }));
}

/** Asks for the lane's latest rotation while `on`. `failed` is why the last request brought none. */
export function useLatestRotation(lane: RotationLane, on: boolean): { got: LatestRotation | null; failed: string } {
  const [got, setGot] = useState<LatestRotation | null>(null);
  const [failed, setFailed] = useState("");
  useEffect(() => {
    setGot(null); setFailed("");
    if (!on) return;
    let left = false;
    const stop = startPoll(async () => {
      try {
        const r = await fetch(`/api/vpn/last-rotation?lane=${lane}`);
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const body = (await r.json()) as LatestRotation;
        if (body?.lane !== lane) throw new Error("the answer is not about this lane");
        if (left) return;
        // The same rotation again keeps its object, so that the replay is not started over.
        setGot((was) => (was && was.at_ms === body.at_ms && was.error === body.error ? was : body)); setFailed("");
      } catch (e) {
        if (!left) setFailed(e instanceof Error ? e.message : String(e));
      }
    }, LATEST_POLL_MS, document);
    return () => { left = true; stop(); };
  }, [lane, on]);
  return { got, failed };
}
