/**
 * Tab C's reproduction worker (src/lib/sim/cvqkdTwoWay.worker.ts): it answers each request with the request's id and
 * exactly what twoWayReproduction gives on the page's thread, and it reports an error instead of throwing.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { TWO_WAY_DEFAULTS, twoWayReproduction, type TwoWayParams } from "./cvqkdTwoWay";
import type { ReproductionReply } from "./cvqkdTwoWay.worker";

const posted: ReproductionReply[] = [];
const g = globalThis as unknown as { self?: unknown };
let saved: unknown;

beforeAll(async () => {
  saved = g.self;
  g.self = { postMessage: (m: ReproductionReply) => posted.push(m) };
  await import("./cvqkdTwoWay.worker");
});
afterAll(() => { g.self = saved; });

const send = (id: number, params: TwoWayParams) =>
  (g.self as { onmessage: (e: { data: { id: number; params: TwoWayParams } }) => void }).onmessage({ data: { id, params } });

describe("tab C's reproduction worker", () => {
  it("answers with the request's id and the same numbers as the page's thread", () => {
    send(7, { ...TWO_WAY_DEFAULTS });
    const reply = posted.at(-1)!;
    expect(reply.id).toBe(7);
    expect(reply.ok).toBe(true);
    if (reply.ok) expect(reply.result).toEqual(twoWayReproduction({ ...TWO_WAY_DEFAULTS }));
  }, 30000);

  it("reports an error as a reply, not a throw", () => {
    const broken = { ...TWO_WAY_DEFAULTS, get VA(): number { throw new Error("VA cannot be read"); } };
    send(8, broken as unknown as TwoWayParams);
    const reply = posted.at(-1)!;
    expect(reply.id).toBe(8);
    expect(reply.ok).toBe(false);
    if (!reply.ok) expect(reply.error).toBe("VA cannot be read");
  });
});
