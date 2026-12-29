/**
 * Only the open tab of `/` asks the backend for anything, and leaving it stops it.
 *
 * Status, KME rounds and Logs poll every 3, 1 and 1.5 seconds. As pages, each stopped
 * when its route was left; as tabs of one page they must stop when another tab opens.
 * There is no DOM here, so React's hooks are replaced by ones that keep nothing: a
 * tab's page is called once, its effects are run as a mount runs them, and leaving it
 * runs their clean-ups, as React does for a component it no longer draws.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";

const at = vi.hoisted(() => ({ query: "", effects: [] as (() => unknown)[] }));

vi.mock("react-plotly.js", () => ({ default: () => null }));
vi.mock("react", async (importOriginal) => ({
  ...(await import("../lib/eagerLazy")).eagerLazy(await importOriginal<typeof import("react")>()),
  useState: (init: unknown) => [typeof init === "function" ? (init as () => unknown)() : init, () => {}],
  useReducer: (_reduce: unknown, arg: unknown, init?: (a: unknown) => unknown) => [init ? init(arg) : arg, () => {}],
  useRef: (current: unknown) => ({ current }),
  useMemo: (make: () => unknown) => make(),
  useCallback: (fn: unknown) => fn,
  useSyncExternalStore: (_subscribe: unknown, _get: unknown, server: () => unknown) => server(),
  useEffect: (effect: () => unknown) => { at.effects.push(effect); },
  useLayoutEffect: (effect: () => unknown) => { at.effects.push(effect); },
}));
vi.mock("react-router", async (importOriginal) => ({
  ...await importOriginal<typeof import("react-router")>(),
  useSearchParams: () => [new URLSearchParams(at.query), () => {}],
}));

import Benchmarks from "./Benchmarks";
import Console from "./Console";
import KeyFlow from "./KeyFlow";
import Overview from "./Overview";
import RunningStack from "./RunningStack";
import Topology from "./Topology";
import { allLoaded } from "../lib/eagerLazy";

await allLoaded();

const PAGES: unknown[] = [Overview, Topology, KeyFlow, Benchmarks, Console];

/** The tabs' pages that an element tree would mount. */
function mounted(node: unknown): (() => unknown)[] {
  if (Array.isArray(node)) return node.flatMap(mounted);
  if (typeof node !== "object" || node === null || !("props" in node)) return [];
  const { type: drawn, props } = node as ReactElement<{ children?: unknown }>;
  const type: unknown = (drawn as { page?: unknown }).page ?? drawn;   // a tab's page is loaded when it opens
  return PAGES.includes(type) ? [type as () => unknown] : mounted(props.children);
}

const asked: string[] = [];
/** Opens the tab a query names and returns what leaving it does. */
function open(query: string): () => void {
  at.query = query;
  const pages = mounted(RunningStack());
  expect(pages, `the pages mounted for "${query}"`).toHaveLength(1);
  at.effects.length = 0;
  pages[0]();
  const cleanUps = at.effects.splice(0).map((effect) => effect());
  return () => cleanUps.forEach((c) => { if (typeof c === "function") (c as () => void)(); });
}

beforeEach(() => {
  asked.length = 0;
  vi.useFakeTimers();
  vi.stubGlobal("document", { visibilityState: "visible", addEventListener: () => {}, removeEventListener: () => {} });
  vi.stubGlobal("fetch", async (url: string) => {
    asked.push(url.replace(/\?.*/, ""));
    return new Response("{}", { headers: { "content-type": "application/json" } });
  });
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("a tab of /", () => {
  it.each([
    ["", "/api/stack", 4],
    ["tab=topology", "/api/topology", 1],
    ["tab=rounds", "/api/stats", 11],
    ["tab=logs", "/api/logs/alice", 7],
  ])("\"%s\" asks for %s while it is open, and for nothing once it is left", async (query, api, times) => {
    const leave = open(query);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(asked.filter((u) => u === api)).toHaveLength(times);
    // Its own API and the deployment's configuration, and no other tab's.
    expect(new Set([...asked, "/api/config"])).toEqual(new Set([api, "/api/config"]));
    leave();
    asked.length = 0;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(asked).toEqual([]);
  });

  it("\"tab=keys\" is a fixed drawing and asks for nothing", async () => {
    open("tab=keys");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(asked).toEqual([]);
  });
});
