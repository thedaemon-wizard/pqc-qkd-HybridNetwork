/**
 * `/` is the running stack in seven tabs, four of which were pages of their own until
 * 2026-12-26. Each opens at its own address, alone; the four old addresses go to their
 * tabs with the rest of the query and the hash; and a query that names no tab opens the
 * first. The app is rendered on the server, where a redirect has no effect, so Navigate
 * is replaced by an element that says where it would go. scripts/spa_tabs_smoke.py
 * follows the old addresses, the keys and the Back button in Chrome.
 */
import { describe, expect, it, vi } from "vitest";

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createPath, MemoryRouter, type To } from "react-router";

vi.mock("react-plotly.js", () => ({ default: () => null }));
vi.mock("react", async (original) => (await import("../lib/eagerLazy")).eagerLazy(await original()));
vi.mock("react-router", async (importOriginal) => ({
  ...await importOriginal<typeof import("react-router")>(),
  Navigate: ({ to, replace }: { to: To; replace?: boolean }) =>
    createElement("i", { "data-to": typeof to === "string" ? to : createPath(to), "data-replace": String(replace) }),
}));

import App from "../App";
import { tabAfterKey } from "../lib/disclosure";
import { loaded } from "../lib/eagerLazy";
import { KIND_BADGE, pageOf, PAGES, queryForTab, STACK_TABS } from "../lib/labMap";

await Promise.all(loaded);

const HERE = new URL(".", import.meta.url).pathname;
const render = (address: string) =>
  renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [address] }, createElement(App)));
const main = (address: string) => render(address).replace(/^[\s\S]*<main\b/, "<main");
const text = (html: string) => html.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&");

/** What only that tab draws before the backend answers. */
const ONLY: Record<string, string> = {
  status: "Architecture & Live Status", topology: "Loading", keys: "Hybrid Key Derivation Flow",
  rounds: "Live duration and QBER of the BB84 simulation", rotation: "Every 30 seconds each lane gets a new key", costs: "Two layers: keys change now and then", logs: "Container Console",
};
const addressOf = (id: string) => (id === "status" ? "/" : `/?tab=${id}`);

describe("the tabs of /", () => {
  it("are these, in this order", () => {
    expect(STACK_TABS.map((t) => [t.id, t.title, t.kind])).toEqual([
      ["status", "Status", "running stack"], ["topology", "Topology", "running stack"], ["keys", "Key flow", "diagram"],
      ["rounds", "KME rounds", "running stack"], ["rotation", "Key rotation", "record"],
      ["costs", "What it costs", "record"], ["logs", "Logs", "running stack"],
    ]);
  });

  it.each(STACK_TABS.map((t) => t.id))("%s opens at its address, and nothing of the others is drawn", (id) => {
    const html = main(addressOf(id));
    expect(html.match(/role="tabpanel"/g)).toHaveLength(1);
    expect(html).toContain(`aria-labelledby="stack-tab-${id}"`);
    for (const [other, mark] of Object.entries(ONLY)) expect(text(html).includes(mark), `${other} on ${id}`).toBe(other === id);
    // The tab list: every tab, the open one selected, the only Tab stop and the one that names the panel.
    const tabs = [...html.matchAll(/<button\b([^>]*role="tab"[^>]*)>/g)].map((m) => m[1]);
    expect(tabs).toHaveLength(STACK_TABS.length);
    expect(tabs.map((t) => t.includes('aria-selected="true"'))).toEqual(STACK_TABS.map((t) => t.id === id));
    expect(tabs.map((t) => t.includes('tabindex="0"'))).toEqual(STACK_TABS.map((t) => t.id === id));
    expect(tabs.map((t) => t.includes(`aria-controls="stack-panel-${id}"`))).toEqual(STACK_TABS.map((t) => t.id === id));
  });

  it("the first opens for a query that names no tab", () => {
    for (const q of ["?tab=", "?tab=benchmarks", "?tab=Topology", "?tab=__proto__", "?tab=constructor", "?seed=7"]) {
      const html = main(`/${q}`);
      expect(text(html), q).toContain(ONLY.status);
      expect(html, q).toContain('aria-labelledby="stack-tab-status"');
    }
  });

  it("keep the rest of the query, and the first needs none", () => {
    const [status, topology] = STACK_TABS;
    expect(`${queryForTab(STACK_TABS, new URLSearchParams("seed=7&tab=logs"), topology)}`).toBe("seed=7&tab=topology");
    expect(`${queryForTab(STACK_TABS, new URLSearchParams("tab=logs&seed=7"), status)}`).toBe("seed=7");
  });

  it("move with the arrows, round the ends, and with Home and End", () => {
    const from = (id: string, key: string) => tabAfterKey(STACK_TABS, STACK_TABS.find((t) => t.id === id)!, key)?.id ?? null;
    expect(["status", "topology", "keys", "rounds", "rotation", "costs", "logs"].map((id) => from(id, "ArrowRight")))
      .toEqual(["topology", "keys", "rounds", "rotation", "costs", "logs", "status"]);
    expect(from("status", "ArrowLeft")).toBe("logs");
    expect([from("keys", "Home"), from("keys", "End"), from("keys", "Enter")]).toEqual(["status", "logs", null]);
  });

  it("say which one is not live, under a page whose badge says live", () => {
    expect(KIND_BADGE[PAGES["/"].kind]).toBe("live");
    const tabs = [...main("/").matchAll(/<button\b[^>]*role="tab"[^>]*>(.*?)<\/button>/g)].map((m) => text(m[1]));
    expect(tabs).toEqual(["Status", "Topology", "Key flow diagram", "KME rounds", "Key rotation record", "What it costs record", "Logs"]);
  });

  it("clear a failure when another opens: the boundary is keyed by the tab, inside the one keyed by the route", () => {
    expect(readFileSync(join(HERE, "RunningStack.tsx"), "utf8")).toContain("<ErrorBoundary key={open.id}><LazyPage><Page /></LazyPage></ErrorBoundary>");
    expect(readFileSync(join(HERE, "../App.tsx"), "utf8")).toContain("<ErrorBoundary key={location.pathname}>");
  });
});

describe("the four addresses that were pages", () => {
  it.each([
    ["/topology", "topology"], ["/keyflow", "keys"], ["/benchmarks", "rounds"], ["/console", "logs"],
  ])("%s goes to the tab %s, the query and the hash kept", (old, id) => {
    const goes = (address: string) => /<i data-to="([^"]*)" data-replace="true">/.exec(main(address))?.[1].replace(/&amp;/g, "&");
    expect(goes(old)).toBe(`/?tab=${id}`);
    expect(goes(`${old}?seed=7&x=a%20b#here`)).toBe(`/?seed=7&x=a+b&tab=${id}#here`);
    // The address names its own tab, whatever its query says.
    expect(goes(`${old}?tab=nothing`)).toBe(`/?tab=${id}`);
  });

  it("are the four the table names, and no link in the app still points at one", () => {
    const old = STACK_TABS.flatMap((t) => t.was ?? []);
    expect(old).toEqual(["/topology", "/keyflow", "/benchmarks", "/console"]);
    const files = readdirSync(join(HERE, ".."), { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".tsx"));
    expect(files.length).toBeGreaterThan(50);
    for (const f of files) {
      expect(readFileSync(join(HERE, "..", f), "utf8"), f).not.toMatch(/\b(?:to|href)=["{`]+\/(?:topology|keyflow|benchmarks|console)\b/);
    }
  });
});

describe("pageOf, which names what an address opens", () => {
  it("gives a tab its own title and kind, and a page its own", () => {
    expect(pageOf("/?tab=keys")).toMatchObject({ title: "Key flow", kind: "diagram" });
    expect(pageOf("/?seed=7&tab=rounds")).toMatchObject({ title: "KME rounds", kind: "running stack" });
    expect(pageOf("/")).toBe(PAGES["/"]);
    expect(pageOf("/?tab=nothing")).toBe(PAGES["/"]);
    // Another page's own ?tab= is not a tab of `/`.
    expect(pageOf("/cv-qkd?tab=logs")).toBe(PAGES["/cv-qkd"]);
    expect(pageOf("/nowhere")).toBeUndefined();
  });
});
