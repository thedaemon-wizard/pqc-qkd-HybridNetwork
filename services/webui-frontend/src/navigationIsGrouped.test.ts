/**
 * The navigation lists every route once, under a heading that says what its pages
 * are about, each link with its kind beside it.
 *
 * Until 2026-12-13 the sidebar and the phone's menu were one flat list of 22 links,
 * each new route appended at its end, which put /cv-qkd last, far from the other
 * QKD pages, and said nothing of which page reads the running stack and which is a
 * simulation or a model. Four of the 22 became tabs of `/` on 2026-12-26. The groups, the kinds and the badge words are one table,
 * src/lib/labMap.ts, the one /e2e's guide reads; App.tsx draws them and adds no
 * route, removes none and renames none. The shell is rendered here on the server,
 * so what is checked is the markup a reader's browser gets, not the source's shape.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

// The pages draw charts, which need a browser; the shell around them is what is rendered here.
vi.mock("react-plotly.js", () => ({ default: () => null }));

import App from "./App";
import { KIND_BADGE, KIND_COLOR, KIND_MEANS, NAV_GROUPS, NAV_ORDER, PAGES, type PageKind } from "./lib/labMap";

const APP = readFileSync(new URL("./App.tsx", import.meta.url), "utf8");
const APP_CODE = APP.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(?<!:)\/\/[^\n]*/g, "");
const ROUTES = [...APP.matchAll(/<Route path="(\/[\w-]*)" element=/g)].map((m) => m[1]);
const LABELS: Record<string, string> = Object.fromEntries(
  [...APP.matchAll(/\{ to: "(\/[\w-]*)",\s+label: "([^"]+)" \}/g)].map((m) => [m[1], m[2]]));

/** The shell as a server render draws it for `path`: the sidebar, since no window says the screen is narrow. */
const shell = (path: string) => renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [path] }, createElement(App)));
const html = shell("/hil");
const nav = html.slice(html.indexOf("<nav"), html.indexOf("</nav>"));
const text = (s: string) => s.replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'").replace(/&amp;/g, "&");

describe("the groups", () => {
  it("are these eight, in this order, with these routes", () => {
    expect(NAV_GROUPS.map((g) => [g.title, g.routes])).toEqual([
      ["Running stack", ["/", "/vpn"]],
      ["End to end (simulated)", ["/e2e", "/paper-flow"]],
      ["QKD: DV and CV", ["/qkd-protocols"]],
      ["DV-QKD", ["/bb84", "/physics"]],
      ["CV-QKD", ["/cv-qkd"]],
      ["QKD networks", ["/protocol-lab"]],
      ["PQC, PKI and TLS labs", ["/pqc", "/pki", "/ca", "/tls", "/pgp", "/dnssec"]],
      ["Verification and interop", ["/verify", "/interop", "/hil"]],
    ]);
  });

  it("hold each of the app's 18 routes once, and nothing that is not a route", () => {
    expect(ROUTES).toHaveLength(18);
    expect(NAV_ORDER).toHaveLength(18);
    expect(new Set(NAV_ORDER).size).toBe(18);
    expect([...NAV_ORDER].sort()).toEqual([...ROUTES].sort());
    expect([...NAV_ORDER].sort()).toEqual(Object.keys(LABELS).sort());
    expect([...NAV_ORDER].sort()).toEqual(Object.keys(PAGES).sort());
  });

  it("start at Overview, where the phone's menu puts focus when it opens", () => {
    expect(NAV_ORDER[0]).toBe("/");
    expect(PAGES[NAV_ORDER[0]].title).toBe("Overview");
  });

  it("have ids of their own, and none is empty", () => {
    expect(new Set(NAV_GROUPS.map((g) => g.id)).size).toBe(NAV_GROUPS.length);
    for (const g of NAV_GROUPS) {
      expect(g.id).toMatch(/^[a-z0-9]+$/);
      expect(g.title.trim()).toBe(g.title);
      expect(g.routes.length).toBeGreaterThan(0);
    }
  });

  it("put what a heading names under it: the running stack's pages, the simulations, DV and CV apart", () => {
    const of = (id: string) => NAV_GROUPS.find((g) => g.id === id)!.routes;
    // A page that reads the running stack is under "Running stack", or with the verification pages.
    for (const [route, p] of Object.entries(PAGES)) {
      if (p.kind === "running stack") expect([...of("stack"), ...of("verify")], route).toContain(route);
    }
    for (const route of of("e2e")) expect(PAGES[route].kind, route).toBe("simulation");
    // /qkd-protocols has a view for each family, so it is under neither family's heading.
    expect(of("dv")).not.toContain("/qkd-protocols");
    expect(of("cv")).not.toContain("/qkd-protocols");
    expect(of("cv")).toEqual(["/cv-qkd"]);
  });
});

describe("the badge beside each link", () => {
  const KINDS = Object.keys(KIND_MEANS) as PageKind[];

  it("has a word for every kind, short enough for the sidebar, and no two kinds share one", () => {
    expect(Object.keys(KIND_BADGE).sort()).toEqual([...KINDS].sort());
    expect(Object.keys(KIND_COLOR).sort()).toEqual([...KINDS].sort());
    expect(new Set(Object.values(KIND_BADGE)).size).toBe(KINDS.length);
    for (const k of KINDS) {
      expect(KIND_BADGE[k]).toMatch(/^[a-z][a-z ]*$/);
      expect(KIND_BADGE[k].length).toBeLessThanOrEqual(10);
    }
    expect(KIND_BADGE["running stack"]).toBe("live");
    expect(KIND_BADGE.simulation).toBe("simulation");
    expect(KIND_BADGE.model).toBe("model");
  });

  it("says only of a page that reads the running stack that it is live", () => {
    for (const [route, p] of Object.entries(PAGES)) {
      expect(KIND_BADGE[p.kind] === "live", route).toBe(p.kind === "running stack");
    }
  });
});

describe("the navigation as the shell draws it", () => {
  const groups = [...nav.matchAll(/<div role="group" aria-labelledby="(nav-group-[a-z0-9]+)"[^>]*>(.*?)(?=<div role="group"|$)/gs)]
    .map((m) => ({ labelledBy: m[1], body: m[2] }));

  it("is a navigation landmark with a name", () => {
    expect(html.match(/<nav\b/g)).toHaveLength(1);
    expect(nav).toMatch(/^<nav aria-label="Pages"/);
  });

  it("draws each group under a heading that names it and is not a link", () => {
    expect(groups.map((g) => g.labelledBy)).toEqual(NAV_GROUPS.map((g) => `nav-group-${g.id}`));
    groups.forEach((g, i) => {
      const heading = new RegExp(`^<div id="${g.labelledBy}"[^>]*>([^<]+)</div>`).exec(g.body);
      expect(heading, g.labelledBy).not.toBeNull();
      expect(text(heading![1])).toBe(NAV_GROUPS[i].title);
      // The heading takes no Tab stop and is no control.
      expect(heading![0]).not.toMatch(/tabindex|href|role=|<a\b|<button\b/);
    });
    // The ids the groups are labelled by are in the page once each.
    for (const g of groups) expect(html.match(new RegExp(`id="${g.labelledBy}"`, "g"))).toHaveLength(1);
  });

  it("draws each group's links in the table's order, each under its sidebar label with its kind's badge", () => {
    groups.forEach((g, i) => {
      const links = [...g.body.matchAll(/<a\b([^>]*)href="([^"]+)"([^>]*)><span>([^<]+)<\/span><span title="([^"]+)"[^>]*>([^<]+)<\/span><\/a>/g)]
        .map((m) => ({ to: m[2], label: text(m[4]), title: text(m[5]), badge: m[6] }));
      expect(links.map((l) => l.to), NAV_GROUPS[i].title).toEqual([...NAV_GROUPS[i].routes]);
      for (const l of links) {
        const kind = PAGES[l.to].kind;
        expect(l.label).toBe(PAGES[l.to].title);
        expect(l.label).toBe(LABELS[l.to]);
        expect(l.badge).toBe(KIND_BADGE[kind]);
        // The tooltip gives the kind in full and what it means, in the words /e2e's guide uses.
        expect(l.title).toBe(`${kind}: ${KIND_MEANS[kind]}`);
      }
      // Nothing in a group but its heading and its links.
      expect(g.body.match(/<a\b/g)).toHaveLength(NAV_GROUPS[i].routes.length);
    });
  });

  it("has the 18 links and no other, the first of them Overview", () => {
    const hrefs = [...nav.matchAll(/<a\b[^>]*href="([^"]+)"/g)].map((m) => m[1]);
    expect(hrefs).toEqual([...NAV_ORDER]);
    expect(hrefs).toHaveLength(18);
    expect(nav).not.toMatch(/<button\b|tabindex/);
  });

  it("names a link by its visible text, and marks the page shown as current, once", () => {
    expect(nav).not.toMatch(/<a\b[^>]*aria-label=/);
    expect(nav.match(/aria-current="page"/g)).toHaveLength(1);
    expect(nav).toMatch(/<a\b[^>]*aria-current="page"[^>]*href="\/hil"|<a\b[^>]*href="\/hil"[^>]*aria-current="page"/);
    const onQkd = shell("/qkd-protocols?view=cv");
    const qkdNav = onQkd.slice(onQkd.indexOf("<nav"), onQkd.indexOf("</nav>"));
    expect(qkdNav.match(/aria-current="page"/g)).toHaveLength(1);
    expect(qkdNav).toMatch(/<a\b[^>]*aria-current="page"[^>]*href="\/qkd-protocols"|<a\b[^>]*href="\/qkd-protocols"[^>]*aria-current="page"/);
    // On Overview only Overview is current: its link matches the root alone.
    const onRoot = shell("/");
    expect(onRoot.slice(onRoot.indexOf("<nav"), onRoot.indexOf("</nav>")).match(/aria-current="page"/g)).toHaveLength(1);
    // And on its tabs too, which are the same page.
    const onLogs = shell("/?tab=logs");
    expect(onLogs.slice(onLogs.indexOf("<nav"), onLogs.indexOf("</nav>")))
      .toMatch(/<a\b[^>]*aria-current="page"[^>]*href="\/"|<a\b[^>]*href="\/"[^>]*aria-current="page"/);
  });

  it("writes a heading as it is read, so its group's accessible name is the heading's own words", () => {
    // Capitals set by a style became the name too: Chrome 157 gave "RUNNING STACK" for the group (2026-12-13).
    const title = /const NAV_GROUP_TITLE: CSSProperties = \{([^;]*)\};/.exec(APP_CODE)?.[1] ?? "";
    expect(title, "NAV_GROUP_TITLE is not a style object in App.tsx").not.toBe("");
    expect(title).not.toMatch(/textTransform|fontVariant/);
    // And it is as legible as a link: the sidebar's secondary text colour, not its muted one.
    expect(title).toMatch(/color: colors\.textSec/);
  });

  it("lets a badge go to the line below its label and never off the edge", () => {
    expect(APP_CODE).toMatch(/display: "flex", flexWrap: "wrap", alignItems: "center", columnGap: 6, rowGap: 2,/);
    const kind = /const NAV_KIND: CSSProperties = \{([^;]*)\};/.exec(APP_CODE)?.[1] ?? "";
    expect(kind, "NAV_KIND is not a style object in App.tsx").not.toBe("");
    expect(kind).toMatch(/marginLeft: "auto"/);
    expect(kind).toMatch(/whiteSpace: "nowrap"/);
    // The badge's words are in the link's colour, so they are as legible as the link; the kind's colour is the outline.
    expect(kind).toMatch(/color: colors\.textSec/);
    expect(APP_CODE).toMatch(/style=\{\{ \.\.\.NAV_KIND, border: `1px solid \$\{KIND_COLOR\[kind\]\}` \}\}/);
  });
});

describe("App.tsx", () => {
  it("draws the navigation from the table, once, for the sidebar and the menu alike", () => {
    expect(APP_CODE.match(/NAV_GROUPS\.map\(/g)).toHaveLength(1);
    expect(APP_CODE).not.toMatch(/\bnav\.map\(\s*n\s*=>/);
    expect(APP_CODE).toMatch(/const kind = PAGES\[to\]\.kind;/);
    expect(APP_CODE.match(/\{navContents\}/g)).toHaveLength(2);
  });

  it("still lists each route with its label, which the page titles and the table read", () => {
    expect(Object.keys(LABELS)).toHaveLength(18);
    for (const [route, label] of Object.entries(LABELS)) expect(PAGES[route].title, route).toBe(label);
  });
});
