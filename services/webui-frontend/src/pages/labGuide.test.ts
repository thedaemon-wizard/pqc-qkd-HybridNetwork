/**
 * /e2e's guide to the pages that go deeper into each of its steps: every link
 * reaches a route the app registers, every page is labelled the kind it says it
 * is, and the labs link back to their own step.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

// The plotting library needs a browser; /qkd-protocols' plots are not what is checked here.
vi.mock("react-plotly.js", () => ({ default: () => null }));

import { E2E_GUIDE, PAGES, guideGroupOf } from "../lib/labMap";
import PkiLab from "./PkiLab";
import ProtocolLab from "./ProtocolLab";
import QkdProtocols from "./QkdProtocols";
import QuantumSecureE2E from "./QuantumSecureE2E";
import CvQkdLab from "./CvQkdLab";

const HERE = new URL(".", import.meta.url).pathname;
const APP = readFileSync(join(HERE, "../App.tsx"), "utf8");
const ROUTES: Record<string, string> = Object.fromEntries(
  [...APP.matchAll(/<Route path="(\/[\w-]*)" element=\{<(\w+) \/>\} \/>/g)].map((m) => [m[1], m[2]]));
const NAV: Record<string, string> = Object.fromEntries(
  [...APP.matchAll(/\{ to: "(\/[\w-]*)",\s+label: "([^"]+)" \}/g)].map((m) => [m[1], m[2]]));
const source = (route: string) => readFileSync(join(HERE, `${ROUTES[route]}.tsx`), "utf8");
/**
 * A page asks the backend for something: through src/api.ts, or with an /api/ path of its own in a string
 * (fetch("/api/...") or a helper of the page's, as /verify's getJson). A page without either cannot.
 */
const readsBackend = (src: string) => /from "\.\.\/api"/.test(src) || /["'`]\/api\//.test(src);
const render = (page: ComponentType) => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(page)));

describe("the table of pages", () => {
  it("has every route the app registers, each under its sidebar label", () => {
    expect(Object.keys(ROUTES)).toHaveLength(22);
    expect(Object.keys(PAGES).sort()).toEqual(Object.keys(ROUTES).sort());
    for (const [route, p] of Object.entries(PAGES)) expect(p.title, route).toBe(NAV[route]);
  });

  it("calls a page the running stack if and only if the page asks the backend for something", () => {
    for (const [route, p] of Object.entries(PAGES)) {
      if (p.kind === "running stack") expect(readsBackend(source(route)), route).toBe(true);
      if (!readsBackend(source(route))) expect(p.kind, route).not.toBe("running stack");
    }
  });

  it("calls a page what its own banner calls it", () => {
    let banners = 0;
    for (const [route, p] of Object.entries(PAGES)) {
      const src = source(route);
      if (/<b>Simulation[.,]/.test(src)) { banners++; expect(p.kind, route).toBe("simulation"); }
      if (/<b>Model[.,]/.test(src)) { banners++; expect(p.kind, route).toBe("model"); }
    }
    expect(banners).toBe(9); // /bb84, /protocol-lab, /pki, /tls, /ca, /pgp and /cv-qkd say Simulation, /qkd-protocols and /dnssec say Model
  });
});

describe("the guide on /e2e", () => {
  const html = render(QuantumSecureE2E);

  it("gives each of the four steps, and authentication, pages other than /e2e itself", () => {
    expect(E2E_GUIDE.map((g) => g.id)).toEqual(["step-1", "step-2", "step-3", "step-4", "authentication"]);
    for (const g of E2E_GUIDE) {
      expect(g.links.length, g.id).toBeGreaterThan(0);
      for (const l of g.links) {
        expect(PAGES[l.to], l.to).toBeDefined();
        expect(l.to).not.toBe("/e2e");
      }
    }
  });

  it("shows each link under its page's own title, with its kind, under an anchor a lab can link to", () => {
    for (const g of E2E_GUIDE) {
      expect(html).toContain(`id="${g.id}"`);
      for (const l of g.links) {
        const page = PAGES[l.to];
        expect(html).toMatch(new RegExp(`<a [^>]*href="${l.to}"[^>]*>${page.title}</a> <span title="[^"]+"[^>]*>${page.kind}</span>`));
      }
    }
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(html.replace(/<[^>]+>/g, " ")).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });
});

describe("the labs", () => {
  const LABS: [string, ComponentType][] = [
    ["/protocol-lab", ProtocolLab], ["/qkd-protocols", QkdProtocols], ["/pki", PkiLab], ["/cv-qkd", CvQkdLab],
  ];

  it.each(LABS)("%s links back to the step of /e2e that lists it", (route, page) => {
    expect(source(route)).toContain(`<E2eStepLink route="${route}" />`);
    const group = guideGroupOf(route)!;
    expect(render(page)).toMatch(new RegExp(`<a [^>]*href="/e2e#${group.id}"`));
  });
});
