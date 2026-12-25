/**
 * /protocol-lab's section on the certificates under a QKD network's control layer says that it is a simulation and which
 * choices are the page's before anything else, shows the table, and claims to follow no Recommendation (checklist row
 * 4.4c.33). Rendered without a browser; what the button makes is controlPki.test.ts's.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import ControlPkiSection, { refusal } from "./ControlPkiSection";
import { REFERENCE_POINTS, runControlPki } from "../lib/sim/protocolLab/controlPki";
import { presetById } from "../lib/sim/protocolLab/publishedNetworks";

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCES = ["ControlPkiSection.tsx", "../lib/sim/protocolLab/controlPki.ts"].map((f) => readFileSync(join(HERE, f), "utf8"));
const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ControlPkiSection, { narrow: false })));
const text = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&gt;/g, ">").replace(/\s+/g, " ");

describe("the section", () => {
  it("says it is a simulation, and what is this page's choice, before the table", () => {
    expect(text.indexOf("Simulation in your browser.")).toBeGreaterThan(-1);
    expect(text.indexOf("Simulation in your browser.")).toBeLessThan(text.indexOf("Reference point"));
    expect(text).toMatch(/X\.1716 names no algorithm and no certificate profile: the roles as assigned here, and ML-DSA-65, are this page's choice\./);
  });

  it("says what it does not show, and claims to follow nothing", () => {
    expect(text).toMatch(/What this does not show: a deployed network's practice, since this is a simulation in the browser and no published certificate profile of a QKD network was found\./);
    expect(text).toMatch(/Nothing here claims to follow X\.1716, Y\.3804 or Y\.3805\./);
    expect(text).not.toMatch(/\b(compliant|conformant|conforms|certified by|validated|proven|secure against)\b/i);
  });

  it("shows every reference point, and starts on a relay it can revoke", () => {
    expect([...html.matchAll(/data-point="([^"]+)"/g)].map((m) => m[1])).toEqual(REFERENCE_POINTS.map((r) => r.points[0]));
    expect(text).toContain("Route before the revocation: Koganei-1 > Koganei-2 > Otemachi-2.");
    expect(html).toMatch(/<select aria-label="Relay to revoke"/);
  });

  it("says how rarely another route is left, network by network", () => {
    expect(text).toMatch(/Cambridge quantum network \(2019\), no pair needs a relay; SECOQC Vienna \(2008\), 0 of 8; Tokyo QKD Network \(2010\), 4 of 12; MadQCI, Madrid \(2024\), 0 of 53;/);
  });

  it("names the failing check in words", async () => {
    const run = await runControlPki(presetById("thuringia-2026"), "ERF");
    expect(refusal(run.before)).toBeNull();
    expect(refusal(run.relay.checks)).toMatch(/^the check "not revoked" fails: serial [0-9a-f]+ revoked /);
  });

  it("fetches nothing", () => {
    for (const src of SOURCES) expect(src).not.toMatch(/fetch\(|XMLHttpRequest|WebSocket/);
  });
});
