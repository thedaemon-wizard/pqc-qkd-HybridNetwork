/**
 * /pki says what it is before anything is shown, makes no request of its own,
 * keeps nothing it makes, and claims nothing its checks do not show.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import PkiLab from "./PkiLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("PkiLab.tsx");
const LIB = ["der.ts", "mldsaKeys.ts", "x509.ts", "build.ts", "oids.ts"].map((f) => read(`../lib/pki/${f}`));
const APP = read("../App.tsx");
const shown = () => renderToStaticMarkup(createElement(PkiLab)).replace(/<[^>]+>/g, " ")
  .replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above every control", () => {
    expect(banner).toMatch(/<b>Simulation, not the running stack\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Make a new chain"));
    expect(start).toBeLessThan(PAGE.indexOf('type="file"'));
  });

  it("says the keys are made here, kept nowhere, and used by nothing in the testbed", () => {
    expect(banner).toMatch(/made in your browser from fresh random seeds, and are not kept, sent or used by the testbed/);
    expect(banner).toMatch(/its VPN lanes authenticate with pre-shared keys/);
  });

  it("says its checks are not RFC 5280 path validation", () => {
    expect(banner).toMatch(/not the algorithm of RFC 5280 section 6: no revocation, no policies and no name constraints/);
  });
});

describe("what it shows", () => {
  it("renders a chain whose every check passes, on the server too", () => {
    const text = shown();
    for (const h of ["Make a chain", "Root (self-signed)", "End entity (signed by the root)", "Checks", "Break it",
      "Check a certificate file"]) expect(text).toContain(h);
    expect(text).toContain("passes");
    expect(text).not.toMatch(/\bfails\b/);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that build.ts tests, and a way back", () => {
    const build = LIB[3];
    for (const m of build.matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)"/g)) expect(shown()).toContain(m[2]);
    expect(PAGE).toMatch(/Put it back/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, ...LIB]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("does not load the RFC test vectors", () => {
    for (const src of [PAGE, ...LIB]) expect(src).not.toMatch(/vectors\//);
  });

  it("saves certificates, and never a private key", () => {
    expect(PAGE).toMatch(/toPem\("CERTIFICATE", p\.der\)/);
    expect(PAGE).not.toMatch(/secretKey|PRIVATE/);
  });
});

describe("the wording", () => {
  it("does not say validated, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });

  it("names its standards", () => {
    for (const s of ["FIPS 204", "RFC 9881", "RFC 10073", "RFC 5280"]) expect(PAGE).toContain(s);
  });
});

describe("registration", () => {
  it("is in the sidebar and the router, last", () => {
    expect(APP).toMatch(/\{ to: "\/pki",\s+label: "PKI Lab" \},\n\];/);
    expect(APP).toMatch(/<Route path="\/pki" element=\{<PkiLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets every wide table scroll in its own named box", () => {
    const tables = PAGE.match(/<table/g)!.length;
    const regions = PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    // The certificate cards' table is two columns of short text; every other table sits in a named region
    // (the checks table is drawn twice, once in each of two regions).
    expect(regions).toBe(tables);
    expect(PAGE).toMatch(/narrowColumns\(narrow, "1fr 1fr"\)/);
  });
});
