/**
 * /ca says what it is before anything is shown, makes no request of its own, loads
 * no RFC vectors, renders a hierarchy and the issuing CA's CRL whose every check passes
 * on its first render, offers each way of breaking them, and claims nothing its code does
 * not show.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import CaLab from "./CaLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("CaLab.tsx");
const LIB = ["hierarchy.ts", "csr.ts"].map((f) => read(`../lib/pki/${f}`))
  .concat(["../lib/replay/replay.ts", "../lib/replay/caSteps.ts", "../lib/replay/flow.ts", "../components/replay/useReplay.ts",
    "../components/replay/ReplayControls.tsx", "../components/replay/FlowSvg.tsx"].map(read));
const APP = read("../App.tsx");
const markup = () => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(CaLab)));
const shown = () => markup().replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above every control", () => {
    expect(banner).toMatch(/<b>Simulation, not the running stack\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Make a new hierarchy"));
  });

  it("says the keys are made here, kept nowhere, used by nothing in the testbed, and what the checks leave out", () => {
    expect(banner).toMatch(/are not kept, sent or used by the testbed/);
    expect(banner).toMatch(/without policies or name constraints/);
    expect(banner).toMatch(/validity inside the issuer&apos;s is a CA practice, not an RFC 5280 rule/);
    expect(banner).toMatch(/The issuing CA&apos;s CRL is checked as RFC 5280 section 6\.3\.3 checks a complete CRL/);
    expect(banner).toMatch(/without OCSP, delta CRLs or distribution points/);
    expect(banner).toMatch(/whether a CRL number increases on the last one seen is this page&apos;s own check/);
  });
});

describe("what it shows", () => {
  it("renders the four tiers, issued from their requests, every check passing, on the server too", () => {
    const text = shown();
    for (const h of ["Root CA (self-signed)", "Intermediate CA", "Issuing CA", "End entity", "The issuing CA's CRL",
      "The path, checked from the root down", "Break it"]) expect(text).toContain(h);
    expect(text).toContain("CRL: current at the time asked");
    expect(text).toContain("last CRL number seen 1");
    expect(text).toContain("passes");
    expect(text).not.toMatch(/\bfails\b|Not issued/);
    expect(text).toContain("pathLenConstraint 1");
    expect(text).toContain("pathLenConstraint 0");
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that hierarchy.ts tests, and a way back", () => {
    for (const m of read("../lib/pki/hierarchy.ts").matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)"/g)) {
      expect(shown()).toContain(m[2].replace(/'/g, "'"));
    }
    expect(PAGE).toMatch(/Put it back/);
  });

  it("offers each tier's algorithm from all 21, and reports a hierarchy it made that fails its own checks", () => {
    const m = markup();
    expect(m.match(/<select aria-label="(?:Root|Intermediate CA|Issuing CA|End-entity) algorithm"/g)).toHaveLength(4);
    // Each of the four offers all 21: ML-DSA alone and the 18 composites, first and last of each group.
    for (const v of ["ML-DSA-44", "ML-DSA-87", "id-MLDSA44-RSA2048-PSS-SHA256", "id-MLDSA87-ECDSA-P521-SHA512"]) {
      expect(m.match(new RegExp(`<option value="${v}"`, "g")), v).toHaveLength(4);
    }
    expect(PAGE).toMatch(/console\.error\(`CA Lab: a hierarchy it has just made fails its own checks/);
  });
});

describe("the default", () => {
  it("is a composite at every tier, made once the ML-DSA hierarchy is on screen, and every one is a composite this lab knows", async () => {
    const { COMPOSITE_DEFAULT } = await import("../lib/pki/hierarchy");
    const { ALGORITHM_BY_NAME } = await import("../lib/pki/build");
    expect(COMPOSITE_DEFAULT).toHaveLength(4);
    for (const a of COMPOSITE_DEFAULT) expect(ALGORITHM_BY_NAME[a]?.kind, a).toBe("composite");
    // No RSA (its keys wait on WebCrypto's slow generation) and no brainpool or Ed448 (certval lacks them).
    expect(COMPOSITE_DEFAULT.join(" ")).not.toMatch(/RSA|brainpool|Ed448/);
    expect(PAGE).toMatch(/useEffect\(\(\) => \{\n\s+setAlgs\(\[\.\.\.COMPOSITE_DEFAULT\]\);\n\s+void remake\(\[\.\.\.COMPOSITE_DEFAULT\]\);/);
  });
});

describe("the figure (docs/lab-diagrams-design.md section 4)", () => {
  it("draws the first hierarchy whole before anyone presses Play, as one named image", () => {
    const html = markup();
    expect(html).toMatch(/<svg id="ca-flow"[^>]*role="img"[^>]*aria-label="The hierarchy step by step"/);
    expect(shown()).toContain("The hierarchy, step by step");
    expect(shown()).toMatch(/Step (\d+) of \1: The relying party checks the end entity's certificate under the issuing CA's key, and its revocation on the CRL: all \d+ checks pass\./);
    // Four tiers and the CRL lit, and a passing result beside every tier.
    expect(html.match(/data-node="[^"]+" data-lit="true"/g)).toHaveLength(5);
    expect(html.match(/data-slot="[^"]+" data-ok="true"/g)).toHaveLength(4);
    expect(html).not.toMatch(/data-ok="false"/);
  });

  it("says which parts are this run's and which are CI's, and that CI does not check this run", () => {
    const text = shown();
    expect(text).toContain("Checked in CI, not on this run");
    expect(text).toContain("Solid: what this tab made and checked on this run");
    expect(text).toContain("Dashed: what CI checks of the same code, on hierarchies it makes from fixed seeds, not on this run.");
  });

  it("is what the PNG export captures, and the page offers WebM and GIF, since the figure moves", () => {
    expect(PAGE).toMatch(/pngTargetSelector="#ca-flow"/);
    expect(PAGE).toMatch(/useReplay\(steps\)/);
    expect(PAGE).not.toMatch(/animated=\{false\}/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, ...LIB]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("does not load the RFC test vectors, and saves certificates and requests but never a private key", () => {
    for (const src of [PAGE, ...LIB]) expect(src).not.toMatch(/vectors\//);
    expect(PAGE).toMatch(/toPem\("CERTIFICATE", t\.der!\)/);
    expect(PAGE).toMatch(/toPem\("CERTIFICATE REQUEST", t\.request!\)/);
    expect(PAGE).not.toMatch(/secretKey|PRIVATE/);
  });
});

describe("the wording", () => {
  it("does not say validated, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });

  it("names its standards", () => {
    for (const s of ["RFC 2986", "RFC 9881", "RFC 10073", "RFC 5280"]) expect(PAGE).toContain(s);
  });
});

describe("registration", () => {
  it("is in the sidebar and the router, last", () => {
    expect(APP).toMatch(/\{ to: "\/ca",\s+label: "CA Lab" \},\n\];/);
    expect(APP).toMatch(/<Route path="\/ca" element=\{<CaLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets the checks table, and the figure, scroll in their own named boxes", () => {
    // The tier cards' table and the CRL's are two columns of short text, which break inside their cells;
    // the checks table and the figure sit in named regions.
    expect(PAGE.match(/<table/g)).toHaveLength(3);
    expect(PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)).toHaveLength(2);
    expect(PAGE).toMatch(/<ScrollRegion aria-label="The hierarchy, drawn">\s*<div style=\{\{ minWidth: narrow \? FIGURE_MIN_PX : undefined \}\}>\s*<FlowSvg/);
    expect(PAGE).toMatch(/narrowColumns\(narrow, "1fr 1fr"\)/);
  });
});
