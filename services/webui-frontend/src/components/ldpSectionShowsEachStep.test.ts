/**
 * /ca's Landmark Distribution Point section (LdpSection.tsx) as the server renders it: what it says before any
 * verification, and each kind of outcome a verification can have, step by step (checklist row 4.4h.71).
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import LdpSection, { LdpRunView } from "./LdpSection";
import { LDP_DRAFT } from "../lib/pki/drafts";
import { LDP_EXTENSION_OID } from "../lib/pki/mtcLdp";
import { LDP_BASE, LDP_FAULTS, newLdpWorld, run } from "../lib/pki/mtcLdpScenario";

function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}
const shown = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");
const w = newLdpWorld(seeded(), "ML-DSA-44", "caAndOne");

describe("before any verification", () => {
  const page = shown(renderToStaticMarkup(createElement(LdpSection, { narrow: false, cosigners: "ML-DSA-44" })));

  it("names the draft, the LDP, the OID's arc, and that nothing leaves the browser", () => {
    for (const s of ["Landmark Distribution Points, a model", LDP_DRAFT, LDP_BASE, LDP_EXTENSION_OID, "no request leaves the browser",
      "RFC 5612", "issues 4 to 7"]) expect(page).toContain(s);
  });

  it("offers every way of breaking the exchange", () => {
    for (const f of LDP_FAULTS) expect(page).toContain(f.label);
  });
});

describe("at 320px", () => {
  // The public sweep found the section's widest select (about 380px) widening /ca to 408px at 320px on 2026-12-06,
  // before anything was pressed: the label held the select whole. Each label now wraps and may shrink, and each select
  // shrinks to its label, as /ca's tier selects do; the step table already scrolls inside its own box.
  const html = renderToStaticMarkup(createElement(LdpSection, { narrow: true, cosigners: "ML-DSA-44" }));
  const labels = [...html.matchAll(/<label style="([^"]*)">((?:(?!<\/label>).)*?<select[^>]*style="([^"]*)")/gs)];

  it("every select's label wraps and may shrink, and every select shrinks to it", () => {
    expect(labels).toHaveLength(3);
    for (const [, label, , select] of labels) {
      for (const p of ["display:flex", "flex-wrap:wrap", "min-width:0", "max-width:100%"]) expect(label).toContain(p);
      for (const p of ["min-width:0", "max-width:100%"]) expect(select).toContain(p);
    }
  });
});

describe("a verification, shown", () => {
  it("accepted: the request, nine steps passing, the landmark list and the checkpoint", () => {
    const text = shown(renderToStaticMarkup(createElement(LdpRunView, { r: run(w, { chain: "viaLandmark", maxAge: "day" }), narrow: true })));
    expect(text).toContain("Accepted: the LDP's answer checks out, and the subtree is now cached.");
    expect(text).toContain(`GET ${LDP_BASE}?st=`);
    expect(text.match(/ passes /g)).toHaveLength(9);
    expect(text).toMatch(/Checkpoint: tree size \d+, root [0-9a-f]{16}…, one timestamp/);
    expect(text).toMatch(/Proofs: \[0, \d+\) to a tree of \d+, \d+ hashes; then \[0, \d+\) to a tree of \d+/);
    expect(text).not.toMatch(/NaN|undefined|Infinity|\[object/);
  });

  it("from the cache: no request", () => {
    const first = run(w, { chain: "direct", maxAge: "day" });
    const text = shown(renderToStaticMarkup(createElement(LdpRunView, { r: run(w, { chain: "direct", maxAge: "day", rp: first.verification.rp }), narrow: false })));
    expect(text).toContain("Accepted from the cache");
    expect(text).not.toContain("GET ");
  });

  it("refused at the step expected, or, for an open point of -00, accepted and said to be open", () => {
    for (const f of LDP_FAULTS) {
      const text = shown(renderToStaticMarkup(createElement(LdpRunView, { r: run(w, { chain: "direct", maxAge: "day", fault: f.id }), narrow: false })));
      if (f.step === null) expect(text, f.id).toContain("The draft leaves this open");
      else expect(text, f.id).toContain(`Refused at step ${f.step.replace(".", "")}:`);
    }
  });
});
