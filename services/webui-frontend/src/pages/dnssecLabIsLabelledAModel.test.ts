/**
 * /dnssec says what it is before anything is shown, makes no request of its own and no DNS query, loads none of the
 * RFCs' examples, shows no private key, validates its zone to the end on its first render (algorithm 18, whose keys
 * and signatures are made at once), draws that run as a figure it can replay, offers its CBOM, and claims nothing its
 * code does not show (checklist rows 4.4j.3, 4.4j.4 and 4.4j.7); offers NSEC3 beside NSEC, with RFC 9276's parameters
 * as its defaults and every way of breaking it (row 4.4j.8); and names the five tools CI checks its zones with.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import DnssecLab from "./DnssecLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("DnssecLab.tsx");
const LIB = [...["algorithms.ts", "lab.ts", "message.ts", "validate.ts", "wire.ts", "zone.ts"].map((f) => read(`../lib/dnssec/${f}`)),
  read("../lib/replay/dnssecSteps.ts")];
const APP = read("../App.tsx");
const markup = () => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(DnssecLab)));
const shown = () => markup().replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ").replace(/&apos;/g, "'");

  it("is rendered unconditionally, above every control, and says it is a model, not a resolver", () => {
    expect(banner).toMatch(/<b>Model, not a resolver\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Sign and validate again"));
  });

  it("says the zone's name is a reserved one, the keys are made here and kept nowhere, and no private key is shown", () => {
    expect(banner).toMatch(/The zone lab\.example\. \(a name RFC 2606 reserves\), its keys and its signatures are made in this tab from fresh random bytes and kept nowhere; no private key is shown/);
  });

  it("says the validator is the page's own code, which sends no DNS query, and the sizes are computed, not measured", () => {
    expect(banner).toMatch(/The validator is this page's own code reading those records: it sends no DNS query, to this zone or to any other/);
    expect(banner).toMatch(/The sizes are computed from the records, not measured on a network/);
  });
});

describe("what it shows", () => {
  it("validates its zone to the end on the first render, every step passing, with algorithm 18", () => {
    const text = shown();
    for (const h of ["The zone and its keys", "The validator, step by step", "The validation, drawn", "Sizes, computed from the records",
      "Break it", "The zone file and the DS, for another tool to read"]) expect(text).toContain(h);
    for (const step of ["Trust anchor", "lab.example. DNSKEY", "The DS matches a DNSKEY", "The DNSKEY RRset's RRSIG", "www.lab.example. A",
      "The A RRset's RRSIG", "missing.lab.example. A", "NSEC: no such name", "NSEC: no wildcard", "www.lab.example. MX",
      "NSEC: no MX at www"]) expect(text).toContain(step);
    expect(text).not.toMatch(/\bfails\b|stopped at|\bbogus\b/);
    // The <span> around each verdict leaves a space before the semicolon once the tags are stripped.
    expect(text).toMatch(/lab\.example\. DNSKEY: secure ?; www\.lab\.example\. A: secure ?; missing\.lab\.example\. A: secure ?; www\.lab\.example\. MX: secure/);
    expect(text).toContain("algorithm 18 (MLDSA44");
    expect(text).toContain("use for signing MAY, use for validation MAY, implement for signing MAY, implement for validation MAY");
  });

  it("sets the four algorithms' sizes side by side, marking each answer over 1232 octets", () => {
    const text = shown();
    expect(text).toMatch(/18 MLDSA44 \(this zone\) 1316 2451 5,159 \(over 1232\) 2,523 \(over 1232\) 5,063 \(over 1232\) 5,054 \(over 1232\)/);
    expect(text).toMatch(/13 ECDSAP256SHA256 68 95 307 167 351 342/);
    expect(text).toMatch(/15 ED25519 36 95 243 167 351 342/);
    expect(text).toMatch(/8 RSASHA256 264 287 891 359 735 726/);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that lab.ts tests, NSEC3's among them, and a way back", () => {
    const labels = [...read("../lib/dnssec/lab.ts").matchAll(/\{ id: "([a-z0-9-]+)", label: "([^"]+)"/g)].map((m) => m[2]);
    expect(labels).toHaveLength(11);
    for (const label of labels) expect(shown()).toContain(label);
    expect(PAGE).toMatch(/Put it back/);
  });

  it("denies existence with NSEC at first, and offers NSEC3, whose parameters it asks for only once it is chosen", () => {
    const html = markup();
    expect(html).toMatch(/<select aria-label="Denial of existence">.*<option value="nsec" selected="">NSEC \(RFC 4034\)<\/option><option value="nsec3">NSEC3 \(RFC 5155\)<\/option><\/select>/);
    expect(html).not.toMatch(/aria-label="NSEC3 iterations"|aria-label="NSEC3 salt"|aria-label="NSEC3 Opt-Out flag"/);
    // The inputs, once NSEC3 is chosen: iterations from 0 to RFC 5155 section 10.3's largest, a salt, the Opt-Out flag.
    expect(PAGE).toMatch(/<input type="number" aria-label="NSEC3 iterations" min=\{0\} max=\{ITERATIONS_INPUT_MAX\} step=\{1\}/);
    expect(PAGE).toMatch(/<input type="text" aria-label="NSEC3 salt"/);
    expect(PAGE).toMatch(/<input type="checkbox" aria-label="NSEC3 Opt-Out flag" checked=\{denial\.optOut\}/);
    expect(PAGE).toMatch(/RFC 9276 section 3\.1 says a zone MUST use 0 iterations and SHOULD use no salt/);
  });

  it("gives the zone file and the DS for another tool, and no private key anywhere", () => {
    const html = markup();
    expect(html).toMatch(/lab\.example\. 3600 IN DNSKEY 257 3 18 /);
    expect(html).toMatch(/lab\.example\. 3600 IN DS \d+ 18 2 [0-9A-F]{64}/);
    expect(html).not.toMatch(/PRIVATE\x20KEY|PrivateKey|Private-key-format/); // \x20: scripts/secret_scan.sh flags the two words side by side
    expect(PAGE).not.toMatch(/secretKey|\.seed\b/);
  });
});

describe("what it does not do", () => {
  it("makes no request and sends no query", () => {
    for (const src of [PAGE, ...LIB]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\/|RTCPeerConnection|dns-query/);
    }
  });

  it("does not load the RFCs' examples", () => {
    for (const src of [PAGE, ...LIB]) expect(src).not.toMatch(/vectors\//);
  });

  it("replays its figure, so it offers WebM and GIF, and the figure is its PNG", () => {
    expect(PAGE).toMatch(/useReplay\(/);
    expect(PAGE).not.toMatch(/animated=\{false\}/);
    expect(PAGE).toMatch(/<ExportToolbar name="dnssec" pngTargetSelector="#dnssec-sequence"/);
    expect(PAGE).toMatch(/<SequenceSvg id="dnssec-sequence"/);
  });
});

describe("the figure and the CBOM", () => {
  it("draws the run whole on the first render: every step shown, none failed, and the replay's line at the last", () => {
    const html = markup();
    const text = shown();
    // renderToStaticMarkup writes the apostrophe as &#x27;.
    expect(html).toMatch(/<svg id="dnssec-sequence"[^>]*role="img" aria-label="The zone signed and its answers validated from its DS, step by step"/);
    expect(text).toMatch(/Step 19 of 19: NSEC: no MX at www: it passes;/);
    expect(html.match(/data-step="/g)).toHaveLength(19);
    expect(text).not.toContain("✕");
  });

  it("offers the CBOM of the signed zone, with its two algorithms", () => {
    const text = shown();
    expect(text).toContain("The signed zone as a CBOM (CycloneDX 1.7)");
    expect(text).toContain("2 algorithms");
    expect(text).toContain("the DNSSEC exchange as a protocol");
    expect(text).toContain("Save the signed zone as a CycloneDX CBOM");
    expect(text).not.toContain("openssl x509 -fingerprint");
  });
});

describe("the wording", () => {
  it("does not say validated as a claim of conformance, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(certified|compliant|approved|conformant)\b/i);
  });

  it("names its standards, says 18 is from an Internet-Draft, and claims no first", () => {
    for (const s of ["RFC 4035", "RFC 5702", "RFC 6605", "RFC 8080", "RFC 9904", "draft-westerbaan-dnssec-mldsa-04", "RFC 5155", "RFC 9276",
      "RFC 4648"]) expect(PAGE).toContain(s);
    expect(shown()).toContain("Algorithm 18 is ML-DSA-44, which IANA registered from an Internet-Draft");
    expect(shown()).not.toMatch(/\bfirst (?:browser|lab|page|tool)|the only\b/i);
  });
});

describe("the tools it names", () => {
  it("names the five implementations CI checks its zones with, at their versions, in its text and in its figure", () => {
    const text = shown();
    for (const t of ["dnspython 2.9.2", "BIND 9.21.28", "ldns 1.9.2", "jdnssec-tools 0.22.2", "miekg/dns v0.6.153"]) expect(text).toContain(t);
    expect(text).toContain("codeberg.org/miekg/dns");
    expect(PAGE).toMatch(/"jdnssec-tools 0\.22\.2 and miekg\/dns", "v0\.6\.153 check its NSEC and NSEC3"/);
  });
});

describe("registration", () => {
  it("is in the router and in App.tsx's list of routes, added after the other labs (/interop follows it, and /cv-qkd since 2026-12-11)", () => {
    expect(APP).toMatch(/\{ to: "\/dnssec",\s+label: "DNSSEC Lab" \},\n  \{ to: "\/interop",\s+label: "Interop Matrix" \},\n  \{ to: "\/cv-qkd",\s+label: "CV-QKD Lab" \},\n\];/);
    expect(APP).toMatch(/<Route path="\/dnssec" element=\{<DnssecLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets every table scroll in its own named box", () => {
    const boxes = PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    // One box for each table, and one for the figure.
    expect(boxes).toBe(PAGE.match(/<table/g)!.length + PAGE.match(/<SequenceSvg /g)!.length);
  });
});
