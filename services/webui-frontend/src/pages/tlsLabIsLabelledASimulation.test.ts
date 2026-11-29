/**
 * /tls says what it is before anything is shown, makes no request of its own,
 * loads none of RFC 8448's vectors, finishes a handshake on its first render, and
 * claims nothing its code does not show.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import TlsLab from "./TlsLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("TlsLab.tsx");
const LIB = ["keySchedule.ts", "hybrid.ts", "messages.ts", "handshake.ts"].map((f) => read(`../lib/tls/${f}`))
  .concat(read("../lib/cbom/cbom.ts"), read("../components/CbomPanel.tsx"));
const APP = read("../App.tsx");
const markup = () => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(TlsLab)));
const shown = () => markup().replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above every control", () => {
    expect(banner).toMatch(/<b>Simulation, not the running stack\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Run it again"));
  });

  it("says both ends run here, nothing is sent, and the record layer is left out", () => {
    expect(banner).toMatch(/Both ends of the handshake run in this tab, with keys made here from fresh random bytes and kept nowhere; nothing is sent/);
    expect(banner).toMatch(/The record layer is left out/);
  });

  it("says it cannot tell which group the visitor's own connection used", () => {
    expect(banner).toMatch(/cannot tell which group your own connection to this site used/);
  });
});

describe("what it shows", () => {
  it("renders a finished handshake on the server too, both ends agreeing at every step", () => {
    const text = shown();
    for (const h of ["Run a handshake", "The messages", "The shared secret", "The client's checks of the server",
      "The key schedule (RFC 9846 section 7.1), the same on both ends", "Traffic keys", "Break it"]) expect(text).toContain(h);
    expect(text).toContain("64 bytes, the same on both ends: the ML-KEM-768 shared secret");
    expect(text).toMatch(/1216 bytes from byte \d+: 1184 of ML-KEM-768 encapsulation key, then 32 of X25519/);
    expect(text).toMatch(/1120 bytes from byte \d+: 1088 of ML-KEM-768 ciphertext, then 32 of X25519/);
    expect(text).not.toMatch(/\bfails\b|\bdifferent\b|handshake stopped/);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that handshake.ts tests, and a way back", () => {
    for (const m of read("../lib/tls/handshake.ts").matchAll(/\{ id: "([a-z0-9-]+)", label: "([^"]+)"/g)) {
      expect(shown()).toContain(m[2].replace(/'/g, "'"));
    }
    expect(PAGE).toMatch(/Put it back/);
  });
});

describe("the CBOM", () => {
  it("offers the finished handshake as a CycloneDX 1.7 CBOM: the group, its parts, the schedule's algorithms and the suite's", () => {
    const text = shown();
    expect(text).toContain("The handshake as a CBOM (CycloneDX 1.7)");
    expect(text).toContain("Save the handshake as a CycloneDX CBOM");
    expect(text).toMatch(/X25519MLKEM768 combiner — keygen, encapsulate, decapsulate this page's own code/);
    expect(text).toMatch(/ML-KEM-768 kem 3 keygen, encapsulate, decapsulate @noble\/post-quantum \d+\.\d+\.\d+/);
    expect(text).toMatch(/AES-128-GCM ae — nothing —/);
    expect(text).toContain("the TLS 1.3 protocol with its cipher suite");
  });

  it("describes only a handshake that finished", () => {
    expect(PAGE).toMatch(/useMemo\(\(\) => \(run\.alert \? undefined : tlsCbom\(run, chain\)\), \[run, chain\]\)/);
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
});

describe("the wording", () => {
  it("does not say validated, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });

  it("names its standards", () => {
    for (const s of ["RFC 9846", "RFC 10024", "RFC 8448", "draft-ietf-tls-mldsa"]) expect(PAGE).toContain(s);
  });
});

describe("registration", () => {
  it("is in the sidebar and the router, last", () => {
    expect(APP).toMatch(/\{ to: "\/tls",\s+label: "TLS Lab" \},\n\];/);
    expect(APP).toMatch(/<Route path="\/tls" element=\{<TlsLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets every table scroll in its own named box", () => {
    expect(PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length).toBe(PAGE.match(/<table/g)!.length);
  });
});
