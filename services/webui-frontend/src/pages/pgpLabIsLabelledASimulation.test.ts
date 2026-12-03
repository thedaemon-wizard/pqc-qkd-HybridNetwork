/**
 * /pgp says what it is before anything is shown, makes no request of its own, loads none of RFC 9980's samples,
 * shows no secret key, reads Alice's message to its end on its first render, and claims nothing its code does not
 * show (checklist row 4.4i.4).
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import PgpLab from "./PgpLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("PgpLab.tsx");
const LIB = ["lab.ts", "paste.ts", "write.ts", "rfc9980.ts", "packets.ts", "ocb.ts"].map((f) => read(`../lib/pgp/${f}`));
const APP = read("../App.tsx");
const markup = () => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(PgpLab)));
const shown = () => markup().replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ").replace(/&apos;/g, "'");

  it("is rendered unconditionally, above every control", () => {
    expect(banner).toMatch(/<b>Simulation, not the running stack\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Encrypt and sign again"));
  });

  it("says the keys are made here and kept nowhere, nothing is sent and no secret key is shown", () => {
    expect(banner).toMatch(/keys are made in this tab from fresh random bytes and kept nowhere; nothing is sent, and no secret key is shown/);
  });

  it("says what it does with what is pasted: reads it here, refuses secret keys, decrypts nothing", () => {
    expect(banner).toMatch(/What you paste below is read in this tab only: the page reads certificates and signatures, refuses secret keys, and decrypts nothing you paste/);
  });
});

describe("what it shows", () => {
  it("reads the message to its end on the first render, every step passing", () => {
    const text = shown();
    for (const h of ["The keys and the message", "Bob reads the message, step by step", "The detached signature", "Break it",
      "The armor, for another tool to read", "Read what another tool made"]) expect(text).toContain(h);
    // The <code> around the text leaves a space before the comma once the tags are stripped.
    expect(text).toMatch(/The text Bob read: "Testing\\n" ?, the same as Alice's\./);
    for (const step of ["The PKESK", "ML-KEM-768 key share", "X25519 key share", "KEK", "Session key", "Message key", "IV",
      "OCB chunks and final tag", "Packets inside", "Ed25519 half", "ML-DSA-65 half", "Alice's signature"]) expect(text).toContain(step);
    expect(text).not.toMatch(/\bfails\b|read stopped/);
    expect(text).toContain("The signature: both halves passes");
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that lab.ts tests, and a way back", () => {
    for (const m of read("../lib/pgp/lab.ts").matchAll(/\{ id: "([a-z]+)", label: "([^"]+)"/g)) expect(shown()).toContain(m[2]);
    expect(PAGE).toMatch(/Put it back/);
  });

  it("gives the certificate, the message and the detached signature as armor, and no secret key anywhere", () => {
    const html = markup();
    for (const kind of ["PUBLIC KEY BLOCK", "MESSAGE", "SIGNATURE"]) expect(html).toContain(`-----BEGIN PGP ${kind}-----`);
    expect(html).not.toMatch(/PRIVATE\x20KEY/); // \x20: scripts/secret_scan.sh flags the two words side by side
    expect(PAGE).not.toMatch(/\.secret\b|secretKey/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, ...LIB]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("does not load RFC 9980's samples", () => {
    for (const src of [PAGE, ...LIB]) expect(src).not.toMatch(/vectors\//);
  });

  it("has no figure that moves yet, so it offers no WebM or GIF", () => {
    expect(PAGE).not.toMatch(/useReplay\(/);
    expect(PAGE).toMatch(/<ExportToolbar name="pgp" animated=\{false\}/);
  });
});

describe("the wording", () => {
  it("does not say validated, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });

  it("names its standards, and what another implementation checks of its code in CI", () => {
    for (const s of ["RFC 9980", "RFC 9580"]) expect(PAGE).toContain(s);
    expect(shown()).toContain("In CI, Bouncy Castle 1.87 reads the keys, the message and the signatures this code makes and refuses what "
      + "it breaks, and the code reads a key, a message and a signature Bouncy Castle makes: row 4.4i.6.");
  });
});

describe("registration", () => {
  it("is in the sidebar and the router, last", () => {
    expect(APP).toMatch(/\{ to: "\/pgp",\s+label: "OpenPGP Lab" \},\n\];/);
    expect(APP).toMatch(/<Route path="\/pgp" element=\{<PgpLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets every table scroll in its own named box", () => {
    const boxes = PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    expect(boxes).toBe(PAGE.match(/<table/g)!.length);
  });
});
