/**
 * /tls's external-PSK section (ExternalPskPanel.tsx) says it is modelled in the browser before anything is shown, prints
 * the lab PSK it uses and says that value is public, finishes a PSK handshake over X25519MLKEM768 on its first render
 * with both ends agreeing, draws it as a replay, says what each secret depends on and who could compute the client's
 * application key, offers each way of breaking it, makes no request and claims nothing its code does not show.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { hex } from "../lib/pki/der";
import { LAB_PSK_IDENTITY, LAB_PSK_SENTENCE, labPsk } from "../lib/tls/psk";
import { PSK_TAMPERS } from "../lib/tls/pskHandshake";
import ExternalPskPanel from "./ExternalPskPanel";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PANEL = read("ExternalPskPanel.tsx");
const LIB = ["../lib/tls/psk.ts", "../lib/tls/pskHandshake.ts", "../lib/replay/pskSteps.ts"].map(read);
const markup = () => renderToStaticMarkup(createElement(ExternalPskPanel));
const shown = () => markup().replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the note", () => {
  const start = PANEL.indexOf('<div role="note"');
  const note = PANEL.slice(start, PANEL.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("says it is modelled in the browser, above every control", () => {
    expect(note).toMatch(/<b>Modelled in your browser\.<\/b>/);
    expect(start).toBeGreaterThan(0);
    expect(start).toBeLessThan(PANEL.indexOf("<select"));
    expect(shown()).toContain("An external PSK with a hybrid group (psk_dhe_ke), modelled in your browser");
  });

  it("says both ends run here, nothing is sent, and where the PSK comes from: a public value or the Key Lab", () => {
    expect(note).toMatch(/Both ends of this handshake run in this tab and nothing is sent/);
    expect(note).toMatch(/which is public and protects nothing here/);
    expect(note).toMatch(/RFC 9257 section 6/);
    expect(note).toMatch(/taken from \/cv-qkd&apos;s Key Lab in this tab: derived from the run&apos;s seed, not a real key manager and not sent anywhere/);
  });
});

describe("what it shows on its first render", () => {
  it("prints the lab PSK: its identity, its key and the sentence it is the SHA-256 of", () => {
    const text = shown();
    expect(text).toContain(`identity ${LAB_PSK_IDENTITY} , key ${hex(labPsk().key)} , the SHA-256 of "${LAB_PSK_SENTENCE}"`);
  });

  it("draws a finished PSK handshake over X25519MLKEM768 whole, as one named image with eight cells lit", () => {
    const html = markup();
    expect(html).toMatch(/<svg id="tls-psk-sequence"[^>]*role="img"[^>]*aria-label="The PSK handshake over X25519MLKEM768, step by step"/);
    const figure = html.slice(html.indexOf('<svg id="tls-psk-sequence"'), html.indexOf("</svg>", html.indexOf('<svg id="tls-psk-sequence"')));
    expect(figure.match(/data-lit="true"/g)).toHaveLength(8);
    expect(figure.match(/data-lit="false"/g)).toBeNull();
    expect(shown()).toContain("Step 14 of 14: Both ends derive the main secret and the application traffic secrets; their schedules "
      + "agree at every step, the PSK's and the hybrid secret's.");
    expect(shown()).toContain("Checked in CI, not on this run");
  });

  it("lists the schedule from the PSK, the binder key with ext binder, what each secret depends on, both ends the same", () => {
    const text = shown();
    expect(text).toContain("Early Secret HKDF-Extract(salt = 0, IKM = the 32-byte external PSK) the PSK");
    expect(text).toContain('binder_key Derive-Secret(Early Secret, "ext binder", "") the PSK');
    expect(text).toMatch(/Handshake Secret HKDF-Extract\(salt = derived, IKM = the 64-byte shared secret\) the PSK and the hybrid secret/);
    expect(text).toContain('derived Derive-Secret(Early Secret, "derived", "") the PSK ');
    expect(text).toContain('derived Derive-Secret(Handshake Secret, "derived", "") the PSK and the hybrid secret ');
    expect(text).toContain("Both ends reached the same value at every step.");
    expect(text).not.toMatch(/\bdifferent\b|handshake stopped|not reached/);
  });

  it("says the binder covers the ClientHello before its binders", () => {
    expect(shown()).toMatch(/The binder: 32 bytes, an HMAC with the binder key \(label "ext binder"\) over the first \d+ bytes of the \d+-byte ClientHello/);
  });

  it("finds the client's application key only for the party with all three inputs", () => {
    const html = markup();
    const table = html.slice(html.indexOf("Key they reach"), html.indexOf("</table>", html.indexOf("Key they reach")));
    expect(table.match(/>yes</g)).toHaveLength(1);
    expect(table.match(/>no</g)).toHaveLength(3);
    const text = shown();
    expect(text).toContain("The PSK leaked and X25519 fell to a quantum computer; ML-KEM holds");
    expect(text).toContain("ML-KEM was broken and X25519 fell to a quantum computer; the PSK holds");
    expect(text).toContain("The PSK leaked and ML-KEM was broken; X25519 holds (no quantum computer)");
    expect(text).toContain("a leaked PSK alone, or a broken ML-KEM alone, does not");
    expect(text).toContain("RFC 9973 section 7 for the PSK, RFC 9954 section 6 for the hybrid secret");
  });

  it("says what a PSK does not give, and what is not modelled", () => {
    const text = shown();
    expect(text).toContain("one PSK used for many connections links them all");
    expect(text).toContain("Not modelled: RFC 9973's certificate together with an external PSK");
  });

  it("offers each way of breaking it, and a way back", () => {
    for (const t of PSK_TAMPERS) expect(shown()).toContain(t.label);
    expect(PANEL).toMatch(/Put the PSK handshake back/);
  });

  it("draws no NaN, undefined, Infinity or [object ...], and says none of validated, certified, compliant or approved", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });
});

describe("what it does not do", () => {
  it("makes no request and loads no RFC vectors", () => {
    for (const src of [PANEL, ...LIB]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
      expect(src).not.toMatch(/vectors\//);
    }
  });
});

describe("its place and its boxes", () => {
  it("is on /tls", () => {
    expect(read("../pages/TlsLab.tsx")).toMatch(/<ExternalPskPanel onRun=\{pskRan\} \/>/);
  });

  it("lets every table, and the figure, scroll in its own named box", () => {
    const boxes = PANEL.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    expect(boxes).toBe(PANEL.match(/<table/g)!.length + PANEL.match(/<SequenceSvg/g)!.length);
    expect(PANEL).toMatch(/<ScrollRegion aria-label="The PSK handshake, drawn">\s*<div style=\{\{ minWidth: narrow \? FIGURE_MIN_PX : undefined \}\}>\s*<SequenceSvg/);
  });
});
