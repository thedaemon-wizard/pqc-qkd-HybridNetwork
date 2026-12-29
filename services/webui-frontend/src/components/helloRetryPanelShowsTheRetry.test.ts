/**
 * /tls's HelloRetryRequest section (HelloRetryPanel.tsx) says it is modelled in the browser before anything is shown,
 * finishes a handshake retried from x25519 to X25519MLKEM768 on its first render with both ends agreeing, draws it as a
 * replay, shows both ClientHellos and the HelloRetryRequest, what the retry changes in the transcript and where the
 * server took the hash from, offers each way of breaking it, makes no request and claims nothing its code does not
 * show; and the group choice hands it a retry only where its outcome is one the page can run.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { CLIENTS, SERVER_POLICIES, choose, type ServerPolicy } from "../lib/tls/groupChoice";
import { RETRY_TAMPERS } from "../lib/tls/helloRetryHandshake";
import GroupChoicePanel, { retryUnavailable, SERVERS } from "./GroupChoicePanel";
import HelloRetryPanel from "./HelloRetryPanel";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PANEL = read("HelloRetryPanel.tsx");
const LIB = ["../lib/tls/helloRetry.ts", "../lib/tls/helloRetryHandshake.ts", "../lib/replay/retrySteps.ts"].map(read);
const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");
const markup = () => renderToStaticMarkup(createElement(HelloRetryPanel));
const shown = () => text(markup());

describe("the note", () => {
  const start = PANEL.indexOf('<div role="note"');
  const note = PANEL.slice(start, PANEL.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("says it is modelled in the browser, above every control", () => {
    expect(note).toMatch(/<b>Modelled in your browser\.<\/b>/);
    expect(start).toBeGreaterThan(0);
    expect(start).toBeLessThan(PANEL.indexOf("<select"));
    expect(shown()).toContain("A handshake through a HelloRetryRequest, modelled in your browser");
  });

  it("says both ends run here, nothing is sent, and that the cookie's format and one alert are the page's own", () => {
    expect(note).toMatch(/Both ends of this handshake run in this tab, with keys made here from fresh random bytes and kept nowhere; nothing is sent/);
    expect(note).toMatch(/The cookie&apos;s format is this page&apos;s own, and so is the alert its server sends where RFC 9846 names none/);
    expect(note).toMatch(/The record layer is left out/);
  });
});

describe("what it shows on its first render", () => {
  it("draws a finished handshake retried to X25519MLKEM768 whole, as one named image with eight cells lit", () => {
    const html = markup();
    expect(html).toMatch(/<svg id="tls-retry-sequence"[^>]*role="img"[^>]*aria-label="The handshake retried to X25519MLKEM768, step by step"/);
    const figure = html.slice(html.indexOf('<svg id="tls-retry-sequence"'), html.indexOf("</svg>", html.indexOf('<svg id="tls-retry-sequence"')));
    expect(figure.match(/data-lit="true"/g)).toHaveLength(8);
    expect(figure.match(/data-lit="false"/g)).toBeNull();
    expect(shown()).toContain("Step 25 of 25: Both ends derive the main secret and the application traffic secrets; their schedules "
      + "agree at every step, over a transcript that kept the first ClientHello as message_hash.");
    expect(shown()).toContain("Checked in CI, not on this run");
  });

  it("lists the nine messages, two ClientHellos with the HelloRetryRequest between them, and what each carries", () => {
    const t = shown();
    expect(t).toMatch(/client ClientHello1 \d+ key shares for x25519; the first, 32 bytes from byte \d+: 32 of X25519/);
    expect(t).toMatch(/server HelloRetryRequest \d+ the random that marks a HelloRetryRequest, key_share naming X25519MLKEM768 alone, a 66-byte cookie/);
    expect(t).toMatch(/client ClientHello2 \d+ one key share, 1216 bytes from byte \d+: 1184 of ML-KEM-768 encapsulation key, then 32 of X25519; the cookie, copied/);
    expect(t).toMatch(/server ServerHello \d+ 1120 bytes from byte \d+: 1088 of ML-KEM-768 ciphertext, then 32 of X25519/);
    expect(t).toContain("supported_groups: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1, secp384r1; key_share: x25519; the server takes X25519MLKEM768.");
  });

  it("says what the retry changes in the transcript, and that the server took the hash from its cookie", () => {
    const t = shown();
    expect(t).toContain("What the retry changes in the transcript");
    expect(t).toMatch(/Hash\(ClientHello1\) [0-9a-f]{32}…, of the ClientHello it sent [0-9a-f]{32}…, kept in its cookie/);
    expect(t).toContain("message_hash fe000020 then the hash: type 254, a length of 32, 36 bytes in all");
    expect(t).toContain("Where ClientHello1 was message_hash message_hash, from the cookie");
    expect(t).toMatch(/Transcript hash to the ServerHello [0-9a-f]{32}… [0-9a-f]{32}…, the client's/);
    // The same hash in both columns.
    const [, client, server] = /Hash\(ClientHello1\) ([0-9a-f]{32})…, of the ClientHello it sent ([0-9a-f]{32})…/.exec(t)!;
    expect(client).toBe(server);
  });

  it("lists each end's checks, all passing, and the schedule, the same on both ends", () => {
    const t = shown();
    expect(t).toContain("client the HelloRetryRequest asks for a group the client listed and sent no share for passes");
    expect(t).toContain("server the cookie is one this server made passes");
    expect(t).toContain("server the second ClientHello is the first, changed only as RFC 9846 allows passes");
    expect(t).toContain("client the ServerHello keeps the HelloRetryRequest's cipher suite, version and group passes");
    expect(t).toContain("The key schedule after the retry, the same on both ends");
    expect(t).toContain("Handshake Secret HKDF-Extract(salt = derived, IKM = the 64-byte shared secret)");
    expect(t).toContain("Both ends reached the same value at every step.");
    expect(t).not.toMatch(/\bfails\b|\bdifferent\b|handshake stopped|not reached/);
  });

  it("offers each way of breaking it, and a way back", () => {
    for (const t of RETRY_TAMPERS) expect(shown()).toContain(t.label);
    expect(RETRY_TAMPERS).toHaveLength(7);
    expect(PANEL).toMatch(/Put the retried handshake back/);
  });

  it("says which alerts are RFC 9846's and which is the page's choice, and what is not modelled", () => {
    const t = shown();
    expect(t).toContain("RFC 9846 sections 4.2.4 and 4.3.8 name those alerts");
    expect(t).toContain("RFC 9846 names no alert there, and the page's server sends illegal_parameter");
    expect(t).toContain("Not modelled: a HelloRetryRequest in a handshake with a PSK");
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
  it("is on /tls, under the group choice, which hands it the retries it finds", () => {
    const page = read("../pages/TlsLab.tsx");
    expect(page).toMatch(/<HelloRetryPanel request=\{retry\} onRun=\{retryRan\} \/>/);
    expect(page.indexOf("<GroupChoicePanel")).toBeLessThan(page.indexOf("<HelloRetryPanel"));
    expect(page).toMatch(/<GroupChoicePanel onRetry=\{/);
  });

  it("lets every table, and the figure, scroll in its own named box", () => {
    const boxes = PANEL.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    expect(boxes).toBe(PANEL.match(/<table/g)!.length + PANEL.match(/<SequenceSvg/g)!.length);
    expect(PANEL).toMatch(/<ScrollRegion aria-label="The retried handshake, drawn">\s*<div style=\{\{ minWidth: narrow \? FIGURE_MIN_PX : undefined \}\}>\s*<SequenceSvg/);
  });

  it("lets each select shrink to the panel, so that a phone does not scroll sideways", () => {
    expect(PANEL.match(/<select [^>]*style=\{\{ minWidth: 0, maxWidth: "100%" \}\}/g)).toHaveLength(2);
  });
});

describe("the group choice's button (GroupChoicePanel.tsx)", () => {
  const withButton = () => text(renderToStaticMarkup(createElement(GroupChoicePanel, { onRetry: () => undefined })));

  it("is there only when the page gives the panel somewhere to send a retry, and is off where the outcome is not one", () => {
    expect(text(renderToStaticMarkup(createElement(GroupChoicePanel)))).not.toContain("Run this retry with the lab's own keys");
    const t = withButton();
    expect(t).toContain("Run this retry with the lab's own keys");
    // The first render's outcome is a ServerHello with P-384 at once.
    expect(t).toContain("The outcome above is not a HelloRetryRequest.");
    expect(renderToStaticMarkup(createElement(GroupChoicePanel, { onRetry: () => undefined }))).toMatch(/<button[^>]*disabled=""[^>]*>Run this retry/);
  });

  it("can run every HelloRetryRequest the panel's clients, servers and policies give, and no other outcome", () => {
    let retries = 0;
    for (const c of CLIENTS) for (const s of SERVERS) for (const policy of Object.keys(SERVER_POLICIES) as ServerPolicy[]) {
      const o = choose(c, { groups: s.groups, policy, tuples: s.tuples });
      const why = retryUnavailable(c, o);
      if (o.kind === "hello-retry") {
        expect(why, `${c.id} / ${s.id} / ${policy}: ${o.group}`).toBeNull();
        retries++;
      } else {
        expect(why).toBe("The outcome above is not a HelloRetryRequest");
      }
    }
    expect(retries).toBeGreaterThan(10);
  });

  it("is on for the all-tabs gate's setting: the first client, a server with P-256 alone, the client's order", () => {
    // scripts/spa_tabs_smoke.py sets "Server's groups" to p256 (ENABLE_WITH) and presses the button that then enables.
    const server = SERVERS.find((s) => s.id === "p256")!;
    const o = choose(CLIENTS[0], { groups: server.groups, policy: "client-order" });
    expect(o).toMatchObject({ kind: "hello-retry", group: "secp256r1" });
    expect(retryUnavailable(CLIENTS[0], o)).toBeNull();
  });

  it("says why where a retry names a group the page does not run", () => {
    const o = choose({ supportedGroups: ["secp521r1", "x25519"], keyShares: ["x25519"] }, { groups: ["secp521r1"], policy: "server-order" });
    expect(o.kind).toBe("hello-retry");
    expect(retryUnavailable({ supportedGroups: ["secp521r1", "x25519"], keyShares: ["x25519"] }, o)).toBe(
      "The handshake cannot be run here: this page does not run secp521r1");
  });
});
